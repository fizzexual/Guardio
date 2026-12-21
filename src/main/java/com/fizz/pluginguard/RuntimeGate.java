package com.fizz.pluginguard;

import com.fizz.pluginguard.rt.Gate;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.instrument.Instrumentation;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Properties;
import java.util.function.Function;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Installs the runtime behaviour gate from the pre-load agent. The gate runtime (package {@code rt}) is copied
 * into a tiny jar and appended to the bootstrap class path, because Paper starts the server in its own class
 * loader and a class on the agent's class path would not be visible to plugin classes. Then a transformer is
 * registered that rewrites classes loaded from {@code plugins/*.jar} (see {@link GateTransformer}).
 *
 * <p>guardio.properties: {@code runtime-gate=block|monitor|off} (default block),
 * {@code runtime-allow=Plugin.jar:exec,network-classloader;Other.jar:native-load} and
 * {@code runtime-gate-unchecked=refuse|allow} (default refuse: a plugin class the gate cannot rewrite does not
 * load).</p>
 *
 * <p>If the gate cannot be installed the server does not start, unless {@code fail-closed=false}: plugins would run
 * with nothing watching them.</p>
 */
final class RuntimeGate {

    private static final String RT_PREFIX = "com/fizz/pluginguard/rt/";

    private RuntimeGate() {
    }

    private static boolean onBootstrap;

    /**
     * Puts the gate runtime on the bootstrap class path. Must run before anything touches {@code Gate}; also done when
     * runtime-gate=off, because the one-way lock lives in that class.
     */
    static void bootstrap(String args, Instrumentation inst) {
        if (inst == null || onBootstrap) {
            return;
        }
        try {
            File guardFolder = new File(serverRoot(args), "guardio");
            inst.appendToBootstrapClassLoaderSearch(new JarFile(extractRuntime(ownLocation(), guardFolder)));
            onBootstrap = true;
        } catch (Throwable t) {
            System.out.println("[Guardio-Gate] ERROR gate runtime not installed: " + t);
        }
    }

    private static File serverRoot(String args) {
        return ((args != null && !args.isBlank()) ? new File(args.trim()) : new File(".")).getAbsoluteFile();
    }

    static void install(String args, Instrumentation inst) {
        try {
            File serverRoot = serverRoot(args);
            if (onBootstrap && SelfIntegrity.lockedDown()) {
                Gate.lock(); // e.g. the launcher handed the lock down as a system property
            }
            File guardFolder = new File(serverRoot, "guardio");
            Properties p = props(guardFolder);
            String mode = p.getProperty("runtime-gate", "block").trim().toLowerCase(java.util.Locale.ROOT);
            if (mode.equals("off") || mode.equals("false") || mode.equals("disabled")) {
                System.out.println("[Guardio-Gate] runtime-gate=off - behaviour gate not installed");
                return;
            }
            if (inst == null) {
                System.out.println("[Guardio-Gate] no Instrumentation - behaviour gate not installed");
                return;
            }
            if (!onBootstrap) {
                notInstalled(guardFolder, "its runtime is missing (see the error above)");
                return;
            }
            File own = ownLocation();
            Gate.configure(serverRoot, mode, p.getProperty("runtime-allow", ""), labels(own));
            String webhook = p.getProperty("discord-webhook", "").trim();
            if (!webhook.isEmpty()) {
                String server = serverRoot.getName();
                Gate.setBlockListener((jar, line) -> Notifier.send(webhook,
                        "\uD83D\uDED1 **Guardio / " + server + "** runtime gate blocked a plugin action:\n`" + line + "`"));
            }
            Gate.setUnchecked(p.getProperty("runtime-gate-unchecked", "refuse"));
            String selfSha = own != null && own.isFile() ? Hashing.sha256(own) : null;
            Gate.setJarCheck(jarCheck(serverRoot, guardFolder, selfSha));
            inst.addTransformer(new GateTransformer(serverRoot, selfSha), false);
            System.out.println("[Guardio-Gate] runtime gate active, mode=" + Gate.mode().name().toLowerCase(java.util.Locale.ROOT)
                    + ", watching jars under " + new File(serverRoot, "plugins").getCanonicalPath() + " (log: guardio/runtime-gate.log)");
        } catch (Throwable t) {
            notInstalled(new File(serverRoot(args), "guardio"), String.valueOf(t));
        }
    }

    private static void notInstalled(File guardFolder, String why) {
        System.out.println("[Guardio-Gate] ERROR behaviour gate not installed: " + why);
        boolean failClosed = true;
        try {
            failClosed = Boolean.parseBoolean(props(guardFolder).getProperty("fail-closed", "true").trim());
        } catch (Throwable ignored) {
            // unreadable settings: stay closed
        }
        if (failClosed) {
            System.out.println("[Guardio-Gate] fail-closed=true: refusing to start with plugins nobody watches. Fix the "
                    + "cause above (or set fail-closed=false in guardio/guardio.properties), then restart.");
            System.exit(4);
        }
        System.out.println("[Guardio-Gate] fail-closed=false: continuing WITHOUT the behaviour gate.");
    }

    /**
     * The check the gate runs before a local jar is loaded at run time: the same rule pack, signature scan and
     * whitelist as the pre-load pass. Returns why the jar is bad, or null. Built before any plugin code runs.
     */
    static Function<File, String> jarCheck(File serverRoot, File guardFolder, String selfSha) {
        ThreatFeed feed = ThreatFeed.load(guardFolder, "off"); // the cached pack; the pre-load pass refreshed it
        JarScanner scanner = new JarScanner(GuardAgent.ENTRY_SIGS, GuardAgent.CONTENT_SIGS, feed.pack());
        List<String> whitelist = Whitelist.load(guardFolder);
        File plugins = new File(serverRoot, "plugins").getAbsoluteFile();
        java.security.Provider provider;
        try {
            provider = java.security.MessageDigest.getInstance("SHA-256").getProvider();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        return jar -> {
            String sha = Hashing.sha256(jar, provider);
            if (sha == null) {
                return "could not read the file";
            }
            if (sha.equals(selfSha)) {
                return null;
            }
            if (feed.matches(jar, sha)) {
                return "known-malware hash (threat feed)";
            }
            // the whitelist goes by file name, so it only counts for installed plugins, not for files a plugin made
            if (plugins.equals(jar.getAbsoluteFile().getParentFile()) && Whitelist.allows(jar.getName(), whitelist)) {
                return null;
            }
            List<String> reasons = ScanGate.strict(scanner, jar);
            return reasons.isEmpty() ? null : String.join("; ", reasons);
        };
    }

    private static File ownLocation() {
        try {
            return new File(GuardAgent.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        } catch (Exception e) {
            return null;
        }
    }

    /** Writes the rt classes to guardio/gate-rt.jar (left alone if it already holds exactly these bytes). */
    private static File extractRuntime(File own, File guardFolder) throws IOException {
        if (own == null) {
            throw new IOException("cannot find Guardio's own jar");
        }
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        try (JarOutputStream out = new JarOutputStream(buf)) {
            List<String> names = new ArrayList<>();
            if (own.isFile()) {
                try (JarFile jf = new JarFile(own)) {
                    Enumeration<JarEntry> en = jf.entries();
                    while (en.hasMoreElements()) {
                        JarEntry e = en.nextElement();
                        if (e.getName().startsWith(RT_PREFIX) && e.getName().endsWith(".class")) {
                            names.add(e.getName());
                        }
                    }
                    names.sort(null);
                    for (String n : names) {
                        try (InputStream in = jf.getInputStream(jf.getEntry(n))) {
                            put(out, n, in.readAllBytes());
                        }
                    }
                }
            } else {
                File dir = new File(own, RT_PREFIX);
                File[] fs = dir.listFiles((d, n) -> n.endsWith(".class"));
                if (fs != null) {
                    java.util.Arrays.sort(fs);
                    for (File f : fs) {
                        put(out, RT_PREFIX + f.getName(), Files.readAllBytes(f.toPath()));
                    }
                }
            }
            if (names.isEmpty() && own.isFile()) {
                throw new IOException("no gate runtime classes in " + own);
            }
        }
        byte[] bytes = buf.toByteArray();
        guardFolder.mkdirs();
        File target = new File(guardFolder, "gate-rt.jar");
        if (!(target.isFile() && java.util.Arrays.equals(Files.readAllBytes(target.toPath()), bytes))) {
            Files.write(target.toPath(), bytes);
        }
        return target;
    }

    private static void put(JarOutputStream out, String name, byte[] data) throws IOException {
        JarEntry e = new JarEntry(name);
        e.setTime(0); // same bytes every run, so the file is not rewritten on each start
        out.putNextEntry(e);
        out.write(data);
        out.closeEntry();
    }

    /** guardio, pluginguard and the aliases from this jar's plugin.yml. */
    private static List<String> labels(File own) {
        List<String> l = new ArrayList<>(List.of("guardio", "pluginguard"));
        try (InputStream in = GuardAgent.class.getResourceAsStream("/plugin.yml")) {
            if (in != null) {
                String y = new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                Matcher m = Pattern.compile("aliases:\\s*\\[([^\\]]*)\\]").matcher(y);
                while (m.find()) {
                    for (String a : m.group(1).split(",")) {
                        if (!a.isBlank()) {
                            l.add(a.trim().toLowerCase(java.util.Locale.ROOT));
                        }
                    }
                }
            }
        } catch (IOException ignored) {
            // the two fixed names still apply
        }
        return l;
    }

    private static Properties props(File guardFolder) {
        Properties p = new Properties();
        File f = new File(guardFolder, "guardio.properties");
        if (f.isFile()) {
            try (InputStream in = new FileInputStream(f)) {
                p.load(in);
            } catch (IOException ignored) {
                // defaults
            }
        }
        return p;
    }
}

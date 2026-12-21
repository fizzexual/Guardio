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
 * <p>guardio.properties: {@code runtime-gate=block|monitor|off} (default block) and
 * {@code runtime-allow=Plugin.jar:exec,network-classloader;Other.jar:native-load}.</p>
 */
final class RuntimeGate {

    private static final String RT_PREFIX = "com/fizz/pluginguard/rt/";

    private RuntimeGate() {
    }

    static void install(String args, Instrumentation inst) {
        try {
            File serverRoot = ((args != null && !args.isBlank()) ? new File(args.trim()) : new File("."))
                    .getAbsoluteFile();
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
            File own = ownLocation();
            File rtJar = extractRuntime(own, guardFolder);
            inst.appendToBootstrapClassLoaderSearch(new JarFile(rtJar)); // before any reference to Gate

            Gate.configure(serverRoot, mode, p.getProperty("runtime-allow", ""), labels(own));
            String webhook = p.getProperty("discord-webhook", "").trim();
            if (!webhook.isEmpty()) {
                String server = serverRoot.getName();
                Gate.setBlockListener((jar, line) -> Notifier.send(webhook,
                        "\uD83D\uDED1 **Guardio / " + server + "** runtime gate blocked a plugin action:\n`" + line + "`"));
            }
            String selfSha = own != null && own.isFile() ? Hashing.sha256(own) : null;
            inst.addTransformer(new GateTransformer(serverRoot, selfSha), false);
            System.out.println("[Guardio-Gate] runtime gate active, mode=" + Gate.mode().name().toLowerCase(java.util.Locale.ROOT)
                    + ", watching jars under " + new File(serverRoot, "plugins").getCanonicalPath() + " (log: guardio/runtime-gate.log)");
        } catch (Throwable t) {
            System.out.println("[Guardio-Gate] ERROR behaviour gate not installed: " + t);
        }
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

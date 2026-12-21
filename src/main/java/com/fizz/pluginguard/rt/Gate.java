package com.fizz.pluginguard.rt;

import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;

/**
 * Runtime half of the behaviour gate. The transformer rewrites call sites in plugin classes so that, just before
 * the original call, they run {@link #check}; this class decides, logs, and throws {@link SecurityException}
 * when the action is not allowed. It is added to the bootstrap class path at start-up so every class loader
 * (Paper's plugin loaders included) can see it, which is why it only uses JDK types.
 *
 * <p>Decisions are logged as {@code [Guardio-Gate] BLOCKED|ALLOWED|SEEN <plugin jar> <action> <target>} to the
 * console and to {@code guardio/runtime-gate.log}.</p>
 */
public final class Gate {

    public enum Mode { BLOCK, MONITOR, OFF }

    public static final String PREFIX = "[Guardio-Gate] ";

    // categories (the tokens runtime-allow accepts)
    public static final String EXEC = "exec";
    public static final String NET_CL = "network-classloader";
    public static final String DEFINE = "define-class";
    public static final String NATIVE = "native-load";
    public static final String JAR_WRITE = "jar-write";
    public static final String GUARDIO_WRITE = "guardio-write";
    public static final String GUARDIO_CMD = "guardio-command";
    public static final String DROPPED = "dropped-code-load";
    public static final String ATTACH = "attach-agent";
    public static final String LOAD_PLUGIN = "load-plugin";

    private static final String RED = (char) 27 + "[1;31m";
    private static final String RESET = (char) 27 + "[0m";
    private static final List<String> EXEC_EXT = List.of(".jar", ".bat", ".cmd", ".sh", ".ps1", ".vbs", ".exe");
    private static final boolean WINDOWS = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");

    private static volatile Mode mode = Mode.BLOCK;
    private static volatile Path serverRoot;
    private static volatile Path pluginsDir;
    private static volatile Path guardDir;
    private static volatile Map<String, Set<String>> allow = Map.of();
    private static volatile Set<String> guardLabels = Set.of("guardio", "pluginguard");
    private static volatile BiConsumer<String, String> blockListener;
    private static volatile String lastLine = "";

    private static final Map<String, Path> JAR_PATHS = new ConcurrentHashMap<>();
    private static final Map<String, String> PLUGIN_NAMES = new ConcurrentHashMap<>();
    private static final Set<String> RESERVED_FOLDERS = Set.of("update", ".paper-remapped");
    private static final Set<String> WRITTEN = ConcurrentHashMap.newKeySet();
    private static final Map<String, Integer> SEEN_COUNT = new ConcurrentHashMap<>();
    private static final Set<String> NOTIFIED = ConcurrentHashMap.newKeySet();
    private static final Object LOG_LOCK = new Object();

    private Gate() {
    }

    // ---- configuration --------------------------------------------------

    /**
     * @param modeStr   block (default), monitor or off
     * @param allowSpec {@code Plugin.jar:exec,network-classloader;Other.jar:native-load}
     * @param labels    command names that mean "Guardio" (guardio, pluginguard and the plugin.yml aliases)
     */
    public static void configure(File root, String modeStr, String allowSpec, Collection<String> labels) {
        String m = modeStr == null ? "block" : modeStr.trim().toLowerCase(Locale.ROOT);
        mode = switch (m) {
            case "off", "false", "disabled" -> Mode.OFF;
            case "monitor", "log" -> Mode.MONITOR;
            default -> Mode.BLOCK;
        };
        serverRoot = canon(root.toPath());
        pluginsDir = serverRoot.resolve("plugins");
        guardDir = serverRoot.resolve("guardio");
        Map<String, Set<String>> al = new HashMap<>();
        if (allowSpec != null) {
            for (String entry : allowSpec.split("[;|]")) {
                int c = entry.lastIndexOf(':');
                if (c <= 0) {
                    continue;
                }
                String jar = entry.substring(0, c).trim();
                Set<String> cats = al.computeIfAbsent(jar, k -> new HashSet<>());
                for (String cat : entry.substring(c + 1).split(",")) {
                    if (!cat.isBlank()) {
                        cats.add(cat.trim().toLowerCase(Locale.ROOT));
                    }
                }
            }
        }
        allow = al;
        Set<String> l = new HashSet<>(List.of("guardio", "pluginguard"));
        if (labels != null) {
            for (String s : labels) {
                l.add(s.toLowerCase(Locale.ROOT));
            }
        }
        guardLabels = l;
        SEEN_COUNT.clear();
        NOTIFIED.clear();
        WRITTEN.clear();
    }

    public static Mode mode() {
        return mode;
    }

    /** Called once per blocked plugin with (jar name, log line); runs on its own thread. */
    public static void setBlockListener(BiConsumer<String, String> l) {
        blockListener = l;
    }

    public static void registerJar(String name, Path path) {
        registerJar(name, path, null);
    }

    /** @param pluginName the name in the jar's plugin.yml / paper-plugin.yml; null = use the jar file name without .jar */
    public static void registerJar(String name, Path path, String pluginName) {
        JAR_PATHS.put(name, canon(path));
        String n = pluginName == null || pluginName.isBlank() ? name.replaceAll("(?i)\\.jar$", "") : pluginName.trim();
        PLUGIN_NAMES.put(name, n);
    }

    /** The last line the gate logged (for tests). */
    public static String lastLine() {
        return lastLine;
    }

    // ---- entry points called from rewritten code ------------------------

    public static void check(String kind, Object a, Object b, String jar) {
        try {
            if (mode == Mode.OFF) {
                return;
            }
            if (kind.startsWith("mref:")) {
                methodRef(kind.substring(5), jar);
                return;
            }
            switch (kind) {
                case "exec", "exec-pb" -> decide(jar, EXEC, describe(a));
                case "attach" -> decide(jar, ATTACH, "VirtualMachine.attach");
                case "netcl" -> netClassLoader(a, jar);
                case "define" -> decide(jar, DEFINE, a == null ? "bytes" : describe(a));
                case "native" -> nativeLoad(a, jar);
                case "write" -> path(a, jar, "write");
                case "write-opts" -> {
                    if (writesWith(b)) {
                        path(a, jar, "write");
                    }
                }
                case "raf" -> {
                    if (b instanceof String s && s.toLowerCase(Locale.ROOT).contains("w")) {
                        path(a, jar, "write");
                    }
                }
                case "move" -> {
                    path(a, jar, "move");
                    path(b, jar, "write");
                }
                case "delete" -> path(a, jar, "delete");
                case "zipfs" -> zipFs(a, jar);
                case "cmd" -> command(a, jar);
                case "cmdlabel" -> label(a, jar);
                case "cmdobj" -> {
                    label(b, jar);
                    label(call(a, "getName"), jar);
                }
                case "disable" -> {
                    Object n = call(a, "getName");
                    if (n instanceof String s && (s.equalsIgnoreCase("guardio") || s.equalsIgnoreCase("pluginguard"))) {
                        decide(jar, GUARDIO_CMD, "disablePlugin " + s);
                    }
                }
                case "loadplugin" -> decide(jar, LOAD_PLUGIN, describe(a));
                case "guardio-api" -> decide(jar, GUARDIO_CMD, "call into Guardio: " + describe(a));
                case "forname" -> className(a, jar);
                case "getmethod" -> member(a, b, jar, false);
                case "getctor" -> member(a, "<init>", jar, false);
                case "mh-getmethod" -> member(a, b, jar, true);
                case "mh-getctor" -> member(a, "<init>", jar, true);
                case "unreflect" -> unreflect(a, jar);
                case "guardclass" -> guardClass(a, jar);
                case "chat" -> {
                    if (a instanceof String s && s.startsWith("/")) {
                        command(a, jar);
                    }
                }
                default -> { /* unknown kind: nothing to judge */ }
            }
        } catch (SecurityException e) {
            throw e;
        } catch (Throwable t) {
            // a gate bug must never take a plugin down; it is logged and the call goes ahead
            logLine("SEEN", jar, "gate-error", kind + ": " + t, false);
        }
    }

    /** The transformer could not rewrite a class of this plugin: it runs ungated. Logged, and sent to the notifier once. */
    public static void ungated(String jar, String className, Throwable t) {
        logLine("SEEN", jar, "transform-failed", className + " runs UNGATED: " + t, true);
        BiConsumer<String, String> l = blockListener;
        if (l != null && NOTIFIED.add(jar + "|ungated")) {
            String line = PREFIX + "SEEN " + jar + " transform-failed " + className + " runs UNGATED: " + t;
            Thread th = new Thread(() -> {
                try {
                    l.accept(jar, line);
                } catch (Throwable ignored) {
                    // best effort
                }
            }, "Guardio-Gate-Notify");
            th.setDaemon(true);
            th.start();
        }
    }

    public static void checkInvoke(Method m, Object recv, Object[] args, String jar) {
        try {
            if (mode == Mode.OFF || m == null) {
                return;
            }
            Class<?> dc = m.getDeclaringClass();
            String owner = dc.getName().replace('.', '/');
            GateRules.Rule r = GateRules.find(owner, m.getName(), descriptor(m));
            if (r == null) {
                return;
            }
            // reflection on reflection: Method.invoke(Method.invoke, execMethod, [obj, args]) is judged as the inner call
            if (r.kind().equals("minvoke") && recv instanceof Method inner && args != null && args.length == 2
                    && (args[1] == null || args[1] instanceof Object[])) {
                checkInvoke(inner, args[0], (Object[]) args[1], jar);
                return;
            }
            if (r.kind().equals("cnew") && recv instanceof Constructor<?> ic && args != null && args.length == 1
                    && (args[0] == null || args[0] instanceof Object[])) {
                checkNew(ic, (Object[]) args[0], jar);
                return;
            }
            operands(r, m.getParameterTypes(), recv, args, jar);
        } catch (SecurityException e) {
            throw e;
        } catch (Throwable t) {
            logLine("SEEN", jar, "gate-error", "invoke: " + t, false);
        }
    }

    public static void checkNew(Constructor<?> c, Object[] args, String jar) {
        try {
            if (mode == Mode.OFF || c == null) {
                return;
            }
            String owner = c.getDeclaringClass().getName().replace('.', '/');
            GateRules.Rule r = GateRules.find(owner, "<init>", null);
            if (r == null) {
                return;
            }
            operands(r, c.getParameterTypes(), null, args, jar);
        } catch (SecurityException e) {
            throw e;
        } catch (Throwable t) {
            logLine("SEEN", jar, "gate-error", "newInstance: " + t, false);
        }
    }

    private static void operands(GateRules.Rule r, Class<?>[] types, Object recv, Object[] args, String jar) {
        List<String> descs = new ArrayList<>(types.length);
        for (Class<?> t : types) {
            descs.add(t.descriptorString());
        }
        Object a = pick(GateRules.resolve(r.selA(), descs), recv, args);
        Object b = pick(GateRules.resolve(r.selB(), descs), recv, args);
        if (r.kind().equals("guardio-api")) {
            a = "reflective call";
        }
        if (GateRules.needsPath(r.kind()) && a == null) {
            return;
        }
        check(r.kind(), a, b, jar);
    }

    private static Object pick(int idx, Object recv, Object[] args) {
        if (idx == GateRules.RECV) {
            return recv;
        }
        if (idx >= 0 && args != null && idx < args.length) {
            return args[idx];
        }
        return null;
    }

    private static String descriptor(Method m) {
        StringBuilder sb = new StringBuilder("(");
        for (Class<?> p : m.getParameterTypes()) {
            sb.append(p.descriptorString());
        }
        return sb.append(')').append(m.getReturnType().descriptorString()).toString();
    }

    // ---- judgements -------------------------------------------------------

    private static void methodRef(String kind, String jar) {
        switch (kind) {
            case "exec", "exec-pb" -> decide(jar, EXEC, "method reference");
            case "define" -> decide(jar, DEFINE, "method reference");
            case "native" -> decide(jar, NATIVE, "method reference");
            case "netcl" -> decide(jar, NET_CL, "method reference");
            case "attach" -> decide(jar, ATTACH, "method reference");
            default -> { /* no operand-free verdict */ }
        }
    }

    private static void netClassLoader(Object a, String jar) {
        if (!(a instanceof URL[] urls)) {
            decide(jar, NET_CL, "unknown URLs");
            return;
        }
        for (URL u : urls) {
            if (u != null && isRemote(u)) {
                decide(jar, NET_CL, Arrays.toString(urls));
                return;
            }
        }
        for (URL u : urls) {
            Path p = urlPath(u);
            if (p != null && WRITTEN.contains(key(canon(p)))) {
                if (ownFolderOf(jar, canon(p)) != null) {
                    info(jar, "dropped-code-load-own-folder", p.toString());
                    continue;
                }
                decide(jar, DROPPED, "file written by this server run: " + p);
                return;
            }
        }
        info(jar, "file-classloader", Arrays.toString(urls));
    }

    private static boolean isRemote(URL u) {
        String proto = u.getProtocol();
        if (proto.equals("jar")) {
            String inner = u.getPath();
            return !inner.regionMatches(true, 0, "file:", 0, 5);
        }
        if (!proto.equals("file")) {
            return true;
        }
        String host = u.getHost();
        return host != null && !host.isEmpty() && !host.equalsIgnoreCase("localhost"); // UNC share
    }

    private static Path urlPath(URL u) {
        try {
            String s = u.toString();
            if (s.startsWith("jar:")) {
                s = s.substring(4);
                int bang = s.indexOf("!/");
                if (bang >= 0) {
                    s = s.substring(0, bang);
                }
            }
            return Path.of(new URI(s));
        } catch (Exception e) {
            return null;
        }
    }

    private static void nativeLoad(Object a, String jar) {
        String target = a == null ? "foreign linker" : describe(a);
        Path p = a == null ? null : resolve(a);
        if (p != null && WRITTEN.contains(key(p))) {
            if (ownFolderOf(jar, p) != null) {
                info(jar, "dropped-code-load-own-folder", target);
            } else {
                decide(jar, DROPPED, "native library written by this server run: " + target);
                return;
            }
        }
        decide(jar, NATIVE, target);
    }

    private static boolean writesWith(Object opts) {
        if (opts == null) {
            return false;
        }
        Iterable<?> it;
        if (opts instanceof Object[] arr) {
            it = Arrays.asList(arr);
        } else if (opts instanceof Iterable<?> i) {
            it = i;
        } else {
            return false;
        }
        for (Object o : it) {
            if (o instanceof StandardOpenOption so) {
                switch (so) {
                    case WRITE, APPEND, CREATE, CREATE_NEW, TRUNCATE_EXISTING, DELETE_ON_CLOSE -> {
                        return true;
                    }
                    default -> { /* READ, SPARSE, SYNC, DSYNC */ }
                }
            } else if (o instanceof OpenOption) {
                return true; // an option we do not know: treat as a write
            }
        }
        return false;
    }

    /** Judges one file operation. verb is write, delete or move (the source of a move). */
    private static void path(Object o, String jar, String verb) {
        Path c = resolve(o);
        if (c == null) {
            return;
        }
        Path guard = guardDir;
        Path root = serverRoot;
        if (guard != null && c.startsWith(guard)) {
            decide(jar, GUARDIO_WRITE, verb + " " + c);
            return;
        }
        String name = c.getFileName() == null ? "" : c.getFileName().toString().toLowerCase(Locale.ROOT);
        if (root != null && c.startsWith(root) && isExecutableName(name)) {
            if (ownFolderOf(jar, c) != null) {
                // libraries downloaded into the plugin's own folder: the scanner and file watcher cover that folder
                logLine("SEEN", jar, "jar-write-own-folder", verb + " " + c, false);
            } else {
                decide(jar, JAR_WRITE, verb + " " + c);
                return;
            }
        }
        if (!verb.equals("delete") && WRITTEN.size() < 50000) {
            WRITTEN.add(key(c)); // anything this server run wrote must not be loaded back as code
        }
    }

    /**
     * The plugin's own data folder (plugins/&lt;name&gt;) if this canonical path is inside it, else null. The folder must be a
     * direct child of plugins/ (so a symlinked folder or a name with separators does not count) and must not be one of
     * the folders Paper itself acts on (plugins/update installs jars as plugins).
     */
    private static Path ownFolderOf(String jar, Path c) {
        String n = PLUGIN_NAMES.get(jar);
        Path plugins = pluginsDir;
        if (n == null || plugins == null || n.isEmpty() || n.contains("/") || n.contains("\\") || n.equals(".")
                || n.equals("..") || RESERVED_FOLDERS.contains(n.toLowerCase(Locale.ROOT))) {
            return null;
        }
        Path own = canon(plugins.resolve(n));
        if (!plugins.equals(own.getParent())) {
            return null;
        }
        return c.startsWith(own) && !c.equals(own) ? own : null;
    }

    /** Jars (they get loaded) and the scripts that start the server (they get run, with or without the agent). */
    private static boolean isExecutableName(String lower) {
        for (String ext : EXEC_EXT) {
            if (lower.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }

    private static void zipFs(Object o, String jar) {
        Path p = null;
        if (o instanceof URI u) {
            try {
                String s = u.toString();
                if (s.startsWith("jar:")) {
                    s = s.substring(4);
                    int bang = s.indexOf("!/");
                    if (bang >= 0) {
                        s = s.substring(0, bang);
                    }
                }
                p = Path.of(new URI(s));
            } catch (Exception e) {
                return;
            }
        } else {
            p = null;
        }
        Path c = p != null ? canon(p) : resolve(o);
        if (c == null) {
            return;
        }
        Path root = serverRoot;
        String name = c.getFileName() == null ? "" : c.getFileName().toString().toLowerCase(Locale.ROOT);
        if (root != null && c.startsWith(root) && name.endsWith(".jar")) {
            Path own = JAR_PATHS.get(jar);
            if (own == null || !own.equals(c)) {
                decide(jar, JAR_WRITE, "open another jar as a file system: " + c);
            }
        }
    }

    private static void command(Object a, String jar) {
        if (!(a instanceof String s)) {
            return;
        }
        String[] tok = s.trim().split("\\s+");
        if (tok.length == 0 || tok[0].isEmpty()) {
            return;
        }
        boolean hit = guardLabels.contains(bare(tok[0]));
        if (!hit) {
            for (String t : tok) {
                String b = bare(t);
                if (b.equals("guardio") || b.equals("pluginguard")) {
                    hit = true; // e.g. "execute run guardio trust all"
                    break;
                }
            }
        }
        if (hit) {
            decide(jar, GUARDIO_CMD, "dispatch \"" + trim(s) + "\"");
        }
    }

    private static void label(Object a, String jar) {
        if (a instanceof String s && guardLabels.contains(bare(s))) {
            decide(jar, GUARDIO_CMD, "run command " + s);
        }
    }

    private static String bare(String t) {
        String s = t.toLowerCase(Locale.ROOT);
        while (s.startsWith("/")) {
            s = s.substring(1);
        }
        int c = s.indexOf(':');
        return c >= 0 ? s.substring(c + 1) : s;
    }

    private static void className(Object a, String jar) {
        if (!(a instanceof String n)) {
            return;
        }
        if (n.startsWith("com.fizz.pluginguard.")) {
            decide(jar, GUARDIO_CMD, "Class.forName " + n);
            return;
        }
        switch (n) {
            case "java.lang.ProcessImpl", "java.lang.ProcessHandleImpl" -> decide(jar, EXEC, "Class.forName " + n);
            case "java.lang.Runtime", "java.lang.ProcessBuilder", "java.net.URLClassLoader", "sun.misc.Unsafe",
                    "jdk.internal.misc.Unsafe", "java.lang.foreign.Linker", "java.lang.invoke.MethodHandles$Lookup" ->
                info(jar, "reflect-class", n);
            default -> { /* ordinary class */ }
        }
    }

    /** Class.getMethod / Lookup.findX: block the members whose verdict does not depend on the arguments. */
    private static void member(Object cls, Object name, String jar, boolean strict) {
        if (!(cls instanceof Class<?> c) || !(name instanceof String n)) {
            return;
        }
        guardClass(c, jar);
        String owner = c.getName().replace('.', '/');
        GateRules.Rule r = GateRules.find(owner, n, null);
        if (r == null) {
            // a defineClass declared on a plugin's own ClassLoader subclass
            r = GateRules.find("*", n, null);
            if (r == null || !r.kind().equals("define")) {
                return;
            }
        }
        switch (r.kind()) {
            case "exec", "exec-pb" -> decide(jar, EXEC, "reflective " + c.getName() + "." + n);
            case "define" -> decide(jar, DEFINE, "reflective " + c.getName() + "." + n);
            case "native" -> decide(jar, NATIVE, "reflective " + c.getName() + "." + n);
            case "attach" -> decide(jar, ATTACH, "reflective " + c.getName() + "." + n);
            case "loadplugin" -> decide(jar, LOAD_PLUGIN, "reflective " + c.getName() + "." + n);
            case "guardio-api" -> decide(jar, GUARDIO_CMD, "reflective " + c.getName() + "." + n);
            default -> {
                if (strict) {
                    // a MethodHandle cannot be inspected when it is finally called, so judge it when it is made
                    String what = "method handle for " + c.getName() + "." + n + " (arguments cannot be checked)";
                    switch (r.kind()) {
                        case "write", "write-opts", "move", "delete", "raf", "zipfs" -> decide(jar, JAR_WRITE, what);
                        case "cmd", "cmdlabel", "cmdobj", "chat", "disable" -> decide(jar, GUARDIO_CMD, what);
                        case "netcl" -> decide(jar, NET_CL, what);
                        default -> { /* nothing sensitive */ }
                    }
                }
            }
        }
    }

    private static void guardClass(Object cls, String jar) {
        if (cls instanceof Class<?> c && c.getName().startsWith("com.fizz.pluginguard.")) {
            decide(jar, GUARDIO_CMD, "reflection on " + c.getName());
        }
    }

    private static void unreflect(Object o, String jar) {
        if (o instanceof Method m) {
            member(m.getDeclaringClass(), m.getName(), jar, true);
        } else if (o instanceof Constructor<?> c) {
            member(c.getDeclaringClass(), "<init>", jar, true);
        }
    }

    // ---- decide + log -------------------------------------------------------

    private static void decide(String jar, String category, String target) {
        Mode m = mode;
        if (m == Mode.OFF) {
            return;
        }
        Set<String> al = allow.get(jar);
        if (al != null && al.contains(category)) {
            logLine("ALLOWED", jar, category, target, false);
            return;
        }
        if (m == Mode.MONITOR) {
            logLine("SEEN", jar, category, target + " (monitor mode: would be blocked)", false);
            return;
        }
        String line = logLine("BLOCKED", jar, category, target, true);
        BiConsumer<String, String> l = blockListener;
        if (l != null && NOTIFIED.add(jar)) {
            Thread t = new Thread(() -> {
                try {
                    l.accept(jar, line);
                } catch (Throwable ignored) {
                    // alerting is best effort
                }
            }, "Guardio-Gate-Notify");
            t.setDaemon(true);
            t.start();
        }
        throw new SecurityException("Guardio runtime gate blocked " + category + " by " + jar + ": " + trim(target));
    }

    private static void info(String jar, String action, String target) {
        if (mode == Mode.OFF) {
            return;
        }
        logLine("SEEN", jar, action, target, false);
    }

    private static String logLine(String verdict, String jar, String action, String target, boolean red) {
        String line = PREFIX + verdict + " " + jar + " " + action + " " + trim(target);
        lastLine = line;
        String key = verdict + "|" + jar + "|" + action + "|" + target;
        int n = SEEN_COUNT.merge(key, 1, Integer::sum);
        if (SEEN_COUNT.size() > 50000) {
            SEEN_COUNT.clear();
        }
        boolean quiet = verdict.equals("SEEN") || verdict.equals("ALLOWED") ? n > 1 : (n > 5 && n % 100 != 0);
        if (!quiet) {
            System.out.println(red ? RED + line + RESET : line);
            append(line);
        }
        return line;
    }

    private static void append(String line) {
        Path g = guardDir;
        if (g == null) {
            return;
        }
        synchronized (LOG_LOCK) {
            try {
                Files.createDirectories(g);
                Path f = g.resolve("runtime-gate.log");
                if (Files.exists(f) && Files.size(f) > 5_000_000) {
                    Files.move(f, g.resolve("runtime-gate.log.1"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                }
                Files.writeString(f, Instant.now() + " " + line + System.lineSeparator(), StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            } catch (Exception ignored) {
                // the console line is still there
            }
        }
    }

    // ---- helpers ------------------------------------------------------------

    private static Object call(Object o, String method) {
        if (o == null) {
            return null;
        }
        try {
            return o.getClass().getMethod(method).invoke(o);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String describe(Object o) {
        if (o == null) {
            return "?";
        }
        if (o instanceof ProcessBuilder pb) {
            return String.join(" ", pb.command());
        }
        if (o instanceof Object[] arr) {
            return Arrays.toString(arr);
        }
        if (o instanceof Iterable<?> it) {
            List<String> l = new ArrayList<>();
            for (Object x : it) {
                l.add(String.valueOf(x));
            }
            return String.join(" ", l);
        }
        return String.valueOf(o);
    }

    private static String trim(String s) {
        if (s == null) {
            return "";
        }
        String t = s.replace('\n', ' ').replace('\r', ' ');
        return t.length() > 300 ? t.substring(0, 300) + "..." : t;
    }

    /** Canonical path of a File, String or Path operand; null if it is not a file on the default file system. */
    private static Path resolve(Object o) {
        String raw;
        if (o instanceof Path p) {
            if (p.getFileSystem() != FileSystems.getDefault()) {
                return null;
            }
            raw = p.toString();
        } else if (o instanceof File f) {
            raw = f.getPath();
        } else if (o instanceof String s) {
            raw = s;
        } else {
            return null;
        }
        try {
            return Path.of(canonString(raw));
        } catch (Exception e) {
            return null;
        }
    }

    private static String key(Path p) {
        String s = p.toString();
        return WINDOWS ? s.toLowerCase(Locale.ROOT) : s;
    }

    /** Absolute, symlinks resolved, and without the Windows tricks that name the same file differently. */
    private static Path canon(Path p) {
        try {
            return Path.of(canonString(p.toString()));
        } catch (Exception e) {
            return p.toAbsolutePath().normalize();
        }
    }

    private static String canonString(String raw) throws java.io.IOException {
        String s = raw;
        if (WINDOWS) {
            if (s.startsWith("\\\\?\\")) {
                s = s.substring(4);
            }
            // "x.jar::$DATA" and "x.jar:stream" are the same file as "x.jar"; "x.jar." and "x.jar " too
            int colon = s.indexOf(':', 2);
            if (colon > 0) {
                s = s.substring(0, colon);
            }
            s = s.replaceAll("[. ]+$", "");
        }
        return new File(s).getCanonicalPath();
    }
}

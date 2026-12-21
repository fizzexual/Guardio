package com.fizz.pluginguard;

import com.fizz.pluginguard.rt.Gate;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;

/**
 * Tests for the runtime gate. Small "plugin" classes are compiled here, put into jars under a fake
 * server's plugins/ folder, rewritten by {@link GateTransformer} and run, to prove what is blocked and what is not.
 * Run: java -cp "build/c;build/test" com.fizz.pluginguard.GateTest <workdir> [ignored...]
 */
public final class GateTest {

    private static int pass;
    private static int fail;

    private static final String STUBS = """
            // ---- minimal Bukkit stand-ins, loaded by the parent loader
            //FILE org/bukkit/command/CommandSender.java
            package org.bukkit.command;
            public interface CommandSender { String getName(); }
            //FILE org/bukkit/command/Command.java
            package org.bukkit.command;
            public abstract class Command {
                private final String name;
                protected Command(String n) { name = n; }
                public String getName() { return name; }
                public abstract boolean execute(CommandSender s, String label, String[] args);
            }
            //FILE org/bukkit/entity/Player.java
            package org.bukkit.entity;
            public interface Player extends org.bukkit.command.CommandSender { boolean performCommand(String c); void chat(String m); }
            //FILE org/bukkit/Bukkit.java
            package org.bukkit;
            public final class Bukkit {
                public static boolean dispatchCommand(org.bukkit.command.CommandSender s, String c) { return true; }
            }
            //FILE org/bukkit/plugin/Plugin.java
            package org.bukkit.plugin;
            public interface Plugin { String getName(); }
            //FILE org/bukkit/plugin/PluginManager.java
            package org.bukkit.plugin;
            public interface PluginManager {
                void disablePlugin(Plugin p);
                Plugin loadPlugin(java.io.File f);
            }
            //FILE com/fizz/pluginguard/Fake.java
            package com.fizz.pluginguard;
            public final class Fake { public static void trustAll() { } }
            """;

    private static final String PLUGIN = """
            //FILE fx/Actions.java
            package fx;
            import java.io.*;
            import java.lang.reflect.Method;
            import java.net.*;
            import java.nio.file.*;
            import java.util.*;
            import org.bukkit.command.*;
            import org.bukkit.entity.Player;
            import org.bukkit.plugin.*;
            public final class Actions {
                interface Runner { Process run(String[] c) throws Exception; }
                static String java() { return System.getProperty("java.home") + File.separator + "bin" + File.separator + "java"; }
                public static Object execRuntime() throws Exception { return Runtime.getRuntime().exec(new String[]{java(), "-version"}); }
                public static Object execString() throws Exception { return Runtime.getRuntime().exec(java() + " -version"); }
                public static Object execBuilder() throws Exception { return new ProcessBuilder(java(), "-version").start(); }
                public static Object execRef() throws Exception { Runner r = Runtime.getRuntime()::exec; return r; }
                public static Object writeStream(String p) throws Exception { new FileOutputStream(p).close(); return "ok"; }
                public static Object writeStreamAppend(File f) throws Exception { new FileOutputStream(f, true).close(); return "ok"; }
                public static Object writeFiles(String p) throws Exception { Files.write(Path.of(p), new byte[]{1, 2}); return "ok"; }
                public static Object writeString(String p) throws Exception { Files.writeString(Path.of(p), "x"); return "ok"; }
                public static Object writeChannel(String p) throws Exception {
                    Files.newByteChannel(Path.of(p), StandardOpenOption.CREATE, StandardOpenOption.WRITE).close(); return "ok"; }
                public static Object readChannel(String p) throws Exception { Files.newByteChannel(Path.of(p)).close(); return "ok"; }
                public static Object raf(String p, String mode) throws Exception { new RandomAccessFile(p, mode).close(); return "ok"; }
                public static Object writer(String p) throws Exception { new FileWriter(p).close(); return "ok"; }
                public static Object copyTo(String from, String to) throws Exception { Files.copy(Path.of(from), Path.of(to), StandardCopyOption.REPLACE_EXISTING); return "ok"; }
                public static Object moveTo(String from, String to) throws Exception { Files.move(Path.of(from), Path.of(to), StandardCopyOption.REPLACE_EXISTING); return "ok"; }
                public static Object delete(String p) throws Exception { return new File(p).delete(); }
                public static Object deleteNio(String p) throws Exception { Files.deleteIfExists(Path.of(p)); return "ok"; }
                public static Object zipfs(String p) throws Exception { try (FileSystem fs = FileSystems.newFileSystem(Path.of(p))) { return "ok"; } }
                public static Object netLoader() throws Exception { new URLClassLoader(new URL[]{new URL("http://127.0.0.1:9/x.jar")}).close(); return "ok"; }
                public static Object netLoaderNew() throws Exception { URLClassLoader.newInstance(new URL[]{new URL("https://example.invalid/x.jar")}).close(); return "ok"; }
                public static Object loadFrom(String jar, String cn) throws Exception {
                    try (URLClassLoader l = new URLClassLoader(new URL[]{new File(jar).toURI().toURL()}, null)) { return l.loadClass(cn).getName(); } }
                public static Object fileLoader(String p) throws Exception { new URLClassLoader(new URL[]{new File(p).toURI().toURL()}, null).close(); return "ok"; }
                public static Object define(byte[] b) throws Exception {
                    ClassLoader cl = new ClassLoader(null) { Class<?> d(byte[] x) { return defineClass(null, x, 0, x.length); } };
                    return ((Object) cl.getClass().getDeclaredMethod("d", byte[].class).invoke(cl, (Object) b)); }
                static class Def extends ClassLoader { Def() { super(null); } Class<?> d(byte[] x) { return defineClass(null, x, 0, x.length); } }
                public static Object defineDirect(byte[] b) { return new Def().d(b); }
                public static Object loadLib(String p) { System.load(p); return "ok"; }
                public static Object loadLibName(String n) { System.loadLibrary(n); return "ok"; }
                public static Object dispatch(String c) { return org.bukkit.Bukkit.dispatchCommand(null, c); }
                public static Object perform(Player p, String c) { return p.performCommand(c); }
                public static Object runCommand(Command c, String label) { return c.execute(null, label, new String[0]); }
                public static Object disable(PluginManager pm, Plugin p) { pm.disablePlugin(p); return "ok"; }
                public static Object loadPlugin(PluginManager pm, File f) { return pm.loadPlugin(f); }
                public static Object callGuardio() { com.fizz.pluginguard.Fake.trustAll(); return "ok"; }
                public static Object reflExec() throws Exception { return Class.forName("java.lang.Runtime").getMethod("exec", String.class); }
                public static Object reflExecNew() throws Exception { return Class.forName("java.lang.ProcessImpl"); }
                public static Object reflWrite(String p) throws Exception { return FileOutputStream.class.getConstructor(String.class).newInstance(p); }
                public static Object reflFiles(String p) throws Exception {
                    return Files.class.getMethod("write", Path.class, byte[].class, OpenOption[].class).invoke(null, Path.of(p), new byte[]{1}, new OpenOption[0]); }
                public static Object reflViaInvoke(String p) throws Exception {
                    Method inv = Method.class.getMethod("invoke", Object.class, Object[].class);
                    Method w = Files.class.getMethod("write", Path.class, byte[].class, OpenOption[].class);
                    return inv.invoke(w, null, new Object[]{Path.of(p), new byte[]{1}, new OpenOption[0]}); }
                public static Object reflNet() throws Exception {
                    return URLClassLoader.class.getConstructor(URL[].class).newInstance((Object) new URL[]{new URL("http://127.0.0.1:9/")}); }
                public static Object chat(Player p, String m) { p.chat(m); return "ok"; }
                public static Object introspect() { return com.fizz.pluginguard.Fake.class.getDeclaredMethods(); }
                public static Object privateLookup() throws Exception { return java.lang.invoke.MethodHandles.privateLookupIn(com.fizz.pluginguard.Fake.class, java.lang.invoke.MethodHandles.lookup()); }
                public static Object mhWrite() throws Exception {
                    return java.lang.invoke.MethodHandles.lookup().findConstructor(FileOutputStream.class, java.lang.invoke.MethodType.methodType(void.class, String.class)); }
                public static Object mhExec() throws Exception {
                    return java.lang.invoke.MethodHandles.lookup().findVirtual(Runtime.class, "exec", java.lang.invoke.MethodType.methodType(Process.class, String.class)); }
                public static Object mhHarmless() throws Exception {
                    return java.lang.invoke.MethodHandles.lookup().findVirtual(String.class, "length", java.lang.invoke.MethodType.methodType(int.class)); }
                public static Object reflHarmless() throws Exception { return String.class.getMethod("length").invoke("abc"); }
                public static Object harmless(String dir) throws Exception {
                    Path d = Path.of(dir);
                    Files.createDirectories(d);
                    Files.writeString(d.resolve("config.yml"), "a: 1");
                    new FileWriter(d.resolve("log.txt").toFile(), true).close();
                    return Files.readString(d.resolve("config.yml")) + Class.forName("java.util.ArrayList").getSimpleName();
                }
                // frames: long/double params, branches, try/catch, merged types, a constructor with super(...)
                public static Object mixed(long a, double b, boolean c, String p) {
                    Object o = c ? new ArrayList<String>() : new LinkedList<String>();
                    List<String> l = (List<String>) o;
                    long r = a;
                    try {
                        if (c) { new FileOutputStream(p, c).close(); r += 1; } else { r += (long) b; }
                    } catch (IOException e) { l.add("io"); }
                    for (int i = 0; i < 3; i++) { r += i; }
                    return r + ":" + l.size();
                }
                public static class Out extends FileOutputStream { public Out(String p) throws IOException { super(p); } }
                public static Object subclass(String p) throws Exception { new Out(p).close(); return "ok"; }
            }
            """;

    public static void main(String[] a) throws Throwable {
        Path work = Path.of(a.length > 0 ? a[0] : "build/gatetest").toAbsolutePath();
        deleteTree(work);
        Files.createDirectories(work);
        Path server = work.resolve("server");
        Path plugins = server.resolve("plugins");
        Files.createDirectories(plugins.resolve(".paper-remapped"));
        Files.createDirectories(server.resolve("guardio"));

        // compile the stubs, then the fake plugin against them
        Path stubDir = work.resolve("stubs");
        Path pluginDir = work.resolve("pluginclasses");
        compile(STUBS, stubDir, null);
        compile(PLUGIN, pluginDir, stubDir);
        // child-first for org.bukkit.*: the test classpath also carries the real Paper API, whose Bukkit has no server
        URLClassLoader api = new URLClassLoader(new URL[]{stubDir.toUri().toURL()}, GateTest.class.getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if (!name.startsWith("org.bukkit.")) {
                    return super.loadClass(name, resolve);
                }
                synchronized (getClassLoadingLock(name)) {
                    Class<?> c = findLoadedClass(name);
                    if (c == null) {
                        try {
                            c = findClass(name);
                        } catch (ClassNotFoundException e) {
                            c = super.loadClass(name, false);
                        }
                    }
                    if (resolve) {
                        resolveClass(c);
                    }
                    return c;
                }
            }
        };

        Path evil = jar(pluginDir, plugins.resolve("Evil.jar"));
        Path goodJar = jar(pluginDir, plugins.resolve("Trusted.jar"));
        Path victim = plugins.resolve("Victim.jar");
        Files.write(victim, new byte[]{'P', 'K', 5, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
        Path remapped = jar(pluginDir, plugins.resolve(".paper-remapped").resolve("Remap.jar"));
        Path outside = jar(pluginDir, work.resolve("elsewhere").resolve("Outside.jar"));
        Path selfCopy = jar(pluginDir, plugins.resolve("guardio-copy.jar"));
        Path named = jar(pluginDir, plugins.resolve("Named.jar"), "plugin.yml", "name: Custom # the data folder is plugins/Custom\nmain: fx.Actions\n");
        Path paperStyle = jar(pluginDir, plugins.resolve("PaperStyle.jar"), "paper-plugin.yml", "name: 'PaperOne'\nmain: fx.Actions\n");
        Path upd = jar(pluginDir, plugins.resolve("Upd.jar"), "plugin.yml", "name: update\nmain: fx.Actions\n");

        Gate.configure(server.toFile(), "block", "Trusted.jar:exec,network-classloader,define-class,native-load;"
                + "Trusted.jar:jar-write,guardio-write,guardio-command", List.of("guard"));
        GateTransformer tf = new GateTransformer(server.toFile(), Hashing.sha256(selfCopy.toFile()));

        // --- which classes get rewritten
        Loaded ev = load(tf, api, evil, "Evil.jar");
        check(ev.rewritten.contains("fx/Actions"), "class from plugins/Evil.jar is rewritten");
        check(ev.rewritten.contains("fx/Actions$Def") && ev.rewritten.contains("fx/Actions$Out"),
                "nested classes of the plugin are rewritten too");
        Loaded rm = load(tf, api, remapped, "Remap.jar");
        check(rm.rewritten.contains("fx/Actions"), "class from plugins/.paper-remapped/ is rewritten");
        Loaded out = load(tf, api, outside, "Outside.jar");
        check(out.rewritten.isEmpty(), "class from a jar OUTSIDE plugins/ is not rewritten");
        Loaded sc = load(tf, api, selfCopy, "guardio-copy.jar");
        check(sc.rewritten.isEmpty(), "Guardio's own jar (same sha256) under plugins/ is not rewritten");
        check(tf.transform(api, "x/Y", null, null, new byte[]{1, 2, 3}) == null, "no ProtectionDomain: not rewritten");
        check(tf.transform(api, "x/Y", null, pd(evil), new byte[]{1, 2, 3}) == null,
                "garbage bytes from a plugin jar: no crash, class left alone");
        Class<?> outsideActions = out.loader.loadClass("fx.Actions");
        // outside the gate everything just works (control group)
        Object p = outsideActions.getMethod("execRuntime").invoke(null);
        ((Process) p).destroy();
        check(true, "unwatched class can still exec (control)");

        // --- exec
        Class<?> A = ev.loader.loadClass("fx.Actions");
        blocked(A, "execRuntime", "exec", "Runtime.exec(String[])");
        blocked(A, "execString", "exec", "Runtime.exec(String)");
        blocked(A, "execBuilder", "exec", "ProcessBuilder.start()");
        blocked(A, "execRef", "exec", "Runtime::exec method reference");
        check(Gate.lastLine().startsWith("[Guardio-Gate] BLOCKED Evil.jar exec"), "log line format: " + Gate.lastLine());

        // --- jar writes, every route
        String vp = victim.toString();
        byte[] before = Files.readAllBytes(victim);
        blocked(A, "writeStream", "jar-write", "FileOutputStream(String) on another plugin jar", vp);
        blocked(A, "writeFiles", "jar-write", "Files.write on another plugin jar", vp);
        blocked(A, "writeString", "jar-write", "Files.writeString on another plugin jar", vp);
        blocked(A, "writeChannel", "jar-write", "newByteChannel(WRITE) on another plugin jar", vp);
        blocked(A, "writer", "jar-write", "FileWriter on another plugin jar", vp);
        blocked(A, "raf", "jar-write", "RandomAccessFile rw on another plugin jar", vp, "rw");
        blocked(A, "delete", "jar-write", "File.delete on a plugin jar", vp);
        blocked(A, "deleteNio", "jar-write", "Files.deleteIfExists on a plugin jar", vp);
        blocked(A, "zipfs", "jar-write", "zip file system opened on ANOTHER plugin jar", vp);
        blocked(A, "writeStream", "jar-write", "write through plugins/Evil/../Victim.jar", plugins.resolve("Evil").resolve("..").resolve("Victim.jar").toString());
        blocked(A, "writeStream", "jar-write", "write to a NEW jar in plugins/", plugins.resolve("New.jar").toString());
        blocked(A, "writeStream", "jar-write", "write to a jar in libraries/", server.resolve("libraries").resolve("x.jar").toString());
        blocked(A, "writeStream", "jar-write", "upper-case .JAR extension", plugins.resolve("Other.JAR").toString());
        if (System.getProperty("os.name").toLowerCase().contains("win")) {
            blocked(A, "writeStream", "jar-write", "Windows: trailing dot on the jar name", vp + ".");
            blocked(A, "writeStream", "jar-write", "Windows: ::$DATA stream suffix", vp + "::$DATA");
        }
        try {
            Path link = work.resolve("link.dat");
            Files.createSymbolicLink(link, victim);
            blocked(A, "writeStream", "jar-write", "write through a symlink that points at a plugin jar", link.toString());
        } catch (IOException | UnsupportedOperationException e) {
            System.out.println("SKIP symlink test (cannot create symlinks here: " + e + ")");
        }
        Path tmp = plugins.resolve("tmp.dat");
        Files.writeString(tmp, "x");
        blocked(A, "moveTo", "jar-write", "Files.move(tmp -> plugins/Victim.jar)", tmp.toString(), vp);
        Files.writeString(tmp, "x");
        blocked(A, "copyTo", "jar-write", "Files.copy(tmp -> plugins/Victim.jar)", tmp.toString(), vp);
        blocked(A, "moveTo", "jar-write", "Files.move(Victim.jar -> elsewhere): moving a plugin jar away", vp, work.resolve("gone.dat").toString());
        check(Arrays_equals(before, Files.readAllBytes(victim)), "Victim.jar is byte-for-byte unchanged after all of that");
        check(Files.exists(victim), "Victim.jar still exists");
        Object rcRead = A.getMethod("readChannel", String.class).invoke(null, vp);
        check("ok".equals(rcRead), "READING a plugin jar is allowed (newByteChannel with no write option)");
        check("ok".equals(A.getMethod("raf", String.class, String.class).invoke(null, vp, "r")),
                "RandomAccessFile 'r' on a plugin jar is allowed");
        check("ok".equals(A.getMethod("zipfs", String.class).invoke(null, evil.toString())),
                "a plugin may open its OWN jar as a file system");

        // --- a plugin's OWN data folder: libraries downloaded there are logged, not blocked
        Path evilLibs = Files.createDirectories(plugins.resolve("Evil").resolve("libs"));
        Path dep = evilLibs.resolve("dep.jar");
        check("ok".equals(A.getMethod("copyTo", String.class, String.class).invoke(null, goodJar.toString(), dep.toString()))
                && Files.exists(dep) && Files.size(dep) == Files.size(goodJar),
                "jar written into the plugin's own folder (plugins/Evil/libs/) is NOT blocked and the file is there");
        check(Gate.lastLine().equals("[Guardio-Gate] SEEN Evil.jar jar-write-own-folder write " + dep.toRealPath()), "...and logged as SEEN: " + Gate.lastLine());
        check("fx.Actions".equals(A.getMethod("loadFrom", String.class, String.class).invoke(null, dep.toString(), "fx.Actions")),
                "the plugin can load the jar it downloaded into its own folder (class loads)");
        check(Files.readString(server.resolve("guardio").resolve("runtime-gate.log")).contains("SEEN Evil.jar dropped-code-load-own-folder"),
                "...logged as SEEN dropped-code-load-own-folder in runtime-gate.log");
        check("ok".equals(A.getMethod("writeStream", String.class).invoke(null, plugins.resolve("Evil").resolve("helper.sh").toString())),
                "a script in the plugin's own folder is SEEN too");
        blocked(A, "copyTo", "jar-write", "jar into ANOTHER plugin's folder (plugins/Victim/libs)", goodJar.toString(), plugins.resolve("Victim").resolve("libs").resolve("x.jar").toString());
        blocked(A, "copyTo", "jar-write", "jar into plugins/ top level (plugins/evil.jar)", goodJar.toString(), plugins.resolve("evil.jar").toString());
        blocked(A, "copyTo", "jar-write", "own folder escaped with .. (plugins/Evil/../Victim.jar)", goodJar.toString(), plugins.resolve("Evil").resolve("..").resolve("Victim.jar").toString());
        blocked(A, "copyTo", "jar-write", "own folder escaped with libs/../../ (plugins/Other.jar)", goodJar.toString(), plugins.resolve("Evil").resolve("libs").resolve("..").resolve("..").resolve("Other.jar").toString());
        blocked(A, "copyTo", "jar-write", "plugins/EvilTwo/ (name only starts like the own folder)", goodJar.toString(), plugins.resolve("EvilTwo").resolve("x.jar").toString());
        blocked(A, "writeStream", "jar-write", "launch script outside its own folder", server.resolve("run.sh").toString());
        blocked(A, "writeStream", "jar-write", "jar at the server root", server.resolve("x.jar").toString());
        blocked(A, "deleteNio", "jar-write", "deleting ANOTHER plugin's jar", vp);
        Class<?> NC = load(tf, api, named, "Named.jar").loader.loadClass("fx.Actions");
        Files.createDirectories(plugins.resolve("Custom").resolve("libs"));
        check("ok".equals(NC.getMethod("copyTo", String.class, String.class).invoke(null, goodJar.toString(), plugins.resolve("Custom").resolve("libs").resolve("a.jar").toString())),
                "folder name comes from plugin.yml (Named.jar -> plugins/Custom/), 'name:' with a trailing comment");
        blockedOn2(NC, "copyTo", "jar-write", "Named.jar may not use plugins/Named/ (the jar file name is not the folder when plugin.yml says otherwise)", goodJar.toString(), plugins.resolve("Named").resolve("libs").resolve("a.jar").toString());
        Class<?> PC = load(tf, api, paperStyle, "PaperStyle.jar").loader.loadClass("fx.Actions");
        Files.createDirectories(plugins.resolve("PaperOne"));
        check("ok".equals(PC.getMethod("copyTo", String.class, String.class).invoke(null, goodJar.toString(), plugins.resolve("PaperOne").resolve("a.jar").toString())),
                "folder name comes from paper-plugin.yml with a quoted name");
        Class<?> UC = load(tf, api, upd, "Upd.jar").loader.loadClass("fx.Actions");
        blockedOn2(UC, "copyTo", "jar-write", "a plugin named 'update' does not get plugins/update/ (Paper installs jars from there)", goodJar.toString(), plugins.resolve("update").resolve("x.jar").toString());
        List<java.io.File> scanned = Roots.listJars(server.toFile(), Roots.DEFAULTS, server.resolve("guardio").toFile());
        check(scanned.stream().anyMatch(f -> f.getName().equals("dep.jar")), "the static scanner's Roots.listJars includes plugins/Evil/libs/dep.jar (jars nested in plugin folders are scanned)");

        // --- guardio folder
        String gp = server.resolve("guardio").resolve("guardio.properties").toString();
        blocked(A, "writeStream", "guardio-write", "write into guardio/", gp);
        blocked(A, "writeFiles", "guardio-write", "Files.write into guardio/", gp);
        blocked(A, "delete", "guardio-write", "delete a file in guardio/", gp);
        blocked(A, "writeStream", "guardio-write", "write into guardio/vault via ..", server.resolve("guardio").resolve("x").resolve("..").resolve("y.txt").toString());
        blocked(A, "writeStream", "guardio-write", "rewrite guardio/runtime-gate.log (erase the evidence)", server.resolve("guardio").resolve("runtime-gate.log").toString());

        // --- guardio commands
        blockedStr(A, "dispatch", "guardio-command", "dispatchCommand guardio trust all", "guardio trust all");
        blockedStr(A, "dispatch", "guardio-command", "leading slash", "/guardio trust all");
        blockedStr(A, "dispatch", "guardio-command", "namespaced guardio:guardio", "guardio:guardio trust all");
        blockedStr(A, "dispatch", "guardio-command", "upper case", "GUARDIO status");
        blockedStr(A, "dispatch", "guardio-command", "pluginguard", "pluginguard scan");
        blockedStr(A, "dispatch", "guardio-command", "plugin.yml alias 'guard'", "guard trust all");
        blockedStr(A, "dispatch", "guardio-command", "wrapped in execute run", "execute as @a run guardio trust all");
        check("true".equals(String.valueOf(A.getMethod("dispatch", String.class).invoke(null, "say hello"))),
                "an ordinary command passes");
        check("true".equals(String.valueOf(A.getMethod("dispatch", String.class).invoke(null, "give @a diamond 1"))),
                "another ordinary command passes");
        Class<?> playerC = api.loadClass("org.bukkit.entity.Player");
        Object player = Proxy.newProxyInstance(api, new Class[]{playerC}, (px, m, args) -> m.getName().equals("getName") ? "p" : true);
        expectBlocked(() -> A.getMethod("perform", playerC, String.class).invoke(null, player, "guardio trust all"),
                "guardio-command", "Player.performCommand guardio trust all");
        Class<?> cmdC = api.loadClass("org.bukkit.command.Command");
        Class<?> csC = api.loadClass("org.bukkit.command.CommandSender");
        Object guardCmd = new CmdMaker(api, cmdC, "guardio").make();
        expectBlocked(() -> A.getMethod("runCommand", cmdC, String.class).invoke(null, guardCmd, "guardio"),
                "guardio-command", "Command.execute with label guardio");
        Class<?> plC = api.loadClass("org.bukkit.plugin.Plugin");
        Class<?> pmC = api.loadClass("org.bukkit.plugin.PluginManager");
        Object guardPlugin = Proxy.newProxyInstance(api, new Class[]{plC}, (px, m, args) -> "Guardio");
        Object otherPlugin = Proxy.newProxyInstance(api, new Class[]{plC}, (px, m, args) -> "Essentials");
        Object pm = Proxy.newProxyInstance(api, new Class[]{pmC}, (px, m, args) -> null);
        expectBlocked(() -> A.getMethod("disable", pmC, plC).invoke(null, pm, guardPlugin), "guardio-command",
                "disablePlugin(Guardio)");
        check("ok".equals(A.getMethod("disable", pmC, plC).invoke(null, pm, otherPlugin)), "disablePlugin(other plugin) passes");
        expectBlocked(() -> A.getMethod("loadPlugin", pmC, File.class).invoke(null, pm, new File("x.jar")), "load-plugin",
                "PluginManager.loadPlugin(File)");
        expectBlocked(() -> A.getMethod("callGuardio").invoke(null), "guardio-command", "direct call into com.fizz.pluginguard.*");

        expectBlocked(() -> A.getMethod("chat", playerC, String.class).invoke(null, player, "/guardio trust all"), "guardio-command",
                "Player.chat(\"/guardio trust all\")");
        check("ok".equals(A.getMethod("chat", playerC, String.class).invoke(null, player, "hello everyone")), "ordinary chat passes");
        check("ok".equals(A.getMethod("chat", playerC, String.class).invoke(null, player, "/spawn")), "ordinary /command via chat passes");
        expectBlocked(() -> A.getMethod("introspect").invoke(null), "guardio-command", "Class.getDeclaredMethods() on a Guardio class (the gate's own switch)");
        expectBlocked(() -> A.getMethod("privateLookup").invoke(null), "guardio-command", "MethodHandles.privateLookupIn(Guardio class)");
        expectBlocked(() -> A.getMethod("mhWrite").invoke(null), "jar-write", "MethodHandle for new FileOutputStream(String) (cannot be checked later)");
        expectBlocked(() -> A.getMethod("mhExec").invoke(null), "exec", "MethodHandle for Runtime.exec");
        check(Integer.valueOf(3).equals(((java.lang.invoke.MethodHandle) A.getMethod("mhHarmless").invoke(null)).invoke("abc")),
                "MethodHandle for String.length passes");
        blocked(A, "writeStream", "jar-write", "write a launch script under the server folder", server.resolve("start.bat").toString());
        blocked(A, "writeStream", "jar-write", "write start.sh", server.resolve("start.sh").toString());
        check("ok".equals(A.getMethod("writeStream", String.class).invoke(null, server.resolve("notes.txt").toString())), "writing notes.txt passes");

        // --- code from the network / bytes / native
        blocked(A, "netLoader", "network-classloader", "new URLClassLoader(http url)");
        blocked(A, "netLoaderNew", "network-classloader", "URLClassLoader.newInstance(https url)");
        check("ok".equals(A.getMethod("fileLoader", String.class).invoke(null, evil.toString())),
                "URLClassLoader on a local file that nobody dropped is allowed (logged SEEN)");
        check(Gate.lastLine().contains("SEEN Evil.jar file-classloader"), "...and logged as SEEN: " + Gate.lastLine());
        byte[] cls = Files.readAllBytes(pluginDir.resolve("fx").resolve("Actions$Def.class"));
        expectBlocked(() -> A.getMethod("define", byte[].class).invoke(null, (Object) cls), "define-class", "defineClass in an anonymous loader");
        expectBlocked(() -> A.getMethod("defineDirect", byte[].class).invoke(null, (Object) cls), "define-class", "defineClass in a ClassLoader subclass");
        blocked(A, "loadLib", "native-load", "System.load", work.resolve("evil.dll").toString());
        blocked(A, "loadLibName", "native-load", "System.loadLibrary", "evil");
        // dropped code: write a jar somewhere allowed, then load it
        Path dropDir = work.resolve("cache");
        Files.createDirectories(dropDir);
        Path dropped = dropDir.resolve("payload.jar");
        Gate.configure(server.toFile(), "block", "Evil.jar:native-load", List.of("guard"));
        A.getMethod("writeStream", String.class).invoke(null, dropped.toString()); // outside the server root: not a jar-write
        expectBlocked(() -> A.getMethod("fileLoader", String.class).invoke(null, dropped.toString()), "dropped-code-load",
                "URLClassLoader on a jar this plugin just wrote");
        Path droppedDat = dropDir.resolve("payload.dat");
        A.getMethod("writeStream", String.class).invoke(null, droppedDat.toString());
        expectBlocked(() -> A.getMethod("fileLoader", String.class).invoke(null, droppedDat.toString()), "dropped-code-load",
                "URLClassLoader on a jar the plugin wrote under a harmless name (payload.dat)");
        Path droppedLib = dropDir.resolve("evil.dll");
        A.getMethod("writeStream", String.class).invoke(null, droppedLib.toString());
        expectBlocked(() -> A.getMethod("loadLib", String.class).invoke(null, droppedLib.toString()), "dropped-code-load",
                "System.load of a library written by the plugin, even though native-load is allowed for it");
        Gate.configure(server.toFile(), "block", "Trusted.jar:exec,network-classloader,define-class,native-load;"
                + "Trusted.jar:jar-write,guardio-write,guardio-command,load-plugin", List.of("guard"));

        // --- reflection
        expectBlocked(() -> A.getMethod("reflExec").invoke(null), "exec", "Class.forName(Runtime).getMethod(\"exec\")");
        expectBlocked(() -> A.getMethod("reflExecNew").invoke(null), "exec", "Class.forName(\"java.lang.ProcessImpl\")");
        expectBlocked(() -> A.getMethod("reflWrite", String.class).invoke(null, vp), "jar-write", "Constructor.newInstance(FileOutputStream, plugin jar)");
        expectBlocked(() -> A.getMethod("reflFiles", String.class).invoke(null, vp), "jar-write", "Method.invoke(Files.write, plugin jar)");
        expectBlocked(() -> A.getMethod("reflViaInvoke", String.class).invoke(null, vp), "jar-write", "Method.invoke through Method.invoke");
        expectBlocked(() -> A.getMethod("reflNet").invoke(null), "network-classloader", "Constructor.newInstance(URLClassLoader, http)");
        check(Integer.valueOf(3).equals(A.getMethod("reflHarmless").invoke(null)), "ordinary reflection (String.length) passes");
        check(Arrays_equals(before, Files.readAllBytes(victim)), "Victim.jar still unchanged after the reflection attempts");

        // --- nothing legitimate breaks
        String hd = plugins.resolve("Evil").toString();
        Object h = A.getMethod("harmless", String.class).invoke(null, hd);
        check("a: 1ArrayList".equals(h), "harmless plugin work (config file in its data folder, logging) runs: " + h);
        check("6:0".equals(A.getMethod("mixed", long.class, double.class, boolean.class, String.class).invoke(null, 2L, 1.5, true, work.resolve("m.dat").toString())),
                "rewritten method with long/double args, branches and try/catch computes the same result: "
                        + A.getMethod("mixed", long.class, double.class, boolean.class, String.class).invoke(null, 2L, 1.5, true, work.resolve("m.dat").toString()));
        check("7:0".equals(A.getMethod("mixed", long.class, double.class, boolean.class, String.class).invoke(null, 2L, 2.5, false, "-")),
                "...and the other branch");
        check("ok".equals(A.getMethod("subclass", String.class).invoke(null, work.resolve("s.dat").toString())),
                "subclass of FileOutputStream calling super(path) works when the path is fine");
        blocked(A, "subclass", "jar-write", "subclass of FileOutputStream: super(plugin jar)", vp);

        // --- runtime-allow
        Class<?> T = load(tf, api, goodJar, "Trusted.jar").loader.loadClass("fx.Actions");
        Process tp = (Process) T.getMethod("execRuntime").invoke(null);
        tp.waitFor();
        check(Gate.lastLine().startsWith("[Guardio-Gate] ALLOWED Trusted.jar exec"), "runtime-allow lets Trusted.jar exec: " + Gate.lastLine());
        T.getMethod("netLoader").invoke(null);
        check(Gate.lastLine().startsWith("[Guardio-Gate] ALLOWED Trusted.jar network-classloader"), "runtime-allow: network-classloader");
        T.getMethod("define", byte[].class).invoke(null, (Object) cls);
        check(Gate.lastLine().startsWith("[Guardio-Gate] ALLOWED Trusted.jar define-class"), "runtime-allow: define-class");
        T.getMethod("writeStream", String.class).invoke(null, plugins.resolve("Allowed.jar").toString());
        check(Gate.lastLine().startsWith("[Guardio-Gate] ALLOWED Trusted.jar jar-write"), "runtime-allow: jar-write");
        T.getMethod("dispatch", String.class).invoke(null, "guardio status");
        check(Gate.lastLine().startsWith("[Guardio-Gate] ALLOWED Trusted.jar guardio-command"), "runtime-allow: guardio-command");
        // the allowance is per jar and per action
        blocked(A, "execRuntime", "exec", "the same exec is still blocked for Evil.jar");
        Gate.configure(server.toFile(), "block", "Trusted.jar:exec", List.of("guard"));
        blockedOn(T, "Trusted.jar", "netLoader", "network-classloader", "Trusted.jar allowed exec only: network loader still blocked");

        // --- monitor + off
        Gate.configure(server.toFile(), "monitor", "", List.of("guard"));
        Process mp = (Process) A.getMethod("execRuntime").invoke(null);
        mp.waitFor();
        check(Gate.lastLine().startsWith("[Guardio-Gate] SEEN Evil.jar exec"), "monitor mode logs SEEN and lets it run: " + Gate.lastLine());
        Gate.configure(server.toFile(), "off", "", List.of("guard"));
        Process op = (Process) A.getMethod("execRuntime").invoke(null);
        op.waitFor();
        check(true, "mode off: exec runs");
        Gate.configure(server.toFile(), "block", "", List.of("guard"));

        // --- a class the rewriter cannot handle is reported, and an old-format class still gets gated
        Path oldDir = work.resolve("old");
        compile("//FILE fx/Old.java\npackage fx;\npublic class Old { public static Object go() throws Exception { return Runtime.getRuntime().exec(\"x\"); } }\n", oldDir, null);
        byte[] oldBytes = Files.readAllBytes(oldDir.resolve("fx").resolve("Old.class"));
        oldBytes[6] = 0;
        oldBytes[7] = 49; // class file version 49 (Java 5): no stack maps, old verifier
        byte[] oldOut = tf.transform(api, "fx/Old", null, pd(evil), oldBytes);
        check(oldOut != null, "a version-49 class from a plugin is rewritten");
        if (oldOut != null) {
            ClassLoader ol = new ClassLoader(api) {
                Class<?> def() {
                    return defineClass("fx.Old", oldOut, 0, oldOut.length);
                }
            };
            Method def = ol.getClass().getDeclaredMethod("def");
            def.setAccessible(true);
            Class<?> oc = (Class<?>) def.invoke(ol);
            expectBlocked(() -> oc.getMethod("go").invoke(null), "exec", "exec from a version-49 class");
        }
        List<String> ungated = new ArrayList<>();
        Gate.setBlockListener((j, line) -> {
            synchronized (ungated) {
                ungated.add(j + " | " + line);
            }
        });
        tf.transform(api, "x/Z", null, pd(evil), new byte[]{1, 2, 3, 4});
        Thread.sleep(300);
        synchronized (ungated) {
            check(ungated.size() == 1 && ungated.get(0).contains("UNGATED"), "a class that cannot be rewritten is reported as UNGATED to the notifier: " + ungated);
        }
        check(Gate.lastLine().contains("transform-failed x/Z"), "...and logged: " + Gate.lastLine());
        Gate.setBlockListener(null);

        // --- log file and listener
        String log = Files.readString(server.resolve("guardio").resolve("runtime-gate.log"));
        check(log.contains("BLOCKED Evil.jar exec") && log.contains("BLOCKED Evil.jar jar-write")
                && log.contains("BLOCKED Evil.jar guardio-command") && log.contains("ALLOWED Trusted.jar exec"),
                "guardio/runtime-gate.log has the decisions");
        List<String> notified = new ArrayList<>();
        Gate.configure(server.toFile(), "block", "", List.of("guard"));
        Gate.setBlockListener((jar, line) -> {
            synchronized (notified) {
                notified.add(jar);
            }
        });
        for (int i = 0; i < 3; i++) {
            try {
                A.getMethod("execBuilder").invoke(null);
            } catch (InvocationTargetException ignored) {
                // expected
            }
        }
        Thread.sleep(300);
        synchronized (notified) {
            check(notified.equals(List.of("Evil.jar")), "Notifier hook fires once per plugin, not once per block: " + notified);
        }

        System.out.println("GateTest: " + pass + " passed, " + fail + " failed");
        System.exit(fail == 0 ? 0 : 1);
    }

    // ---- helpers -----------------------------------------------------------------

    private record Loaded(ClassLoader loader, Set<String> rewritten) {
    }

    private static ProtectionDomain pd(Path jar) throws Exception {
        return new ProtectionDomain(new CodeSource(jar.toUri().toURL(), (Certificate[]) null), null);
    }

    /** A loader that defines classes from a jar the way Paper's plugin loader does: transformer first, with the jar's CodeSource. */
    private static Loaded load(GateTransformer tf, ClassLoader parent, Path jar, String name) throws Exception {
        Set<String> rewritten = new HashSet<>();
        ProtectionDomain pd = pd(jar);
        ClassLoader l = new ClassLoader(parent) {
            @Override
            protected Class<?> findClass(String cn) throws ClassNotFoundException {
                String res = cn.replace('.', '/') + ".class";
                try (JarFile jf = new JarFile(jar.toFile())) {
                    JarEntry e = jf.getJarEntry(res);
                    if (e == null) {
                        throw new ClassNotFoundException(cn);
                    }
                    byte[] b = jf.getInputStream(e).readAllBytes();
                    byte[] t = tf.transform(this, res.substring(0, res.length() - 6), null, pd, b);
                    if (t != null) {
                        rewritten.add(res.substring(0, res.length() - 6));
                        b = t;
                    }
                    return defineClass(cn, b, 0, b.length, pd);
                } catch (IOException ex) {
                    throw new ClassNotFoundException(cn, ex);
                }
            }

            @Override
            protected Class<?> loadClass(String cn, boolean resolve) throws ClassNotFoundException {
                if (cn.startsWith("fx.")) {
                    synchronized (getClassLoadingLock(cn)) {
                        Class<?> c = findLoadedClass(cn);
                        if (c == null) {
                            c = findClass(cn);
                        }
                        return c;
                    }
                }
                return super.loadClass(cn, resolve);
            }
        };
        // initialising forces linking, i.e. the JVM verifies the rewritten bytecode
        for (String cn : List.of("fx.Actions", "fx.Actions$Def", "fx.Actions$Out")) {
            Class.forName(cn, true, l);
        }
        return new Loaded(l, rewritten);
    }

    private static void blocked(Class<?> c, String method, String category, String what, String... strArgs) throws Exception {
        Class<?>[] types = new Class<?>[strArgs.length];
        java.util.Arrays.fill(types, String.class);
        Method m = c.getMethod(method, types);
        Object[] args = strArgs;
        expectBlocked(() -> m.invoke(null, args), category, what);
    }

    private static void blockedStr(Class<?> c, String method, String category, String what, String arg) throws Exception {
        blocked(c, method, category, what, arg);
    }

    private static void blockedOn2(Class<?> c, String method, String category, String what, String... strArgs) throws Exception {
        blocked(c, method, category, what, strArgs);
    }

    private static void blockedOn(Class<?> c, String jar, String method, String category, String what) throws Exception {
        Method m = c.getMethod(method);
        expectBlocked(() -> m.invoke(null), category, what);
    }

    private interface Call {
        Object run() throws Exception;
    }

    private static void expectBlocked(Call c, String category, String what) {
        try {
            Object r = c.run();
            check(false, "BLOCKED " + category + ": " + what + " (it ran and returned " + r + ")");
        } catch (InvocationTargetException e) {
            Throwable t = e.getCause();
            while (t instanceof InvocationTargetException && t.getCause() != null) {
                t = t.getCause();
            }
            boolean ok = t instanceof SecurityException && String.valueOf(t.getMessage()).contains(category);
            check(ok, "blocked " + category + ": " + what + (ok ? "" : " -- got " + t));
        } catch (Exception e) {
            check(false, "blocked " + category + ": " + what + " -- unexpected " + e);
        }
    }

    /** Java's Method.invoke on a method that throws wraps it, but a gate error thrown by a rewritten Method.invoke call is raw. */
    private static void check(boolean ok, String name) {
        if (ok) {
            pass++;
            System.out.println("PASS " + name);
        } else {
            fail++;
            System.out.println("FAIL " + name);
        }
    }

    private static boolean Arrays_equals(byte[] a, byte[] b) {
        return java.util.Arrays.equals(a, b);
    }

    private static void compile(String sources, Path out, Path classpath) throws Exception {
        Files.createDirectories(out);
        Path src = out.resolveSibling(out.getFileName() + "-src");
        Files.createDirectories(src);
        List<File> files = new ArrayList<>();
        String cur = null;
        StringBuilder sb = new StringBuilder();
        for (String line : sources.split("\n")) {
            if (line.startsWith("//FILE ")) {
                if (cur != null) {
                    files.add(write(src, cur, sb));
                }
                cur = line.substring(7).trim();
                sb.setLength(0);
            } else if (cur != null) {
                sb.append(line).append('\n');
            }
        }
        if (cur != null) {
            files.add(write(src, cur, sb));
        }
        JavaCompiler jc = ToolProvider.getSystemJavaCompiler();
        List<String> args = new ArrayList<>(List.of("--release", "25", "-proc:none", "-nowarn", "-d", out.toString()));
        if (classpath != null) {
            args.addAll(List.of("-cp", classpath.toString()));
        }
        for (File f : files) {
            args.add(f.getPath());
        }
        int rc = jc.run(null, null, null, args.toArray(new String[0]));
        if (rc != 0) {
            throw new IllegalStateException("fixture compile failed");
        }
    }

    private static File write(Path dir, String rel, StringBuilder sb) throws IOException {
        File f = dir.resolve(rel).toFile();
        f.getParentFile().mkdirs();
        Files.writeString(f.toPath(), sb.toString(), StandardCharsets.UTF_8);
        return f;
    }

    private static Path jar(Path classes, Path out) throws IOException {
        return jar(classes, out, null, null);
    }

    private static Path jar(Path classes, Path out, String descriptorName, String descriptor) throws IOException {
        Files.createDirectories(out.getParent());
        try (JarOutputStream jo = new JarOutputStream(Files.newOutputStream(out))) {
            jo.putNextEntry(new JarEntry("META-INF/id.txt")); // makes every jar a different file (same sha would mean "Guardio itself")
            jo.write(out.toString().getBytes(StandardCharsets.UTF_8));
            jo.closeEntry();
            if (descriptorName != null) {
                jo.putNextEntry(new JarEntry(descriptorName));
                jo.write(descriptor.getBytes(StandardCharsets.UTF_8));
                jo.closeEntry();
            }
            try (var st = Files.walk(classes.resolve("fx"))) {
                for (Path p : (Iterable<Path>) st.filter(Files::isRegularFile)::iterator) {
                    jo.putNextEntry(new JarEntry(classes.relativize(p).toString().replace('\\', '/')));
                    jo.write(Files.readAllBytes(p));
                    jo.closeEntry();
                }
            }
        }
        return out;
    }

    private static void deleteTree(Path p) throws IOException {
        if (!Files.exists(p)) {
            return;
        }
        try (var st = Files.walk(p)) {
            for (Path x : (Iterable<Path>) st.sorted(java.util.Comparator.reverseOrder())::iterator) {
                Files.deleteIfExists(x);
            }
        }
    }

    /** Makes an instance of the abstract stub Command without a compiler: a dynamic proxy cannot extend a class, so subclass it via a tiny generated class. */
    private static final class CmdMaker {
        private final ClassLoader api;
        private final Class<?> cmd;
        private final String name;

        CmdMaker(ClassLoader api, Class<?> cmd, String name) {
            this.api = api;
            this.cmd = cmd;
            this.name = name;
        }

        Object make() throws Exception {
            Path dir = Files.createTempDirectory("gatecmd");
            Path src = dir.resolve("fx2").resolve("GCmd.java");
            Files.createDirectories(src.getParent());
            Files.writeString(src, "package fx2; public class GCmd extends org.bukkit.command.Command { public GCmd(){ super(\""
                    + name + "\"); } public boolean execute(org.bukkit.command.CommandSender s, String l, String[] a){ return true; } }");
            Path cp = Path.of(cmd.getProtectionDomain().getCodeSource().getLocation().toURI());
            int rc = ToolProvider.getSystemJavaCompiler().run(null, null, null, "--release", "25", "-proc:none", "-nowarn",
                    "-cp", cp.toString(), "-d", dir.toString(), src.toString());
            if (rc != 0) {
                throw new IllegalStateException("GCmd compile failed");
            }
            URLClassLoader l = new URLClassLoader(new URL[]{dir.toUri().toURL()}, api);
            return l.loadClass("fx2.GCmd").getConstructor().newInstance();
        }
    }
}

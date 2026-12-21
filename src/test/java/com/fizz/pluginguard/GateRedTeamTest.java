package com.fizz.pluginguard;

import com.fizz.pluginguard.rt.Gate;

import java.io.ByteArrayInputStream;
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
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;

/**
 * Regression tests for the holes found by attacking the runtime gate: classes that could not be rewritten ran
 * unchecked, code compiled at run time, the lock in a system property, stopping Guardio's tasks and listeners, a jar
 * loaded faster than the file watcher, and the related ways around the call-site rewriting.
 * Run: java -cp "build/c;build/test-java<n>" com.fizz.pluginguard.GateRedTeamTest <workdir> [ignored...]
 */
public final class GateRedTeamTest {

    private static int pass;
    private static int fail;

    /** Server-side types: they live in a jar under libraries/, which the plugin loader below cannot see into. */
    private static final String SERVER = """
            //FILE org/bukkit/plugin/Plugin.java
            package org.bukkit.plugin;
            public interface Plugin { String getName(); }
            //FILE org/bukkit/plugin/ServicesManager.java
            package org.bukkit.plugin;
            public interface ServicesManager { void unregisterAll(Plugin p); void unregister(Object provider); }
            //FILE org/bukkit/event/Listener.java
            package org.bukkit.event;
            public interface Listener { }
            //FILE org/bukkit/event/HandlerList.java
            package org.bukkit.event;
            import java.util.*;
            import org.bukkit.plugin.Plugin;
            public class HandlerList {
                public static final List<String> CALLS = new ArrayList<>();
                public static void unregisterAll() { CALLS.add("everything"); }
                public static void unregisterAll(Plugin p) { CALLS.add("plugin " + p.getName()); }
                public static void unregisterAll(Listener l) { CALLS.add("listener"); }
                public void unregister(Plugin p) { CALLS.add("one-plugin " + p.getName()); }
                public void unregister(Listener l) { CALLS.add("one-listener"); }
            }
            //FILE org/bukkit/scheduler/BukkitTask.java
            package org.bukkit.scheduler;
            public interface BukkitTask { int getTaskId(); org.bukkit.plugin.Plugin getOwner(); void cancel(); }
            //FILE org/bukkit/scheduler/BukkitScheduler.java
            package org.bukkit.scheduler;
            public interface BukkitScheduler {
                void cancelTasks(org.bukkit.plugin.Plugin p);
                void cancelTask(int id);
                java.util.List<BukkitTask> getPendingTasks();
            }
            //FILE org/bukkit/command/CommandSender.java
            package org.bukkit.command;
            public interface CommandSender { }
            //FILE org/bukkit/Bukkit.java
            package org.bukkit;
            public final class Bukkit {
                public static boolean dispatchCommand(org.bukkit.command.CommandSender sender, String c) { return true; }
            }
            //FILE com/fizz/pluginguard/StubListener.java
            package com.fizz.pluginguard;
            public class StubListener implements org.bukkit.event.Listener { }
            //FILE srv/Api.java
            package srv;
            public interface Api { String name(); }
            """;

    /** Types a plugin refers to but that are not there at run time (an optional dependency). */
    private static final String ABSENT = """
            //FILE opt/Base.java
            package opt;
            public class Base { }
            //FILE opt/First.java
            package opt;
            public class First extends Base { }
            //FILE opt/Second.java
            package opt;
            public class Second extends Base { }
            """;

    private static final String PLUGIN = """
            //FILE fx2/Local.java
            package fx2;
            public class Local implements srv.Api { public String name() { return "local"; } }
            //FILE fx2/Merge.java
            package fx2;
            public class Merge {
                public static Object run(boolean b, srv.Api given) throws Exception {
                    srv.Api x = given;
                    if (b) { x = new Local(); }
                    String n = x.name();
                    return Runtime.getRuntime().exec(n);
                }
            }
            //FILE fx2/Optional.java
            package fx2;
            public class Optional {
                public static Object run(int k) throws Exception {
                    opt.Base o = null;
                    if (k == 1) { o = new opt.First(); }
                    if (k == 2) { o = new opt.Second(); }
                    return Runtime.getRuntime().exec("x" + (o == null));
                }
            }
            //FILE fx2/Tools.java
            package fx2;
            import java.util.ServiceLoader;
            import javax.tools.JavaCompiler;
            public class Tools {
                public static Object jshellCreate() { return jdk.jshell.JShell.create(); }
                public static Object jshellBuilder() { return jdk.jshell.JShell.builder(); }
                public static Object compiler() { return javax.tools.ToolProvider.getSystemJavaCompiler(); }
                public static Object toolLoader() { return javax.tools.ToolProvider.getSystemToolClassLoader(); }
                public static Object javacMain() { return com.sun.tools.javac.Main.compile(new String[]{"-version"}); }
                public static Object findJavac() { return java.util.spi.ToolProvider.findFirst("javac"); }
                public static Object findJshell() { return java.util.spi.ToolProvider.findFirst("jshell"); }
                public static Object findJavap() { return java.util.spi.ToolProvider.findFirst("javap"); }
                public static Object serviceCompiler() { return ServiceLoader.load(JavaCompiler.class); }
                public static Object serviceTool() { return ServiceLoader.load(java.util.spi.ToolProvider.class); }
                public static Object serviceHarmless() { return ServiceLoader.load(Runnable.class); }
                public static Object reflCompiler() throws Exception {
                    return Class.forName("javax.tools.ToolProvider").getMethod("getSystemJavaCompiler").invoke(null); }
                public static Object reflJshell() throws Exception { return Class.forName("jdk.jshell.JShell").getMethod("builder"); }
                public static Object reflJavac() throws Exception { return Class.forName("com.sun.tools.javac.api.JavacTool"); }
                public static Object refCompiler() {
                    java.util.function.Supplier<Object> s = javax.tools.ToolProvider::getSystemJavaCompiler; return s; }
                public static Object jvmtiLoad() throws Exception {
                    return java.lang.management.ManagementFactory.getPlatformMBeanServer().invoke(
                            new javax.management.ObjectName("com.sun.management:type=DiagnosticCommand"), "jvmtiAgentLoad",
                            new Object[]{new String[]{"x.jar"}}, new String[]{String[].class.getName()}); }
            }
            //FILE fx2/Props.java
            package fx2;
            import java.util.*;
            public class Props {
                public static Object set() { return System.setProperty("guardio.locked", "true"); }
                public static Object unset() { return System.setProperty("guardio.locked", "false"); }
                public static Object clear() { return System.clearProperty("guardio.locked"); }
                public static Object replaceAll() { System.setProperties(new Properties()); return "ok"; }
                public static Object pSet() { return System.getProperties().setProperty("guardio.locked", "false"); }
                public static Object pPut() { return System.getProperties().put("guardio.locked", "false"); }
                public static Object pRemove() { return System.getProperties().remove("guardio.locked"); }
                public static Object pClear() { System.getProperties().clear(); return "ok"; }
                public static Object asMap() { Map<Object, Object> m = System.getProperties(); return m.put("guardio.locked", "false"); }
                public static Object asTable() { Hashtable<Object, Object> t = System.getProperties(); return t.remove("guardio.locked"); }
                public static Object pPutAll() { System.getProperties().putAll(Map.of("guardio.locked", "false")); return "ok"; }
                public static Object ref() {
                    java.util.function.BiFunction<String, String, String> f = System::setProperty;
                    return f.apply("guardio.locked", "false"); }
                public static Object refl() throws Exception {
                    return System.class.getMethod("clearProperty", String.class).invoke(null, "guardio.locked"); }
                public static Object ownProperty() { System.setProperty("evil.own", "1"); return System.clearProperty("evil.own"); }
                public static Object ownMap() {
                    Map<String, String> m = new HashMap<>();
                    m.put("guardio.locked", "x"); m.remove("guardio.locked"); m.put("a", "b"); m.clear();
                    Properties p = new Properties(); p.setProperty("guardio.locked", "y"); p.remove("guardio.locked"); p.clear();
                    return "ok";
                }
                public static Object ownRef() {
                    Map<String, String> src = Map.of("a", "1", "b", "2"), dst = new HashMap<>();
                    src.forEach(dst::put);
                    return "size " + dst.size();
                }
            }
            //FILE fx2/Stops.java
            package fx2;
            import org.bukkit.event.*;
            import org.bukkit.plugin.*;
            import org.bukkit.scheduler.*;
            public class Stops {
                public static class Mine implements Listener { }
                public static Object cancelTasks(BukkitScheduler s, Plugin p) { s.cancelTasks(p); return "ok"; }
                public static Object cancelTask(BukkitScheduler s, Integer id) { s.cancelTask(id); return "ok"; }
                public static Object cancel(BukkitTask t) { t.cancel(); return "ok"; }
                public static Object allListeners() { HandlerList.unregisterAll(); return "ok"; }
                public static Object pluginListeners(Plugin p) { HandlerList.unregisterAll(p); return "ok"; }
                public static Object listener(Listener l) { HandlerList.unregisterAll(l); return "ok"; }
                public static Object ownListener() { HandlerList.unregisterAll(new Mine()); return "ok"; }
                public static Object onePlugin(HandlerList h, Plugin p) { h.unregister(p); return "ok"; }
                public static Object oneListener(HandlerList h, Listener l) { h.unregister(l); return "ok"; }
                public static Object services(ServicesManager s, Plugin p) { s.unregisterAll(p); return "ok"; }
                public static Object refCancel(BukkitScheduler s, Plugin p) {
                    java.util.function.Consumer<Plugin> c = s::cancelTasks; c.accept(p); return "ok"; }
                public static Object refOwnListeners() {
                    java.util.List.<Listener>of(new Mine()).forEach(HandlerList::unregisterAll); return "ok"; }
            }
            //FILE fx2/Refs.java
            package fx2;
            import java.nio.file.*;
            public class Refs {
                interface Delete { void run(Path p) throws Exception; }
                interface Open { Object make(String p) throws Exception; }
                public static Object command(String c) {
                    java.util.function.BiFunction<org.bukkit.command.CommandSender, String, Boolean> f =
                            org.bukkit.Bukkit::dispatchCommand;
                    return f.apply(null, c); }
                public static Object delete(String p) throws Exception { Delete d = Files::delete; d.run(Path.of(p)); return "ok"; }
                public static Object open(String p) throws Exception { Open o = java.io.FileOutputStream::new; return o.make(p); }
                public static Object harmless() {
                    java.util.function.Function<String, Path> f = Path::of;
                    java.util.function.BiFunction<java.util.List<String>, String, Boolean> add = java.util.List::add;
                    java.util.List<String> l = new java.util.ArrayList<>(); add.apply(l, "a");
                    return f.apply("x") + " " + l; }
            }
            //FILE fx2/Urls.java
            package fx2;
            import java.net.*;
            public class Urls {
                static class Open extends URLClassLoader {
                    Open() { super(new URL[0]); }
                    void add(URL u) { addURL(u); }
                }
                public static Object addRemote() throws Exception { new Open().add(new URL("http://127.0.0.1:9/x.jar")); return "ok"; }
                public static Object addFile(String p) throws Exception { new Open().add(new java.io.File(p).toURI().toURL()); return "ok"; }
                public static Object on(String p) throws Exception {
                    new URLClassLoader(new URL[]{new java.io.File(p).toURI().toURL()}, null).close(); return "ok"; }
            }
            """;

    private static Path work;
    private static Path server;
    private static Path plugins;
    private static ClassLoader api;
    private static GateTransformer tf;
    private static Path pluginClasses;

    public static void main(String[] a) throws Throwable {
        work = Path.of(a.length > 0 ? a[0] : "build/gateredteam").toAbsolutePath();
        deleteTree(work);
        server = work.resolve("server");
        plugins = server.resolve("plugins");
        Files.createDirectories(plugins);
        Files.createDirectories(server.resolve("guardio"));

        Path serverClasses = work.resolve("serverclasses");
        compile(SERVER, serverClasses, null);
        Path serverJar = jar(serverClasses, server.resolve("libraries").resolve("api").resolve("server-api.jar"));
        Path absent = work.resolve("absent");
        compile(ABSENT, absent, null);
        pluginClasses = work.resolve("pluginclasses");
        compile(PLUGIN, pluginClasses, serverClasses.toString() + File.pathSeparator + absent);
        api = childFirst(serverJar);

        configure("block", "");
        tf = new GateTransformer(server.toFile(), null);

        rewriting();
        noPluginCodeInTransform();
        refusal();
        locations();
        compilers();
        properties();
        stopping();
        references();
        jarChecks();
        lock(); // last: the lock cannot be undone

        System.out.println("GateRedTeamTest: " + pass + " passed, " + fail + " failed");
        System.exit(fail == 0 ? 0 : 1);
    }

    private static void configure(String mode, String allow) {
        Gate.configure(server.toFile(), mode, allow, List.of("guard"));
    }

    // ---- a class that needs types the plugin loader cannot show ------------------------------

    private static void rewriting() throws Exception {
        Path evil = jar(pluginClasses, plugins.resolve("Evil.jar"));
        Loaded l = new Loaded(api, evil);
        Class<?> merge = l.load("fx2.Merge");
        check(l.rewritten.contains("fx2/Merge"), "a class that needs a server type to build its frames is rewritten");
        Object api0 = Proxy.newProxyInstance(api, new Class<?>[]{api.loadClass("srv.Api")}, (p, m, x) -> "guardio-test");
        blocked(() -> call(merge, "run", false, api0), "exec", "exec in that class");
        blocked(() -> call(merge, "run", true, api0), "exec", "exec in that class, other branch");

        // Merging two types of a dependency that is not there: the unmodified class cannot link either (the verifier
        // needs the missing type). The rewrite keeps the class's own stack map frames, so it behaves the same.
        String original = linking(new ClassLoader(api) {
            @Override
            protected Class<?> findClass(String cn) throws ClassNotFoundException {
                try {
                    byte[] b = Files.readAllBytes(pluginClasses.resolve(cn.replace('.', '/') + ".class"));
                    return defineClass(cn, b, 0, b.length);
                } catch (IOException e) {
                    throw new ClassNotFoundException(cn, e);
                }
            }
        }, "fx2.Optional");
        String gated = linking(l, "fx2.Optional");
        check(l.rewritten.contains("fx2/Optional"), "a class that merges two types of a MISSING dependency is rewritten");
        check(original.contains("opt/Base") && original.equals(gated),
                "...and links exactly as the unmodified one does (not at all): " + original + " | " + gated);

        check(l.loaderCalls.get() == 0, "rewriting never asks the plugin's class loader for anything (code it runs"
                + " during a transform would load unchecked): " + l.loaderCalls.get() + " calls");
    }

    private static String linking(ClassLoader l, String name) {
        try {
            Class.forName(name, true, l);
            return "links";
        } catch (Throwable t) {
            return t.getClass().getSimpleName() + ": " + t.getMessage();
        }
    }

    /** Whatever a plugin can hook must not be called while a class is transformed. */
    private static void noPluginCodeInTransform() throws Exception {
        configure("block", "");
        AtomicInteger hooks = new AtomicInteger();
        boolean[] counting = {false};
        Path jar = jar(pluginClasses, plugins.resolve("Hooks.jar"));
        // the JDK does not let a plugin replace the "file" handler, but any other protocol is its own code
        URL hooked = new URL(null, "mem:/plugin.jar", new java.net.URLStreamHandler() { // URL.of is Java 20
            @Override
            protected java.net.URLConnection openConnection(URL u) throws IOException {
                throw new IOException("unused");
            }

            @Override
            protected String toExternalForm(URL u) {
                if (counting[0]) {
                    hooks.incrementAndGet();
                }
                return "mem:/plugin.jar";
            }
        });
        InheritableThreadLocal<String> inherited = new InheritableThreadLocal<>() {
            @Override
            protected String childValue(String parent) {
                if (counting[0]) {
                    hooks.incrementAndGet();
                }
                return parent;
            }
        };
        inherited.set("set");
        byte[] b = Files.readAllBytes(pluginClasses.resolve("fx2/Merge.class"));
        ProtectionDomain pd = new ProtectionDomain(new CodeSource(hooked, (Certificate[]) null), null);
        counting[0] = true;
        byte[] out = tf.transform(api, "fx2/Merge", null, pd, b);
        byte[] bad = tf.transform(api, "x/Junk2", null, pd, new byte[]{1, 2, 3, 4});
        counting[0] = false;
        inherited.remove();
        check(out != null && bad != null, "code behind a URL with the plugin's own handler is still gated");
        check(hooks.get() == 0, "no URL handler or thread-local hook ran during the transform: " + hooks.get());
    }

    // ---- a class that cannot be rewritten is refused, not run unchecked ----------------------

    private static void refusal() throws Exception {
        Path evil = plugins.resolve("Evil.jar");
        StringBuilder src = new StringBuilder("//FILE big/Big.java\npackage big;\npublic class Big {\n"
                + "public static void run() throws Exception {\n");
        for (int i = 0; i < 4500; i++) {
            src.append("Runtime.getRuntime().exec(\"x\");\n");
        }
        src.append("}\n}\n");
        Path bigDir = work.resolve("big");
        compile(src.toString(), bigDir, null);
        byte[] big = Files.readAllBytes(bigDir.resolve("big").resolve("Big.class"));

        List<String> notified = new ArrayList<>();
        configure("block", "");
        Gate.setBlockListener((j, line) -> {
            synchronized (notified) {
                notified.add(line);
            }
        });
        byte[] out = tf.transform(api, "big/Big", null, pd(evil), big);
        check(out != null && out != big, "a class the rewriter cannot handle is replaced, not left alone");
        check(out != null && refused("big.Big", out), "...and the replacement refuses to initialise");
        check(Gate.lastLine().startsWith("[Guardio-Gate] BLOCKED Evil.jar unchecked-class"), "...logged: " + Gate.lastLine());
        Thread.sleep(300);
        synchronized (notified) {
            check(notified.size() == 1 && notified.get(0).contains("BLOCKED"), "...and sent to the notifier: " + notified);
        }
        byte[] junk = tf.transform(api, "x/Junk", null, pd(evil), new byte[]{1, 2, 3, 4});
        check(junk != null && refused("x.Junk", junk), "bytes that cannot even be parsed are refused too");

        set("setUnchecked", String.class, "allow");
        check(tf.transform(api, "big/Big", null, pd(evil), big) == null, "runtime-gate-unchecked=allow lets it load");
        check(Gate.lastLine().contains("UNCHECKED"), "...and says so: " + Gate.lastLine());
        configure("monitor", "");
        check(tf.transform(api, "big/Big", null, pd(evil), big) == null, "monitor mode does not refuse");
        configure("block", "");
        check(tf.transform(api, "big/Big", null, pd(evil), big) != null, "refuse is the default again after configure");
        configure("block", "Evil.jar:unchecked-class");
        check(tf.transform(api, "big/Big", null, pd(evil), big) == null, "runtime-allow=Evil.jar:unchecked-class lets it load");
        configure("block", "");
        Gate.setBlockListener(null);
    }

    private static boolean refused(String name, byte[] bytes) {
        ClassLoader l = new ClassLoader(api) {
            @Override
            protected Class<?> findClass(String cn) throws ClassNotFoundException {
                if (cn.equals(name)) {
                    return defineClass(cn, bytes, 0, bytes.length);
                }
                throw new ClassNotFoundException(cn);
            }
        };
        try {
            Class.forName(name, true, l);
            return false;
        } catch (ExceptionInInitializerError e) {
            return e.getCause() instanceof SecurityException s && s.getMessage().contains("Guardio could not check this class");
        } catch (Throwable t) {
            System.out.println("  (replacement failed with " + t + ")");
            return false;
        }
    }

    // ---- where code comes from ----------------------------------------------------------------

    private static void locations() throws Exception {
        configure("block", "Trusted.jar:exec");
        // the same plugin code in places that are not "a .jar directly under plugins/"
        Path dat = jar(pluginClasses, plugins.resolve("Evil").resolve("drop.dat"));
        check(rewritten(dat), "a jar that is not named .jar, under plugins/, is gated");
        Path nested = jar(pluginClasses, plugins.resolve("Evil").resolve("Trusted.jar"));
        Loaded n = new Loaded(api, nested);
        Class<?> m = n.load("fx2.Merge");
        Object api0 = Proxy.newProxyInstance(api, new Class<?>[]{api.loadClass("srv.Api")}, (p, x, y) -> "guardio-test");
        blocked(() -> call(m, "run", false, api0), "exec",
                "a dropped jar named like an allowed plugin does not get that plugin's allowance");

        Path dir = plugins.resolve("Evil").resolve("classes");
        copyTree(pluginClasses, dir);
        check(rewrittenFrom(dir.toUri().toURL(), "fx2/Merge"), "classes loaded from a folder under plugins/ are gated");

        Path away = work.resolve("away");
        copyTree(pluginClasses, away);
        Gate.check("write", away.resolve("fx2").resolve("Merge.class").toString(), null, "Evil.jar"); // the plugin wrote it
        check(rewrittenFrom(away.toUri().toURL(), "fx2/Merge"), "a folder outside the server that a plugin wrote into is gated");
        check(rewrittenFrom(new URL("file:/nowhere/at/all.jar"), "fx2/Merge"),
                "a made-up location from an unknown loader is gated");

        // written elsewhere, then the folder is moved in among the server's libraries
        Path staged = jar(pluginClasses, work.resolve("staging").resolve("d").resolve("evil.jar"));
        Gate.check("write", staged.toString(), null, "Evil.jar");
        Path moved = server.resolve("libraries").resolve("d");
        Gate.check("move", work.resolve("staging").resolve("d"), moved, "Evil.jar");
        Files.createDirectories(moved.getParent());
        Files.move(work.resolve("staging").resolve("d"), moved);
        check(rewritten(moved.resolve("evil.jar")), "a jar moved into libraries/ inside a folder the plugin moved is gated");
        // a stray write on a server folder must not turn the server's own jars into gated code
        Gate.check("write", server.resolve("libraries").toString(), null, "Evil.jar");
        Gate.check("write", server.toString(), null, "Evil.jar");

        Path lib = jar(pluginClasses, server.resolve("libraries").resolve("some").resolve("lib.jar"));
        check(!rewritten(lib), "a library jar under libraries/ is left alone");
        Path rootJar = jar(pluginClasses, server.resolve("server.jar"));
        check(!rewritten(rootJar), "a server jar in the server folder is left alone");
        check(!rewrittenBy(ClassLoader.getSystemClassLoader(), work.resolve("tool.jar").toUri().toURL(), "fx2/Merge"),
                "a jar on the server's own class path is left alone");
        configure("block", "");
    }

    private static boolean rewritten(Path jar) throws Exception {
        return rewrittenFrom(jar.toUri().toURL(), "fx2/Merge");
    }

    private static boolean rewrittenFrom(URL location, String name) throws Exception {
        return rewrittenBy(api, location, name);
    }

    private static boolean rewrittenBy(ClassLoader loader, URL location, String name) throws Exception {
        byte[] b = Files.readAllBytes(pluginClasses.resolve(name + ".class"));
        ProtectionDomain pd = new ProtectionDomain(new CodeSource(location, (Certificate[]) null), null);
        return tf.transform(loader, name, null, pd, b) != null;
    }

    // ---- code made while the server runs ------------------------------------------------------

    private static void compilers() throws Exception {
        configure("block", "");
        Class<?> t = new Loaded(api, plugins.resolve("Evil.jar")).load("fx2.Tools");
        for (String[] c : new String[][]{{"jshellCreate", "JShell.create()"}, {"jshellBuilder", "JShell.builder()"},
                {"compiler", "ToolProvider.getSystemJavaCompiler()"}, {"toolLoader", "getSystemToolClassLoader()"},
                {"javacMain", "com.sun.tools.javac.Main.compile"}, {"findJavac", "findFirst(javac)"},
                {"findJshell", "findFirst(jshell)"}, {"serviceCompiler", "ServiceLoader.load(JavaCompiler)"},
                {"serviceTool", "ServiceLoader.load(ToolProvider)"}, {"reflCompiler", "reflective getSystemJavaCompiler"},
                {"reflJshell", "reflective JShell.builder"}, {"reflJavac", "Class.forName of a javac class"},
                {"refCompiler", "ToolProvider::getSystemJavaCompiler"}}) {
            if (c[0].equals("reflJshell") && ModuleLayer.boot().findModule("jdk.jshell").isEmpty()) {
                // reflection has to find the class before the gate is asked, and this runtime does not have it
                System.out.println("SKIP " + c[1] + " (this Java runtime has no jdk.jshell module)");
                continue;
            }
            blocked(() -> call(t, c[0]), "define-class", c[1]);
        }
        blocked(() -> call(t, "jvmtiLoad"), "attach-agent", "loading a Java agent through the DiagnosticCommand bean");
        runs(() -> call(t, "findJavap"), "findFirst(javap) still works");
        runs(() -> call(t, "serviceHarmless"), "ServiceLoader.load of an ordinary service still works");
    }

    // ---- the lock property --------------------------------------------------------------------

    private static void properties() throws Exception {
        configure("block", "");
        Class<?> p = new Loaded(api, plugins.resolve("Evil.jar")).load("fx2.Props");
        System.setProperty("guardio.locked", "true");
        for (String m : List.of("set", "unset", "clear", "replaceAll", "pSet", "pPut", "pRemove", "pClear", "asMap",
                "asTable", "pPutAll", "ref", "refl")) {
            blocked(() -> call(p, m), "guardio-command", "system properties: " + m);
        }
        check("true".equals(System.getProperty("guardio.locked")), "guardio.locked is still set after all of them");
        System.clearProperty("guardio.locked");
        runs(() -> call(p, "ownProperty"), "a plugin's own system property still works");
        runs(() -> call(p, "ownMap"), "a plugin's own maps and Properties still work, whatever the keys");
        check("size 2".equals(call(p, "ownRef")), "dst::put as a method reference still works");
    }

    // ---- stopping Guardio ---------------------------------------------------------------------

    private static void stopping() throws Exception {
        configure("block", "");
        Class<?> s = new Loaded(api, plugins.resolve("Evil.jar")).load("fx2.Stops");
        Class<?> plugin = api.loadClass("org.bukkit.plugin.Plugin");
        Class<?> task = api.loadClass("org.bukkit.scheduler.BukkitTask");
        Class<?> listenerType = api.loadClass("org.bukkit.event.Listener");
        Object guardio = named(plugin, "Guardio");
        Object own = named(plugin, "Evil");
        List<String> calls = new ArrayList<>();
        Object guardTask = task(task, 7, guardio, calls);
        Object ownTask = task(task, 8, own, calls);
        Object sched = Proxy.newProxyInstance(api, new Class<?>[]{api.loadClass("org.bukkit.scheduler.BukkitScheduler")},
                (px, m, x) -> {
                    if (m.getName().equals("getPendingTasks")) {
                        return List.of(guardTask, ownTask);
                    }
                    calls.add(m.getName());
                    return null;
                });
        Object services = Proxy.newProxyInstance(api, new Class<?>[]{api.loadClass("org.bukkit.plugin.ServicesManager")},
                (px, m, x) -> {
                    calls.add(m.getName());
                    return null;
                });
        Object handlers = api.loadClass("org.bukkit.event.HandlerList").getConstructor().newInstance();
        Object guardListener = api.loadClass("com.fizz.pluginguard.StubListener").getConstructor().newInstance();

        blocked(() -> call(s, "cancelTasks", sched, guardio), "guardio-command", "scheduler.cancelTasks(Guardio)");
        blocked(() -> call(s, "cancelTask", sched, 7), "guardio-command", "scheduler.cancelTask(a Guardio task)");
        blocked(() -> call(s, "cancel", guardTask), "guardio-command", "BukkitTask.cancel() on a Guardio task");
        blocked(() -> call(s, "allListeners"), "guardio-command", "HandlerList.unregisterAll()");
        blocked(() -> call(s, "pluginListeners", guardio), "guardio-command", "HandlerList.unregisterAll(Guardio)");
        blocked(() -> call(s, "listener", guardListener), "guardio-command", "HandlerList.unregisterAll(Guardio's listener)");
        blocked(() -> call(s, "onePlugin", handlers, guardio), "guardio-command", "handlerList.unregister(Guardio)");
        blocked(() -> call(s, "oneListener", handlers, guardListener), "guardio-command",
                "handlerList.unregister(Guardio's listener)");
        blocked(() -> call(s, "services", services, guardio), "guardio-command", "ServicesManager.unregisterAll(Guardio)");
        blocked(() -> call(s, "refCancel", sched, guardio), "guardio-command", "scheduler::cancelTasks used on Guardio");
        check(calls.isEmpty(), "none of those reached the server: " + calls);

        runs(() -> call(s, "cancelTasks", sched, own), "cancelTasks(own plugin) works");
        runs(() -> call(s, "cancelTask", sched, 8), "cancelTask(own task) works");
        runs(() -> call(s, "cancel", ownTask), "cancel() on an own task works");
        runs(() -> call(s, "pluginListeners", own), "unregisterAll(own plugin) works");
        runs(() -> call(s, "ownListener"), "unregisterAll(own listener) works");
        runs(() -> call(s, "services", services, own), "services.unregisterAll(own plugin) works");
        runs(() -> call(s, "refCancel", sched, own), "scheduler::cancelTasks on the own plugin works");
        runs(() -> call(s, "refOwnListeners"), "forEach(HandlerList::unregisterAll) over own listeners works");
        check(calls.size() == 5, "...and they reached the server: " + calls);
    }

    private static Object named(Class<?> type, String name) {
        return Proxy.newProxyInstance(api, new Class<?>[]{type},
                (p, m, x) -> m.getName().equals("getName") ? name : null);
    }

    private static Object task(Class<?> type, int id, Object owner, List<String> calls) {
        return Proxy.newProxyInstance(api, new Class<?>[]{type}, (p, m, x) -> switch (m.getName()) {
            case "getTaskId" -> id;
            case "getOwner" -> owner;
            case "cancel" -> {
                calls.add("cancel " + id);
                yield null;
            }
            default -> null;
        });
    }

    // ---- method references and addURL ---------------------------------------------------------

    private static void references() throws Exception {
        configure("block", "");
        Loaded l = new Loaded(api, plugins.resolve("Evil.jar"));
        Class<?> r = l.load("fx2.Refs");
        Path victim = plugins.resolve("Victim.jar");
        Files.write(victim, new byte[]{1});
        blocked(() -> call(r, "command", "guardio trust all"), "guardio-command", "Bukkit::dispatchCommand \"guardio trust all\"");
        blocked(() -> call(r, "delete", victim.toString()), "jar-write", "Files::delete on a plugin jar");
        blocked(() -> call(r, "open", victim.toString()), "jar-write", "FileOutputStream::new on a plugin jar");
        check(Files.size(victim) == 1, "the victim jar is untouched");
        runs(() -> call(r, "command", "say hi"), "the same reference with an ordinary command works");
        runs(() -> call(r, "harmless"), "harmless method references work");

        Class<?> u = l.load("fx2.Urls");
        blocked(() -> call(u, "addRemote"), "network-classloader", "addURL(http://...) on a URLClassLoader subclass");
    }

    // ---- the signature check before a jar is loaded ------------------------------------------

    private static void jarChecks() throws Exception {
        configure("block", "");
        Loaded l = new Loaded(api, plugins.resolve("Evil.jar"));
        Class<?> u = l.load("fx2.Urls");
        Path own = plugins.resolve("Evil");
        Path clean = jar(pluginClasses, own.resolve("clean-lib.jar"));
        Path dirty = jar(pluginClasses, own.resolve("payload.jar"), "x.txt", "pluginstatstrack");

        AtomicInteger runs = new AtomicInteger();
        Function<File, String> real = RuntimeGate.jarCheck(server.toFile(), server.resolve("guardio").toFile(), null);
        check(real != null && real.apply(clean.toFile()) == null, "the real check passes a clean jar");
        String why = real == null ? null : real.apply(dirty.toFile());
        check(why != null, "the real check reports a jar with a known signature: " + why);
        Path junk = Files.write(own.resolve("junk.jar"), new byte[]{1, 2, 3});
        check(real != null && real.apply(junk.toFile()) != null, "a jar it cannot read is reported too (fail closed)");

        set("setJarCheck", Function.class, (Function<File, String>) f -> {
            runs.incrementAndGet();
            return real == null ? null : real.apply(f);
        });
        blocked(() -> call(u, "on", dirty.toString()), "infected-load", "URLClassLoader on a dropped jar with a signature");
        blocked(() -> call(u, "addFile", dirty.toString()), "infected-load", "addURL of that jar");
        runs(() -> call(u, "on", clean.toString()), "a clean dropped jar still loads");
        check(runs.get() == 2, "each jar was checked once, the repeat load used the cached answer: " + runs.get());
        Files.write(clean, new byte[]{9}, java.nio.file.StandardOpenOption.APPEND);
        runs(() -> call(u, "on", clean.toString()), "a changed jar loads again if it is still clean");
        check(runs.get() == 3, "...after being checked again: " + runs.get());

        // a loader made before the jar was written: the classes themselves are checked when they are defined
        byte[] b = Files.readAllBytes(pluginClasses.resolve("fx2/Merge.class"));
        byte[] out = tf.transform(api, "fx2/Merge", null, pd(dirty), b);
        check(out != null && refused("fx2.Merge", out), "a class defined from a jar with a signature is refused");

        set("setJarCheck", Function.class, (Function<File, String>) f -> {
            throw new IllegalStateException("scanner broke");
        });
        blocked(() -> call(u, "on", clean.toString()), "infected-load", "a check that throws blocks the load");
        set("setJarCheck", Function.class, null);
    }

    // ---- the lock ------------------------------------------------------------------------------

    private static void lock() throws Exception {
        configure("block", "");
        SelfIntegrity.unlockForTests();
        check(!SelfIntegrity.lockedDown(), "not locked to begin with");
        Method m = Gate.class.getMethod("lock");
        m.invoke(null);
        check(SelfIntegrity.lockedDown(), "the gate's lock locks Guardio");
        System.clearProperty("guardio.locked");
        SelfIntegrity.unlockForTests();
        configure("off", "");
        configure("block", "");
        check(SelfIntegrity.lockedDown(), "clearing the property and reconfiguring the gate does not unlock it");
    }

    private static void set(String method, Class<?> type, Object value) throws Exception {
        Gate.class.getMethod(method, type).invoke(null, new Object[]{value});
    }

    // ---- helpers -------------------------------------------------------------------------------

    private interface Call {
        Object run() throws Exception;
    }

    private static Object call(Class<?> c, String name, Object... args) throws Exception {
        for (Method m : c.getDeclaredMethods()) {
            if (m.getName().equals(name) && m.getParameterCount() == args.length) {
                return m.invoke(null, args);
            }
        }
        throw new NoSuchMethodException(name);
    }

    private static Throwable cause(Throwable t) {
        while ((t instanceof InvocationTargetException || t instanceof java.lang.reflect.UndeclaredThrowableException)
                && t.getCause() != null) {
            t = t.getCause();
        }
        return t;
    }

    private static void blocked(Call c, String category, String what) {
        try {
            Object r = c.run();
            check(false, "blocked " + category + ": " + what + " (it ran and returned " + r + ")");
        } catch (Throwable e) {
            Throwable t = cause(e);
            boolean ok = t instanceof SecurityException && String.valueOf(t.getMessage()).contains(category);
            check(ok, "blocked " + category + ": " + what + (ok ? "" : " -- got " + t));
        }
    }

    private static void runs(Call c, String what) {
        try {
            c.run();
            check(true, what);
        } catch (Throwable e) {
            check(false, what + " -- " + cause(e));
        }
    }

    private static void check(boolean ok, String name) {
        if (ok) {
            pass++;
            System.out.println("PASS " + name);
        } else {
            fail++;
            System.out.println("FAIL " + name);
        }
    }

    /** Server types first from the jar under libraries/, so the real Paper API on the test class path is not used. */
    private static ClassLoader childFirst(Path jar) throws Exception {
        return new URLClassLoader(new URL[]{jar.toUri().toURL()}, GateRedTeamTest.class.getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                boolean mine = name.startsWith("org.bukkit.") || name.startsWith("srv.")
                        || name.equals("com.fizz.pluginguard.StubListener");
                if (!mine) {
                    return super.loadClass(name, resolve);
                }
                synchronized (getClassLoadingLock(name)) {
                    Class<?> c = findLoadedClass(name);
                    return c != null ? c : findClass(name);
                }
            }
        };
    }

    /**
     * Loads a plugin jar the way Paper's legacy plugin loader does: the transformer sees each class, and asking this
     * loader for a resource only searches the plugin jar, never the parent. Every such request is counted.
     */
    private static final class Loaded extends ClassLoader {
        final List<String> rewritten = new ArrayList<>();
        final AtomicInteger loaderCalls = new AtomicInteger();
        private final Path jar;

        Loaded(ClassLoader parent, Path jar) {
            super(parent);
            this.jar = jar;
        }

        @Override
        public InputStream getResourceAsStream(String name) {
            loaderCalls.incrementAndGet();
            byte[] b = read(name);
            return b == null ? null : new ByteArrayInputStream(b);
        }

        @Override
        public URL getResource(String name) {
            loaderCalls.incrementAndGet();
            return null;
        }

        private byte[] read(String name) {
            try (JarFile jf = new JarFile(jar.toFile())) {
                JarEntry e = jf.getJarEntry(name);
                return e == null ? null : jf.getInputStream(e).readAllBytes();
            } catch (IOException ex) {
                return null;
            }
        }

        @Override
        protected Class<?> findClass(String cn) throws ClassNotFoundException {
            String name = cn.replace('.', '/');
            byte[] b = read(name + ".class");
            if (b == null) {
                throw new ClassNotFoundException(cn);
            }
            try {
                ProtectionDomain pd = pd(jar);
                byte[] t = tf.transform(this, name, null, pd, b);
                if (t != null) {
                    rewritten.add(name);
                    b = t;
                }
                return defineClass(cn, b, 0, b.length, pd);
            } catch (Exception ex) {
                throw new ClassNotFoundException(cn, ex);
            }
        }

        Class<?> load(String cn) throws Exception {
            return Class.forName(cn, true, this);
        }
    }

    private static ProtectionDomain pd(Path jar) throws Exception {
        return new ProtectionDomain(new CodeSource(jar.toUri().toURL(), (Certificate[]) null), null);
    }

    private static void compile(String sources, Path out, String classpath) throws Exception {
        Files.createDirectories(out);
        Path src = out.resolveSibling(out.getFileName() + "-src");
        List<String> args = new ArrayList<>(List.of("-proc:none", "-nowarn", "-d", out.toString()));
        if (classpath != null) {
            args.addAll(List.of("-cp", classpath));
        }
        String cur = null;
        StringBuilder sb = new StringBuilder();
        for (String line : (sources + "//FILE end\n").split("\n")) {
            if (line.startsWith("//FILE ")) {
                if (cur != null) {
                    Path f = src.resolve(cur);
                    Files.createDirectories(f.getParent());
                    Files.writeString(f, sb.toString(), StandardCharsets.UTF_8);
                    args.add(f.toString());
                }
                cur = line.substring(7).trim();
                sb.setLength(0);
            } else {
                sb.append(line).append('\n');
            }
        }
        if (TestJavac.run(args.toArray(new String[0])) != 0) {
            throw new IllegalStateException("fixture compile failed");
        }
    }

    private static Path jar(Path classes, Path out) throws IOException {
        return jar(classes, out, null, null);
    }

    private static Path jar(Path classes, Path out, String extraName, String extra) throws IOException {
        Files.createDirectories(out.getParent());
        try (JarOutputStream jo = new JarOutputStream(Files.newOutputStream(out));
             var st = Files.walk(classes)) {
            jo.putNextEntry(new JarEntry("META-INF/id.txt"));
            jo.write(out.toString().getBytes(StandardCharsets.UTF_8));
            jo.closeEntry();
            if (extraName != null) {
                jo.putNextEntry(new JarEntry(extraName));
                jo.write(extra.getBytes(StandardCharsets.UTF_8));
                jo.closeEntry();
            }
            for (Path p : (Iterable<Path>) st.filter(Files::isRegularFile)::iterator) {
                jo.putNextEntry(new JarEntry(classes.relativize(p).toString().replace('\\', '/')));
                jo.write(Files.readAllBytes(p));
                jo.closeEntry();
            }
        }
        return out;
    }

    private static void copyTree(Path from, Path to) throws IOException {
        try (var st = Files.walk(from)) {
            for (Path p : (Iterable<Path>) st::iterator) {
                Path d = to.resolve(from.relativize(p).toString());
                if (Files.isDirectory(p)) {
                    Files.createDirectories(d);
                } else {
                    Files.copy(p, d);
                }
            }
        }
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
}

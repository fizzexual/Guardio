package com.fizz.pluginguard;

import com.fizz.pluginguard.rt.Gate;
import com.fizz.pluginguard.rt.GateRules;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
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
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

/**
 * What changes between Minecraft 1.19 and 26.3: Paper 1.20.5 to 1.21.x rewrites a plugin's reflection and
 * defineClass calls into calls on its own {@code PaperReflectionHolder} before the gate sees the class; Java 17
 * still lets a plugin install a security manager; and a later Java writes class files with a version the bytecode
 * library does not know.
 * Run: java -cp "build/c;build/test-java&lt;n&gt;" com.fizz.pluginguard.GateRangeTest &lt;workdir&gt; [ignored...]
 */
public final class GateRangeTest {

    private static int pass;
    private static int fail;

    /** What Paper's generated holder looks like to a rewritten plugin. The stand-ins only count calls. */
    private static final String SERVER = """
            //FILE io/papermc/paper/pluginremap/reflect/PaperReflectionHolder.java
            package io.papermc.paper.pluginremap.reflect;
            import java.lang.invoke.MethodHandle;
            import java.lang.invoke.MethodHandles;
            import java.lang.invoke.MethodType;
            import java.lang.invoke.VarHandle;
            import java.lang.reflect.Field;
            import java.lang.reflect.Method;
            import java.security.ProtectionDomain;
            import java.util.ArrayList;
            import java.util.List;
            public final class PaperReflectionHolder {
                public static final List<String> CALLS = new ArrayList<>();
                private static <T> T seen(String what) { CALLS.add(what); return null; }
                public static Class<?> forName(String n) { return seen("forName " + n); }
                public static Class<?> forName(String n, boolean init, ClassLoader l) { return seen("forName3 " + n); }
                public static Method getMethod(Class<?> c, String n, Class<?>[] p) { return seen("getMethod " + n); }
                public static Method getDeclaredMethod(Class<?> c, String n, Class<?>[] p) { return seen("getDeclaredMethod " + n); }
                public static Field getDeclaredField(Class<?> c, String n) { return seen("getDeclaredField " + n); }
                public static MethodHandle findVirtual(MethodHandles.Lookup l, Class<?> c, String n, MethodType t) { return seen("findVirtual " + n); }
                public static MethodHandle findStatic(MethodHandles.Lookup l, Class<?> c, String n, MethodType t) { return seen("findStatic " + n); }
                public static VarHandle findStaticVarHandle(MethodHandles.Lookup l, Class<?> c, String n, Class<?> t) { return seen("findStaticVarHandle " + n); }
                public static Class<?> defineClass(Object loader, byte[] b, int off, int len) { return seen("defineClass4"); }
                public static Class<?> defineClass(Object loader, String n, byte[] b, int off, int len, ProtectionDomain pd) { return seen("defineClass6"); }
                public static Class<?> defineClass(MethodHandles.Lookup l, byte[] b) { return seen("defineClassLookup"); }
            }
            //FILE com/fizz/pluginguard/Secret.java
            package com.fizz.pluginguard;
            public final class Secret { public static boolean off; }
            """;

    private static final String PLUGIN = """
            //FILE fx3/Remapped.java
            package fx3;
            import io.papermc.paper.pluginremap.reflect.PaperReflectionHolder;
            import java.lang.invoke.MethodHandles;
            import java.lang.invoke.MethodType;
            public class Remapped {
                public static Object processImpl() { return PaperReflectionHolder.forName("java.lang.ProcessImpl"); }
                public static Object processImpl3() { return PaperReflectionHolder.forName("java.lang.ProcessImpl", false, null); }
                public static Object exec() { return PaperReflectionHolder.getMethod(Runtime.class, "exec", new Class<?>[]{String.class}); }
                public static Object execDeclared() { return PaperReflectionHolder.getDeclaredMethod(Runtime.class, "exec", new Class<?>[0]); }
                public static Object secretField() { return PaperReflectionHolder.getDeclaredField(com.fizz.pluginguard.Secret.class, "off"); }
                public static Object execHandle() {
                    return PaperReflectionHolder.findVirtual(MethodHandles.lookup(), Runtime.class, "exec",
                            MethodType.methodType(Process.class, String.class)); }
                public static Object writeHandle() {
                    return PaperReflectionHolder.findStatic(MethodHandles.lookup(), java.nio.file.Files.class, "delete",
                            MethodType.methodType(void.class, java.nio.file.Path.class)); }
                public static Object secretVar() {
                    return PaperReflectionHolder.findStaticVarHandle(MethodHandles.lookup(), com.fizz.pluginguard.Secret.class, "off", boolean.class); }
                public static Object define4() { return PaperReflectionHolder.defineClass((Object) null, new byte[]{1}, 0, 1); }
                public static Object define6() { return PaperReflectionHolder.defineClass((Object) null, "a.B", new byte[]{1}, 0, 1, null); }
                public static Object defineLookup() { return PaperReflectionHolder.defineClass(MethodHandles.lookup(), new byte[]{1}); }
                public static Object defineRef() {
                    Define d = PaperReflectionHolder::defineClass; return d; }
                interface Define { Class<?> apply(Object loader, byte[] b, int off, int len); }
                public static Object nameRef() {
                    java.util.function.Function<String, Class<?>> f = PaperReflectionHolder::forName;
                    return f.apply("java.lang.ProcessImpl"); }
                public static Object harmless() {
                    PaperReflectionHolder.forName("java.util.ArrayList");
                    PaperReflectionHolder.getMethod(String.class, "length", new Class<?>[0]);
                    PaperReflectionHolder.findVirtual(MethodHandles.lookup(), String.class, "length", MethodType.methodType(int.class));
                    return "ok"; }
            }
            //FILE fx3/Handles.java
            package fx3;
            import java.lang.invoke.MethodHandle;
            import java.lang.invoke.MethodHandles;
            import java.lang.invoke.MethodType;
            public class Handles {
                static final MethodType EXEC = MethodType.methodType(Process.class, String.class);
                public static class Bean extends javax.management.StandardMBean {
                    public Bean() throws Exception { super(Runnable.class, false); } }
                public static class Loader extends java.net.URLClassLoader {
                    public Loader() { super(new java.net.URL[0]); } }
                public static class Kt { public Object invoke(Object x) { return "kt"; } public void execute(Runnable r) { r.run(); } }
                public static Object bindExec() throws Throwable {
                    return MethodHandles.lookup().bind(Runtime.getRuntime(), "exec", EXEC); }
                public static Object bindStart() throws Throwable {
                    return MethodHandles.lookup().bind(new ProcessBuilder("x"), "start", MethodType.methodType(Process.class)); }
                interface Bind { MethodHandle on(MethodHandles.Lookup l, Object o, String n, MethodType t) throws Exception; }
                public static Object bindRef() throws Throwable {
                    Bind b = MethodHandles.Lookup::bind;
                    return b.on(MethodHandles.lookup(), Runtime.getRuntime(), "exec", EXEC); }
                public static Object subclassDelete() throws Throwable {
                    java.io.File f = new java.io.File("x") { };
                    return MethodHandles.lookup().findVirtual(f.getClass(), "delete", MethodType.methodType(boolean.class)); }
                public static Object invokeHandle() throws Throwable {
                    MethodHandle h = MethodHandles.lookup().findVirtual(java.lang.reflect.Method.class, "invoke",
                            MethodType.methodType(Object.class, Object.class, Object[].class));
                    for (java.lang.reflect.Method m : Runtime.class.getMethods()) {
                        if (m.getName().equals("availableProcessors")) { return h.invoke(m, Runtime.getRuntime(), new Object[0]); } }
                    return null; }
                public static Object expression() throws Throwable {
                    return new java.beans.Expression(Runtime.getRuntime(), "exec", new Object[]{"x"}); }
                public static Object statement() throws Throwable {
                    return new java.beans.Statement(new ProcessBuilder("x"), "start", new Object[0]); }
                public static Object expressionStatic() throws Throwable {
                    return new java.beans.Expression(System.class, "setProperty", new Object[]{"guardio.locked", "false"}); }
                public static Object eventHandler() throws Throwable {
                    return java.beans.EventHandler.create(Runnable.class, new ProcessBuilder("x"), "start"); }
                public static Object xmlDecoder() throws Throwable {
                    return new java.beans.XMLDecoder(new java.io.ByteArrayInputStream(new byte[0])); }
                public static Object harmless() throws Throwable {
                    MethodHandles.Lookup l = MethodHandles.lookup();
                    l.bind("abc", "length", MethodType.methodType(int.class));
                    l.findVirtual(Kt.class, "invoke", MethodType.methodType(Object.class, Object.class));
                    l.findVirtual(Kt.class, "execute", MethodType.methodType(void.class, Runnable.class));
                    l.bind(new Kt(), "invoke", MethodType.methodType(Object.class, Object.class));
                    l.bind(new java.util.HashMap<>(), "put", MethodType.methodType(Object.class, Object.class, Object.class));
                    new java.beans.Expression("abc", "length", new Object[0]).getValue();
                    return "ok"; }
            }
            //FILE fx3/Secman.java
            package fx3;
            @SuppressWarnings("removal")
            public class Secman {
                public static Object set() { System.setSecurityManager(null); return "ok"; }
                public static Object ref() {
                    java.util.function.Consumer<SecurityManager> c = System::setSecurityManager; c.accept(null); return "ok"; }
                public static Object refl() throws Exception {
                    return System.class.getMethod("setSecurityManager", SecurityManager.class).invoke(null, (Object) null); }
            }
            //FILE fx3/Newer.java
            package fx3;
            public class Newer { public static Object run() throws Exception { return Runtime.getRuntime().exec("x"); } }
            //FILE fx3/Quiet.java
            package fx3;
            public class Quiet { public static Object run() { return "quiet"; } }
            """;

    private static Path work;
    private static Path server;
    private static Path plugins;
    private static Path pluginClasses;
    private static Path evil;
    private static ClassLoader api;
    private static GateTransformer tf;

    public static void main(String[] a) throws Throwable {
        work = Path.of(a.length > 0 ? a[0] : "build/gaterange").toAbsolutePath();
        deleteTree(work);
        server = work.resolve("server");
        plugins = server.resolve("plugins");
        Files.createDirectories(plugins);
        Files.createDirectories(server.resolve("guardio"));
        Path serverClasses = work.resolve("serverclasses");
        compile(SERVER, serverClasses, null);
        Path serverJar = jar(serverClasses, server.resolve("libraries").resolve("server-api.jar"));
        pluginClasses = work.resolve("pluginclasses");
        compile(PLUGIN, pluginClasses, serverClasses);
        evil = jar(pluginClasses, plugins.resolve("Evil.jar"));
        api = childFirst(serverJar);
        Gate.configure(server.toFile(), "block", "", List.of("guard"));
        tf = new GateTransformer(server.toFile(), null);

        paperReflection();
        securityManager();
        handles();
        gateMustStart();
        newerClassFiles();
        rules();

        System.out.println("GateRangeTest: " + pass + " passed, " + fail + " failed");
        System.exit(fail == 0 ? 0 : 1);
    }

    /** Handles and JDK helpers that reach a watched method without a call the gate would see. */
    private static void handles() throws Exception {
        Class<?> h = load("fx3.Handles");
        blocked(() -> call(h, "bindExec"), "exec", "Lookup.bind(Runtime.exec)");
        blocked(() -> call(h, "bindStart"), "exec", "Lookup.bind(ProcessBuilder.start)");
        blocked(() -> call(h, "bindRef"), "exec", "Lookup::bind as a method reference");
        blocked(() -> call(h, "subclassDelete"), "jar-write", "handle for File.delete looked up on a subclass");
        blocked(() -> call(h, "invokeHandle"), "exec", "handle for Method.invoke");
        blocked(() -> call(h, "expression"), "exec", "java.beans.Expression(Runtime.exec)");
        blocked(() -> call(h, "statement"), "exec", "java.beans.Statement(ProcessBuilder.start)");
        blocked(() -> call(h, "expressionStatic"), "guardio-command", "java.beans.Expression on a static method");
        blocked(() -> call(h, "eventHandler"), "exec", "java.beans.EventHandler(ProcessBuilder.start)");
        blocked(() -> call(h, "xmlDecoder"), "exec", "java.beans.XMLDecoder");
        runs(() -> call(h, "harmless"), "harmless handles, also for methods named invoke and execute");
        check(GateRules.find("org/bukkit/craftbukkit/v1_19_R3/scheduler/CraftTask", "cancel", "()V") != null
                && GateRules.find("org/bukkit/plugin/SimpleServicesManager", "unregister", "(Ljava/lang/Object;)V") != null,
                "calls compiled against the server's own task and service classes are watched");
    }

    /** A server whose gate cannot be installed must not start, unless the owner set fail-closed=false. */
    private static void gateMustStart() throws Exception {
        Path code = Path.of(GuardAgent.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        Path agent = work.resolve("agent.jar");
        java.util.jar.Manifest mf = new java.util.jar.Manifest();
        mf.getMainAttributes().putValue("Manifest-Version", "1.0");
        mf.getMainAttributes().putValue("Premain-Class", "com.fizz.pluginguard.GuardAgent");
        try (var out = new java.util.jar.JarOutputStream(Files.newOutputStream(agent), mf); var files = Files.walk(code)) {
            for (Path f : files.filter(Files::isRegularFile).toList()) {
                out.putNextEntry(new java.util.zip.ZipEntry(code.relativize(f).toString().replace('\\', '/')));
                Files.copy(f, out);
            }
        }
        Path main = work.resolve("main");
        compile("//FILE Srv.java\npublic class Srv { public static void main(String[] a) { System.out.println(\"SERVER RAN\"); } }\n", main, null);
        for (String[] c : new String[][]{{"ok", "", "0"}, {"broken", "", "4"}, {"broken2", "fail-closed=false\n", "0"},
                {"off", "runtime-gate=off\n", "0"}}) {
            Path root = work.resolve("start-" + c[0]);
            Files.createDirectories(root.resolve("plugins"));
            Files.createDirectories(root.resolve("guardio"));
            Files.writeString(root.resolve("guardio/guardio.properties"), "threat-feed-url=off\n" + c[1]);
            if (!c[0].equals("ok")) {
                Files.createDirectories(root.resolve("guardio/gate-rt.jar/in-the-way")); // the runtime cannot be written
            }
            Process p = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                    "-Duser.home=" + root, "-javaagent:" + agent + "=" + root, "-cp", main.toString(), "Srv")
                    .redirectErrorStream(true).start();
            String out = new String(p.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            int code2 = p.waitFor();
            boolean ran = out.contains("SERVER RAN");
            check(code2 == Integer.parseInt(c[2]) && ran == (code2 == 0), "gate start '" + c[0] + "': exit " + code2
                    + ", server ran: " + ran + (code2 == Integer.parseInt(c[2]) ? "" : "\n" + out));
        }
    }

    /** Paper 1.20.5 - 1.21.x: what a plugin's reflective calls look like by the time the gate sees them. */
    private static void paperReflection() throws Exception {
        Class<?> r = load("fx3.Remapped");
        List<?> calls = (List<?>) api.loadClass("io.papermc.paper.pluginremap.reflect.PaperReflectionHolder")
                .getField("CALLS").get(null);
        blocked(() -> call(r, "processImpl"), "exec", "holder forName(ProcessImpl)");
        blocked(() -> call(r, "processImpl3"), "exec", "holder forName(ProcessImpl, init, loader)");
        blocked(() -> call(r, "exec"), "exec", "holder getMethod(Runtime, exec)");
        blocked(() -> call(r, "execDeclared"), "exec", "holder getDeclaredMethod(Runtime, exec)");
        blocked(() -> call(r, "secretField"), "guardio-command", "holder getDeclaredField on a Guardio class");
        blocked(() -> call(r, "execHandle"), "exec", "holder findVirtual(Runtime.exec)");
        blocked(() -> call(r, "writeHandle"), "jar-write", "holder findStatic(Files.delete)");
        blocked(() -> call(r, "secretVar"), "guardio-command", "holder findStaticVarHandle on a Guardio class");
        blocked(() -> call(r, "define4"), "define-class", "holder defineClass (ClassLoader subclass)");
        blocked(() -> call(r, "define6"), "define-class", "holder defineClass with a ProtectionDomain");
        blocked(() -> call(r, "defineLookup"), "define-class", "holder defineClass (Lookup)");
        blocked(() -> call(r, "defineRef"), "define-class", "holder::defineClass method reference");
        blocked(() -> call(r, "nameRef"), "exec", "holder::forName(ProcessImpl) method reference");
        check(calls.isEmpty(), "none of those reached the server: " + calls);
        runs(() -> call(r, "harmless"), "ordinary reflection through the holder works");
        check(calls.size() == 3, "...and reached the server: " + calls);
    }

    /** Java 17 still lets a security manager be installed, which could then veto Guardio's own file operations. */
    private static void securityManager() throws Exception {
        Class<?> s = load("fx3.Secman");
        blocked(() -> call(s, "set"), "guardio-command", "System.setSecurityManager");
        blocked(() -> call(s, "ref"), "guardio-command", "System::setSecurityManager");
        blocked(() -> call(s, "refl"), "guardio-command", "reflective System.setSecurityManager");
    }

    /** A class file from a Java that does not exist yet is still checked, not refused and not let through. */
    private static void newerClassFiles() throws Exception {
        int current = Runtime.version().feature() + 44;
        ProtectionDomain pd = pd(evil);
        byte[] newer = version(Files.readAllBytes(pluginClasses.resolve("fx3").resolve("Newer.class")), 99);
        byte[] out = tf.transform(api, "fx3/Newer", null, pd, newer);
        check(out != null, "a class of version 99 with a watched call is rewritten");
        check(out != null && major(out) == 99, "...and keeps its own version: " + (out == null ? "-" : major(out)));
        check(out != null && !Gate.lastLine().contains("unchecked-class"), "...it is not merely refused: " + Gate.lastLine());
        if (out != null) {
            Class<?> c = define("fx3.Newer", version(out, current));
            blocked(() -> call(c, "run"), "exec", "exec in that class");
        }
        byte[] quiet = version(Files.readAllBytes(pluginClasses.resolve("fx3").resolve("Quiet.class")), 99);
        check(tf.transform(api, "fx3/Quiet", null, pd, quiet) == null,
                "a class of version 99 with nothing to watch is left alone, not refused");

        // a class the library really cannot read stays fail-closed
        byte[] odd = version(Files.readAllBytes(pluginClasses.resolve("fx3").resolve("Newer.class")), 99);
        odd[10] = 99; // the tag of the first constant pool entry: no such kind of constant
        byte[] refusal = tf.transform(api, "fx3/Newer", null, pd, odd);
        check(refusal != null && refusal != odd, "an unknown kind of constant: the class is replaced");
        check(Gate.lastLine().startsWith("[Guardio-Gate] BLOCKED Evil.jar unchecked-class"), "...as unchecked: " + Gate.lastLine());
        if (refusal != null) {
            try {
                Class.forName("fx3.Newer", true, loaderOf("fx3.Newer", refusal));
                check(false, "...and the replacement refuses to initialise");
            } catch (ExceptionInInitializerError e) {
                check(e.getCause() instanceof SecurityException, "...and the replacement refuses to initialise");
            }
        }
    }

    /** Calls that only an old Java can make, so they cannot be compiled and run here. */
    private static void rules() {
        check(GateRules.find("jdk/incubator/foreign/CLinker", "getInstance",
                "()Ljdk/incubator/foreign/CLinker;") != null, "the Java 17 incubator foreign linker is watched");
    }

    // ---- helpers -----------------------------------------------------------------

    private static int major(byte[] b) {
        return ((b[6] & 0xff) << 8) | (b[7] & 0xff);
    }

    private static byte[] version(byte[] b, int major) {
        byte[] copy = b.clone();
        copy[6] = (byte) (major >> 8);
        copy[7] = (byte) major;
        return copy;
    }

    private static ProtectionDomain pd(Path jar) throws Exception {
        return new ProtectionDomain(new CodeSource(jar.toUri().toURL(), (Certificate[]) null), null);
    }

    private static ClassLoader loaderOf(String name, byte[] bytes) {
        return new ClassLoader(api) {
            @Override
            protected Class<?> findClass(String cn) throws ClassNotFoundException {
                if (cn.equals(name)) {
                    return defineClass(cn, bytes, 0, bytes.length);
                }
                throw new ClassNotFoundException(cn);
            }
        };
    }

    private static Class<?> define(String name, byte[] bytes) throws Exception {
        return Class.forName(name, true, loaderOf(name, bytes));
    }

    /** Loads a fixture class the way a plugin loader does: the transformer sees it first. */
    private static Class<?> load(String cn) throws Exception {
        String name = cn.replace('.', '/');
        Path dir = pluginClasses;
        ProtectionDomain pd = pd(evil);
        ClassLoader l = new ClassLoader(api) {
            @Override
            protected Class<?> findClass(String n) throws ClassNotFoundException {
                try {
                    String internal = n.replace('.', '/');
                    byte[] b = Files.readAllBytes(dir.resolve(internal + ".class"));
                    byte[] t = tf.transform(this, internal, null, pd, b);
                    b = t != null ? t : b;
                    return defineClass(n, b, 0, b.length, pd);
                } catch (IOException e) {
                    throw new ClassNotFoundException(n, e);
                }
            }
        };
        Class<?> c = Class.forName(cn, true, l);
        check(Gate.lastLine() == null || !Gate.lastLine().contains("unchecked-class " + name), name + " was rewritten, not refused");
        return c;
    }

    private static ClassLoader childFirst(Path jar) throws Exception {
        return new URLClassLoader(new URL[]{jar.toUri().toURL()}, GateRangeTest.class.getClassLoader()) {
            @Override
            protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
                if (!name.startsWith("io.papermc.paper.pluginremap.") && !name.equals("com.fizz.pluginguard.Secret")) {
                    return super.loadClass(name, resolve);
                }
                synchronized (getClassLoadingLock(name)) {
                    Class<?> c = findLoadedClass(name);
                    return c != null ? c : findClass(name);
                }
            }
        };
    }

    private interface Call {
        Object run() throws Exception;
    }

    private static Object call(Class<?> c, String name) throws Exception {
        Method m = c.getDeclaredMethod(name);
        return m.invoke(null);
    }

    private static void blocked(Call c, String category, String what) {
        try {
            Object r = c.run();
            check(false, "blocked " + category + ": " + what + " (it ran and returned " + r + ")");
        } catch (Throwable e) {
            Throwable t = e;
            while (t instanceof InvocationTargetException && t.getCause() != null) {
                t = t.getCause();
            }
            boolean ok = t instanceof SecurityException && String.valueOf(t.getMessage()).contains(category);
            check(ok, "blocked " + category + ": " + what + (ok ? "" : " -- got " + t));
        }
    }

    private static void runs(Call c, String what) {
        try {
            c.run();
            check(true, what);
        } catch (Throwable e) {
            check(false, what + " -- " + e);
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

    private static void compile(String sources, Path out, Path classpath) throws Exception {
        Files.createDirectories(out);
        Path src = out.resolveSibling(out.getFileName() + "-src");
        List<String> args = new ArrayList<>(List.of("-proc:none", "-nowarn", "-d", out.toString()));
        if (classpath != null) {
            args.addAll(List.of("-cp", classpath.toString()));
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
        Files.createDirectories(out.getParent());
        try (JarOutputStream jo = new JarOutputStream(Files.newOutputStream(out));
             var st = Files.walk(classes)) {
            for (Path p : (Iterable<Path>) st.filter(Files::isRegularFile)::iterator) {
                jo.putNextEntry(new JarEntry(classes.relativize(p).toString().replace('\\', '/')));
                jo.write(Files.readAllBytes(p));
                jo.closeEntry();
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
}

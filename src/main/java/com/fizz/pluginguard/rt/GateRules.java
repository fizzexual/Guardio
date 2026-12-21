package com.fizz.pluginguard.rt;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The table of calls the runtime gate watches. Shared by the transformer (which rewrites call sites) and the
 * gate itself (which looks the same targets up when they are reached through reflection). Pure JDK so it can
 * live on the bootstrap class path.
 *
 * <p>A rule matches an invoke instruction by owner (internal name, {@code *} for any, or a prefix ending in
 * {@code /}), method name and optionally the exact descriptor. {@code kind} says how the gate judges the call
 * and {@code selA}/{@code selB} say which operands are handed to that judgement:
 * {@code recv}, {@code p<N>}, {@code t:<desc>} (first parameter of that type) or {@code p<N>in:<d1>|<d2>}
 * (parameter N, only if its type is one of those).</p>
 */
public final class GateRules {

    public static final int NONE = -1;
    public static final int RECV = -2;

    public record Rule(String owner, String name, String desc, String kind, String selA, String selB) {
        public boolean matchesOwner(String o) {
            if (owner.equals("*")) {
                return true;
            }
            if (owner.startsWith("*/")) {
                return o.endsWith(owner.substring(1)); // CraftBukkit's package carries the version up to 1.20.4
            }
            return owner.endsWith("/") ? o.startsWith(owner) : owner.equals(o);
        }
    }

    private static final Map<String, List<Rule>> BY_NAME = new HashMap<>();

    /** Kinds whose operand is a path, so a call without a usable path operand is not a file operation. */
    private static final Set<String> NEEDS_A = Set.of("write", "write-opts", "move", "delete", "raf", "zipfs");

    private static void r(String owner, String name, String desc, String kind, String a, String b) {
        BY_NAME.computeIfAbsent(name, k -> new ArrayList<>()).add(new Rule(owner, name, desc, kind, a, b));
    }

    private static final String FILE_OR_STRING = "Ljava/io/File;|Ljava/lang/String;";
    private static final String CS = "Lorg/bukkit/command/CommandSender;";
    private static final String STR = "Ljava/lang/String;";
    private static final String CLS = "Ljava/lang/Class;";
    private static final String PLUGIN = "Lorg/bukkit/plugin/Plugin;";
    private static final String PAPER_REFLECTION = "io/papermc/paper/pluginremap/reflect/PaperReflectionHolder";

    static {
        // OS commands
        r("java/lang/Runtime", "exec", null, "exec", "p0", "");
        r("java/lang/ProcessBuilder", "start", "()Ljava/lang/Process;", "exec-pb", "recv", "");
        r("java/lang/ProcessBuilder", "startPipeline", null, "exec", "p0", "");
        r("com/sun/tools/attach/VirtualMachine", "attach", null, "attach", "", "");
        // code from the network / from bytes
        r("java/net/URLClassLoader", "<init>", null, "netcl", "t:[Ljava/net/URL;", "");
        r("java/net/URLClassLoader", "newInstance", null, "netcl", "t:[Ljava/net/URL;", "");
        for (String d : List.of("(Ljava/lang/String;[BII)Ljava/lang/Class;",
                "(Ljava/lang/String;[BIILjava/security/ProtectionDomain;)Ljava/lang/Class;",
                "(Ljava/lang/String;Ljava/nio/ByteBuffer;Ljava/security/ProtectionDomain;)Ljava/lang/Class;",
                "([BII)Ljava/lang/Class;")) {
            r("*", "defineClass", d, "define", "t:" + STR, "");
        }
        r("java/lang/invoke/MethodHandles$Lookup", "defineClass", null, "define", "", "");
        r("java/lang/invoke/MethodHandles$Lookup", "defineHiddenClass", null, "define", "", "");
        r("java/lang/invoke/MethodHandles$Lookup", "defineHiddenClassWithClassData", null, "define", "", "");
        // native code
        r("java/lang/System", "load", null, "native", "p0", "");
        r("java/lang/System", "loadLibrary", null, "native", "p0", "");
        r("java/lang/Runtime", "load", null, "native", "p0", "");
        r("java/lang/Runtime", "loadLibrary", null, "native", "p0", "");
        r("java/lang/foreign/SymbolLookup", "libraryLookup", null, "native", "p0", "");
        r("java/lang/foreign/Linker", "nativeLinker", null, "native", "", "");
        r("jdk/incubator/foreign/CLinker", "getInstance", null, "native", "", ""); // the same on Java 17
        // file writes
        r("java/io/FileOutputStream", "<init>", null, "write", "p0in:" + FILE_OR_STRING, "");
        r("java/io/FileWriter", "<init>", null, "write", "p0in:" + FILE_OR_STRING, "");
        r("java/io/PrintWriter", "<init>", null, "write", "p0in:" + FILE_OR_STRING, "");
        r("java/io/PrintStream", "<init>", null, "write", "p0in:" + FILE_OR_STRING, "");
        r("java/util/Formatter", "<init>", null, "write", "p0in:" + FILE_OR_STRING, "");
        r("java/util/logging/FileHandler", "<init>", null, "write", "p0in:" + STR, "");
        r("java/io/RandomAccessFile", "<init>", null, "raf", "p0in:" + FILE_OR_STRING, "p1");
        for (String n : List.of("write", "writeString", "newOutputStream", "newBufferedWriter", "createFile")) {
            r("java/nio/file/Files", n, null, "write", "p0", "");
        }
        r("java/nio/file/Files", "newByteChannel", null, "write-opts", "p0", "p1");
        r("java/nio/channels/FileChannel", "open", null, "write-opts", "p0", "p1");
        r("java/nio/channels/AsynchronousFileChannel", "open", null, "write-opts", "p0", "p1");
        r("java/nio/file/Files", "copy", null, "write", "p1in:Ljava/nio/file/Path;", "");
        r("java/nio/file/Files", "move", null, "move", "p0", "p1");
        r("java/nio/file/Files", "delete", null, "delete", "p0", "");
        r("java/nio/file/Files", "deleteIfExists", null, "delete", "p0", "");
        r("java/io/File", "delete", "()Z", "delete", "recv", "");
        r("java/io/File", "deleteOnExit", "()V", "delete", "recv", "");
        r("java/io/File", "renameTo", null, "move", "recv", "p0");
        r("java/io/File", "createNewFile", "()Z", "write", "recv", "");
        r("java/nio/file/FileSystems", "newFileSystem", null, "zipfs", "p0in:Ljava/nio/file/Path;|Ljava/net/URI;", "");
        // commands and tampering with Guardio itself
        r("*", "dispatchCommand", "(" + CS + STR + ")Z", "cmd", "p1", "p0");
        r("*", "dispatch", "(" + CS + STR + ")Z", "cmd", "p1", "p0");
        r("*", "performCommand", "(" + STR + ")Z", "cmd", "p0", "recv");
        r("*", "chat", "(" + STR + ")V", "chat", "p0", "recv");
        r("*", "execute", "(" + CS + STR + "[Ljava/lang/String;)Z", "cmdlabel", "p1", "");
        r("*", "onCommand", "(" + CS + "Lorg/bukkit/command/Command;" + STR + "[Ljava/lang/String;)Z", "cmdobj", "p1", "p2");
        r("*", "disablePlugin", "(Lorg/bukkit/plugin/Plugin;)V", "disable", "p0", "");
        r("*", "disablePlugin", "(Lorg/bukkit/plugin/Plugin;Z)V", "disable", "p0", "");
        r("*", "loadPlugin", "(Ljava/io/File;)Lorg/bukkit/plugin/Plugin;", "loadplugin", "p0", "");
        r("*", "loadPlugins", "(Ljava/io/File;)[Lorg/bukkit/plugin/Plugin;", "loadplugin", "p0", "");
        // code compiled while the server runs: the result never passes through the gate's rewriting
        r("jdk/jshell/JShell", "create", null, "compiler", "", "");
        r("jdk/jshell/JShell", "builder", null, "compiler", "", "");
        for (String n : List.of("getSystemJavaCompiler", "getSystemToolClassLoader", "getSystemDocumentationTool")) {
            r("javax/tools/ToolProvider", n, null, "compiler", "", "");
        }
        r("java/util/spi/ToolProvider", "findFirst", null, "tool", "p0", "");
        r("java/util/ServiceLoader", "load", null, "service", "t:" + CLS, "");
        r("java/util/ServiceLoader", "loadInstalled", null, "service", "t:" + CLS, "");
        // the JVM's own diagnostic bean can load a Java agent into the running server
        r("*", "invoke", "(Ljavax/management/ObjectName;Ljava/lang/String;[Ljava/lang/Object;[Ljava/lang/String;)"
                + "Ljava/lang/Object;", "mbean", "p0", "p1");
        // more jars on a class loader that already exists
        r("*", "addURL", "(Ljava/net/URL;)V", "addurl", "p0", "recv");
        // Guardio's system properties
        r("java/lang/System", "setProperty", null, "sysprop", "p0", "");
        r("java/lang/System", "clearProperty", null, "sysprop", "p0", "");
        r("java/lang/System", "setProperties", null, "sysprops", "", "");
        // Java 17 still allows it: a security manager could veto Guardio's own file operations
        r("java/lang/System", "setSecurityManager", null, "secman", "", "");
        for (String owner : List.of("java/util/Properties", "java/util/Hashtable", "java/util/Map", "java/util/Dictionary")) {
            for (String n : List.of("put", "setProperty", "remove", "putIfAbsent", "replace", "merge", "compute",
                    "computeIfAbsent", "computeIfPresent")) {
                r(owner, n, null, "props", "recv", "p0");
            }
            r(owner, "putAll", null, "props-all", "recv", "p0");
            r(owner, "clear", "()V", "props-clear", "recv", "");
        }
        // stopping Guardio's tasks, listeners and services (the gate looks at whose they are)
        r("*", "cancelTasks", "(" + PLUGIN + ")V", "stop", "p0", "");
        r("*", "cancelTask", "(I)V", "stop-task", "recv", "p0");
        r("org/bukkit/scheduler/BukkitTask", "cancel", "()V", "stop", "recv", "");
        r("*/scheduler/CraftTask", "cancel", "()V", "stop", "recv", "");
        r("*/scheduler/CraftAsyncTask", "cancel", "()V", "stop", "recv", "");
        r("io/papermc/paper/threadedregions/scheduler/ScheduledTask", "cancel", null, "stop", "recv", "");
        r("*", "unregisterAll", "(" + PLUGIN + ")V", "stop", "p0", "");
        r("org/bukkit/event/HandlerList", "unregisterAll", "(Lorg/bukkit/event/Listener;)V", "stop", "p0", "");
        r("org/bukkit/event/HandlerList", "unregisterAll", "()V", "stop-all", "", "");
        r("org/bukkit/event/HandlerList", "unregister", null, "stop", "p0", "");
        for (String owner : List.of("org/bukkit/plugin/ServicesManager", "org/bukkit/plugin/SimpleServicesManager")) {
            r(owner, "unregister", "(Ljava/lang/Object;)V", "stop", "p0", "");
            r(owner, "unregister", "(" + CLS + "Ljava/lang/Object;)V", "stop", "p1", "");
        }
        for (String owner : List.of("org/bukkit/plugin/PluginManager", "org/bukkit/plugin/SimplePluginManager")) {
            r(owner, "disablePlugins", "()V", "stop-all", "", "");
            r(owner, "clearPlugins", "()V", "stop-all", "", "");
        }
        // reflection
        r("java/lang/Class", "forName", null, "forname", "t:" + STR, "");
        r("*", "loadClass", "(" + STR + ")Ljava/lang/Class;", "forname", "p0", "");
        r("*", "loadClass", "(" + STR + "Z)Ljava/lang/Class;", "forname", "p0", "");
        for (String n : List.of("getMethod", "getDeclaredMethod")) {
            r("java/lang/Class", n, null, "getmethod", "recv", "p0");
        }
        for (String n : List.of("getConstructor", "getDeclaredConstructor")) {
            r("java/lang/Class", n, null, "getctor", "recv", "");
        }
        // looking inside Guardio's own classes (fields of the gate, its mode switch) is as bad as calling them
        for (String n : List.of("getField", "getDeclaredField", "getFields", "getDeclaredFields", "getMethods",
                "getDeclaredMethods", "getConstructors", "getDeclaredConstructors")) {
            r("java/lang/Class", n, null, "guardclass", "recv", "");
        }
        for (String n : List.of("findVirtual", "findStatic", "findSpecial")) {
            r("java/lang/invoke/MethodHandles$Lookup", n, null, "mh-getmethod", "p0", "p1");
        }
        r("java/lang/invoke/MethodHandles$Lookup", "bind", null, "bind", "p0", "p1");
        r(PAPER_REFLECTION, "bind", null, "bind", "p1", "p2");
        // JDK helpers that call any method by its name
        r("java/beans/Statement", "<init>", null, "bind", "p0", "p1");
        r("java/beans/Expression", "<init>", "(Ljava/lang/Object;" + STR + "[Ljava/lang/Object;)V", "bind", "p0", "p1");
        r("java/beans/Expression", "<init>", "(Ljava/lang/Object;Ljava/lang/Object;" + STR + "[Ljava/lang/Object;)V",
                "bind", "p1", "p2");
        r("java/beans/EventHandler", "<init>", null, "bind", "p0", "p1");
        r("java/beans/EventHandler", "create", null, "bind", "p1", "p2");
        r("java/beans/XMLDecoder", "<init>", null, "xmldecoder", "", "");
        r("java/lang/invoke/MethodHandles$Lookup", "findConstructor", null, "mh-getctor", "p0", "");
        for (String n : List.of("findGetter", "findSetter", "findStaticGetter", "findStaticSetter", "findVarHandle",
                "findStaticVarHandle")) {
            r("java/lang/invoke/MethodHandles$Lookup", n, null, "guardclass", "p0", "");
        }
        r("java/lang/invoke/MethodHandles", "privateLookupIn", null, "guardclass", "p0", "");
        r("java/lang/invoke/MethodHandles$Lookup", "unreflect", null, "unreflect", "p0", "");
        r("java/lang/invoke/MethodHandles$Lookup", "unreflectConstructor", null, "unreflect", "p0", "");
        r("java/lang/reflect/Method", "invoke", null, "minvoke", "", "");
        r("java/lang/reflect/Constructor", "newInstance", null, "cnew", "", "");
        // Paper 1.20.5 to 1.21.x rewrites a plugin's reflection and defineClass calls into static calls on this
        // class before the gate sees them. The receiver becomes the first parameter.
        r(PAPER_REFLECTION, "forName", null, "forname", "t:" + STR, "");
        for (String n : List.of("getMethod", "getDeclaredMethod")) {
            r(PAPER_REFLECTION, n, null, "getmethod", "p0", "p1");
        }
        for (String n : List.of("getField", "getDeclaredField")) {
            r(PAPER_REFLECTION, n, null, "guardclass", "p0", "");
        }
        for (String n : List.of("findVirtual", "findStatic", "findSpecial")) {
            r(PAPER_REFLECTION, n, null, "mh-getmethod", "p1", "p2");
        }
        for (String n : List.of("findGetter", "findSetter", "findStaticGetter", "findStaticSetter", "findVarHandle",
                "findStaticVarHandle")) {
            r(PAPER_REFLECTION, n, null, "guardclass", "p1", "");
        }
        r(PAPER_REFLECTION, "defineClass", null, "define", "t:" + STR, "");
    }

    private GateRules() {
    }

    private static final Rule GUARDIO_API = new Rule("com/fizz/pluginguard/", "*", null, "guardio-api", "", "");

    /** Every call into these is compiling (or running a compiler's shell) at run time. */
    private static final List<String> COMPILER_PACKAGES =
            List.of("com/sun/tools/javac/", "jdk/jshell/tool/", "jdk/internal/jshell/", "jdk/javadoc/");
    private static final Rule COMPILER = new Rule("*", "*", null, "compiler", "", "");

    public static boolean isCompilerClass(String internalName) {
        for (String p : COMPILER_PACKAGES) {
            if (internalName.startsWith(p)) {
                return true;
            }
        }
        return false;
    }

    public static List<Rule> byName(String name) {
        return BY_NAME.get(name);
    }

    /** First rule matching this call site, or null. */
    public static Rule find(String owner, String name, String desc) {
        if (owner.startsWith("com/fizz/pluginguard/")) {
            return GUARDIO_API; // a plugin has no business calling Guardio's own classes
        }
        if (isCompilerClass(owner)) {
            return COMPILER;
        }
        List<Rule> l = BY_NAME.get(name);
        if (l == null) {
            return null;
        }
        for (Rule r : l) {
            if (r.matchesOwner(owner) && (r.desc == null || desc == null || r.desc.equals(desc))) {
                return r;
            }
        }
        return null;
    }

    public static boolean needsPath(String kind) {
        return NEEDS_A.contains(kind);
    }

    /** Which operand a selector names: an index into the parameters, RECV, or NONE. */
    public static int resolve(String sel, List<String> paramDescs) {
        if (sel == null || sel.isEmpty()) {
            return NONE;
        }
        if (sel.equals("recv")) {
            return RECV;
        }
        if (sel.startsWith("t:")) {
            for (int i = 0; i < paramDescs.size(); i++) {
                if (paramDescs.get(i).equals(sel.substring(2))) {
                    return i;
                }
            }
            return NONE;
        }
        if (sel.charAt(0) == 'p') {
            int colon = sel.indexOf(':');
            String idx = colon < 0 ? sel.substring(1) : sel.substring(1, colon);
            int i = Integer.parseInt(idx.replace("in", ""));
            if (i >= paramDescs.size()) {
                return NONE;
            }
            if (colon > 0) {
                for (String d : sel.substring(colon + 1).split("\\|")) {
                    if (d.equals(paramDescs.get(i))) {
                        return i;
                    }
                }
                return NONE;
            }
            return i;
        }
        return NONE;
    }
}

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
    }

    private GateRules() {
    }

    private static final Rule GUARDIO_API = new Rule("com/fizz/pluginguard/", "*", null, "guardio-api", "", "");

    public static List<Rule> byName(String name) {
        return BY_NAME.get(name);
    }

    /** First rule matching this call site, or null. */
    public static Rule find(String owner, String name, String desc) {
        if (owner.startsWith("com/fizz/pluginguard/")) {
            return GUARDIO_API; // a plugin has no business calling Guardio's own classes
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

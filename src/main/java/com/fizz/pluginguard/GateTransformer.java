package com.fizz.pluginguard;

import com.fizz.pluginguard.rt.Gate;
import com.fizz.pluginguard.rt.GateRules;

import java.io.File;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassHierarchyResolver;
import java.lang.classfile.ClassModel;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.MethodModel;
import java.lang.classfile.Opcode;
import java.lang.classfile.TypeKind;
import java.lang.classfile.instruction.InvokeDynamicInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDesc;
import java.lang.constant.DirectMethodHandleDesc;
import java.lang.constant.MethodTypeDesc;
import java.lang.instrument.ClassFileTransformer;
import java.net.URL;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Rewrites classes that come from a jar under {@code plugins/} so that every call in {@link GateRules} first goes
 * through {@link Gate#check}. Classes from anywhere else (the server, the JDK, libraries, Guardio itself) are
 * returned untouched ({@code null}). A failure while rewriting leaves that class as it was and logs it.
 *
 * <p>Each matched call is rewritten as: store the call's arguments in new locals, call the gate with the
 * interesting ones plus the plugin jar name, load the arguments back, run the original call. The gate throws
 * {@link SecurityException} to stop the call. The operand stack at every branch target is unchanged, so only the
 * stack map frames of rewritten methods are regenerated.</p>
 */
public final class GateTransformer implements ClassFileTransformer {

    private static final ClassDesc GATE = ClassDesc.of("com.fizz.pluginguard.rt.Gate");
    private static final MethodTypeDesc CHECK = MethodTypeDesc.ofDescriptor(
            "(Ljava/lang/String;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V");
    private static final MethodTypeDesc CHECK_INVOKE = MethodTypeDesc.ofDescriptor(
            "(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;Ljava/lang/String;)V");
    private static final MethodTypeDesc CHECK_NEW = MethodTypeDesc.ofDescriptor(
            "(Ljava/lang/reflect/Constructor;[Ljava/lang/Object;Ljava/lang/String;)V");
    private static final Set<String> MREF_KINDS = Set.of("exec", "exec-pb", "define", "native", "netcl", "attach");

    private record Info(String name, long mtime, long size, boolean gated) {
    }

    private final Path pluginsDir;
    private final String selfSha;
    private final Map<String, Info> cache = new ConcurrentHashMap<>();
    private final Set<String> announced = ConcurrentHashMap.newKeySet();
    private final ThreadLocal<Boolean> busy = new ThreadLocal<>();

    /** @param serverRoot the server folder (its plugins/ subfolder is what gets watched)
     *  @param selfSha    SHA-256 of Guardio's own jar, which is never rewritten; null = not known */
    public GateTransformer(File serverRoot, String selfSha) {
        this.pluginsDir = canon(new File(serverRoot, "plugins").toPath());
        this.selfSha = selfSha;
    }

    @Override
    public byte[] transform(ClassLoader loader, String className, Class<?> redefined, ProtectionDomain pd,
                            byte[] bytes) {
        if (pd == null || className == null || redefined != null || busy.get() != null) {
            return null;
        }
        busy.set(Boolean.TRUE);
        String jar = null;
        try {
            jar = gatedJar(pd);
            if (jar == null) {
                return null;
            }
            return rewrite(loader, className, bytes, jar);
        } catch (Throwable t) {
            if (jar != null) {
                Gate.ungated(jar, className, t);
            }
            return null;
        } finally {
            busy.remove();
        }
    }

    /** Name of the plugin jar a class came from if it must be gated, else null. */
    String gatedJar(ProtectionDomain pd) {
        CodeSource cs = pd.getCodeSource();
        URL loc = cs == null ? null : cs.getLocation();
        if (loc == null || !"file".equals(loc.getProtocol())) {
            return null;
        }
        Path p;
        try {
            p = Path.of(loc.toURI());
        } catch (Exception e) {
            return null;
        }
        File f = p.toFile();
        String key = p.toString();
        long mt = f.lastModified();
        long sz = f.length();
        Info in = cache.get(key);
        if (in == null || in.mtime != mt || in.size != sz) {
            in = classify(f, p, mt, sz);
            cache.put(key, in);
        }
        return in.gated ? in.name : null;
    }

    private Info classify(File f, Path p, long mt, long sz) {
        String name = f.getName();
        if (!f.isFile() || !name.toLowerCase(java.util.Locale.ROOT).endsWith(".jar")) {
            return new Info(name, mt, sz, false);
        }
        Path real = canon(p);
        if (!real.startsWith(pluginsDir)) {
            return new Info(name, mt, sz, false);
        }
        if (selfSha != null && selfSha.equals(Hashing.sha256(f))) {
            return new Info(name, mt, sz, false); // Guardio's own jar, byte for byte
        }
        Gate.registerJar(name, real, pluginName(f));
        return new Info(name, mt, sz, true);
    }

    private static final java.util.regex.Pattern NAME = java.util.regex.Pattern.compile(
            "^name\\s*:\\s*['\"]?([^'\"\\r\\n#]+?)['\"]?\\s*(#.*)?$", java.util.regex.Pattern.MULTILINE);

    /** The "name:" of plugin.yml / paper-plugin.yml (that is the plugin's data folder), or null if there is none. */
    static String pluginName(File jar) {
        try (java.util.zip.ZipFile z = new java.util.zip.ZipFile(jar)) {
            for (String entry : new String[]{"paper-plugin.yml", "plugin.yml"}) {
                java.util.zip.ZipEntry e = z.getEntry(entry);
                if (e != null && e.getSize() < 1_000_000) {
                    try (java.io.InputStream in = z.getInputStream(e)) {
                        var m = NAME.matcher(new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8));
                        if (m.find()) {
                            return m.group(1).trim();
                        }
                    }
                }
            }
        } catch (Exception ignored) {
            // no readable descriptor: the jar file name is used
        }
        return null;
    }

    private byte[] rewrite(ClassLoader loader, String className, byte[] bytes, String jar) {
        ClassModel cm = ClassFile.of().parse(bytes);
        if (!hasTarget(cm, className)) {
            return null;
        }
        ClassLoader sys = ClassLoader.getSystemClassLoader();
        ClassHierarchyResolver res = ClassHierarchyResolver.defaultResolver()
                .orElse(ClassHierarchyResolver.ofResourceParsing(loader != null ? loader : sys))
                .orElse(ClassHierarchyResolver.ofResourceParsing(sys));
        ClassFile cf = ClassFile.of(ClassFile.StackMapsOption.GENERATE_STACK_MAPS,
                ClassFile.ClassHierarchyResolverOption.of(res));
        byte[] out = cf.transformClass(cm, ClassTransform.transformingMethodBodies((CodeTransform) (b, e) -> {
            if (e instanceof InvokeInstruction i) {
                GateRules.Rule r = ruleOf(i);
                if (r != null && emit(b, i, r, jar)) {
                    return;
                }
            } else if (e instanceof InvokeDynamicInstruction d) {
                String k = refKind(d);
                if (k != null) {
                    b.ldc("mref:" + k).aconst_null().aconst_null().ldc(jar).invokestatic(GATE, "check", CHECK);
                }
            }
            b.with(e);
        }));
        if (announced.add(jar)) {
            System.out.println(Gate.PREFIX + "WATCHING " + jar);
        }
        return out;
    }

    private static boolean hasTarget(ClassModel cm, String className) {
        if (className.startsWith("com/fizz/pluginguard/rt/")) {
            return false;
        }
        for (MethodModel m : cm.methods()) {
            var code = m.code();
            if (code.isEmpty()) {
                continue;
            }
            for (CodeElement e : code.get()) {
                if (e instanceof InvokeInstruction i) {
                    GateRules.Rule r = ruleOf(i);
                    if (r != null && usable(r, i)) {
                        return true;
                    }
                } else if (e instanceof InvokeDynamicInstruction d && refKind(d) != null) {
                    return true;
                }
            }
        }
        return false;
    }

    private static GateRules.Rule ruleOf(InvokeInstruction i) {
        return GateRules.find(i.owner().asInternalName(), i.name().stringValue(), i.type().stringValue());
    }

    private static boolean usable(GateRules.Rule r, InvokeInstruction i) {
        if (!GateRules.needsPath(r.kind())) {
            return true;
        }
        return GateRules.resolve(r.selA(), paramDescs(i.typeSymbol())) != GateRules.NONE;
    }

    private static List<String> paramDescs(MethodTypeDesc t) {
        List<String> l = new ArrayList<>(t.parameterCount());
        for (int k = 0; k < t.parameterCount(); k++) {
            l.add(t.parameterType(k).descriptorString());
        }
        return l;
    }

    private static String refKind(InvokeDynamicInstruction d) {
        for (ConstantDesc c : d.bootstrapArgs()) {
            if (c instanceof DirectMethodHandleDesc mh) {
                String owner = mh.owner().descriptorString();
                owner = owner.substring(1, owner.length() - 1);
                GateRules.Rule r = GateRules.find(owner, mh.methodName(), mh.lookupDescriptor());
                if (r != null && MREF_KINDS.contains(r.kind())) {
                    return r.kind();
                }
            }
        }
        return null;
    }

    /** Emits the gate call and the original call. Returns false if the instruction should be left alone. */
    private static boolean emit(CodeBuilder b, InvokeInstruction i, GateRules.Rule r, String jar) {
        if (!usable(r, i)) {
            return false;
        }
        MethodTypeDesc t = i.typeSymbol();
        Opcode op = i.opcode();
        boolean hasRecv = op == Opcode.INVOKEVIRTUAL || op == Opcode.INVOKEINTERFACE
                || (op == Opcode.INVOKESPECIAL && !i.name().stringValue().equals("<init>"));
        int n = t.parameterCount();
        TypeKind[] tk = new TypeKind[n];
        int[] slot = new int[n];
        for (int k = n - 1; k >= 0; k--) {
            tk[k] = TypeKind.from(t.parameterType(k));
            slot[k] = b.allocateLocal(tk[k]);
            b.storeLocal(tk[k], slot[k]);
        }
        int recv = -1;
        if (hasRecv) {
            recv = b.allocateLocal(TypeKind.REFERENCE);
            b.storeLocal(TypeKind.REFERENCE, recv);
        }
        List<String> pd = paramDescs(t);
        String kind = r.kind();
        if (kind.equals("minvoke") && hasRecv && n == 2) {
            b.aload(recv).aload(slot[0]).aload(slot[1]).ldc(jar).invokestatic(GATE, "checkInvoke", CHECK_INVOKE);
        } else if (kind.equals("cnew") && hasRecv && n == 1) {
            b.aload(recv).aload(slot[0]).ldc(jar).invokestatic(GATE, "checkNew", CHECK_NEW);
        } else if (kind.equals("minvoke") || kind.equals("cnew")) {
            // unexpected shape (varargs bridge): nothing to forward
            b.ldc("none").aconst_null().aconst_null().ldc(jar).invokestatic(GATE, "check", CHECK);
        } else {
            b.ldc(kind);
            if (kind.equals("guardio-api")) {
                b.ldc(i.owner().asInternalName() + "." + i.name().stringValue());
            } else {
                operand(b, GateRules.resolve(r.selA(), pd), recv, tk, slot);
            }
            operand(b, GateRules.resolve(r.selB(), pd), recv, tk, slot);
            b.ldc(jar).invokestatic(GATE, "check", CHECK);
        }
        if (hasRecv) {
            b.aload(recv);
        }
        for (int k = 0; k < n; k++) {
            b.loadLocal(tk[k], slot[k]);
        }
        b.with(i);
        return true;
    }

    private static void operand(CodeBuilder b, int idx, int recv, TypeKind[] tk, int[] slot) {
        if (idx == GateRules.RECV && recv >= 0) {
            b.aload(recv);
        } else if (idx >= 0 && idx < tk.length && tk[idx] == TypeKind.REFERENCE) {
            b.aload(slot[idx]);
        } else {
            b.aconst_null();
        }
    }

    private static Path canon(Path p) {
        try {
            return p.toFile().getCanonicalFile().toPath();
        } catch (Exception e) {
            return p.toAbsolutePath().normalize();
        }
    }
}

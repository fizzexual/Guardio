package com.fizz.pluginguard;

import com.fizz.pluginguard.rt.Gate;
import com.fizz.pluginguard.rt.GateRules;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.io.File;
import java.lang.instrument.ClassFileTransformer;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.ProtectionDomain;
import java.security.Provider;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Rewrites plugin classes so that every call in {@link GateRules} first goes through {@link Gate#check}.
 *
 * <p><b>What is rewritten:</b> everything whose code comes from under {@code plugins/} (a jar of any name, or a
 * folder), anything this server run wrote itself, and anything an unknown class loader took from outside the
 * server's own folders. Classes of the JDK, of the server and of its libraries, and Guardio's own jar, are
 * returned untouched.</p>
 *
 * <p><b>A class that cannot be rewritten is refused</b>: it is replaced by a class of the same name that throws
 * when it is initialised ({@code runtime-gate-unchecked=allow} or monitor mode load it unchecked instead).</p>
 *
 * <p>Each matched call is rewritten as: store the call's arguments in new locals, call the gate with the
 * interesting ones plus the plugin jar name, load the arguments back, run the original call. The gate throws
 * {@link SecurityException} to stop the call. Method references and method handle constants that point at a
 * watched method are pointed at a generated method of the same class that makes the same checked call.</p>
 *
 * <p>The bytecode library is ASM, moved into Guardio's own package by the build so that it cannot clash with the
 * server's or a plugin's copy. The added code is straight-line and only uses new local variables, so every stack map
 * frame the class already has stays true and none is recomputed: nothing here ever has to ask how two types are
 * related, so no class is looked up or loaded. Stack and local sizes are set from fixed upper bounds.</p>
 *
 * <p>Nothing here may run plugin code: the JVM does not call transformers for classes loaded by a thread that is
 * already inside a transform.</p>
 */
public final class GateTransformer implements ClassFileTransformer {

    private static final String GATE = "com/fizz/pluginguard/rt/Gate";
    private static final String CHECK = "(Ljava/lang/String;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V";
    private static final String CHECK_INVOKE =
            "(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;Ljava/lang/String;)V";
    private static final String CHECK_NEW =
            "(Ljava/lang/reflect/Constructor;[Ljava/lang/Object;Ljava/lang/String;)V";
    /** The most the gate call adds to the operand stack on top of what a method already has there. */
    private static final int EXTRA_STACK = 4;
    /**
     * The newest class file version ASM reads. A newer one is read under this number and written back with its own:
     * the format only grows, and whatever ASM really does not know (a new kind of constant, a new instruction) still
     * makes it throw, so the class is refused.
     */
    private static final int NEWEST_KNOWN = Opcodes.V26;
    /** A method reference to one of these is judged when it is made. */
    private static final Set<String> MREF_KINDS =
            Set.of("exec", "exec-pb", "define", "native", "netcl", "attach", "compiler");
    /** Calls that are very common (every Map.put): checked in a generated method, so the caller does not grow. */
    private static final Set<String> OUT_OF_LINE = Set.of("props", "props-all", "props-clear");

    private record Facts(long mtime, long size, boolean self, String bad) {
    }

    /** Where a gated class comes from: the name it is reported under, its jar or folder, and why that is bad. */
    private record Source(String jar, Path file, String bad) {
    }

    private record Site(int opcode, String owner, String name, String desc, boolean itf) {
    }

    private final Path serverRoot;
    private final Path pluginsDir;
    private final String selfSha;
    private final Provider sha;
    private final ClassLoader systemLoader = ClassLoader.getSystemClassLoader();
    private final ClassLoader platformLoader = ClassLoader.getPlatformClassLoader();
    private final Map<String, Path> locations = new ConcurrentHashMap<>();
    private final Map<Path, Facts> facts = new ConcurrentHashMap<>();
    private final Set<String> announced = ConcurrentHashMap.newKeySet();
    private final ThreadLocal<Boolean> busy = new ThreadLocal<>();

    /** @param serverRoot the server folder (its plugins/ subfolder is what gets watched)
     *  @param selfSha    SHA-256 of Guardio's own jar, which is never rewritten; null = not known */
    public GateTransformer(File serverRoot, String selfSha) {
        this.serverRoot = canon(serverRoot.toPath());
        this.pluginsDir = canon(new File(serverRoot, "plugins").toPath());
        this.selfSha = selfSha;
        try {
            this.sha = MessageDigest.getInstance("SHA-256").getProvider(); // before any plugin can add a provider
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public byte[] transform(ClassLoader loader, String className, Class<?> redefined, ProtectionDomain pd,
                            byte[] bytes) {
        if (pd == null || className == null || redefined != null || busy.get() != null) {
            return null;
        }
        busy.set(Boolean.TRUE);
        Source src = null;
        try {
            src = source(loader, pd);
            if (src == null) {
                return null;
            }
            if (src.bad != null && Gate.infected(src.jar, className, src.bad)) {
                return refusal(className, bytes, src.jar, "It comes from a jar the scanner rejects: " + src.bad + ".");
            }
            return rewrite(className, bytes, src);
        } catch (Throwable t) {
            String jar = src != null ? src.jar : pluginJarOf(pd);
            if (jar == null) {
                return null;
            }
            boolean refuse;
            try {
                refuse = Gate.unchecked(jar, className, t);
            } catch (Throwable again) {
                refuse = true;
            }
            return refuse ? refusal(className, bytes, jar, "The runtime gate could not rewrite it: " + t + ".") : null;
        } finally {
            busy.remove();
        }
    }

    // ---- where the class comes from ------------------------------------------------------------

    /** Null if the class is not to be gated. */
    private Source source(ClassLoader loader, ProtectionDomain pd) {
        CodeSource cs = pd.getCodeSource();
        URL loc = cs == null ? null : cs.getLocation();
        if (loc == null) {
            return null; // no origin: defined from bytes, which is gated where the plugin defines it
        }
        boolean ownLoader = loader == null || loader == platformLoader || loader == systemLoader;
        Path real = null;
        // only "file" URLs are turned into text: for any other protocol that calls a handler the plugin can supply
        // (the JDK does not let the "file" handler be replaced)
        if ("file".equals(loc.getProtocol())) {
            String where = loc.toString();
            real = locations.get(where);
            if (real == null) {
                try {
                    real = canon(Path.of(loc.toURI()));
                    locations.put(where, real);
                } catch (Exception e) {
                    real = null;
                }
            }
        }
        if (real == null) {
            return ownLoader ? null : new Source("external/" + loc.getProtocol(), null, null);
        }
        if (real.startsWith(pluginsDir) && !real.equals(pluginsDir)) {
            return pluginSource(real);
        }
        boolean written = Gate.wroteCode(real);
        if (!written && (ownLoader || isServerJar(real))) {
            return null;
        }
        Facts f = Files.isRegularFile(real) ? facts(real) : null;
        if (f != null && f.self) {
            return null;
        }
        String name = "external/" + real.getFileName();
        Gate.registerJar(name, real, null);
        return new Source(name, real, f == null ? null : f.bad);
    }

    private Source pluginSource(Path real) {
        File file = real.toFile();
        Facts f = file.isFile() ? facts(real) : null;
        if (f != null && f.self) {
            return null; // Guardio's own jar, byte for byte
        }
        Path rel = pluginsDir.relativize(real);
        boolean direct = rel.getNameCount() == 1
                || (rel.getNameCount() == 2 && rel.getName(0).toString().equals(".paper-remapped"));
        if (direct && f != null && file.getName().toLowerCase(Locale.ROOT).endsWith(".jar")) {
            // an installed plugin: the pre-load scan has judged the jar, the gate judges what it does
            Gate.registerJar(file.getName(), real, pluginName(file));
            return new Source(file.getName(), real, null);
        }
        // something else under plugins/: reported by its path, so it cannot borrow another jar's runtime-allow
        String name = rel.toString().replace('\\', '/');
        Gate.registerJar(name, real, rel.getName(0).toString());
        return new Source(name, real, f == null ? null : f.bad);
    }

    private Facts facts(Path real) {
        File f = real.toFile();
        long mt = f.lastModified();
        long sz = f.length();
        Facts known = facts.get(real);
        if (known != null && known.mtime == mt && known.size == sz) {
            return known;
        }
        boolean self = selfSha != null && selfSha.equals(Hashing.sha256(f, sha));
        // jars straight under plugins/ were scanned before the server started
        boolean preScanned = real.getParent() != null && real.getParent().equals(pluginsDir);
        String bad = self || preScanned ? null : Gate.checkJar(f);
        Facts made = new Facts(mt, sz, self, bad);
        facts.put(real, made);
        return made;
    }

    /** A jar in the server folder itself or under the folders the server keeps its own code in. */
    private boolean isServerJar(Path real) {
        if (!real.toString().toLowerCase(Locale.ROOT).endsWith(".jar") || !Files.isRegularFile(real)) {
            return false;
        }
        return serverRoot.equals(real.getParent())
                || real.startsWith(serverRoot.resolve("libraries"))
                || real.startsWith(serverRoot.resolve("versions"))
                || real.startsWith(serverRoot.resolve("cache"))
                || real.startsWith(serverRoot.resolve("guardio").resolve("serverjar"));
    }

    /** The file name if the class plainly comes from under plugins/; used when working that out has failed. */
    private String pluginJarOf(ProtectionDomain pd) {
        try {
            URL loc = pd.getCodeSource().getLocation();
            if (!"file".equals(loc.getProtocol())) {
                return null;
            }
            Path p = Path.of(loc.toURI()).toAbsolutePath().normalize();
            return p.startsWith(pluginsDir) ? String.valueOf(p.getFileName()) : null;
        } catch (Exception e) {
            return null;
        }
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

    // ---- rewriting -------------------------------------------------------------------------------

    /** ASM's reader, also for a class file newer than it knows. */
    private static ClassReader reader(byte[] bytes) {
        int major = ((bytes[6] & 0xff) << 8) | (bytes[7] & 0xff);
        if (major == 45 && ((bytes[4] & 0xff) << 8 | (bytes[5] & 0xff)) <= 2) {
            // the JVM reads method code in a shorter layout for these; ASM would see other instructions than it runs
            throw new IllegalArgumentException("class file version 45.0-45.2");
        }
        if (major <= NEWEST_KNOWN) {
            return new ClassReader(bytes);
        }
        byte[] asKnown = bytes.clone();
        asKnown[6] = 0;
        asKnown[7] = (byte) NEWEST_KNOWN;
        return new ClassReader(asKnown);
    }

    private byte[] rewrite(String className, byte[] bytes, Source src) {
        ClassReader cr = reader(bytes);
        ClassNode cn = new ClassNode();
        cr.accept(cn, 0);
        if (!hasTarget(cn, className)) {
            return null;
        }
        int major = ((bytes[6] & 0xff) << 8) | (bytes[7] & 0xff);
        cn.version = ((bytes[4] & 0xff) << 24) | ((bytes[5] & 0xff) << 16) | major;
        boolean itf = (cn.access & Opcodes.ACC_INTERFACE) != 0;
        Bridges bridges = new Bridges(className, itf, src.jar);
        boolean outOfLine = !itf || major >= 52; // old interfaces cannot have private methods
        for (MethodNode m : cn.methods) {
            instrument(m, bridges, outOfLine, src.jar);
            if (major < 50) { // classes older than Java 6 have no stack map frames
                for (AbstractInsnNode i : m.instructions.toArray()) {
                    if (i instanceof FrameNode) {
                        m.instructions.remove(i);
                    }
                }
            }
        }
        bridges.addTo(cn);
        ClassWriter cw = new ClassWriter(cr, 0);
        cn.accept(cw);
        byte[] out = cw.toByteArray();
        if (announced.add(src.jar)) {
            Gate.sayLater(Gate.PREFIX + "WATCHING " + src.jar);
        }
        return out;
    }

    /** Puts the gate in front of every watched call of one method. */
    private void instrument(MethodNode m, Bridges bridges, boolean outOfLine, String jar) {
        if (m.instructions.size() == 0) {
            return;
        }
        int base = m.maxLocals; // the gate's own local variables start after the method's
        int used = 0;
        for (AbstractInsnNode insn : m.instructions.toArray()) {
            if (insn instanceof MethodInsnNode i) {
                GateRules.Rule r = ruleOf(i);
                if (r == null || !usable(r, i.desc)) {
                    continue;
                }
                Site site = new Site(i.getOpcode(), i.owner, i.name, i.desc, i.itf);
                if (OUT_OF_LINE.contains(r.kind())) {
                    if (site.opcode == Opcodes.INVOKESPECIAL) {
                        continue; // super.put(...) in a subclass is never the system properties object
                    }
                    if (outOfLine) {
                        m.instructions.set(i, bridges.call(site, r));
                        continue;
                    }
                }
                InsnList gate = new InsnList();
                used = Math.max(used, gate(gate, site, r, jar, base));
                m.instructions.insertBefore(i, gate);
            } else if (insn instanceof InvokeDynamicInsnNode d) {
                String k = refKind(d);
                if (k != null) {
                    InsnList gate = new InsnList();
                    gate.add(new LdcInsnNode("mref:" + k));
                    gate.add(new InsnNode(Opcodes.ACONST_NULL));
                    gate.add(new InsnNode(Opcodes.ACONST_NULL));
                    gate.add(new LdcInsnNode(jar));
                    gate.add(gateCall("check", CHECK));
                    m.instructions.insertBefore(d, gate);
                } else {
                    Object[] args = d.bsmArgs.clone();
                    for (int k2 = 0; k2 < args.length; k2++) {
                        args[k2] = bridges.rewrite(args[k2]);
                    }
                    d.bsmArgs = args;
                }
            } else if (insn instanceof LdcInsnNode c) {
                c.cst = bridges.rewrite(c.cst);
            }
        }
        m.maxStack = Math.min(0xffff, m.maxStack + EXTRA_STACK);
        m.maxLocals = base + used;
    }

    /** The generated methods of one class: a watched call made from a method of its own. */
    private final class Bridges {

        private record Body(String desc, Site site, GateRules.Rule rule) {
        }

        private final String self;
        private final boolean itf;
        private final String jar;
        private final Map<String, Body> bodies = new LinkedHashMap<>();
        private final Map<String, String> names = new java.util.HashMap<>();

        Bridges(String self, boolean itf, String jar) {
            this.self = self;
            this.itf = itf;
            this.jar = jar;
        }

        private String method(Site site, GateRules.Rule r, String desc) {
            return names.computeIfAbsent(site.opcode + " " + site.owner + "." + site.name + desc, k -> {
                String n = "guardio$gate$" + bodies.size();
                bodies.put(n, new Body(desc, site, r));
                return n;
            });
        }

        /** What replaces the call: the operands are already on the stack. */
        MethodInsnNode call(Site site, GateRules.Rule r) {
            String desc = site.opcode == Opcodes.INVOKESTATIC ? site.desc : withReceiver(site.owner, site.desc);
            return new MethodInsnNode(Opcodes.INVOKESTATIC, self, method(site, r, desc), desc, itf);
        }

        /** A constant that names a watched method is pointed at the generated method instead. */
        Object rewrite(Object c) {
            if (c instanceof Handle mh) {
                int op = switch (mh.getTag()) {
                    case Opcodes.H_INVOKESTATIC -> Opcodes.INVOKESTATIC;
                    case Opcodes.H_INVOKEVIRTUAL -> Opcodes.INVOKEVIRTUAL;
                    case Opcodes.H_INVOKEINTERFACE -> Opcodes.INVOKEINTERFACE;
                    case Opcodes.H_NEWINVOKESPECIAL -> Opcodes.INVOKESPECIAL;
                    default -> -1;
                };
                GateRules.Rule r = op < 0 ? null : GateRules.find(mh.getOwner(), mh.getName(), mh.getDesc());
                if (r == null || !usable(r, mh.getDesc())
                        || r.kind().equals("guardio-api") && mh.getOwner().equals(self)) {
                    return c;
                }
                // the type the handle is invoked with: the receiver comes first, a constructor returns its class
                String type = switch (op) {
                    case Opcodes.INVOKESTATIC -> mh.getDesc();
                    case Opcodes.INVOKESPECIAL ->
                            Type.getMethodDescriptor(typeOf(mh.getOwner()), Type.getArgumentTypes(mh.getDesc()));
                    default -> withReceiver(mh.getOwner(), mh.getDesc());
                };
                Site site = new Site(op, mh.getOwner(), mh.getName(), mh.getDesc(),
                        op == Opcodes.INVOKESTATIC && mh.isInterface() || op == Opcodes.INVOKEINTERFACE);
                return new Handle(Opcodes.H_INVOKESTATIC, self, method(site, r, type), type, itf);
            }
            if (c instanceof ConstantDynamic d) {
                Object[] now = new Object[d.getBootstrapMethodArgumentCount()];
                boolean changed = false;
                for (int k = 0; k < now.length; k++) {
                    Object old = d.getBootstrapMethodArgument(k);
                    now[k] = rewrite(old);
                    changed |= now[k] != old;
                }
                return changed ? new ConstantDynamic(d.getName(), d.getDescriptor(), d.getBootstrapMethod(), now) : c;
            }
            return c;
        }

        void addTo(ClassNode cn) {
            bodies.forEach((name, body) -> {
                Site s = body.site;
                boolean ctor = s.name.equals("<init>");
                MethodNode m = new MethodNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                        name, body.desc, null, null);
                InsnList code = m.instructions;
                if (ctor) {
                    code.add(new TypeInsnNode(Opcodes.NEW, s.owner));
                    code.add(new InsnNode(Opcodes.DUP));
                }
                int params = 0;
                for (Type t : Type.getArgumentTypes(body.desc)) {
                    code.add(new VarInsnNode(t.getOpcode(Opcodes.ILOAD), params));
                    params += t.getSize();
                }
                int used = gate(code, s, body.rule, jar, params);
                code.add(new MethodInsnNode(s.opcode, s.owner, s.name, s.desc, s.itf));
                code.add(new InsnNode(Type.getReturnType(body.desc).getOpcode(Opcodes.IRETURN)));
                m.maxLocals = params + used;
                m.maxStack = (ctor ? 2 : 0) + params + EXTRA_STACK;
                cn.methods.add(m);
            });
        }
    }

    private static Type typeOf(String internalName) {
        return Type.getObjectType(internalName);
    }

    private static String withReceiver(String owner, String desc) {
        List<Type> args = new ArrayList<>();
        args.add(typeOf(owner));
        args.addAll(List.of(Type.getArgumentTypes(desc)));
        return Type.getMethodDescriptor(Type.getReturnType(desc), args.toArray(new Type[0]));
    }

    private static boolean hasTarget(ClassNode cn, String className) {
        if (className.startsWith("com/fizz/pluginguard/rt/")) {
            return false;
        }
        for (MethodNode m : cn.methods) {
            for (AbstractInsnNode e : m.instructions) {
                if (e instanceof MethodInsnNode i) {
                    GateRules.Rule r = ruleOf(i);
                    if (r != null && usable(r, i.desc)) {
                        return true;
                    }
                } else if (e instanceof InvokeDynamicInsnNode d) {
                    for (Object arg : d.bsmArgs) {
                        if (namesWatched(arg)) {
                            return true;
                        }
                    }
                } else if (e instanceof LdcInsnNode c && namesWatched(c.cst)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean namesWatched(Object c) {
        if (c instanceof Handle mh) {
            return GateRules.find(mh.getOwner(), mh.getName(), mh.getDesc()) != null;
        }
        if (c instanceof ConstantDynamic d) {
            for (int k = 0; k < d.getBootstrapMethodArgumentCount(); k++) {
                if (namesWatched(d.getBootstrapMethodArgument(k))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static GateRules.Rule ruleOf(MethodInsnNode i) {
        return GateRules.find(i.owner, i.name, i.desc);
    }

    private static boolean usable(GateRules.Rule r, String desc) {
        return !GateRules.needsPath(r.kind()) || GateRules.resolve(r.selA(), paramDescs(desc)) != GateRules.NONE;
    }

    private static List<String> paramDescs(String desc) {
        Type[] args = Type.getArgumentTypes(desc);
        List<String> l = new ArrayList<>(args.length);
        for (Type t : args) {
            l.add(t.getDescriptor());
        }
        return l;
    }

    private static String refKind(InvokeDynamicInsnNode d) {
        for (Object c : d.bsmArgs) {
            if (c instanceof Handle mh) {
                GateRules.Rule r = GateRules.find(mh.getOwner(), mh.getName(), mh.getDesc());
                if (r != null && MREF_KINDS.contains(r.kind())) {
                    return r.kind();
                }
            }
        }
        return null;
    }

    private static MethodInsnNode gateCall(String name, String desc) {
        return new MethodInsnNode(Opcodes.INVOKESTATIC, GATE, name, desc, false);
    }

    /**
     * Appends the gate call to {@code out}. The operands of the call are on the stack: they are put into local
     * variables from {@code base} on, shown to the gate and put back.
     *
     * @return how many local variable slots that took
     */
    private static int gate(InsnList out, Site site, GateRules.Rule r, String jar, int base) {
        int op = site.opcode;
        boolean hasRecv = op == Opcodes.INVOKEVIRTUAL || op == Opcodes.INVOKEINTERFACE
                || (op == Opcodes.INVOKESPECIAL && !site.name.equals("<init>"));
        Type[] t = Type.getArgumentTypes(site.desc);
        int n = t.length;
        int[] slot = new int[n];
        int next = base;
        for (int k = n - 1; k >= 0; k--) {
            slot[k] = next;
            next += t[k].getSize();
            out.add(new VarInsnNode(t[k].getOpcode(Opcodes.ISTORE), slot[k]));
        }
        int recv = -1;
        if (hasRecv) {
            recv = next++;
            out.add(new VarInsnNode(Opcodes.ASTORE, recv));
        }
        List<String> pd = paramDescs(site.desc);
        String kind = r.kind();
        if (kind.equals("minvoke") && hasRecv && n == 2) {
            load(out, recv);
            load(out, slot[0]);
            load(out, slot[1]);
            out.add(new LdcInsnNode(jar));
            out.add(gateCall("checkInvoke", CHECK_INVOKE));
        } else if (kind.equals("cnew") && hasRecv && n == 1) {
            load(out, recv);
            load(out, slot[0]);
            out.add(new LdcInsnNode(jar));
            out.add(gateCall("checkNew", CHECK_NEW));
        } else if (kind.equals("minvoke") || kind.equals("cnew")) {
            // unexpected shape (varargs bridge): nothing to forward
            out.add(new LdcInsnNode("none"));
            out.add(new InsnNode(Opcodes.ACONST_NULL));
            out.add(new InsnNode(Opcodes.ACONST_NULL));
            out.add(new LdcInsnNode(jar));
            out.add(gateCall("check", CHECK));
        } else {
            out.add(new LdcInsnNode(kind));
            if (kind.equals("guardio-api") || kind.equals("compiler") || kind.equals("stop-all")) {
                out.add(new LdcInsnNode(site.owner + "." + site.name));
            } else {
                operand(out, GateRules.resolve(r.selA(), pd), recv, t, slot);
            }
            operand(out, GateRules.resolve(r.selB(), pd), recv, t, slot);
            out.add(new LdcInsnNode(jar));
            out.add(gateCall("check", CHECK));
        }
        if (hasRecv) {
            load(out, recv);
        }
        for (int k = 0; k < n; k++) {
            out.add(new VarInsnNode(t[k].getOpcode(Opcodes.ILOAD), slot[k]));
        }
        return next - base;
    }

    private static void load(InsnList out, int slot) {
        out.add(new VarInsnNode(Opcodes.ALOAD, slot));
    }

    private static void operand(InsnList out, int idx, int recv, Type[] t, int[] slot) {
        int sort = idx >= 0 && idx < t.length ? t[idx].getSort() : -1;
        if (idx == GateRules.RECV && recv >= 0) {
            load(out, recv);
        } else if (sort == Type.OBJECT || sort == Type.ARRAY) {
            load(out, slot[idx]);
        } else if (sort == Type.INT) {
            out.add(new VarInsnNode(Opcodes.ILOAD, slot[idx]));
            out.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf",
                    "(I)Ljava/lang/Integer;", false));
        } else {
            out.add(new InsnNode(Opcodes.ACONST_NULL));
        }
    }

    // ---- refusing --------------------------------------------------------------------------------

    /**
     * A class with the same name that cannot be initialised. Returning null would run the original unchecked. If even
     * this cannot be built, one stray byte makes the JVM reject the class.
     */
    private static byte[] refusal(String className, byte[] original, String jar, String why) {
        try {
            String sup = "java/lang/Object";
            String[] interfaces = {};
            boolean itf = false;
            try {
                ClassReader cr = reader(original);
                boolean isInterface = (cr.getAccess() & Opcodes.ACC_INTERFACE) != 0;
                String[] found = cr.getInterfaces();
                if (!isInterface && cr.getSuperName() != null) {
                    sup = cr.getSuperName();
                }
                itf = isInterface;
                interfaces = found;
            } catch (Throwable unparseable) {
                // a plain class then
            }
            String message = "Guardio could not check this class: " + className.replace('/', '.') + " (" + jar + "). "
                    + why + " It was refused and has not run. See runtime-gate-unchecked in guardio/guardio.properties.";
            String text = message.length() > 1000 ? message.substring(0, 1000) : message;
            ClassWriter cw = new ClassWriter(0);
            cw.visit(Opcodes.V17, itf ? Opcodes.ACC_PUBLIC | Opcodes.ACC_INTERFACE | Opcodes.ACC_ABSTRACT
                    : Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER, className, null, sup, interfaces);
            MethodVisitor mv = cw.visitMethod(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
            mv.visitCode();
            mv.visitTypeInsn(Opcodes.NEW, "java/lang/SecurityException");
            mv.visitInsn(Opcodes.DUP);
            mv.visitLdcInsn(text);
            mv.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/SecurityException", "<init>",
                    "(Ljava/lang/String;)V", false);
            mv.visitInsn(Opcodes.ATHROW);
            mv.visitMaxs(3, 0);
            mv.visitEnd();
            cw.visitEnd();
            return cw.toByteArray();
        } catch (Throwable t) {
            return new byte[]{0};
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

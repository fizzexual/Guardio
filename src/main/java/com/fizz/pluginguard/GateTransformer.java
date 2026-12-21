package com.fizz.pluginguard;

import com.fizz.pluginguard.rt.Gate;
import com.fizz.pluginguard.rt.GateRules;

import java.io.File;
import java.lang.classfile.ClassBuilder;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.MethodModel;
import java.lang.classfile.Opcode;
import java.lang.classfile.TypeKind;
import java.lang.classfile.constantpool.ClassEntry;
import java.lang.classfile.instruction.ConstantInstruction;
import java.lang.classfile.instruction.InvokeDynamicInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.DirectMethodHandleDesc;
import java.lang.constant.DynamicCallSiteDesc;
import java.lang.constant.DynamicConstantDesc;
import java.lang.constant.MethodHandleDesc;
import java.lang.constant.MethodTypeDesc;
import java.lang.instrument.ClassFileTransformer;
import java.lang.reflect.AccessFlag;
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
 * <p>Nothing here may run plugin code: the JVM does not call transformers for classes loaded by a thread that is
 * already inside a transform.</p>
 */
public final class GateTransformer implements ClassFileTransformer {

    private static final ClassDesc GATE = ClassDesc.of("com.fizz.pluginguard.rt.Gate");
    private static final MethodTypeDesc CHECK = MethodTypeDesc.ofDescriptor(
            "(Ljava/lang/String;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/String;)V");
    private static final MethodTypeDesc CHECK_INVOKE = MethodTypeDesc.ofDescriptor(
            "(Ljava/lang/reflect/Method;Ljava/lang/Object;[Ljava/lang/Object;Ljava/lang/String;)V");
    private static final MethodTypeDesc CHECK_NEW = MethodTypeDesc.ofDescriptor(
            "(Ljava/lang/reflect/Constructor;[Ljava/lang/Object;Ljava/lang/String;)V");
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

    private record Site(Opcode opcode, ClassDesc owner, String ownerName, String name, MethodTypeDesc type,
                        boolean itf) {
        static Site of(InvokeInstruction i) {
            return new Site(i.opcode(), i.owner().asSymbol(), i.owner().asInternalName(), i.name().stringValue(),
                    i.typeSymbol(), i.isInterface());
        }
    }

    private final Path serverRoot;
    private final Path pluginsDir;
    private final String selfSha;
    private final GateHierarchy hierarchy;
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
        this.hierarchy = new GateHierarchy(this.serverRoot);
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
            if (real.toString().endsWith(".jar")) {
                hierarchy.seen(real);
            }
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

    private byte[] rewrite(String className, byte[] bytes, Source src) {
        ClassModel cm = ClassFile.of().parse(bytes);
        if (!hasTarget(cm, className)) {
            return null;
        }
        // classes older than Java 6 have no stack map frames (and may use jsr, which cannot have them)
        ClassFile cf = ClassFile.of(cm.majorVersion() < 50 ? ClassFile.StackMapsOption.DROP_STACK_MAPS
                        : ClassFile.StackMapsOption.GENERATE_STACK_MAPS,
                ClassFile.ClassHierarchyResolverOption.of(hierarchy.resolver(src.file)));
        boolean itf = cm.flags().has(AccessFlag.INTERFACE);
        Bridges bridges = new Bridges(ClassDesc.ofInternalName(className), itf, src.jar);
        boolean outOfLine = !itf || cm.majorVersion() >= 52; // old interfaces cannot have private methods
        String jar = src.jar;
        CodeTransform code = (b, e) -> {
            if (e instanceof InvokeInstruction i) {
                GateRules.Rule r = ruleOf(i);
                if (r != null && usable(r, i.typeSymbol())) {
                    Site site = Site.of(i);
                    if (OUT_OF_LINE.contains(r.kind())) {
                        if (site.opcode == Opcode.INVOKESPECIAL) {
                            b.with(e); // super.put(...) in a subclass is never the system properties object
                            return;
                        }
                        if (outOfLine) {
                            bridges.call(b, site, r);
                            return;
                        }
                    }
                    emit(b, site, r, jar, () -> b.with(i));
                    return;
                }
            } else if (e instanceof InvokeDynamicInstruction d) {
                String k = refKind(d);
                if (k != null) {
                    b.ldc("mref:" + k).aconst_null().aconst_null().ldc(jar).invokestatic(GATE, "check", CHECK);
                } else {
                    List<ConstantDesc> args = d.bootstrapArgs().stream().map(bridges::rewrite).toList();
                    if (!args.equals(d.bootstrapArgs())) {
                        b.invokedynamic(DynamicCallSiteDesc.of(d.bootstrapMethod(),
                                d.name().stringValue(), d.typeSymbol(), args.toArray(new ConstantDesc[0])));
                        return;
                    }
                }
            } else if (e instanceof ConstantInstruction.LoadConstantInstruction c) {
                ConstantDesc now = bridges.rewrite(c.constantValue());
                if (!now.equals(c.constantValue())) {
                    b.ldc(now);
                    return;
                }
            }
            b.with(e);
        };
        byte[] out = cf.transformClass(cm, ClassTransform.transformingMethodBodies(code)
                .andThen(ClassTransform.endHandler(bridges::addTo)));
        if (announced.add(jar)) {
            Gate.sayLater(Gate.PREFIX + "WATCHING " + jar);
        }
        return out;
    }

    /** The generated methods of one class: a watched call made from a method of its own. */
    private final class Bridges {

        private record Body(MethodTypeDesc type, Site site, GateRules.Rule rule) {
        }

        private final ClassDesc self;
        private final boolean itf;
        private final String jar;
        private final Map<String, Body> bodies = new LinkedHashMap<>();
        private final Map<String, String> names = new java.util.HashMap<>();

        Bridges(ClassDesc self, boolean itf, String jar) {
            this.self = self;
            this.itf = itf;
            this.jar = jar;
        }

        private String method(Site site, GateRules.Rule r, MethodTypeDesc type) {
            return names.computeIfAbsent(site.opcode + " " + site.ownerName + "." + site.name + type.descriptorString(),
                    k -> {
                        String n = "guardio$gate$" + bodies.size();
                        bodies.put(n, new Body(type, site, r));
                        return n;
                    });
        }

        /** Replaces the call in {@code b}: the operands are already on the stack. */
        void call(CodeBuilder b, Site site, GateRules.Rule r) {
            MethodTypeDesc type = site.opcode == Opcode.INVOKESTATIC ? site.type
                    : site.type.insertParameterTypes(0, site.owner);
            b.invokestatic(self, method(site, r, type), type, itf);
        }

        /** A constant that names a watched method is pointed at the generated method instead. */
        ConstantDesc rewrite(ConstantDesc c) {
            if (c instanceof DirectMethodHandleDesc mh) {
                Opcode op = switch (mh.kind()) {
                    case STATIC, INTERFACE_STATIC -> Opcode.INVOKESTATIC;
                    case VIRTUAL -> Opcode.INVOKEVIRTUAL;
                    case INTERFACE_VIRTUAL -> Opcode.INVOKEINTERFACE;
                    case CONSTRUCTOR -> Opcode.INVOKESPECIAL;
                    default -> null;
                };
                String owner = internalName(mh.owner());
                GateRules.Rule r = op == null ? null : GateRules.find(owner, mh.methodName(), mh.lookupDescriptor());
                if (r == null) {
                    return c;
                }
                MethodTypeDesc plain = MethodTypeDesc.ofDescriptor(mh.lookupDescriptor());
                if (!usable(r, plain) || r.kind().equals("guardio-api") && owner.equals(internalName(self))) {
                    return c;
                }
                MethodTypeDesc type = mh.invocationType();
                Site site = new Site(op, mh.owner(), owner, mh.methodName(), plain,
                        mh.kind() == DirectMethodHandleDesc.Kind.INTERFACE_STATIC || op == Opcode.INVOKEINTERFACE);
                return MethodHandleDesc.ofMethod(itf ? DirectMethodHandleDesc.Kind.INTERFACE_STATIC
                        : DirectMethodHandleDesc.Kind.STATIC, self, method(site, r, type), type);
            }
            if (c instanceof DynamicConstantDesc<?> d) {
                List<ConstantDesc> old = d.bootstrapArgsList();
                List<ConstantDesc> now = old.stream().map(this::rewrite).toList();
                return now.equals(old) ? c : DynamicConstantDesc.ofNamed(d.bootstrapMethod(), d.constantName(),
                        d.constantType(), now.toArray(new ConstantDesc[0]));
            }
            return c;
        }

        void addTo(ClassBuilder cb) {
            bodies.forEach((name, body) -> cb.withMethodBody(name, body.type,
                    ClassFile.ACC_PRIVATE | ClassFile.ACC_STATIC | ClassFile.ACC_SYNTHETIC, c -> {
                        Site s = body.site;
                        boolean ctor = s.name.equals("<init>");
                        if (ctor) {
                            c.new_(s.owner).dup();
                        }
                        for (int k = 0; k < body.type.parameterCount(); k++) {
                            c.loadLocal(TypeKind.from(body.type.parameterType(k)), c.parameterSlot(k));
                        }
                        emit(c, s, body.rule, jar,
                                () -> c.invoke(s.opcode, s.owner, s.name, s.type, s.itf));
                        c.return_(TypeKind.from(body.type.returnType()));
                    }));
        }
    }

    private static String internalName(ClassDesc c) {
        String d = c.descriptorString();
        return d.charAt(0) == 'L' ? d.substring(1, d.length() - 1) : d;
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
                    if (r != null && usable(r, i.typeSymbol())) {
                        return true;
                    }
                } else if (e instanceof InvokeDynamicInstruction d && d.bootstrapArgs().stream()
                        .anyMatch(GateTransformer::namesWatched)) {
                    return true;
                } else if (e instanceof ConstantInstruction.LoadConstantInstruction c
                        && namesWatched(c.constantValue())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean namesWatched(ConstantDesc c) {
        if (c instanceof DirectMethodHandleDesc mh) {
            return GateRules.find(internalName(mh.owner()), mh.methodName(), mh.lookupDescriptor()) != null;
        }
        return c instanceof DynamicConstantDesc<?> d
                && d.bootstrapArgsList().stream().anyMatch(GateTransformer::namesWatched);
    }

    private static GateRules.Rule ruleOf(InvokeInstruction i) {
        return GateRules.find(i.owner().asInternalName(), i.name().stringValue(), i.type().stringValue());
    }

    private static boolean usable(GateRules.Rule r, MethodTypeDesc type) {
        return !GateRules.needsPath(r.kind()) || GateRules.resolve(r.selA(), paramDescs(type)) != GateRules.NONE;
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
                GateRules.Rule r = GateRules.find(internalName(mh.owner()), mh.methodName(), mh.lookupDescriptor());
                if (r != null && MREF_KINDS.contains(r.kind())) {
                    return r.kind();
                }
            }
        }
        return null;
    }

    /** Emits the gate call and then the original call. The operands of the call are on the stack. */
    private static void emit(CodeBuilder b, Site site, GateRules.Rule r, String jar, Runnable original) {
        MethodTypeDesc t = site.type;
        Opcode op = site.opcode;
        boolean hasRecv = op == Opcode.INVOKEVIRTUAL || op == Opcode.INVOKEINTERFACE
                || (op == Opcode.INVOKESPECIAL && !site.name.equals("<init>"));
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
            if (kind.equals("guardio-api") || kind.equals("compiler") || kind.equals("stop-all")) {
                b.ldc(site.ownerName + "." + site.name);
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
        original.run();
    }

    private static void operand(CodeBuilder b, int idx, int recv, TypeKind[] tk, int[] slot) {
        if (idx == GateRules.RECV && recv >= 0) {
            b.aload(recv);
        } else if (idx >= 0 && idx < tk.length && tk[idx] == TypeKind.REFERENCE) {
            b.aload(slot[idx]);
        } else if (idx >= 0 && idx < tk.length && tk[idx] == TypeKind.INT) {
            b.iload(slot[idx]).invokestatic(ConstantDescs.CD_Integer, "valueOf",
                    MethodTypeDesc.of(ConstantDescs.CD_Integer, ConstantDescs.CD_int));
        } else {
            b.aconst_null();
        }
    }

    // ---- refusing --------------------------------------------------------------------------------

    /**
     * A class with the same name that cannot be initialised. Returning null would run the original unchecked. If even
     * this cannot be built, one stray byte makes the JVM reject the class.
     */
    private static byte[] refusal(String className, byte[] original, String jar, String why) {
        try {
            ClassDesc sup = ConstantDescs.CD_Object;
            List<ClassDesc> interfaces = List.of();
            boolean itf = false;
            try {
                ClassModel cm = ClassFile.of().parse(original);
                boolean isInterface = cm.flags().has(AccessFlag.INTERFACE);
                List<ClassDesc> found = cm.interfaces().stream().map(ClassEntry::asSymbol).toList();
                if (!isInterface) {
                    sup = cm.superclass().map(ClassEntry::asSymbol).orElse(ConstantDescs.CD_Object);
                }
                itf = isInterface;
                interfaces = found;
            } catch (Throwable unparseable) {
                // a plain class then
            }
            String message = "Guardio could not check this class: " + className.replace('/', '.') + " (" + jar + "). "
                    + why + " It was refused and has not run. See runtime-gate-unchecked in guardio/guardio.properties.";
            String text = message.length() > 1000 ? message.substring(0, 1000) : message;
            ClassDesc error = ClassDesc.of("java.lang.SecurityException");
            boolean isItf = itf;
            ClassDesc parent = sup;
            List<ClassDesc> ifs = interfaces;
            return ClassFile.of().build(ClassDesc.ofInternalName(className), cb -> {
                cb.withFlags(isItf ? ClassFile.ACC_PUBLIC | ClassFile.ACC_INTERFACE | ClassFile.ACC_ABSTRACT
                        : ClassFile.ACC_PUBLIC | ClassFile.ACC_SUPER);
                cb.withSuperclass(parent);
                cb.withInterfaceSymbols(ifs);
                cb.withMethodBody("<clinit>", ConstantDescs.MTD_void, ClassFile.ACC_STATIC, c -> c
                        .new_(error).dup().ldc(text)
                        .invokespecial(error, "<init>",
                                MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String))
                        .athrow());
            });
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

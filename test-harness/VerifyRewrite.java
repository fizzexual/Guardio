import com.fizz.pluginguard.GateTransformer;
import com.fizz.pluginguard.rt.Gate;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.ProtectionDomain;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Puts every class of real jars through the runtime gate, as if a plugin had shipped it, and links it: the gate may
 * not turn a class the JVM accepts into one it does not. Real server libraries give it every shape of bytecode.
 *
 * <pre>
 *   ./build.sh &lt;paper folder&gt;
 *   javac --release 17 -cp build/c -d build/verify test-harness/VerifyRewrite.java
 *   java -cp "build/c;build/verify" VerifyRewrite &lt;work folder&gt; &lt;jar or folder&gt;...
 * </pre>
 * Exit code 0 when nothing that links unmodified fails to link rewritten.
 */
public class VerifyRewrite {

    /** Defines the classes of the jars itself, rewritten or not. */
    private static final class Jars extends ClassLoader {
        private final Map<String, ZipFile> index;
        private final GateTransformer gate;
        private final ProtectionDomain pd;
        int rewritten;
        final List<String> refused = new ArrayList<>();

        Jars(Map<String, ZipFile> index, GateTransformer gate, ProtectionDomain pd) {
            super(VerifyRewrite.class.getClassLoader());
            this.index = index;
            this.gate = gate;
            this.pd = pd;
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            String internal = name.replace('.', '/');
            ZipFile z = index.get(internal);
            if (z == null) {
                throw new ClassNotFoundException(name);
            }
            byte[] bytes;
            try (InputStream in = z.getInputStream(z.getEntry(internal + ".class"))) {
                bytes = in.readAllBytes();
            } catch (IOException e) {
                throw new ClassNotFoundException(name, e);
            }
            if (gate != null) {
                String before = Gate.lastLine();
                byte[] out = gate.transform(this, internal, null, pd, bytes);
                if (out != null) {
                    String now = Gate.lastLine();
                    if (now != null && !now.equals(before) && now.contains("unchecked-class " + internal)) {
                        refused.add(now);
                    } else {
                        rewritten++;
                    }
                    bytes = out;
                }
            }
            return defineClass(name, bytes, 0, bytes.length);
        }
    }

    /** "ok", or why the class does not link. Listing its methods links it, which verifies every method body. */
    private static String link(ClassLoader l, String internal) {
        try {
            Class.forName(internal.replace('/', '.'), false, l).getDeclaredMethods();
            return "ok";
        } catch (Throwable t) {
            return t.getClass().getName() + ": " + t.getMessage();
        }
    }

    public static void main(String[] args) throws Exception {
        Path work = Path.of(args[0]).toAbsolutePath();
        Path fake = work.resolve("server").resolve("plugins").resolve("Fake.jar");
        Files.createDirectories(fake.getParent());
        Files.createDirectories(work.resolve("server").resolve("guardio"));
        try (JarOutputStream empty = new JarOutputStream(Files.newOutputStream(fake))) {
            empty.finish();
        }
        Map<String, ZipFile> index = new LinkedHashMap<>();
        List<Path> jars = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            try (var walk = Files.walk(Path.of(args[i]))) {
                walk.filter(p -> p.toString().endsWith(".jar")).sorted().forEach(jars::add);
            }
        }
        for (Path jar : jars) {
            ZipFile z = new ZipFile(jar.toFile());
            for (Enumeration<? extends ZipEntry> en = z.entries(); en.hasMoreElements(); ) {
                String n = en.nextElement().getName();
                if (n.endsWith(".class") && !n.startsWith("META-INF/") && !n.endsWith("module-info.class")
                        && !n.startsWith("com/fizz/pluginguard/") && !n.startsWith("java/")) {
                    index.putIfAbsent(n.substring(0, n.length() - 6), z);
                }
            }
        }
        Gate.configure(work.resolve("server").toFile(), "block", "", List.of("guard"));
        URL url = fake.toUri().toURL();
        ProtectionDomain pd = new ProtectionDomain(new CodeSource(url, (Certificate[]) null), null);
        Jars plain = new Jars(index, null, pd);
        Jars gated = new Jars(index, new GateTransformer(work.resolve("server").toFile(), null), pd);

        int linked = 0;
        int unlinkable = 0;
        List<String> broken = new ArrayList<>();
        for (String name : index.keySet()) {
            String a = link(plain, name);
            String b = link(gated, name);
            if (a.equals("ok")) {
                linked++;
                if (!b.equals("ok")) {
                    broken.add(name + " -- " + b);
                }
            } else {
                unlinkable++; // a library with an optional dependency that is not here
                String error = b.substring(0, b.indexOf(':'));
                boolean ofTheBytes = error.endsWith("VerifyError") || error.endsWith("ClassFormatError");
                if (ofTheBytes && !a.startsWith(error + ":")) {
                    broken.add(name + " -- unmodified: " + a + " | rewritten: " + b);
                }
            }
        }
        System.out.println("RESULT java=" + Runtime.version().feature() + " jars=" + jars.size() + " classes="
                + index.size() + " rewritten=" + gated.rewritten + " refused=" + gated.refused.size()
                + " linkUnmodified=" + linked + " doNotLinkUnmodified=" + unlinkable + " broken=" + broken.size());
        broken.stream().limit(30).forEach(x -> System.out.println("BROKEN " + x));
        gated.refused.stream().limit(30).forEach(x -> System.out.println("REFUSED " + x));
        System.exit(broken.isEmpty() ? 0 : 1);
    }
}

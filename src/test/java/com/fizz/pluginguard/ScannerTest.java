package com.fizz.pluginguard;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Attack corpus for the signature scanner + heuristics. Every jar written here is INERT: entries only contain bytes
 * that look like markers; nothing is a real class and nothing is ever executed.
 * Run: java -cp "build/c;build/test-java<n>" com.fizz.pluginguard.ScannerTest <workdir> [clean jars or folders...]
 * The optional extra args are KNOWN-CLEAN jars/folders (e.g. Paper's libraries/) that must produce no signature hit.
 */
public final class ScannerTest {

    private static int pass;
    private static int fail;
    // assembled at run time so this test's own bytecode carries no marker
    private static final String M = new String(new char[] {'p', 'l', 'u', 'g', 'i', 'n', 's', 't', 'a', 't', 's', 't',
        'r', 'a', 'c', 'k'});

    public static void main(String[] a) throws Exception {
        File d = new File(a.length > 0 ? a[0] : "build/scannertest");
        d.mkdirs();
        JarScanner s = Signatures.defaultScanner();

        hit(s, jar(d, "a00-plain.jar", e("x/Main.class", "CAFEBABE " + M)), "plain marker");
        hit(s, jar(d, "a01-base64.jar", e("x/Main.class", "ldc " + Base64.getEncoder().encodeToString(b(M)))), "Base64 marker");
        hit(s, jar(d, "a01b-base64-off1.jar", e("x/Main.class", "ldc " + Base64.getEncoder().encodeToString(b("#" + M + "!")))), "Base64 marker, shifted 1 byte");
        hit(s, jar(d, "a01c-base64-off2.jar", e("x/Main.class", "ldc " + Base64.getEncoder().encodeToString(b("##" + M)))), "Base64 marker, shifted 2 bytes");
        hit(s, jar(d, "a03-nested.jar", Map.of("META-INF/libs/inner.jar", zip(Map.of("payload.class", b(M))))), "jar inside a jar");
        hit(s, jar(d, "a03b-nested2.jar", Map.of("lib/a.jar", zip(Map.of("lib/b.zip", zip(Map.of("p.class", b(M))))))), "jar in a zip in a jar");
        byte[] big = new byte[5_000_000];
        Arrays.fill(big, (byte) 'A');
        System.arraycopy(b(M), 0, big, 3_500_000, M.length());
        hit(s, jar(d, "a04-bigclass.jar", Map.of("x/Big.class", big)), "marker inside a 5 MB class");
        byte[] edge = new byte[(1 << 20) + 100];
        Arrays.fill(edge, (byte) 'A');
        System.arraycopy(b(M), 0, edge, (1 << 20) - 5, M.length());
        hit(s, jar(d, "a04b-window-edge.jar", Map.of("x/E.class", edge)), "marker split across the 1 MB read window");
        hit(s, jar(d, "a05-resource.jar", e("assets/data.bin", "cfg " + M + ":5050")), "marker in a resource, not a class");
        hit(s, jar(d, "a09-gzip.jar", Map.of("x/p.dat", gzip(b("x " + M)))), "marker in a gzip blob");
        hit(s, jar(d, "a13-backslash.jar", e("javassist\\ws\\Marker.class", "x")), "injected package with backslashes");
        hit(s, jar(d, "a14-upper.jar", e("x/Main.class", M.toUpperCase())), "upper-case marker");
        hit(s, jar(d, "a16-reversed.jar", e("x/Main.class", new StringBuilder(M).reverse().toString())), "reversed marker");
        hit(s, jar(d, "a17-injected-dir.jar", e("javassist/orgs/java_websocket/X.class", "x")), "injected package path");
        hit(s, jar(d, "a18-dropfile.jar", e("natives/libWebGL64.jar", "x")), "fractureiser stage-2 jar name");
        File loose = new File(d, "a12-loose.class");
        write(loose, b("CAFEBABE " + M));
        check(!s.scanLoose(loose).isEmpty(), "loose .class file with marker");

        File named = jar(d, "x-guardio-addon.jar", e("x/Main.class", M));
        check(!s.scan(named).isEmpty(), "jar named like Guardio is still scanned (signature)");
        check(!Roots.isSelf(named), "jar named like Guardio is not treated as Guardio itself");

        // fractureiser stage-0 shape, from real javac output (HiddenStringsFixture)
        byte[] fixture = fixtureClass();
        File stage0 = jar(d, "a19-bytearray.jar", Map.of("x/Mod.class", fixture));
        hit(s, stage0, "C2 address hidden in a byte array (real javac bytecode)");
        check(!new String(fixture, java.nio.charset.StandardCharsets.ISO_8859_1).contains("85.217"),
                "fixture really has no plain-text address (the test is honest)");
        flag(stage0, "hidden loader name + injected _<hex> method are flagged");
        List<String> st = Heuristics.analyze(stage0);
        check(st.stream().anyMatch(x -> x.contains("byte array")), "flag names the hidden string");
        check(st.stream().anyMatch(x -> x.contains("_d1385bd3c36f464882460aa4f0484c53")), "flag names the injected method");

        // heuristics (report-only, but must flag)
        flag(jar(d, "h01-stager.jar", e("x/M.class", "java/lang/invoke/MethodHandles$Lookup defineClass java/net/URL openConnection")), "stager: defineClass + URL fetch");
        flag(jar(d, "h02-reflect.jar", e("x/M.class", "forName java.lang.ProcessBuilder java.net.URL openStream")), "reflection: dotted ProcessBuilder + URL");
        flag(jar(d, "h03-agent.jar", Map.of("META-INF/MANIFEST.MF", b("Manifest-Version: 1.0\nPremain-Class: x.aL10\n"), "x/aL10.class", b("x"))), "Java agent in a plugin manifest (L10 bootstrap shape)");
        noFlag(jar(d, "h04-natives-only.jar", Map.of("natives/libsqlite.so", b("x"), "x/M.class", b("java/sql/Connection"))), "native lib alone is not reported (sqlite-style plugins)");

        // clean things must stay clean
        miss(s, jar(d, "c01-clean.jar", e("x/Main.class", "CAFEBABE org/bukkit/plugin/java/JavaPlugin onEnable")), "clean plugin");
        miss(s, jar(d, "c02-near.jar", e("x/Main.class", "plugin stats tracker plugin-stats statstrack")), "near-miss words");
        int libs = 0;
        int libHits = 0;
        for (int i = 1; i < a.length; i++) {
            for (File j : jars(new File(a[i]))) {
                libs++;
                List<String> r = s.scan(j);
                if (!r.isEmpty()) {
                    libHits++;
                    System.out.println("  FALSE ALARM: " + j + " -> " + r);
                }
            }
        }
        if (libs > 0) {
            check(libHits == 0, "no signature hit on " + libs + " known-clean jars");
            int flagged = 0;
            for (int i = 1; i < a.length; i++) {
                for (File j : jars(new File(a[i]))) {
                    List<String> r = Heuristics.analyze(j);
                    boolean newFlag = r.stream().anyMatch(x -> x.contains("byte array") || x.contains("injected-looking"));
                    if (newFlag) {
                        flagged++;
                        System.out.println("  NEW-CHECK FALSE ALARM: " + j.getName() + " -> " + r);
                    }
                }
            }
            check(flagged == 0, "byte-array / _<hex> checks quiet on " + libs + " known-clean jars");
        }

        System.out.println("ScannerTest: " + pass + " passed, " + fail + " failed");
        System.exit(fail == 0 ? 0 : 1);
    }

    private static byte[] fixtureClass() throws IOException {
        try (java.io.InputStream in = ScannerTest.class.getResourceAsStream("HiddenStringsFixture.class")) {
            if (in == null) {
                throw new IOException("HiddenStringsFixture.class not on the test classpath");
            }
            return in.readAllBytes();
        }
    }

    private static void hit(JarScanner s, File jar, String what) {
        List<String> r = s.scan(jar);
        check(!r.isEmpty() && !JarScanner.unreadableOnly(r), what + (r.isEmpty() ? "" : "  [" + r.get(0) + "]"));
    }

    private static void miss(JarScanner s, File jar, String what) {
        List<String> r = s.scan(jar);
        check(r.isEmpty(), what + (r.isEmpty() ? "" : "  got " + r));
    }

    private static void flag(File jar, String what) {
        List<String> r = Heuristics.analyze(jar);
        check(!r.isEmpty(), what + (r.isEmpty() ? "" : "  [" + String.join("; ", r) + "]"));
    }

    private static void noFlag(File jar, String what) {
        List<String> r = Heuristics.analyze(jar);
        check(r.isEmpty(), what + (r.isEmpty() ? "" : "  got " + r));
    }

    static void check(boolean ok, String what) {
        if (ok) {
            pass++;
            System.out.println("PASS " + what);
        } else {
            fail++;
            System.out.println("FAIL " + what);
        }
    }

    private static List<File> jars(File f) {
        List<File> out = new ArrayList<>();
        if (f.isFile() && f.getName().endsWith(".jar")) {
            out.add(f);
        } else if (f.isDirectory()) {
            File[] fs = f.listFiles();
            if (fs != null) {
                for (File c : fs) {
                    out.addAll(jars(c));
                }
            }
        }
        return out;
    }

    static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    static Map<String, byte[]> e(String name, String body) {
        Map<String, byte[]> m = new LinkedHashMap<>();
        m.put(name, b(body));
        return m;
    }

    static File jar(File dir, String name, Map<String, byte[]> entries) throws IOException {
        File f = new File(dir, name);
        write(f, zip(entries));
        return f;
    }

    static byte[] zip(Map<String, byte[]> entries) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(bo)) {
            for (Map.Entry<String, byte[]> en : entries.entrySet()) {
                z.putNextEntry(new ZipEntry(en.getKey()));
                z.write(en.getValue());
                z.closeEntry();
            }
        }
        return bo.toByteArray();
    }

    static byte[] gzip(byte[] in) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try (GZIPOutputStream g = new GZIPOutputStream(bo)) {
            g.write(in);
        }
        return bo.toByteArray();
    }

    static void write(File f, byte[] data) throws IOException {
        try (FileOutputStream o = new FileOutputStream(f)) {
            o.write(data);
        }
    }
}

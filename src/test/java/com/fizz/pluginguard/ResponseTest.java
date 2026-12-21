package com.fizz.pluginguard;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.zip.Deflater;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Response tests: fail-closed per jar (including out-of-memory), fail-closed on an agent crash, the signature-set
 * fingerprint (trusted jars and vault copies are re-scanned when the rules change), the coverage tiers, and the
 * honeypot deploying once. Every jar is inert (marker text only). The live disable of a running plugin needs a
 * server; see the live check in the report.
 * Run: java -cp "build/c;build/test-java<n>" com.fizz.pluginguard.ResponseTest <workdir>
 */
public final class ResponseTest {

    private static int pass;
    private static int fail;
    private static final String M = new String(new char[] {'p', 'l', 'u', 'g', 'i', 'n', 's', 't', 'a', 't', 's', 't',
        'r', 'a', 'c', 'k'});

    public static void main(String[] a) throws Exception {
        if (a.length > 0 && a[0].equals("--agent-child")) {
            agentChild(new File(a[1]), a.length > 2 && a[2].equals("crash"));
            return;
        }
        File d = new File(a.length > 0 ? a[0] : "build/responsetest").getAbsoluteFile();
        deleteTree(d);
        d.mkdirs();

        scanGate(new File(d, "gate"));
        roots(new File(d, "roots"));
        sigset(new File(d, "sigset"));
        honeypot(new File(d, "honeypot"));
        agentTiers(new File(d, "agent"));
        agentVaultRescan(new File(d, "agent-rescan"));
        agentPerJarFailure(new File(d, "agent-perjar"));
        agentFailClosedChild(new File(d, "agent-oom"), true);
        agentFailClosedChild(new File(d, "agent-crash"), false);
        responseModes();

        System.out.println("ResponseTest: " + pass + " passed, " + fail + " failed");
        System.exit(fail == 0 ? 0 : 1);
    }

    // ---- item 2: fail closed ------------------------------------------------

    private static void scanGate(File d) throws Exception {
        d.mkdirs();
        JarScanner s = Signatures.defaultScanner();
        List<String> missing = ScanGate.strict(s, new File(d, "nope.jar"), 1, 0);
        check(ScanGate.isUnscannable(missing), "a jar that does not exist/cannot be read is a hit, not 'skipped'");
        File garbage = new File(d, "garbage.jar");
        write(garbage, b("this is not a zip file at all"));
        check(ScanGate.isUnscannable(ScanGate.strict(s, garbage, 1, 0)), "a corrupt jar is a hit (fail closed)");
        File ok = jar(new File(d, "ok.jar"), Map.of("x/Main.class", b("CAFEBABE onEnable")));
        check(ScanGate.strict(s, ok, 1, 0).isEmpty(), "a clean jar stays clean through the gate");
        File bad = jar(new File(d, "bad.jar"), Map.of("x/Main.class", b("CAFEBABE " + M)));
        List<String> r = ScanGate.strict(s, bad, 1, 0);
        check(!r.isEmpty() && !ScanGate.isUnscannable(r), "a signature hit keeps its own reason");
    }

    // ---- item 4: coverage ---------------------------------------------------

    private static void roots(File d) throws Exception {
        File guard = new File(d, "guardio");
        for (String p : List.of("plugins/A.jar", "plugins/update/B.jar", "plugins/.paper-remapped/C.jar",
                "libraries/org/x/D.jar", "cache/patched_26.3.jar", "versions/26.3/paper-26.3.jar",
                "guardio/vault/plugins/V.jar", "plugins/sub/E.jar")) {
            jar(new File(d, p), Map.of("x/Y.class", b("x")));
        }
        List<String> got = new ArrayList<>();
        for (File f : Roots.listJars(d, List.of("plugins"), guard)) { // a config that lists ONLY plugins
            got.add(Vault.rel(d, f));
        }
        for (String want : List.of("plugins/A.jar", "plugins/update/B.jar", "plugins/.paper-remapped/C.jar",
                "libraries/org/x/D.jar", "cache/patched_26.3.jar", "versions/26.3/paper-26.3.jar", "plugins/sub/E.jar")) {
            check(got.contains(want), "guarded even when the config lists only 'plugins': " + want);
        }
        check(!got.contains("guardio/vault/plugins/V.jar"), "Guardio's own vault is never scanned as a root");
        check(Roots.tier("libraries/a/b.jar") == Roots.Tier.LIBRARY, "libraries/ is the report-only tier");
        check(Roots.tier("cache/x.jar") == Roots.Tier.DERIVED && Roots.tier("versions/x/y.jar") == Roots.Tier.DERIVED
                && Roots.tier("plugins/.paper-remapped/x.jar") == Roots.Tier.DERIVED, "cache/versions/remapped are derived");
        check(Roots.tier("plugins/update/x.jar") == Roots.Tier.PLUGIN && Roots.tier("plugins/x.jar") == Roots.Tier.PLUGIN,
                "plugins/update is a full plugin tier");
        check(Roots.effective(List.of("custom")).containsAll(List.of("custom", "plugins", "libraries", "cache", "versions")),
                "effective roots = configured + mandatory");
    }

    // ---- item 3: signature-set fingerprint ----------------------------------

    private static void sigset(File d) throws Exception {
        d.mkdirs();
        JarScanner base = new JarScanner(List.of(), List.of());
        JarScanner more = new JarScanner(List.of(), List.of("brand-new-malware-string"));
        JarScanner same = new JarScanner(List.of(), List.of());
        check(base.fingerprint().equals(same.fingerprint()), "same rules -> same fingerprint");
        check(!base.fingerprint().equals(more.fingerprint()), "one added rule -> different fingerprint");
        check(base.fingerprint().matches("[0-9a-f]{64}"), "fingerprint is a sha256");

        File guard = new File(d, "guardio");
        SigSet first = SigSet.load(guard, "t", base);
        check(first.changed(), "no stored fingerprint -> full rescan");
        first.markClean("a".repeat(64));
        first.save();
        SigSet again = SigSet.load(guard, "t", base);
        check(!again.changed() && again.isClean("a".repeat(64)), "same rules next boot: clean hashes are remembered");
        SigSet newer = SigSet.load(guard, "t", more);
        check(newer.changed() && !newer.isClean("a".repeat(64)), "changed rules: nothing is trusted from the old pass");

        // a vault copy that was clean under the old rules is evicted once a new rule matches it
        Vault v = new Vault(guard);
        File live = jar(new File(d, "live/X.jar"), Map.of("x/Main.class", b("hello brand-new-malware-string world")));
        v.trust(live, "plugins/X.jar");
        check(SigSet.rescanVault(v, base, guard, List.of()).isEmpty() && v.has("plugins/X.jar"),
                "old rules: the vault copy is clean and stays");
        List<String> bad = SigSet.rescanVault(v, more, guard, List.of());
        check(bad.size() == 1 && !v.has("plugins/X.jar") && !v.file("plugins/X.jar").exists(),
                "new rules: the vault copy is flagged and removed from the baseline");
    }

    // ---- item 5: honeypot ---------------------------------------------------

    private static void honeypot(File d) throws Exception {
        File root = new File(d, "srv");
        File home = new File(root, "guardio");
        home.mkdirs();
        File c1 = new File(root, "plugins/.cache/session.lock");
        check(Honeypot.ensureDeployed(root, home).isEmpty() && c1.isFile(), "first boot deploys the canaries");
        long mtime = c1.lastModified();
        File base = new File(home, "honeypot.dat");
        long bm = base.lastModified();
        Thread.sleep(1100);
        check(Honeypot.ensureDeployed(root, home).isEmpty() && c1.lastModified() == mtime && base.lastModified() == bm,
                "second boot does NOT redeploy (files and baseline untouched)");
        Files.writeString(c1.toPath(), "tampered while the server was down");
        List<String> t1 = Honeypot.ensureDeployed(root, home);
        check(t1.size() == 1 && t1.get(0).contains("MODIFIED"), "a modified canary is reported at boot");
        check(Files.readString(c1.toPath()).startsWith("tampered") && Honeypot.check(root, home).size() == 1,
                "a modified canary is NOT overwritten, so the tamper stays visible");
        Files.delete(c1.toPath());
        List<String> t2 = Honeypot.ensureDeployed(root, home);
        check(t2.stream().anyMatch(x -> x.contains("DELETED")), "a deleted canary is reported at boot");
        check(c1.isFile(), "a deleted canary is re-created");
    }

    // ---- items 2/3/4 end to end: the pre-load agent -------------------------

    private static void agentTiers(File root) throws Exception {
        root.mkdirs();
        File guard = new File(root, "guardio");
        jar(new File(root, "plugins/clean.jar"), Map.of("x/Main.class", b("CAFEBABE onEnable")));
        jar(new File(root, "plugins/evil.jar"), Map.of("x/Main.class", b("CAFEBABE " + M)));
        write(new File(root, "plugins/corrupt.jar"), b("PK\u0003\u0004 truncated garbage"));
        jar(new File(root, "plugins/update/evil-update.jar"), Map.of("x/Main.class", b(M)));
        jar(new File(root, "plugins/.paper-remapped/evil-remapped.jar"), Map.of("x/Main.class", b(M)));
        jar(new File(root, "cache/patched_26.3.jar"), Map.of("x/Main.class", b(M)));
        jar(new File(root, "versions/26.3/paper-26.3.jar"), Map.of("x/Main.class", b(M)));
        jar(new File(root, "libraries/org/lib/evil-lib.jar"), Map.of("x/Main.class", b(M)));
        jar(new File(root, "libraries/org/lib/good-lib.jar"), Map.of("x/Main.class", b("fine")));

        GuardAgent.premain(root.getPath(), null);

        check(new File(root, "plugins/clean.jar").isFile(), "clean plugin is left in place");
        check(new Vault(guard).has("plugins/clean.jar"), "clean plugin is mapped into the vault");
        check(!new File(root, "plugins/evil.jar").exists(), "infected plugin is moved aside");
        check(!new File(root, "plugins/corrupt.jar").exists(), "corrupt (unscannable) plugin is moved aside, not loaded");
        check(!new File(root, "plugins/update/evil-update.jar").exists(), "plugins/update/ is covered");
        check(!new File(root, "plugins/.paper-remapped/evil-remapped.jar").exists(), "plugins/.paper-remapped/ is covered");
        check(!new File(root, "cache/patched_26.3.jar").exists(), "cache/ (patched jars) is covered");
        check(!new File(root, "versions/26.3/paper-26.3.jar").exists(), "versions/ (server jar) is covered");
        check(new File(root, "libraries/org/lib/evil-lib.jar").isFile(),
                "an infected Paper library is reported but NEVER moved");
        check(new File(root, "libraries/org/lib/good-lib.jar").isFile(), "a clean library is untouched");
        check(!new Vault(guard).has("libraries/org/lib/good-lib.jar"), "libraries are not copied into the vault");
        String rep = Files.readString(new File(guard, "agent-report.txt").toPath());
        check(rep.contains("REPORT-ONLY libraries/org/lib/evil-lib.jar") && rep.contains("BLOCKED plugins/corrupt.jar :: unscannable (fail-closed)"),
                "the report names the report-only library and the unscannable jar");
        check(new File(guard, "sigset-agent.txt").isFile(), "the agent stored the signature-set fingerprint");
    }

    private static void agentVaultRescan(File root) throws Exception {
        root.mkdirs();
        File guard = new File(root, "guardio");
        File evil = jar(new File(root, "plugins/trusted-then-flagged.jar"), Map.of("x/Main.class", b("CAFEBABE " + M)));
        // an operator trusted it earlier (old rules did not flag it): vault copy == live jar, hash matches
        Vault v = new Vault(guard);
        v.trust(evil, "plugins/trusted-then-flagged.jar");
        // trusted under old rules, but the current heuristics flag it (stager shape): trust must be re-earned
        File stager = jar(new File(root, "plugins/trusted-stager.jar"), Map.of("x/Main.class",
                b("CAFEBABE java/lang/invoke/MethodHandles$Lookup defineClass java/net/URL openConnection")));
        v.trust(stager, "plugins/trusted-stager.jar");
        // the stored fingerprint is from other rules, and its clean list claims this hash was fine
        String sha = Hashing.sha256(evil);
        Files.createDirectories(guard.toPath());
        Files.write(new File(guard, "sigset-agent.txt").toPath(),
                List.of("fingerprint=" + "0".repeat(64), sha), StandardCharsets.UTF_8);
        GuardAgent.premain(root.getPath(), null);
        check(!evil.exists(), "vault-trusted jar is re-scanned when the signature set changed, and quarantined");
        check(!new Vault(guard).has("plugins/trusted-then-flagged.jar"), "its vault copy is evicted, never restored");
        check(stager.isFile(), "a trusted jar the current heuristics flag is left in place (report-only)");
        check(!new Vault(guard).has("plugins/trusted-stager.jar"), "...but its trust is withdrawn on a rule change");
        check(Files.readString(new File(guard, "agent-report.txt").toPath()).contains("UNVERIFIED plugins/trusted-stager.jar :: trust withdrawn"),
                "the report says the trust was withdrawn");
        GuardAgent.premain(root.getPath(), null);
        check(stager.isFile() && !new Vault(guard).has("plugins/trusted-stager.jar"), "and it is not silently re-trusted on the next boot");

        // same fingerprint, same bytes already scanned clean -> skipped (no rescan cost every boot)
        File ok = jar(new File(root, "plugins/ok.jar"), Map.of("x/Main.class", b("fine")));
        GuardAgent.premain(root.getPath(), null);
        GuardAgent.premain(root.getPath(), null);
        check(ok.isFile() && new Vault(guard).has("plugins/ok.jar"), "a clean jar stays trusted across boots");
    }

    private static void agentPerJarFailure(File root) throws Exception {
        root.mkdirs();
        File guard = new File(root, "guardio");
        File good = jar(new File(root, "plugins/good-v1.jar"), Map.of("x/Main.class", b("v1")));
        File boom = jar(new File(root, "plugins/boom.jar"), Map.of("x/Main.class", b("v1")));
        File after = jar(new File(root, "plugins/zzz-after.jar"), Map.of("x/Main.class", b("fine")));
        GuardAgent.premain(root.getPath(), null); // baseline: boom.jar is trusted in the vault
        byte[] v1 = Files.readAllBytes(boom.toPath());
        jar(boom, Map.of("x/Main.class", b("v2 changed, now something we cannot handle")));
        GuardAgent.perJarHookForTests = f -> {
            if (f.getName().equals("boom.jar")) {
                throw new IllegalStateException("simulated failure while handling this jar");
            }
        };
        try {
            GuardAgent.premain(root.getPath(), null);
        } finally {
            GuardAgent.perJarHookForTests = null;
        }
        check(Arrays.equals(Files.readAllBytes(boom.toPath()), v1),
                "a jar whose handling THROWS is moved aside and the vault copy put back (never the unchecked file)");
        check(good.isFile() && after.isFile() && Files.exists(new File(guard, "agent-report.txt").toPath()),
                "the jars after the failing one are still processed");
        String rep = Files.readString(new File(guard, "agent-report.txt").toPath());
        check(rep.contains("BLOCKED-UNSCANNABLE plugins/boom.jar") && rep.contains("RESTORED plugins/boom.jar"),
                "the report records the fail-closed move and the restore");
        // no vault copy: it is simply removed from plugins/
        File nov = jar(new File(root, "plugins/novault.jar"), Map.of("x/Main.class", b("x")));
        GuardAgent.perJarHookForTests = f -> {
            if (f.getName().equals("novault.jar")) {
                throw new IllegalStateException("simulated");
            }
        };
        try {
            GuardAgent.premain(root.getPath(), null);
        } finally {
            GuardAgent.perJarHookForTests = null;
        }
        check(!nov.exists(), "a failing jar with no vault copy is moved aside and not loaded");
    }

    /** oom=true: tiny heap + a nested archive that cannot be buffered. oom=false: the whole pass crashes. */
    private static void agentFailClosedChild(File root, boolean oom) throws Exception {
        root.mkdirs();
        File victim = new File(root, "plugins/huge.jar");
        File clean = jar(new File(root, "plugins/clean.jar"), Map.of("x/Main.class", b("fine")));
        if (oom) {
            // 150 MB of zeros nested inside the jar: deflates to ~150 KB on disk, needs a 128 MB buffer to unpack
            byte[] inner = new byte[150 * 1024 * 1024];
            inner[0] = 'P';
            inner[1] = 'K';
            inner[2] = 3;
            inner[3] = 4;
            victim.getParentFile().mkdirs();
            try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(victim.toPath()))) {
                z.setLevel(Deflater.BEST_COMPRESSION);
                z.putNextEntry(new ZipEntry("lib/inner.jar"));
                z.write(inner);
                z.closeEntry();
            }
        }
        List<String> cmd = new ArrayList<>();
        cmd.add(System.getProperty("java.home") + File.separator + "bin" + File.separator + "java");
        if (oom) {
            cmd.add("-Xmx48m");
        }
        cmd.addAll(List.of("-cp", System.getProperty("java.class.path"), "com.fizz.pluginguard.ResponseTest",
                "--agent-child", root.getPath(), oom ? "oom" : "crash"));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        p.waitFor(120, TimeUnit.SECONDS);
        int code = p.exitValue();
        if (oom) {
            check(!victim.exists(), "OUT OF MEMORY while scanning a jar -> that jar is moved aside, not loaded");
            check(clean.isFile() && code == 0, "the other jars are still processed after the failure (exit " + code + ")");
            check(out.contains("out of memory") || out.contains("OutOfMemory") || out.contains("unscannable"),
                    "the failure is logged");
        } else {
            check(code == 4 && out.contains("refusing to start"), "a crashed pass with fail-closed=true exits 4 (got "
                    + code + ")");
            // and with fail-closed=false it continues
            Files.createDirectories(new File(root, "guardio").toPath());
            Files.writeString(new File(root, "guardio/guardio.properties").toPath(), "fail-closed=false\n");
            Process q = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            String out2 = new String(q.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            q.waitFor(60, TimeUnit.SECONDS);
            check(q.exitValue() == 0 && out2.contains("WITHOUT the pre-load scan"),
                    "fail-closed=false continues, loudly (exit " + q.exitValue() + ")");
        }
    }

    private static void agentChild(File root, boolean crash) {
        if (crash) {
            GuardAgent.crashHookForTests = () -> {
                throw new IllegalStateException("simulated agent crash");
            };
        }
        GuardAgent.premain(root.getPath(), null);
        System.out.println("child: agent returned");
    }

    // ---- item 1: modes ------------------------------------------------------

    private static void responseModes() {
        check(LiveResponse.Mode.parse(null, LiveResponse.Mode.DISABLE) == LiveResponse.Mode.DISABLE, "default mode is disable");
        check(LiveResponse.Mode.parse("Shutdown", LiveResponse.Mode.DISABLE) == LiveResponse.Mode.SHUTDOWN, "shutdown parses");
        check(LiveResponse.Mode.parse(" report ", LiveResponse.Mode.DISABLE) == LiveResponse.Mode.REPORT, "report parses");
        check(LiveResponse.Mode.parse("nonsense", LiveResponse.Mode.DISABLE) == LiveResponse.Mode.DISABLE,
                "an unknown value falls back to disable, never to report");
    }

    // ---- helpers ------------------------------------------------------------

    static void check(boolean ok, String what) {
        if (ok) {
            pass++;
            System.out.println("PASS " + what);
        } else {
            fail++;
            System.out.println("FAIL " + what);
        }
    }

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static File jar(File f, Map<String, byte[]> entries) throws IOException {
        f.getParentFile().mkdirs();
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(bo)) {
            for (Map.Entry<String, byte[]> en : new LinkedHashMap<>(entries).entrySet()) {
                z.putNextEntry(new ZipEntry(en.getKey()));
                z.write(en.getValue());
                z.closeEntry();
            }
        }
        write(f, bo.toByteArray());
        return f;
    }

    private static void write(File f, byte[] data) throws IOException {
        f.getParentFile().mkdirs();
        Files.write(f.toPath(), data);
    }

    private static void deleteTree(File f) throws IOException {
        if (!f.exists()) {
            return;
        }
        try (var w = Files.walk(f.toPath())) {
            w.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        }
    }
}

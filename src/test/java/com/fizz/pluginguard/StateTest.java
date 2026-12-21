package com.fizz.pluginguard;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Tests for Guardio's own state: the signed vault manifest, the key outside the server folder, exact-name lists,
 * locked-down mode and the signed guardio.self. Every scenario gets its own throw-away server folder; the key
 * folder is pointed at the work directory through user.home, so nothing under the real home is touched.
 * Run: java -cp "build/c;build/test-java<n>" com.fizz.pluginguard.StateTest <workdir>
 */
public final class StateTest {

    private static int pass;
    private static int fail;
    private static File work;
    private static int n;

    public static void main(String[] a) throws Exception {
        work = new File(a.length > 0 ? a[0] : "build/statetest").getAbsoluteFile();
        deleteTree(work);
        work.mkdirs();
        System.setProperty("user.home", new File(work, "home").getPath());

        run("vaultBasics", StateTest::vaultBasics);
        run("vaultSwapBoth", StateTest::vaultSwapBoth);
        run("vaultManifestForged", StateTest::vaultManifestForged);
        run("vaultManifestDeleted", StateTest::vaultManifestDeleted);
        run("vaultKeyMissing", StateTest::vaultKeyMissing);
        run("vaultMigration", StateTest::vaultMigration);
        run("vaultOperatorClears", StateTest::vaultOperatorClears);
        run("vaultOrphanCopy", StateTest::vaultOrphanCopy);
        run("trustTocTou", StateTest::trustTocTou);
        run("exactNames", StateTest::exactNames);
        run("lockedMode", StateTest::lockedMode);
        run("selfRecord", StateTest::selfRecord);

        System.out.println("StateTest: " + pass + " passed, " + fail + " failed");
        System.exit(fail == 0 ? 0 : 1);
    }

    private interface Scenario {
        void go() throws Exception;
    }

    /** One scenario must not hide the others: an exception counts as a failure and the run goes on. */
    private static void run(String name, Scenario s) {
        try {
            s.go();
        } catch (Throwable t) {
            fail++;
            System.out.println("FAIL " + name + " threw " + t);
        }
    }

    // ---- hole 1: signed vault -------------------------------------------------

    private static void vaultBasics() throws Exception {
        File root = server("basics");
        File g = guard(root);
        File jar = write(root, "plugins/A.jar", "clean A");
        Vault v = new Vault(g);
        check(v.trust(jar, "plugins/A.jar"), "trust copies a jar into the vault");
        check(v.has("plugins/A.jar") && sha(jar).equals(v.hash("plugins/A.jar")), "trusted entry has the jar's hash");
        check(new File(g, "vault.manifest").isFile(), "a vault manifest is written");
        File key = keyOf(root);
        check(key.isFile() && key.length() == 32, "a 32-byte key file is created");
        check(key.getAbsolutePath().startsWith(new File(work, "home/.guardio").getAbsolutePath()),
                "the key lives under <user.home>/.guardio");
        check(!key.getAbsolutePath().startsWith(root.getAbsolutePath()), "the key is outside the server folder");
        String canon = root.getCanonicalPath().replace('\\', '/');
        if (System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win")) {
            canon = canon.toLowerCase(java.util.Locale.ROOT);
        }
        check(key.getName().equals(sha256Hex(canon).substring(0, 16) + ".key"),
                "key name is the first 16 hex of sha256(canonical server path)");
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Set<PosixFilePermission> p = Files.getPosixFilePermissions(key.toPath());
            check(p.equals(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")), "key is owner-only (rw-------)");
        } else {
            System.out.println("SKIP key permission check (no POSIX file attributes on this OS)");
        }
        Vault again = new Vault(g);
        check(again.has("plugins/A.jar") && again.mode() == Vault.Mode.PROTECTED, "a signed vault reloads as trusted");
        check(!new String(Files.readAllBytes(key.toPath()), StandardCharsets.ISO_8859_1)
                .equals(new String(new byte[32], StandardCharsets.ISO_8859_1)), "the key is not all zero");
    }

    /** Malware replaces plugins/X.jar AND guardio/vault/X.jar: the old code called that "unchanged". */
    private static void vaultSwapBoth() throws Exception {
        File root = server("swapboth");
        File g = guard(root);
        File jar = write(root, "plugins/X.jar", "good X");
        Vault v = new Vault(g);
        v.trust(jar, "plugins/X.jar");
        write(root, "plugins/X.jar", "EVIL X");
        write(g, "vault/plugins/X.jar", "EVIL X");
        StateLog.clearRecent();
        Vault v2 = new Vault(g);
        check(!v2.has("plugins/X.jar"), "jar and vault copy both swapped: the entry is NOT trusted");
        check(v2.isTampered("plugins/X.jar"), "the swapped entry is flagged as tampered");
        check(StateLog.said("does NOT match its signed hash"), "the swap is logged loudly");
        check(!v2.trust(new File(root, "plugins/X.jar"), "plugins/X.jar"), "auto-trust never re-trusts the swapped jar");
        check(!v2.has("plugins/X.jar"), "still untrusted after the refused auto-trust");
        check(!sha(new File(root, "plugins/X.jar")).equals(v2.hash("plugins/X.jar")), "the swapped hash is never served as the baseline");
    }

    private static void vaultManifestForged() throws Exception {
        File root = server("forged");
        File g = guard(root);
        File jar = write(root, "plugins/X.jar", "good X");
        new Vault(g).trust(jar, "plugins/X.jar");
        // attacker swaps the copy and rewrites the manifest line to match, but cannot sign it
        write(g, "vault/plugins/X.jar", "EVIL X");
        File m = new File(g, "vault.manifest");
        List<String> lines = new ArrayList<>(Files.readAllLines(m.toPath()));
        lines.set(1, "plugins/X.jar\t" + sha(new File(g, "vault/plugins/X.jar")) + "\t6\t1");
        Files.write(m.toPath(), lines);
        Vault v = new Vault(g);
        check(v.mode() == Vault.Mode.UNTRUSTED, "forged manifest: whole vault becomes untrusted");
        check(!v.has("plugins/X.jar") && v.size() == 0, "forged manifest: no entry is trusted");
        check(!v.trust(jar, "plugins/Y.jar"), "forged manifest: auto-trust refused");
        // an attacker who deletes an entry line is caught too (the MAC covers the whole file)
        File root2 = server("forged2");
        File g2 = guard(root2);
        Vault w = new Vault(g2);
        w.trust(write(root2, "plugins/P.jar", "p"), "plugins/P.jar");
        w.trust(write(root2, "plugins/Q.jar", "q"), "plugins/Q.jar");
        File m2 = new File(g2, "vault.manifest");
        List<String> l2 = new ArrayList<>(Files.readAllLines(m2.toPath()));
        l2.remove(1);
        Files.write(m2.toPath(), l2);
        check(new Vault(g2).mode() == Vault.Mode.UNTRUSTED, "an entry deleted from the manifest is detected");
    }

    private static void vaultManifestDeleted() throws Exception {
        File root = server("nomanifest");
        File g = guard(root);
        new Vault(g).trust(write(root, "plugins/X.jar", "good X"), "plugins/X.jar");
        check(new File(g, "vault.manifest").delete(), "(setup) manifest removed");
        StateLog.clearRecent();
        Vault v = new Vault(g);
        check(v.mode() == Vault.Mode.UNTRUSTED && !v.has("plugins/X.jar"),
                "manifest deleted while the key exists: vault untrusted, not silently rebuilt");
        check(!new File(g, "vault.manifest").exists(), "no new manifest was written behind the operator's back");
    }

    private static void vaultKeyMissing() throws Exception {
        File root = server("nokey");
        File g = guard(root);
        File jar = write(root, "plugins/X.jar", "good X");
        new Vault(g).trust(jar, "plugins/X.jar");
        File key = keyOf(root);
        check(key.delete(), "(setup) key removed");
        StateLog.clearRecent();
        Vault v = new Vault(g);
        check(v.mode() == Vault.Mode.UNTRUSTED && !v.has("plugins/X.jar"), "key missing + manifest present: vault untrusted");
        check(StateLog.said("VAULT NOT TRUSTED") && StateLog.said("state key"), "the missing key is logged");
        check(!key.exists(), "no new key was created silently");
        check(!v.trust(jar, "plugins/X.jar") && !v.trustOperator(jar, "plugins/X.jar"),
                "neither auto nor operator trust works until the vault is re-baselined");
        int count = v.rebaseline();
        check(count == 1 && key.isFile() && v.mode() == Vault.Mode.PROTECTED && v.has("plugins/X.jar"),
                "operator re-baseline creates a key, re-signs and trusts again");
        check(new Vault(g).has("plugins/X.jar"), "the re-baselined vault reloads as trusted");
    }

    private static void vaultMigration() throws Exception {
        File root = server("migrate");
        File g = guard(root);
        write(g, "vault/plugins/Old.jar", "old clean");
        check(!keyOf(root).exists() && !new File(g, "vault.manifest").exists(), "(setup) old-style vault: no key, no manifest");
        StateLog.clearRecent();
        Vault v = new Vault(g);
        check(v.has("plugins/Old.jar") && v.mode() == Vault.Mode.PROTECTED, "an old vault is migrated and trusted once");
        check(new File(g, "vault.manifest").isFile() && keyOf(root).isFile(), "migration writes the manifest and the key");
        check(StateLog.said("vault migration"), "migration is logged");
        write(g, "vault/plugins/Old.jar", "EVIL");
        check(!new Vault(g).has("plugins/Old.jar"), "after migration a swapped copy is caught");
    }

    private static void vaultOperatorClears() throws Exception {
        File root = server("operator");
        File g = guard(root);
        File jar = write(root, "plugins/X.jar", "good X");
        new Vault(g).trust(jar, "plugins/X.jar");
        write(g, "vault/plugins/X.jar", "EVIL");
        Vault v = new Vault(g);
        check(!v.has("plugins/X.jar"), "(setup) tampered entry");
        write(root, "plugins/X.jar", "good X v2");
        check(v.trustOperator(new File(root, "plugins/X.jar"), "plugins/X.jar") && v.has("plugins/X.jar"),
                "the operator's explicit trust replaces a tampered entry");
        check(new Vault(g).has("plugins/X.jar"), "and it survives a reload");
    }

    private static void vaultOrphanCopy() throws Exception {
        File root = server("orphan");
        File g = guard(root);
        new Vault(g).trust(write(root, "plugins/A.jar", "a"), "plugins/A.jar");
        write(g, "vault/plugins/Planted.jar", "planted");
        Vault v = new Vault(g);
        check(!v.has("plugins/Planted.jar") && v.has("plugins/A.jar"), "a vault file with no signed entry is ignored");
    }

    // ---- hole 2: hash what is written ---------------------------------------------

    private static void trustTocTou() throws Exception {
        File root = server("toctou");
        File g = guard(root);
        File jar = write(root, "plugins/T.jar", "AAAAAAAA");
        Vault v = new Vault(g);
        check(!v.trust(jar, "plugins/T.jar", "00".repeat(32)), "trust refuses when the jar is not the scanned one (expected hash)");
        check(!v.has("plugins/T.jar"), "a refused trust leaves no entry");
        check(v.trust(jar, "plugins/T.jar", sha(jar)), "trust with the right expected hash works");

        // a writer keeps swapping the source while trust() runs: the recorded hash must equal the copy's hash
        AtomicBoolean stop = new AtomicBoolean();
        Thread swapper = new Thread(() -> {
            int i = 0;
            while (!stop.get()) {
                try {
                    Files.write(jar.toPath(), ((i++ % 2 == 0) ? "A".repeat(300_000) : "B".repeat(200_000))
                            .getBytes(StandardCharsets.UTF_8));
                } catch (IOException ignored) {
                    // the file is momentarily busy
                }
            }
        });
        swapper.start();
        int bad = 0;
        int done = 0;
        for (int i = 0; i < 150; i++) {
            if (v.trust(jar, "plugins/T.jar")) {
                done++;
                String recorded = v.hash("plugins/T.jar");
                String copy = Hashing.sha256(v.file("plugins/T.jar"));
                if (recorded == null || !recorded.equals(copy)) {
                    bad++;
                }
            }
        }
        stop.set(true);
        swapper.join();
        check(done > 0, "swap stress: some trust calls ran (" + done + ")");
        check(bad == 0, "swap stress: recorded hash always equals the vault copy's hash (mismatches: " + bad + ")");
        check(new Vault(g).has("plugins/T.jar"), "the vault still loads as trusted after the stress run");
    }

    // ---- hole 3: exact names ------------------------------------------------------

    private static void exactNames() throws Exception {
        List<String> dev = DevPlugins.parse(".");
        check(dev.isEmpty() && !DevPlugins.matches("anything.jar", dev), "dev-plugins=. matches nothing");
        dev = DevPlugins.parse("*, ,a/b.jar,a\\b.jar,,Hyblock,HyData.jar");
        check(dev.size() == 2, "dev-plugins keeps only the two plain names (" + dev + ")");
        check(DevPlugins.matches("Hyblock.jar", dev) && DevPlugins.matches("HYBLOCK.JAR", dev), "name matches ignoring case and the .jar ending");
        check(DevPlugins.matches("hydata.jar", dev), "name with .jar matches");
        check(!DevPlugins.matches("Hyblock-evil.jar", dev), "a longer name does not match (no substring)");
        check(!DevPlugins.matches("MyHyblock.jar", dev), "a name that merely contains the entry does not match");
        check(!DevPlugins.matches("x/Hyblock.jar", List.of("evil")), "no match against another name");

        File root = server("whitelist");
        File g = guard(root);
        Files.writeString(new File(g, "whitelist.txt").toPath(),
                "# comment\n.\n*\n\n  \nsub/dir.jar\nback\\slash.jar\nGoodPlugin.jar\nOther\n");
        StateLog.clearRecent();
        List<String> wl = Whitelist.load(g);
        check(wl.size() == 2, "whitelist keeps only the two plain names (" + wl + ")");
        check(StateLog.said("ignoring the entry"), "ignored entries are logged");
        check(!Whitelist.allows("anything.jar", wl) && !Whitelist.allows("x.jar", List.of(".")) , "'.' and '*' allow nothing");
        check(Whitelist.allows("goodplugin.jar", wl) && Whitelist.allows("Other.jar", wl), "exact names (any case) are allowed");
        check(!Whitelist.allows("GoodPlugin-backdoor.jar", wl) && !Whitelist.allows("NotOther.jar", wl), "no substring match in the whitelist");
        boolean threw = false;
        try {
            Whitelist.add(g, "*");
        } catch (IllegalArgumentException ex) {
            threw = true;
        }
        check(threw, "/guardio allow * is refused");
        long starLines = Files.readAllLines(new File(g, "whitelist.txt").toPath()).stream().filter(s -> s.trim().equals("*")).count();
        check(starLines == 1, "refused entry was not appended (the file still has only the original '*' line)");
        Whitelist.add(g, "NewOne.jar");
        check(Whitelist.allows("newone.jar", Whitelist.load(g)), "a valid entry is added and matches");
    }

    // ---- hole 4: locked mode ---------------------------------------------------------

    private static void lockedMode() throws Exception {
        SelfIntegrity.unlockForTests();
        check(!SelfIntegrity.lockedDown(), "not locked at start");
        File root = server("locked");
        File g = guard(root);
        File jar = write(root, "plugins/L.jar", "clean L");
        Vault v = new Vault(g);
        check(v.trust(jar, "plugins/L.jar"), "(setup) trust works before the lock");
        File fresh = write(root, "plugins/New.jar", "new jar");
        SelfIntegrity.lockDown("test tamper");
        check(SelfIntegrity.lockedDown() && "true".equals(System.getProperty("guardio.locked")),
                "lockDown sets the flag and the cross-classloader system property");
        check(!v.trust(fresh, "plugins/New.jar") && !v.has("plugins/New.jar"), "locked: no auto-trust / auto-map of a new jar");
        check(!v.trust(jar, "plugins/L.jar", sha(jar)), "locked: no re-trust of an existing entry either");
        check(v.trustOperator(fresh, "plugins/New.jar") && v.has("plugins/New.jar"), "locked: the operator can still trust by hand");
        check(v.has("plugins/L.jar"), "locked: existing signed entries stay trusted (restore keeps working)");
        SelfIntegrity.unlockForTests();
        check(!SelfIntegrity.lockedDown(), "(test helper) unlock works");
    }

    // ---- hole 5: guardio.self -----------------------------------------------------------

    private static void selfRecord() throws Exception {
        SelfIntegrity.unlockForTests();
        File root = server("self");
        File g = guard(root);
        File me = write(root, "guardio-test.jar", "the guardio jar v1");
        check(SelfIntegrity.check(g, true, me) == SelfIntegrity.Status.FIRST_RUN, "first run records the jar");
        check(SelfIntegrity.check(g, true, me) == SelfIntegrity.Status.OK, "second run: OK");
        String rec = Files.readString(new File(g, "guardio.self").toPath());
        check(rec.contains("mac:"), "guardio.self carries a MAC");

        write(root, "guardio-test.jar", "the guardio jar v1 + INJECTED");
        check(SelfIntegrity.check(g, true, me) == SelfIntegrity.Status.TAMPERED, "a changed jar is TAMPERED");
        check(SelfIntegrity.check(g, true, me) == SelfIntegrity.Status.TAMPERED,
                "and it stays TAMPERED on the next run (no silent re-baseline)");

        // malware rewrites guardio.self to the tampered jar's hash
        Files.writeString(new File(g, "guardio.self").toPath(), sha(me));
        check(SelfIntegrity.check(g, true, me) == SelfIntegrity.Status.TAMPERED, "unsigned rewrite of guardio.self is caught");
        Files.writeString(new File(g, "guardio.self").toPath(), sha(me) + "\nmac:" + "0".repeat(64) + "\n");
        check(SelfIntegrity.check(g, true, me) == SelfIntegrity.Status.TAMPERED, "a forged MAC is caught");
        check(SelfIntegrity.lastReason().contains("signature"), "the reason names the signature");

        SelfIntegrity.rebaseline(g, me); // the operator accepts the new jar on purpose
        check(SelfIntegrity.check(g, true, me) == SelfIntegrity.Status.OK, "--accept-self style re-baseline makes it OK again");

        // record deleted on an established install (a vault manifest exists)
        new Vault(g).trust(write(root, "plugins/A.jar", "a"), "plugins/A.jar");
        check(new File(g, "guardio.self").delete(), "(setup) record deleted");
        check(SelfIntegrity.check(g, true, me) == SelfIntegrity.Status.TAMPERED, "a deleted record on an established install is TAMPERED");

        // signed record but the key is gone
        SelfIntegrity.rebaseline(g, me);
        check(keyOf(root).delete(), "(setup) key deleted");
        check(SelfIntegrity.check(g, true, me) == SelfIntegrity.Status.TAMPERED, "signed record with no key is TAMPERED");

        // old unsigned record from before this version: accepted once, then signed
        File root2 = server("selflegacy");
        File g2 = guard(root2);
        File me2 = write(root2, "guardio-test.jar", "legacy jar");
        Files.writeString(new File(g2, "guardio.self").toPath(), sha(me2));
        check(SelfIntegrity.check(g2, true, me2) == SelfIntegrity.Status.OK, "legacy unsigned record with the right hash: OK");
        check(Files.readString(new File(g2, "guardio.self").toPath()).contains("mac:"), "the legacy record is upgraded to a signed one");
        Files.writeString(new File(g2, "guardio.self").toPath(), sha(me2) + "\n");
        check(SelfIntegrity.check(g2, true, me2) == SelfIntegrity.Status.TAMPERED, "after upgrade an unsigned record is rejected (no downgrade)");

        File root3 = server("selflegacybad");
        File g3 = guard(root3);
        File me3 = write(root3, "guardio-test.jar", "legacy jar changed");
        Files.writeString(new File(g3, "guardio.self").toPath(), "0".repeat(64));
        check(SelfIntegrity.check(g3, true, me3) == SelfIntegrity.Status.TAMPERED, "legacy record with a wrong hash: TAMPERED");
    }

    // ---- helpers -----------------------------------------------------------------------

    private static File server(String name) {
        File d = new File(work, "srv" + (n++) + "-" + name);
        new File(d, "guardio").mkdirs();
        new File(d, "plugins").mkdirs();
        return d;
    }

    private static File guard(File root) {
        return new File(root, "guardio");
    }

    private static File keyOf(File root) {
        return StateKey.keyFile(root);
    }

    private static File write(File base, String rel, String content) throws IOException {
        File f = new File(base, rel);
        f.getParentFile().mkdirs();
        Files.write(f.toPath(), content.getBytes(StandardCharsets.UTF_8));
        return f;
    }

    private static String sha(File f) {
        return Hashing.sha256(f);
    }

    private static String sha256Hex(String s) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : d) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static void deleteTree(File f) {
        File[] kids = f.listFiles();
        if (kids != null) {
            for (File k : kids) {
                deleteTree(k);
            }
        }
        f.delete();
    }

    private static void check(boolean ok, String label) {
        if (ok) {
            pass++;
            System.out.println("PASS " + label);
        } else {
            fail++;
            System.out.println("FAIL " + label);
        }
    }
}

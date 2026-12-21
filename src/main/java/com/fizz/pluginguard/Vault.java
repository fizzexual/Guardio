package com.fizz.pluginguard;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The trusted baseline: a {@code vault/} folder that MIRRORS the guarded tree — entries are keyed by their
 * path relative to the server root (e.g. {@code plugins/X.jar}, {@code libraries/a/b/c.jar},
 * {@code purpur-1.21.11.jar}). Stores known-clean copies (the source of truth for restoring) and their
 * SHA-256 hashes. Populated explicitly (auto-map of new clean jars, or {@code /guard trust}) — never
 * auto-trusts a signature-flagged jar.
 *
 * <p><b>Tamper protection.</b> The copies alone prove nothing: malware that can write files can replace
 * {@code plugins/X.jar} and {@code guardio/vault/X.jar} together. So every entry (path, sha256, size, time) is
 * listed in {@code guardio/vault.manifest}, which carries an HMAC-SHA256 made with a key stored outside the
 * server folder (see {@link StateKey}). On load:</p>
 * <ul>
 *   <li>an entry whose copy no longer matches its signed hash is NOT trusted ({@link #has} is false) and is never
 *       re-trusted automatically; only {@link #trustOperator} or {@link #rebaseline} clears it;</li>
 *   <li>a manifest whose MAC is wrong, or a manifest with no key, or a key with no manifest, makes the whole vault
 *       untrusted until the operator re-baselines it;</li>
 *   <li>an old vault with no manifest and no key gets one built once (migration), and says so.</li>
 * </ul>
 * If the key cannot be created at all (read-only home folder) the vault falls back to the old behaviour and logs
 * that it is unprotected, so a server never fails to boot over it.
 */
final class Vault {

    enum Mode {
        /** Entries are signed; a copy must match its signed hash to be trusted. */
        PROTECTED,
        /** No key could be created: plain hash-of-copy trust, like before the manifest existed. */
        UNPROTECTED,
        /** The manifest or key is missing/forged: nothing is trusted until {@link #rebaseline}. */
        UNTRUSTED
    }

    private static final String HEADER = "GUARDIO-VAULT-1";
    private static final String MAC_PREFIX = "MAC\t";

    private record Entry(String sha, long size, long time) {
    }

    private final File serverRoot;
    private final File guardFolder;
    private final File dir;
    private final File manifestFile;
    // Concurrent: written by the scan executor, the async heal task, and main-thread commands; read on all three.
    private final Map<String, String> hashes = new ConcurrentHashMap<>(); // trusted relative path -> sha256
    private final Map<String, Entry> entries = new ConcurrentHashMap<>();  // every signed entry (what the manifest holds)
    private final Set<String> broken = ConcurrentHashMap.newKeySet();      // signed, but the copy no longer matches
    private final Set<String> warned = ConcurrentHashMap.newKeySet();
    private volatile Mode mode = Mode.PROTECTED;
    private volatile String untrustedWhy = "";
    private volatile byte[] key;

    Vault(File guardFolder) {
        this.guardFolder = guardFolder;
        File parent = guardFolder.getAbsoluteFile().getParentFile();
        this.serverRoot = parent != null ? parent : guardFolder.getAbsoluteFile();
        this.dir = new File(guardFolder, "vault");
        this.manifestFile = new File(guardFolder, "vault.manifest");
        this.dir.mkdirs();
        reindex();
    }

    synchronized void reindex() {
        hashes.clear();
        entries.clear();
        broken.clear();
        warned.clear();
        mode = Mode.PROTECTED;
        untrustedWhy = "";
        key = null;
        Map<String, File> disk = new TreeMap<>();
        walk(dir, disk);

        boolean manifestThere = manifestFile.exists();
        byte[] k = StateKey.load(serverRoot);
        boolean keyThere = StateKey.exists(serverRoot);

        if (manifestThere) {
            if (k == null) {
                untrust(keyThere ? "the state key " + StateKey.keyFile(serverRoot) + " is unreadable"
                        : "the vault manifest exists but the state key " + StateKey.keyFile(serverRoot) + " is missing");
                return;
            }
            key = k;
            Map<String, Entry> parsed = readManifest(k);
            if (parsed == null) {
                key = null;
                return; // readManifest already marked the vault untrusted
            }
            entries.putAll(parsed);
            verifyCopies(disk);
            return;
        }
        if (keyThere && k == null) {
            untrust("the state key " + StateKey.keyFile(serverRoot) + " is unreadable");
            return;
        }
        if (k != null) {
            if (!disk.isEmpty()) {
                untrust("the vault manifest is missing although the state key exists and the vault holds "
                        + disk.size() + " copy/copies");
                return;
            }
            key = k; // fresh vault, key from an earlier run
            return;
        }
        // No key, no manifest: a fresh server or a vault from before the manifest existed.
        byte[] fresh = StateKey.create(serverRoot);
        if (fresh == null) {
            mode = Mode.UNPROTECTED;
            for (Map.Entry<String, File> e : disk.entrySet()) {
                String h = Hashing.sha256(e.getValue());
                if (h != null) {
                    hashes.put(e.getKey(), h);
                }
            }
            StateLog.red("vault is UNPROTECTED: no state key could be created, so vault copies are trusted as they "
                    + "are. Make " + StateKey.keyDir() + " writable.");
            return;
        }
        key = fresh;
        for (Map.Entry<String, File> e : disk.entrySet()) {
            String h = Hashing.sha256(e.getValue());
            if (h != null) {
                Entry en = new Entry(h, e.getValue().length(), System.currentTimeMillis());
                entries.put(e.getKey(), en);
                hashes.put(e.getKey(), h);
            }
        }
        if (!disk.isEmpty()) {
            StateLog.info("vault migration: built the signed vault manifest for " + disk.size()
                    + " existing copy/copies (one time). Key: " + StateKey.keyFile(serverRoot));
            if (!writeManifest()) {
                StateLog.red("could not write " + manifestFile + " - the vault stays unsigned this run");
            }
        }
    }

    private void walk(File d, Map<String, File> out) {
        File[] fs = d.listFiles();
        if (fs == null) {
            return;
        }
        for (File f : fs) {
            if (f.isDirectory()) {
                walk(f, out);
            } else if (f.getName().toLowerCase(Locale.ROOT).endsWith(".jar")) {
                out.put(rel(dir, f), f);
            }
        }
    }

    private void untrust(String why) {
        mode = Mode.UNTRUSTED;
        untrustedWhy = why;
        StateLog.red("VAULT NOT TRUSTED: " + why + ". Every vault copy is ignored and nothing is mapped or restored "
                + "from it. If you did not change this yourself, treat the server as compromised. To accept the "
                + "current vault copies as the new baseline run /guardio rebaseline (or start the launcher with "
                + "--rebaseline-vault).");
    }

    /** Parses and verifies the manifest. Returns null (and marks the vault untrusted) if it is not authentic. */
    private Map<String, Entry> readManifest(byte[] k) {
        List<String> lines;
        try {
            lines = Files.readAllLines(manifestFile.toPath(), StandardCharsets.UTF_8);
        } catch (Exception ex) {
            untrust("the vault manifest cannot be read (" + ex + ")");
            return null;
        }
        if (lines.size() < 2 || !HEADER.equals(lines.get(0)) || !lines.get(lines.size() - 1).startsWith(MAC_PREFIX)) {
            untrust("the vault manifest is malformed");
            return null;
        }
        StringBuilder body = new StringBuilder();
        for (int i = 0; i < lines.size() - 1; i++) {
            body.append(lines.get(i)).append('\n');
        }
        String have = lines.get(lines.size() - 1).substring(MAC_PREFIX.length()).trim();
        if (!StateKey.same(StateKey.mac(k, "vault\n" + body), have)) {
            untrust("the vault manifest signature does not match (the manifest was changed, or it was signed with "
                    + "another key)");
            return null;
        }
        Map<String, Entry> out = new TreeMap<>();
        for (int i = 1; i < lines.size() - 1; i++) {
            String[] p = lines.get(i).split("\t", -1);
            try {
                if (p.length != 4) {
                    throw new IllegalArgumentException("fields");
                }
                out.put(p[0], new Entry(p[1], Long.parseLong(p[2]), Long.parseLong(p[3])));
            } catch (RuntimeException ex) {
                untrust("the vault manifest has a malformed line");
                return null;
            }
        }
        return out;
    }

    private void verifyCopies(Map<String, File> disk) {
        for (Map.Entry<String, Entry> e : entries.entrySet()) {
            String rel = e.getKey();
            File copy = disk.get(rel);
            if (copy == null) {
                broken.add(rel);
                StateLog.red("vault copy MISSING for signed entry " + rel + " - not trusted, will not be restored");
                continue;
            }
            String h = Hashing.sha256(copy);
            if (h == null || !h.equals(e.getValue().sha()) || copy.length() != e.getValue().size()) {
                broken.add(rel);
                StateLog.red("vault copy of " + rel + " does NOT match its signed hash (vault/" + rel
                        + " was changed outside Guardio) - not trusted, will not be restored, and will not be "
                        + "re-trusted automatically. Check it, then /guardio trust " + new File(rel).getName());
                continue;
            }
            hashes.put(rel, h);
        }
        for (String rel : disk.keySet()) {
            if (!entries.containsKey(rel)) {
                StateLog.red("vault file " + rel + " has no signed manifest entry (added outside Guardio) - ignored");
            }
        }
    }

    /** Path of {@code f} relative to {@code base}, normalised to forward slashes. */
    static String rel(File base, File f) {
        return base.toPath().toAbsolutePath().normalize()
                .relativize(f.toPath().toAbsolutePath().normalize())
                .toString().replace('\\', '/');
    }

    /** True only for a trusted entry: signed, and the copy still matches the signed hash. */
    boolean has(String rel) {
        return hashes.containsKey(rel);
    }

    String hash(String rel) {
        return hashes.get(rel);
    }

    File file(String rel) {
        return new File(dir, rel);
    }

    int size() {
        return hashes.size();
    }

    /** Snapshot of every relative path in the vault. */
    java.util.List<String> rels() {
        return new java.util.ArrayList<>(hashes.keySet());
    }

    /** Moves a vault copy out of the baseline (into {@code dest}) and forgets its hash. */
    synchronized boolean evict(String rel, File dest) {
        try {
            File p = dest.getParentFile();
            if (p != null) {
                p.mkdirs();
            }
            Files.move(file(rel).toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING);
            hashes.remove(rel);
            broken.remove(rel);
            if (entries.remove(rel) != null && key != null && !writeManifest()) {
                StateLog.red("vault: evicted " + rel + " but could not re-sign the manifest");
            }
            return true;
        } catch (IOException ex) {
            return false;
        }
    }


    Mode mode() {
        return mode;
    }

    String untrustedReason() {
        return untrustedWhy;
    }

    /** True if {@code rel} has a signed entry whose copy no longer matches (so it is held back from auto-trust). */
    boolean isTampered(String rel) {
        return broken.contains(rel);
    }

    int tamperedCount() {
        return broken.size();
    }

    /**
     * Automatic trust (auto-map, dev-plugin re-baseline, heal). Refused while Guardio is locked down, while the
     * whole vault is untrusted, and for an entry whose signed copy was tampered with.
     */
    boolean trust(File jar, String rel) {
        return doTrust(jar, rel, null, false);
    }

    /** Like {@link #trust(File, String)}, but refuses if the bytes copied are not the ones that were scanned. */
    boolean trust(File jar, String rel, String expectedSha) {
        return doTrust(jar, rel, expectedSha, false);
    }

    /** The operator said so (/guardio trust, /guardio allow). Clears a tampered entry; still needs a trusted vault. */
    boolean trustOperator(File jar, String rel) {
        return doTrust(jar, rel, null, true);
    }

    private synchronized boolean doTrust(File jar, String rel, String expectedSha, boolean operator) {
        if (!safeRel(rel)) {
            StateLog.red("vault: refusing an unsafe path " + rel);
            return false;
        }
        if (mode == Mode.UNTRUSTED) {
            warnOnce("untrusted", "vault: not trusting " + rel + " - the vault is not trusted (" + untrustedWhy
                    + "). Run /guardio rebaseline first.");
            return false;
        }
        if (!operator && SelfIntegrity.lockedDown()) {
            warnOnce("lock:" + rel, "vault: NOT auto-trusting " + rel + " - Guardio is locked down (its own jar "
                    + "failed the integrity check). Trust it by hand once you have checked it.");
            return false;
        }
        if (!operator && broken.contains(rel)) {
            warnOnce("broken:" + rel, "vault: NOT re-trusting " + rel + " automatically - its vault copy was "
                    + "changed outside Guardio. Check it, then run /guardio trust " + new File(rel).getName());
            return false;
        }
        File dest = new File(dir, rel);
        File tmp = new File(dest.getPath() + ".tmp");
        try {
            File parent = dest.getParentFile();
            if (parent != null) {
                parent.mkdirs();
            }
            // Read the source ONCE: the bytes that are hashed are the bytes that are written.
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            long n = 0;
            try (InputStream in = Files.newInputStream(jar.toPath());
                    OutputStream out = Files.newOutputStream(tmp.toPath(), StandardOpenOption.CREATE,
                            StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE)) {
                byte[] buf = new byte[65536];
                int r;
                while ((r = in.read(buf)) > 0) {
                    md.update(buf, 0, r);
                    out.write(buf, 0, r);
                    n += r;
                }
            }
            String sha = hex(md.digest());
            if (expectedSha != null && !expectedSha.equalsIgnoreCase(sha)) {
                Files.deleteIfExists(tmp.toPath());
                StateLog.red("vault: " + rel + " changed between the scan and the trust step - not trusted");
                return false;
            }
            String check = Hashing.sha256(tmp);
            if (check == null || !check.equals(sha) || tmp.length() != n) {
                Files.deleteIfExists(tmp.toPath());
                StateLog.red("vault: the copy of " + rel + " does not match what was read - not trusted");
                return false;
            }
            if (mode == Mode.PROTECTED) {
                Entry old = entries.put(rel, new Entry(sha, n, System.currentTimeMillis()));
                if (!writeManifest()) {
                    if (old != null) {
                        entries.put(rel, old);
                    } else {
                        entries.remove(rel);
                    }
                    Files.deleteIfExists(tmp.toPath());
                    StateLog.red("vault: could not write the signed manifest - " + rel + " not trusted");
                    return false;
                }
            }
            moveInto(tmp, dest);
            hashes.put(rel, sha);
            broken.remove(rel);
            return true;
        } catch (Exception ex) {
            try {
                Files.deleteIfExists(tmp.toPath());
            } catch (IOException ignored) {
                // nothing more to do
            }
            return false;
        }
    }

    /**
     * Operator action: sign whatever copies are in vault/ right now as the new baseline, creating the key if it is
     * gone. Returns the number of entries, or -1 if no key could be created. This blesses the copies as they are:
     * run a scan afterwards.
     */
    synchronized int rebaseline() {
        byte[] k = StateKey.load(serverRoot);
        if (k == null) {
            k = StateKey.create(serverRoot);
        }
        if (k == null) {
            StateLog.red("vault: cannot re-baseline, no state key could be created in " + StateKey.keyDir());
            return -1;
        }
        key = k;
        Map<String, File> disk = new TreeMap<>();
        walk(dir, disk);
        entries.clear();
        hashes.clear();
        broken.clear();
        for (Map.Entry<String, File> e : disk.entrySet()) {
            String h = Hashing.sha256(e.getValue());
            if (h != null) {
                entries.put(e.getKey(), new Entry(h, e.getValue().length(), System.currentTimeMillis()));
                hashes.put(e.getKey(), h);
            }
        }
        mode = Mode.PROTECTED;
        untrustedWhy = "";
        if (!writeManifest()) {
            StateLog.red("vault: could not write the manifest during re-baseline");
            return -1;
        }
        StateLog.info("vault re-baselined: " + entries.size() + " copy/copies signed as they are on disk. "
                + "Run /guardio scan to check them against the live jars.");
        return entries.size();
    }

    /** Launcher entry point for {@code --rebaseline-vault}. */
    static int rebaseline(File guardFolder) {
        return new Vault(guardFolder).rebaseline();
    }

    private boolean writeManifest() {
        byte[] k = key;
        if (k == null) {
            return false;
        }
        StringBuilder body = new StringBuilder(HEADER).append('\n');
        for (Map.Entry<String, Entry> e : new TreeMap<>(entries).entrySet()) {
            Entry v = e.getValue();
            body.append(e.getKey()).append('\t').append(v.sha()).append('\t').append(v.size()).append('\t')
                    .append(v.time()).append('\n');
        }
        String text = body + MAC_PREFIX + StateKey.mac(k, "vault\n" + body) + "\n";
        File tmp = new File(manifestFile.getPath() + ".tmp");
        try {
            File parent = manifestFile.getParentFile();
            if (parent != null) {
                parent.mkdirs();
            }
            Files.writeString(tmp.toPath(), text, StandardCharsets.UTF_8);
            moveInto(tmp, manifestFile);
            return true;
        } catch (IOException ex) {
            try {
                Files.deleteIfExists(tmp.toPath());
            } catch (IOException ignored) {
                // nothing more to do
            }
            return false;
        }
    }

    private static void moveInto(File tmp, File dest) throws IOException {
        try {
            Files.move(tmp.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException ex) {
            Files.move(tmp.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private void warnOnce(String id, String msg) {
        if (warned.add(id)) {
            StateLog.red(msg);
        }
    }

    private static boolean safeRel(String rel) {
        if (rel == null || rel.isEmpty() || rel.startsWith("/") || rel.indexOf('\t') >= 0 || rel.indexOf('\n') >= 0
                || rel.indexOf('\r') >= 0 || rel.indexOf(':') >= 0) {
            return false;
        }
        for (String part : rel.split("/")) {
            if (part.equals("..") || part.isEmpty()) {
                return false;
            }
        }
        return true;
    }

    private static String hex(byte[] d) {
        StringBuilder sb = new StringBuilder();
        for (byte b : d) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    /** Lists the trusted + flagged state for a status line / doctor check. */
    List<String> describe() {
        List<String> l = new ArrayList<>();
        l.add("vault mode: " + mode + (mode == Mode.UNTRUSTED ? " (" + untrustedWhy + ")" : ""));
        l.add("trusted: " + hashes.size() + ", tampered: " + broken.size());
        return l;
    }
}

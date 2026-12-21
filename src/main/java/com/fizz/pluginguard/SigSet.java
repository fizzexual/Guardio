package com.fizz.pluginguard;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Remembers WHICH rules the last full pass used and which jars (by SHA-256) that pass found clean, per layer, in
 * {@code guardio/sigset-<layer>.txt}: first line {@code fingerprint=<sha256 of the sorted rules>}, then one clean
 * hash per line. When the rules differ (a built-in signature was added, the config or a rule pack changed, the
 * engine revision moved) the stored hashes are discarded, so every jar - vault-trusted ones included - is scanned
 * again, and so are the vault copies. A trusted jar is only skipped when its exact bytes were already scanned
 * clean with the CURRENT rules. Pure JDK.
 */
final class SigSet {

    private final File file;
    private final String fingerprint;
    private final boolean changed;
    private final Set<String> clean = new HashSet<>();

    private SigSet(File file, String fingerprint, boolean changed) {
        this.file = file;
        this.fingerprint = fingerprint;
        this.changed = changed;
    }

    static SigSet load(File guardFolder, String layer, JarScanner scanner) {
        File f = new File(guardFolder, "sigset-" + layer + ".txt");
        String fp = scanner.fingerprint();
        boolean same = false;
        List<String> lines = new ArrayList<>();
        if (f.isFile()) {
            try {
                lines = Files.readAllLines(f.toPath(), StandardCharsets.UTF_8);
                same = !lines.isEmpty() && lines.get(0).trim().equals("fingerprint=" + fp);
            } catch (IOException ex) {
                same = false; // unreadable = unknown = rescan everything
            }
        }
        SigSet s = new SigSet(f, fp, !same);
        if (same) {
            for (int i = 1; i < lines.size(); i++) {
                String h = lines.get(i).trim();
                if (h.matches("[0-9a-f]{64}")) {
                    s.clean.add(h);
                }
            }
        }
        return s;
    }

    /** True when the rules changed since the last completed pass (or there was no pass): rescan everything. */
    boolean changed() {
        return changed;
    }

    String fingerprint() {
        return fingerprint;
    }

    boolean isClean(String sha) {
        return sha != null && clean.contains(sha);
    }

    void markClean(String sha) {
        if (sha != null) {
            clean.add(sha);
        }
    }

    /** Persist only after a COMPLETE pass: a crashed pass leaves the old fingerprint, so the next boot redoes it. */
    void save() {
        List<String> out = new ArrayList<>();
        out.add("fingerprint=" + fingerprint);
        out.addAll(new java.util.TreeSet<>(clean));
        try {
            File p = file.getParentFile();
            if (p != null) {
                p.mkdirs();
            }
            File tmp = new File(file.getPath() + ".tmp");
            Files.write(tmp.toPath(), out, StandardCharsets.UTF_8);
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException ignored) {
            // best effort: without it the next boot just scans again
        }
    }

    /**
     * Re-scans every vault copy with the current rules. A copy that now matches is moved out of the vault into
     * {@code guardio/quarantine-vault/} so it can never be "restored" onto the server. Returns "rel :: reasons".
     */
    static List<String> rescanVault(Vault vault, JarScanner scanner, File guardFolder, List<String> whitelist) {
        List<String> bad = new ArrayList<>();
        File qdir = new File(guardFolder, "quarantine-vault");
        for (String rel : vault.rels()) {
            File copy = vault.file(rel);
            if (Whitelist.allows(copy.getName(), whitelist)) {
                continue;
            }
            List<String> reasons = ScanGate.strict(scanner, copy, 1, 0);
            if (!reasons.isEmpty()) {
                vault.evict(rel, new File(qdir, rel + "." + System.currentTimeMillis() + ".infected"));
                bad.add(rel + " :: " + String.join("; ", reasons));
            }
        }
        return bad;
    }
}

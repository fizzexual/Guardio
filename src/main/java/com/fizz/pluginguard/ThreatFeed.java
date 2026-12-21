package com.fizz.pluginguard;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * What the three layers (launcher, pre-load agent, plugin) ask "is this jar known malware?" and "which extra
 * rules do I scan with?". It joins two sources:
 * <ul>
 *   <li>the signed {@link RulePack} (fetched over https, cached in {@code guardio/rules/}), and</li>
 *   <li>{@code guardio/threat-feed.txt}: SHA-256 hashes the operator keeps by hand. It is never fetched, so a
 *       download cannot write to it.</li>
 * </ul>
 * An unsigned remote list is no longer read: anyone able to alter it could have the server quarantine its own
 * plugins.
 */
final class ThreatFeed {

    private final RulePack pack;
    private final Set<String> local = new HashSet<>();

    private ThreatFeed(RulePack pack) {
        this.pack = pack;
    }

    /** {@code home} = the guardio folder. {@code url}: see {@link RulePack#load}. */
    static ThreatFeed load(File home, String url) {
        ThreatFeed f = new ThreatFeed(RulePack.load(home, url));
        File manual = new File(home, "threat-feed.txt");
        if (manual.isFile()) {
            try {
                for (String line : Files.readAllLines(manual.toPath())) {
                    f.addLocal(line);
                }
            } catch (IOException ignored) {
                // unreadable file - the pack still applies
            }
        }
        return f;
    }

    /** A feed over a given pack and no local list (tests). */
    static ThreatFeed of(RulePack pack) {
        return new ThreatFeed(pack);
    }

    private void addLocal(String line) {
        String s = line.trim();
        if (s.isEmpty() || s.startsWith("#")) {
            return;
        }
        int sp = s.indexOf(' ');
        if (sp < 0) {
            sp = s.indexOf('\t');
        }
        String h = (sp > 0 ? s.substring(0, sp) : s).trim().toLowerCase(Locale.ROOT);
        if (h.matches("[0-9a-f]{64}")) {
            local.add(h);
        }
    }

    RulePack pack() {
        return pack;
    }

    boolean contains(String sha256) {
        return sha256 != null && (local.contains(sha256.toLowerCase(Locale.ROOT)) || pack.hasSha256(sha256));
    }

    /** Whole-jar check: SHA-256 (already computed by the caller) and, when the pack lists any, SHA-1. */
    boolean matches(File jar, String sha256) {
        return contains(sha256) || (jar != null && pack.hashHit(jar, sha256) != null);
    }

    int size() {
        return local.size() + pack.hashCount();
    }
}

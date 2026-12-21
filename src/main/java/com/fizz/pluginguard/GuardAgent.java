package com.fizz.pluginguard;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.instrument.Instrumentation;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

/**
 * Pre-load Java agent - runs in {@code premain()} BEFORE the server loads, so the whole server tree (plugins,
 * libraries, the server jar) is on disk and, except the running server jar, unlocked. Enable in the start
 * command, before {@code -jar}:
 * <pre>java -javaagent:plugins/PluginGuard-1.0.0.jar -jar server.jar nogui</pre>
 *
 * <p>Guards the top-level server jar(s) + every jar under the roots: always {@code plugins} (with update/ and
 * .paper-remapped/), {@code libraries}, {@code cache} and {@code versions}; add more in
 * {@code guardio/scan-roots.txt}, one per line. FAILS CLOSED: a jar that cannot be scanned (error, out of memory,
 * unreadable) is moved aside (or replaced by its vault copy) instead of loaded, and a crash of the whole pass
 * stops the server unless {@code fail-closed=false}. Map-then-load:
 * new clean jars are mapped into the vault; mapped jars that changed are quarantined and the safe copy is
 * restored. If an infected jar can't be removed because it's locked (the running server jar), the agent
 * REFUSES TO START (exit) rather than let it run.</p>
 *
 * <p>Only MALWARE-SPECIFIC signatures are used (see {@link #ENTRY_SIGS}/{@link #CONTENT_SIGS}); a
 * {@code whitelist.txt} clears false positives. Pure JDK (Bukkit isn't loaded yet).</p>
 */
public final class GuardAgent {

    // Malware-specific only (absent from real libraries), to avoid false positives on legit plugins.
    static final List<String> ENTRY_SIGS = List.of("javassist/orgs/", "javassist/ws/");
    static final List<String> CONTENT_SIGS = List.of("pluginstatstrack");

    private static final String RED = (char) 27 + "[1;31m";
    private static final String RESET = (char) 27 + "[0m";

    private GuardAgent() {
    }

    public static void premain(String args, Instrumentation inst) {
        // first: the gate's classes must be on the bootstrap path before anything refers to them (the lock lives there)
        RuntimeGate.bootstrap(args, inst);
        run(args);
        RuntimeGate.install(args, inst); // behaviour gate: see RuntimeGate
    }

    public static void agentmain(String args, Instrumentation inst) {
        premain(args, inst);
    }

    /** Counters + shared state for one pre-load pass. */
    private static final class Run {
        final File serverRoot;
        final File guardFolder;
        final File quarantine;
        final Vault vault;
        final JarScanner scanner;
        final SigSet sigset;
        final List<String> whitelist;
        final List<String> report = new ArrayList<>();
        int mapped;
        int restored;
        int blocked;
        int unchanged;
        int failed;
        int reportOnly;
        String lockedInfected;

        Run(File serverRoot, File guardFolder, Vault vault, JarScanner scanner, SigSet sigset, List<String> whitelist) {
            this.serverRoot = serverRoot;
            this.guardFolder = guardFolder;
            this.quarantine = new File(guardFolder, "quarantine");
            this.vault = vault;
            this.scanner = scanner;
            this.sigset = sigset;
            this.whitelist = whitelist;
        }
    }

    private static void run(String args) {
        System.setProperty("guardio.agent", "true"); // marker so the plugin knows the pre-load agent ran
        boolean[] failClosed = {true}; // until guardio.properties says otherwise: a crash must not fail open
        try {
            guard(args, failClosed);
        } catch (Throwable t) {
            logRed("PRE-LOAD SCAN CRASHED: " + t + " - the plugins were NOT verified.");
            if (failClosed[0]) {
                logRed("fail-closed=true: refusing to start with unverified plugins. Fix the cause above (or set "
                        + "fail-closed=false in guardio/guardio.properties to start unguarded), then restart.");
                System.exit(4);
            }
            logRed("fail-closed=false: continuing WITHOUT the pre-load scan.");
        }
    }

    /** Test seam: lets a test make the whole pass crash to prove the agent then fails closed. Never set in production. */
    static volatile Runnable crashHookForTests;
    /** Test seam: called inside the per-jar guard, so a test can make one jar's handling throw. */
    static volatile java.util.function.Consumer<File> perJarHookForTests;

    private static void guard(String args, boolean[] failClosed) {
        File serverRoot = ((args != null && !args.isBlank()) ? new File(args.trim()) : new File("."))
                .getAbsoluteFile();
        File guardFolder = new File(serverRoot, "guardio");
        failClosed[0] = Boolean.parseBoolean(prop(guardFolder, "fail-closed", "true"));
        if (crashHookForTests != null) {
            crashHookForTests.run();
        }
        SelfIntegrity.Status selfSt = SelfIntegrity.check(guardFolder, true);
        if (selfSt == SelfIntegrity.Status.TAMPERED) {
            String mode = prop(guardFolder, "self-protect", "warn").trim();
            logRed("SELF-INTEGRITY: Guardio's own jar or its record changed (possible tamper / injection): "
                    + SelfIntegrity.lastReason());
            if (!mode.equalsIgnoreCase("off")) {
                if (mode.equalsIgnoreCase("refuse")) {
                    logRed("self-protect=refuse - refusing to start. If YOU updated Guardio run "
                            + "'java -jar <guardio jar> --accept-self'.");
                    System.exit(3);
                }
                if (!SelfIntegrity.lockedDown()) { // the launcher may already have locked + alerted
                    SelfIntegrity.lockDown(SelfIntegrity.lastReason());
                    Notifier.send(prop(guardFolder, "discord-webhook", ""),
                            "🛑 **Guardio**: its own jar or record failed the integrity check - locked down "
                                    + "(no new jars trusted, no auto-heal).");
                }
            }
        }
        Vault vault = new Vault(guardFolder);
        ThreatFeed feed = ThreatFeed.load(guardFolder, prop(guardFolder, "threat-feed-url", ""));
        JarScanner scanner = new JarScanner(ENTRY_SIGS, CONTENT_SIGS, feed.pack());
        List<String> whitelist = Whitelist.load(guardFolder);
        List<String> roots = readRoots(guardFolder);
        List<String> devPlugins = DevPlugins.parse(prop(guardFolder, "dev-plugins", ""));
        SigSet sigset = SigSet.load(guardFolder, "agent", scanner);
        Run r = new Run(serverRoot, guardFolder, vault, scanner, sigset, whitelist);
        List<File> jars = Roots.listJars(serverRoot, roots, guardFolder);

        if (sigset.changed()) {
            // The rules changed (or this is the first pass with these rules): trust nothing scanned under old rules.
            log("signature set changed (fingerprint " + sigset.fingerprint().substring(0, 12)
                    + ") - re-scanning every jar and every vault copy.");
            for (String bad : SigSet.rescanVault(vault, scanner, guardFolder, whitelist)) {
                r.report.add("VAULT-COPY-INFECTED " + bad);
                logRed("vault copy now matches a signature, removed from the baseline: " + bad);
            }
        }

        for (File jar : jars) {
            String rel = Vault.rel(serverRoot, jar);
            Roots.Tier tier = Roots.tier(rel);
            String sha = null;
            try {
                sha = Hashing.sha256(jar);
                if (sha == null) {
                    throw new IOException("could not read/hash the file");
                }
                if (perJarHookForTests != null) {
                    perJarHookForTests.accept(jar);
                }
                guardJar(r, jar, rel, tier, sha, feed, devPlugins, guardFolder);
            } catch (Throwable t) {
                // FAIL CLOSED, per jar: one broken jar must neither abort the pass (leaving the rest unchecked)
                // nor be left in place to load.
                r.failed++;
                failClosedJar(r, jar, rel, tier, sha, t);
            }
        }

        log("pre-load done: scanned " + jars.size() + " jar(s) - mapped " + r.mapped + ", restored " + r.restored
                + ", blocked " + r.blocked + ", unchanged " + r.unchanged + ", unscannable " + r.failed
                + ", report-only " + r.reportOnly + ". Vault baseline: " + vault.size() + ".");
        writeReport(guardFolder, r.report);
        sigset.save();

        if (r.lockedInfected != null) {
            logRed("FATAL: infected jar that cannot be removed (it's locked / the running server jar): " + r.lockedInfected);
            logRed("Refusing to start. Replace it with a clean copy (re-download the server jar), then restart.");
            System.exit(1);
        }
    }

    private static void guardJar(Run r, File jar, String rel, Roots.Tier tier, String sha, ThreatFeed feed,
                                 List<String> devPlugins, File guardFolder) throws IOException {
        Vault vault = r.vault;
        if (feed.matches(jar, sha)) {
            // known-malware hash is authoritative - quarantine even if previously mapped/trusted
            found(r, jar, rel, tier, "known-malware hash (threat feed)");
            return;
        }
        if (tier != Roots.Tier.PLUGIN) {
            // libraries/, cache/, versions/, plugins/.paper-remapped/: signature + feed only, never heuristics, no vault copy
            if (r.sigset.isClean(sha)) {
                r.unchanged++;
                return;
            }
            List<String> reasons = ScanGate.strict(r.scanner, jar);
            if (reasons.isEmpty() || Whitelist.allows(jar.getName(), r.whitelist)) {
                if (reasons.isEmpty()) {
                    r.sigset.markClean(sha);
                }
                r.unchanged++;
            } else {
                found(r, jar, rel, tier, String.join("; ", reasons));
            }
            return;
        }
        if (vault.has(rel)) {
            if (sha.equals(vault.hash(rel))) {
                if (r.sigset.isClean(sha)) {
                    r.unchanged++;
                    return; // matches the mapped safe copy AND was scanned clean with the current rules
                }
                List<String> reasons = ScanGate.strict(r.scanner, jar);
                if (reasons.isEmpty() || Whitelist.allows(jar.getName(), r.whitelist)) {
                    // Trust given under older rules is re-earned: if the current heuristics flag it, it loses its
                    // vault entry and is reported as unverified (left in place, never auto-trusted again).
                    List<String> sus = Boolean.parseBoolean(prop(guardFolder, "heuristics", "true"))
                            && !Whitelist.allows(jar.getName(), r.whitelist) ? Heuristics.analyze(jar) : List.of();
                    if (!sus.isEmpty()) {
                        vault.evict(rel, new File(guardFolder, "untrusted-vault/" + rel + "." + System.currentTimeMillis()));
                        r.report.add("UNVERIFIED " + rel + " :: trust withdrawn :: " + String.join("; ", sus));
                        logRed("SUSPICIOUS under the current rules, trust withdrawn (NOT quarantined): " + rel + " -> "
                                + String.join("; ", sus) + " (review it, then /guardio trust " + jar.getName() + ")");
                        return;
                    }
                    if (reasons.isEmpty()) {
                        r.sigset.markClean(sha);
                    }
                    r.unchanged++;
                    return;
                }
                // trusted earlier, but the current rules flag it: the vault copy is the same bytes - never restore it
                vault.evict(rel, new File(guardFolder, "quarantine-vault/" + rel + "." + System.currentTimeMillis() + ".infected"));
                found(r, jar, rel, tier, String.join("; ", reasons) + " (was trusted; flagged by the current rules)");
                return;
            }
            // Developer plugin the operator rebuilds themselves: re-baseline instead of reverting it,
            // as long as it carries no malware signature (a feed hit was already handled above).
            if (DevPlugins.matches(jar.getName(), devPlugins)) {
                List<String> dr = ScanGate.strict(r.scanner, jar);
                if (dr.isEmpty()) {
                    if (vault.trust(jar, rel, sha)) {
                        r.sigset.markClean(sha);
                        r.mapped++;
                        r.report.add("DEV-REMAP " + rel);
                        log("dev-plugin updated -> re-baselined: " + rel);
                        return;
                    }
                    // re-baseline refused (locked down / tampered entry): treat it as a changed jar below
                }
                // else: the dev build actually tripped a signature (or could not be scanned) - quarantine it.
            }
            if (quarantine(jar, rel, r.quarantine) && restoreVerified(r, rel, jar)) {
                r.restored++;
                r.report.add("RESTORED " + rel);
                logRed("RESTORED " + rel + " - differed from mapped copy (threat blocked)");
            } else {
                r.lockedInfected = rel;
                r.report.add("LOCKED-CHANGED " + rel);
            }
            return;
        }
        List<String> reasons = ScanGate.strict(r.scanner, jar);
        boolean sig = !reasons.isEmpty() && !Whitelist.allows(jar.getName(), r.whitelist);
        if (sig) {
            found(r, jar, rel, tier, String.join("; ", reasons));
        } else {
            // A suspicious new plugin is NOT baselined: once trusted it would never be reported again.
            List<String> sus = rel.startsWith("plugins")
                    && Boolean.parseBoolean(prop(guardFolder, "heuristics", "true"))
                    && !Whitelist.allows(jar.getName(), r.whitelist) ? Heuristics.analyze(jar) : List.of();
            if (!sus.isEmpty()) {
                r.report.add("UNVERIFIED " + rel + " :: " + String.join("; ", sus));
                logRed("SUSPICIOUS new plugin NOT trusted automatically: " + rel + " -> "
                        + String.join("; ", sus) + " (review it, then /guardio trust " + jar.getName() + ")");
            } else if (vault.trust(jar, rel, sha)) {
                r.mapped++;
                if (reasons.isEmpty()) {
                    r.sigset.markClean(sha);
                }
                r.report.add("MAPPED " + rel + (reasons.isEmpty() ? "" : " (whitelisted)"));
            }
        }
    }

    /** An infected jar was found: Paper's libraries are only reported, everything else is moved aside. */
    private static void found(Run r, File jar, String rel, Roots.Tier tier, String why) {
        if (tier == Roots.Tier.LIBRARY) {
            r.reportOnly++;
            r.report.add("REPORT-ONLY " + rel + " :: " + why);
            logRed("INFECTED library (report only, NOT moved - Paper's own files): " + rel + " -> " + why
                    + ". Delete it so Paper downloads a clean copy.");
            return;
        }
        if (quarantine(jar, rel, r.quarantine)) {
            r.blocked++;
            r.report.add("BLOCKED " + rel + " :: " + why);
            logRed("BLOCKED infected jar " + rel + " -> " + why);
        } else {
            r.lockedInfected = rel; // can't remove it (running server jar) -> abort after the pass
            r.report.add("LOCKED-INFECTED " + rel + " :: " + why);
            logRed("CANNOT remove infected (locked) jar: " + rel + " -> " + why);
        }
    }

    /** The jar could not be scanned (error, out of memory, unreadable): move it aside, or restore the vault copy. */
    private static void failClosedJar(Run r, File jar, String rel, Roots.Tier tier, String sha, Throwable t) {
        String why = "could not be scanned (" + t.getClass().getSimpleName()
                + (t.getMessage() != null ? ": " + t.getMessage() : "") + ")";
        try {
            if (tier == Roots.Tier.LIBRARY) {
                r.reportOnly++;
                r.report.add("REPORT-ONLY " + rel + " :: " + why);
                logRed("library " + rel + " " + why + " - report only (Paper's own file, not moved).");
                return;
            }
            if (!quarantine(jar, rel, r.quarantine)) {
                r.lockedInfected = rel;
                r.report.add("LOCKED-UNSCANNABLE " + rel + " :: " + why);
                logRed("CANNOT move aside (locked) jar that " + why + ": " + rel);
                return;
            }
            r.blocked++;
            r.report.add("BLOCKED-UNSCANNABLE " + rel + " :: " + why);
            logRed("FAIL-CLOSED: " + rel + " " + why + " - moved to guardio/quarantine, NOT loaded.");
            if (tier == Roots.Tier.PLUGIN && r.vault.has(rel) && (sha == null || !sha.equals(r.vault.hash(rel)))
                    && restoreVerified(r, rel, jar)) {
                r.restored++;
                r.report.add("RESTORED " + rel);
                logRed("RESTORED " + rel + " from the vault.");
            }
        } catch (Throwable t2) {
            r.lockedInfected = rel;
            logRed("fail-closed handling of " + rel + " itself failed: " + t2);
        }
    }

    /** Copies the vault copy back only if the copy still matches its recorded hash AND scans clean. */
    private static boolean restoreVerified(Run r, String rel, File jar) {
        if (!r.vault.has(rel)) {
            return true; // nothing to restore (already quarantined); not a failure
        }
        String want = r.vault.hash(rel);
        if (want == null || !want.equals(Hashing.sha256(r.vault.file(rel)))) {
            logRed("vault copy of " + rel + " no longer matches its recorded hash - NOT restoring it.");
            return true; // the jar is already moved aside; leave the slot empty rather than load a doubtful file
        }
        if (!restore(r.vault, rel, jar)) {
            return false;
        }
        if (!ScanGate.strict(r.scanner, jar, 1, 0).isEmpty() && !Whitelist.allows(jar.getName(), r.whitelist)) {
            logRed("the vault copy of " + rel + " does not scan clean - removed again.");
            quarantine(jar, rel, r.quarantine);
        }
        return true;
    }

    private static String prop(File guardFolder, String key, String def) {
        File f = new File(guardFolder, "guardio.properties");
        if (f.isFile()) {
            try (InputStream in = new FileInputStream(f)) {
                Properties p = new Properties();
                p.load(in);
                return p.getProperty(key, def);
            } catch (IOException ignored) {
                // default below
            }
        }
        return def;
    }

    private static List<String> readRoots(File guardFolder) {
        File f = new File(guardFolder, "scan-roots.txt");
        if (f.isFile()) {
            List<String> out = new ArrayList<>();
            try {
                for (String line : Files.readAllLines(f.toPath())) {
                    String s = line.trim();
                    if (!s.isEmpty() && !s.startsWith("#")) {
                        out.add(s);
                    }
                }
            } catch (IOException ignored) {
                // fall through to defaults
            }
            if (!out.isEmpty()) {
                return Roots.effective(out);
            }
        }
        return Roots.effective(Roots.DEFAULTS);
    }

    private static boolean quarantine(File jar, String rel, File quarantineDir) {
        try {
            File dest = new File(quarantineDir, rel + "." + System.currentTimeMillis() + ".infected");
            File parent = dest.getParentFile();
            if (parent != null) {
                parent.mkdirs();
            }
            Files.move(jar.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING);
            return true;
        } catch (IOException ex) {
            return false; // locked (e.g. the running server jar)
        }
    }

    private static boolean restore(Vault vault, String rel, File jar) {
        if (!vault.has(rel)) {
            return true; // nothing to restore (already quarantined); not a failure
        }
        try {
            Files.copy(vault.file(rel).toPath(), jar.toPath(), StandardCopyOption.REPLACE_EXISTING);
            return true;
        } catch (IOException ex) {
            return false;
        }
    }

    private static void writeReport(File guardFolder, List<String> report) {
        if (report.isEmpty()) {
            return;
        }
        guardFolder.mkdirs();
        try {
            Files.write(new File(guardFolder, "agent-report.txt").toPath(), report);
        } catch (IOException ignored) {
            // best effort
        }
    }

    private static void log(String msg) {
        System.out.println("[Guardio-Agent] " + msg);
    }

    private static void logRed(String msg) {
        System.out.println(RED + "[Guardio-Agent] " + msg + RESET);
    }
}

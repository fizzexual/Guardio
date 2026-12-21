package com.fizz.pluginguard;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Self-tamper detection. Records this jar's SHA-256 on the first (clean) run in {@code guardio/guardio.self}
 * and verifies it on every run from all three layers (launcher, agent, plugin). If the {@code pluginstatstrack}
 * -style infector injects classes into Guardio's own jar, the bytes change and this trips.
 *
 * <p>The record is signed with the HMAC key from {@link StateKey} (kept outside the server folder), so malware
 * cannot make the record match a tampered jar by rewriting {@code guardio.self}. A record whose signature is
 * wrong, an unsigned record on an install that already has a key, and a record that was deleted from an
 * established install all count as {@link Status#TAMPERED}.</p>
 *
 * <p><b>What TAMPERED does:</b> the launcher/agent call {@link #lockDown} (unless {@code self-protect=off}).
 * Locked down, Guardio still scans, quarantines and restores from the signed vault, but it does not trust or map
 * anything new, does not auto-heal, and says so on every scan. In {@code refuse} mode it also refuses to start.
 * The record is NOT re-baselined automatically any more: accept a legitimate update on purpose with
 * {@code java -jar guardio.jar --accept-self}.</p>
 *
 * <p><b>Honest scope:</b> this stops the AUTOMATED malware this plugin fights. It does NOT stop a targeted human
 * who controls the box and can patch the check out, or any process that can read the key in the home folder.
 * Mode {@code self-protect}: {@code off|warn|refuse}.</p>
 */
final class SelfIntegrity {

    enum Status { OK, FIRST_RUN, TAMPERED, UNKNOWN }

    /** System property that carries the lock across class loaders (the plugin has its own copy of this class). */
    static final String LOCK_PROPERTY = "guardio.locked";

    private static volatile boolean locked;
    private static volatile String lastReason = "";

    private SelfIntegrity() {
    }

    /** True once a layer decided Guardio's own jar can no longer be trusted. Readable from any layer. */
    static boolean lockedDown() {
        // the gate's latch cannot be unset; the property can, so it only carries the lock to where the latch is not
        return locked || Boolean.getBoolean(LOCK_PROPERTY) || latched();
    }

    private static boolean latched() {
        try {
            return com.fizz.pluginguard.rt.Gate.locked();
        } catch (LinkageError olderAgent) {
            return false; // an agent jar from before the latch is on the bootstrap path
        }
    }

    /** Enters locked mode for this JVM (and, through the system property, for the launcher's child JVM + plugin). */
    static void lockDown(String reason) {
        locked = true;
        System.setProperty(LOCK_PROPERTY, "true");
        try {
            if (com.fizz.pluginguard.rt.Gate.class.getClassLoader() == null) {
                com.fizz.pluginguard.rt.Gate.lock(); // the JVM-wide gate is installed: latch it for good
            }
        } catch (LinkageError olderAgent) {
            // no latch to set; the property above still carries the lock
        }
        StateLog.red("LOCKED DOWN: " + reason + " - no new jar is trusted or mapped, no auto-heal, until the Guardio "
                + "jar is verified. If you updated Guardio yourself, run: java -jar guardio.jar --accept-self");
    }

    /** Clears the lock (tests only). */
    static void unlockForTests() {
        locked = false;
        System.clearProperty(LOCK_PROPERTY);
    }

    /** Why the last {@link #check} returned TAMPERED. */
    static String lastReason() {
        return lastReason;
    }

    /** The jar these classes were loaded from (the launcher's root jar, or the in-server plugin copy). */
    static File ownJar() {
        try {
            return new File(SelfIntegrity.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        } catch (Exception ex) {
            return null;
        }
    }

    /** Verifies this jar against the recorded baseline. {@code record}=true establishes it on first run. */
    static Status check(File guardHome, boolean record) {
        return check(guardHome, record, ownJar());
    }

    /** {@link #check(File, boolean)} for an explicit jar (the tests use this). */
    static Status check(File guardHome, boolean record, File self) {
        if (self == null || !self.isFile()) {
            return Status.UNKNOWN;
        }
        String h = Hashing.sha256(self);
        if (h == null) {
            return Status.UNKNOWN;
        }
        File root = guardHome.getAbsoluteFile().getParentFile();
        File base = new File(guardHome, "guardio.self");
        try {
            if (!base.isFile()) {
                // An install that already has a signed vault did not just start: a missing record there is a
                // deletion, not a first run. (A wiped guardio/ folder has no manifest, so it is a first run.)
                boolean established = new File(guardHome, "vault.manifest").exists();
                if (established) {
                    return tampered("guardio.self is missing on an established install (deleted?)");
                }
                if (record) {
                    write(guardHome, root, h);
                }
                return Status.FIRST_RUN;
            }
            String[] rec = Files.readString(base.toPath(), StandardCharsets.UTF_8).trim().split("\\R");
            String stored = rec[0].trim();
            byte[] key = root == null ? null : StateKey.load(root);
            if (rec.length < 2) {
                // Unsigned record from an older version. Accept it once, and sign it, only while there is no key yet.
                if (root != null && StateKey.exists(root)) {
                    return tampered("guardio.self is unsigned although the state key exists (record rewritten?)");
                }
                if (!h.equals(stored)) {
                    return tampered("the Guardio jar differs from its recorded hash");
                }
                if (record) {
                    write(guardHome, root, h); // sign it from now on
                }
                return Status.OK;
            }
            if (key == null) {
                return tampered("guardio.self is signed but the state key is missing");
            }
            String mac = rec[1].trim();
            if (!mac.startsWith("mac:") || !StateKey.same(StateKey.mac(key, "self\n" + stored), mac.substring(4))) {
                return tampered("guardio.self signature does not match (the record was rewritten)");
            }
            return h.equals(stored) ? Status.OK : tampered("the Guardio jar differs from its recorded hash");
        } catch (Exception ex) {
            return Status.UNKNOWN;
        }
    }

    private static Status tampered(String why) {
        lastReason = why;
        return Status.TAMPERED;
    }

    private static void write(File guardHome, File root, String hash) throws java.io.IOException {
        guardHome.mkdirs();
        byte[] key = root == null ? null : StateKey.load(root);
        if (key == null && root != null) {
            key = StateKey.create(root);
        }
        String text = key == null ? hash : hash + "\nmac:" + StateKey.mac(key, "self\n" + hash) + "\n";
        File base = new File(guardHome, "guardio.self");
        File tmp = new File(guardHome, "guardio.self.tmp");
        Files.writeString(tmp.toPath(), text, StandardCharsets.UTF_8);
        Files.move(tmp.toPath(), base.toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    }

    /** Re-records the baseline to the current jar (the operator accepted it, or {@code self-protect=off}). */
    static void rebaseline(File guardHome) {
        rebaseline(guardHome, ownJar());
    }

    static void rebaseline(File guardHome, File self) {
        if (self == null) {
            return;
        }
        String h = Hashing.sha256(self);
        if (h == null) {
            return;
        }
        try {
            write(guardHome, guardHome.getAbsoluteFile().getParentFile(), h);
        } catch (Exception ignored) {
            // best effort
        }
    }
}

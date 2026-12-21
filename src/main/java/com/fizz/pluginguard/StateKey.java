package com.fizz.pluginguard;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The secret that signs Guardio's own state (the vault manifest and {@code guardio.self}). It lives OUTSIDE the
 * server folder, at {@code <user.home>/.guardio/<first 16 hex of sha256(canonical server path)>.key}, so malware
 * that only writes inside the server folder can replace a jar and its vault copy but cannot produce a valid MAC.
 *
 * <p><b>Honest limit:</b> code running as the same OS user can read the key file. This stops file-dropping
 * infectors and anything confined to the server directory, not a process that goes looking in the home folder.</p>
 *
 * <p>Plain JDK only (the launcher and the agent use it before the server loads).</p>
 */
final class StateKey {

    private static final int KEY_BYTES = 32;

    private StateKey() {
    }

    /** {@code <user.home>/.guardio}; {@code user.home} is read on every call so tests can point it elsewhere. */
    static File keyDir() {
        return new File(System.getProperty("user.home", "."), ".guardio");
    }

    /** The key file for one server folder. */
    static File keyFile(File serverRoot) {
        return new File(keyDir(), id(serverRoot) + ".key");
    }

    /** First 16 hex chars of sha256(canonical server path). */
    static String id(File serverRoot) {
        String path;
        try {
            path = serverRoot.getCanonicalPath();
        } catch (IOException ex) {
            path = serverRoot.getAbsolutePath();
        }
        path = path.replace('\\', '/');
        if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
            path = path.toLowerCase(Locale.ROOT); // Windows paths are case-insensitive
        }
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(path.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 8; i++) {
                sb.append(Character.forDigit((d[i] >> 4) & 0xF, 16)).append(Character.forDigit(d[i] & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** The key, or null if there is none (or it is unreadable / the wrong size). */
    static byte[] load(File serverRoot) {
        File f = keyFile(serverRoot);
        if (!f.isFile()) {
            return null;
        }
        try {
            byte[] k = Files.readAllBytes(f.toPath());
            return k.length == KEY_BYTES ? k : null;
        } catch (IOException ex) {
            return null;
        }
    }

    /** True if a key file exists, even a broken one. */
    static boolean exists(File serverRoot) {
        return keyFile(serverRoot).exists();
    }

    /**
     * Creates the key (32 random bytes, owner-only where the OS allows it). Returns the key, or null if it cannot
     * be written. If a valid key appeared meanwhile it is returned instead of being overwritten.
     */
    static byte[] create(File serverRoot) {
        File dir = keyDir();
        File f = keyFile(serverRoot);
        try {
            Files.createDirectories(dir.toPath());
            restrict(dir.toPath(), true);
            byte[] k = new byte[KEY_BYTES];
            new SecureRandom().nextBytes(k);
            Path p = f.toPath();
            try {
                try {
                    Files.createFile(p, PosixFilePermissions.asFileAttribute(
                            PosixFilePermissions.fromString("rw-------")));
                } catch (UnsupportedOperationException notPosix) {
                    Files.createFile(p);
                }
            } catch (FileAlreadyExistsException exists) {
                byte[] have = load(serverRoot);
                if (have != null) {
                    return have;
                }
                // a broken file is in the way: nothing trusted can rely on it, so replace it
                Files.deleteIfExists(p);
                Files.createFile(p);
            }
            restrict(p, false);
            try (OutputStream out = Files.newOutputStream(p, StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING)) {
                out.write(k);
            }
            return k;
        } catch (Exception ex) {
            StateLog.red("could not create the state key " + f + " (" + ex + ") - vault and self-record protection is OFF");
            return null;
        }
    }

    /** Best effort: owner-only access. POSIX permissions, or a single-owner ACL on Windows. */
    private static void restrict(Path p, boolean dir) {
        try {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(dir ? "rwx------" : "rw-------"));
            return;
        } catch (UnsupportedOperationException | IOException ignored) {
            // not POSIX
        }
        try {
            AclFileAttributeView acl = Files.getFileAttributeView(p, AclFileAttributeView.class);
            if (acl == null) {
                return;
            }
            UserPrincipal owner = acl.getOwner();
            AclEntry mine = AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(owner)
                    .setPermissions(EnumSet.allOf(AclEntryPermission.class)).build();
            acl.setAcl(List.of(mine));
        } catch (Exception ignored) {
            // leave the inherited permissions; the key still sits outside the server folder
        }
    }

    /** HMAC-SHA256 as lowercase hex. */
    static String mac(byte[] key, String data) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            byte[] d = m.doFinal(data.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** Constant-time compare of two hex MACs. */
    static boolean same(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}

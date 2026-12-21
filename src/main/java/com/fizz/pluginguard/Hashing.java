package com.fizz.pluginguard;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;

/** SHA-256 of a file, used for the integrity baseline. Returns null if the file can't be read. */
final class Hashing {

    private Hashing() {
    }

    static String sha256(File f) {
        return hex(f, "SHA-256");
    }

    /** SHA-256 from a given provider (one taken before any plugin could register its own); null if unreadable. */
    static String sha256(File f, java.security.Provider provider) {
        try (InputStream in = new BufferedInputStream(new FileInputStream(f))) {
            MessageDigest md = MessageDigest.getInstance("SHA-256", provider);
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
            }
            return java.util.HexFormat.of().formatHex(md.digest());
        } catch (IOException | java.security.GeneralSecurityException e) {
            return null;
        }
    }

    /** Lower-case hex digest of a file ("SHA-256", "SHA-1", "SHA-512"); null if it can't be read. */
    static String hex(File f, String algo) {
        try (InputStream in = new BufferedInputStream(new FileInputStream(f))) {
            MessageDigest md = MessageDigest.getInstance(algo);
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
            }
            StringBuilder sb = new StringBuilder();
            for (byte b : md.digest()) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception ex) {
            return null;
        }
    }
}

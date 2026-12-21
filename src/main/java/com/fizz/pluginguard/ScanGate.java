package com.fizz.pluginguard;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * Fail-closed wrapper around {@link JarScanner#scan}. A jar that cannot be scanned (unreadable after retries,
 * corrupt, out of memory, any scanner error) is NOT "skipped this scan" - it comes back as a hit, so every layer
 * treats it like malware: quarantined, or restored from the vault. Retries only cover a transient lock.
 * Pure JDK so the launcher and the pre-load agent can use it.
 */
final class ScanGate {

    static final String PREFIX = "unscannable (fail-closed)";

    private ScanGate() {
    }

    static List<String> strict(JarScanner scanner, File jar) {
        return strict(scanner, jar, 3, 400);
    }

    static List<String> strict(JarScanner scanner, File jar, int tries, long pauseMs) {
        String last = "no result";
        for (int i = 0; i < Math.max(1, tries); i++) {
            try {
                List<String> r = scanner.scan(jar);
                if (!JarScanner.unreadableOnly(r)) {
                    return r;
                }
                last = r.get(0);
            } catch (OutOfMemoryError oom) {
                last = "out of memory while scanning";
                break; // a retry would only fail the same way
            } catch (Throwable t) {
                last = t.getClass().getSimpleName() + (t.getMessage() != null ? ": " + t.getMessage() : "");
            }
            if (i < tries - 1 && pauseMs > 0) {
                try {
                    Thread.sleep(pauseMs);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
        return new ArrayList<>(List.of(PREFIX + ": " + last));
    }

    static boolean isUnscannable(List<String> reasons) {
        return !reasons.isEmpty() && reasons.get(0).startsWith(PREFIX);
    }
}

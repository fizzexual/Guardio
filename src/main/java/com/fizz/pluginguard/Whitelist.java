package com.fizz.pluginguard;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

/**
 * A plain-text allow-list at {@code guardio/whitelist.txt} — one exact jar file name per line
 * ({@code #} comments allowed; see {@link NameList}). A jar whose name matches is never signature-flagged (it's
 * still integrity-checked once mapped). Plain text so the pre-server agent can read it without a YAML parser.
 */
final class Whitelist {

    private Whitelist() {
    }

    static List<String> load(File guardFolder) {
        List<String> out = new ArrayList<>();
        File f = new File(guardFolder, "whitelist.txt");
        if (f.isFile()) {
            try {
                for (String line : Files.readAllLines(f.toPath())) {
                    String t = line.trim();
                    if (t.isEmpty() || t.startsWith("#")) {
                        continue;
                    }
                    String s = NameList.clean(t, "whitelist.txt");
                    if (s != null) {
                        out.add(s);
                    }
                }
            } catch (IOException ignored) {
                // missing/unreadable whitelist just means "nothing whitelisted"
            }
        }
        return out;
    }

    static boolean allows(String jarName, List<String> whitelist) {
        return NameList.matches(jarName, whitelist);
    }

    /** Appends a name/fragment to the whitelist file (creating it if needed). */
    static void add(File guardFolder, String entry) throws IOException {
        if (NameList.clean(entry, "whitelist.txt") == null) {
            throw new IllegalArgumentException("not an exact jar file name: '" + entry + "'");
        }
        guardFolder.mkdirs();
        File f = new File(guardFolder, "whitelist.txt");
        String line = entry.trim() + System.lineSeparator();
        Files.write(f.toPath(), line.getBytes(),
                java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
    }
}

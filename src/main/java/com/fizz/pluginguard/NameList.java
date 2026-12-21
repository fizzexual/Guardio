package com.fizz.pluginguard;

import java.util.List;
import java.util.Locale;

/**
 * Shared rules for the operator lists (whitelist.txt, dev-plugins): an entry is one exact jar file name,
 * compared case-insensitively. {@code Hyblock} and {@code Hyblock.jar} both mean the file {@code Hyblock.jar}.
 * There is no substring or wildcard matching: an entry that is empty, {@code .}, {@code *}, holds a path
 * separator or a wildcard character is ignored (and logged), because it would otherwise exempt many jars.
 */
final class NameList {

    private NameList() {
    }

    /** The normalised entry, or null if it is not a plain file name (the reason is logged). */
    static String clean(String raw, String listName) {
        if (raw == null) {
            return null;
        }
        String t = raw.trim().toLowerCase(Locale.ROOT);
        if (t.isEmpty()) {
            return null; // blank lines are not worth a warning
        }
        if (t.equals(".") || t.equals("..") || t.equals("*") || t.indexOf('*') >= 0 || t.indexOf('?') >= 0
                || t.indexOf('/') >= 0 || t.indexOf('\\') >= 0 || t.indexOf('\0') >= 0) {
            StateLog.red(listName + ": ignoring the entry '" + raw.trim() + "' - it must be one exact jar file name "
                    + "(no path, '.', '*' or wildcard).");
            return null;
        }
        return t;
    }

    /** True if {@code fileName} is exactly one of the entries (with or without the .jar ending). */
    static boolean matches(String fileName, List<String> entries) {
        if (fileName == null || entries == null || entries.isEmpty()) {
            return false;
        }
        String n = fileName.toLowerCase(Locale.ROOT);
        int slash = Math.max(n.lastIndexOf('/'), n.lastIndexOf('\\'));
        if (slash >= 0) {
            n = n.substring(slash + 1);
        }
        if (n.isEmpty()) {
            return false;
        }
        for (String e : entries) {
            if (n.equals(e) || n.equals(e + ".jar")) {
                return true;
            }
        }
        return false;
    }
}

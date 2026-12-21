package com.fizz.pluginguard;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Decides which jars across the whole server are guarded: the top-level server jar(s) plus every {@code .jar}
 * under the configured roots (default {@code plugins} + {@code libraries}), scanned recursively. The guard's
 * own folder ({@code plugins/PluginGuard/}, i.e. the vault + quarantine) and the PluginGuard jar are excluded
 * so the guard never scans or restores itself.
 */
final class Roots {

    static final List<String> DEFAULTS = List.of("plugins", "libraries");

    private Roots() {
    }

    static List<File> listJars(File serverRoot, List<String> roots, File guardFolder) {
        List<File> out = new ArrayList<>();
        String guardPath = canon(guardFolder);
        File[] top = serverRoot.listFiles((d, n) -> n.toLowerCase(Locale.ROOT).endsWith(".jar"));
        if (top != null) {
            for (File f : top) {
                addIfOk(out, f, guardPath); // top-level server jar(s), e.g. purpur-1.21.11.jar
            }
        }
        for (String r : roots) {
            walk(new File(serverRoot, r), out, guardPath);
        }
        return out;
    }

    /** Executable files that are NOT jars (a stray .class, a native library, a script) under the scan roots. Paper
     *  never loads them as plugins, but a loader can - and they used to be invisible to every layer. */
    static final List<String> LOOSE_EXT = List.of(".class", ".so", ".dll", ".dylib", ".jnilib", ".exe", ".bat", ".cmd",
            ".ps1", ".vbs", ".sh");

    static List<File> listLoose(File serverRoot, List<String> roots, File guardFolder) {
        List<File> out = new ArrayList<>();
        String guardPath = canon(guardFolder);
        for (String r : (roots == null || roots.isEmpty()) ? DEFAULTS : roots) {
            walkLoose(new File(serverRoot, r), out, guardPath, 0);
        }
        return out;
    }

    private static void walkLoose(File d, List<File> out, String guardPath, int depth) {
        if (d == null || !d.isDirectory() || depth > 12 || canon(d).startsWith(guardPath)
                || java.nio.file.Files.isSymbolicLink(d.toPath())) {
            return;
        }
        File[] fs = d.listFiles();
        if (fs == null) {
            return;
        }
        for (File f : fs) {
            if (f.isDirectory()) {
                walkLoose(f, out, guardPath, depth + 1);
            } else {
                String n = f.getName().toLowerCase(Locale.ROOT);
                for (String ext : LOOSE_EXT) {
                    if (n.endsWith(ext)) {
                        out.add(f);
                        break;
                    }
                }
            }
        }
    }

    private static void walk(File d, List<File> out, String guardPath) {
        if (d == null || !d.isDirectory()) {
            return;
        }
        if (canon(d).startsWith(guardPath)) {
            return; // never descend into our own vault/quarantine
        }
        if (d.getName().equalsIgnoreCase(".paper-remapped")) {
            return; // Paper/Purpur internal remap cache — remapped duplicates, not real plugins
        }
        File[] fs = d.listFiles();
        if (fs == null) {
            return;
        }
        for (File f : fs) {
            if (f.isDirectory()) {
                walk(f, out, guardPath);
            } else if (f.getName().toLowerCase(Locale.ROOT).endsWith(".jar")) {
                addIfOk(out, f, guardPath);
            }
        }
    }

    private static void addIfOk(List<File> out, File f, String guardPath) {
        if (canon(f).startsWith(guardPath)) {
            return;
        }
        String n = f.getName().toLowerCase(Locale.ROOT);
        if ((n.contains("guardio") || n.contains("pluginguard")) && isSelf(f)) {
            return; // never scan/quarantine Guardio's own jar (root launcher or the plugins/ copy)
        }
        out.add(f);
    }

    private static volatile String selfSha;

    /** Guardio's own jar = byte-identical to the jar this class runs from. A name alone is not enough: malware
     *  called "guardio-addon.jar" used to be skipped by every layer. */
    static boolean isSelf(File f) {
        String mine = selfSha;
        if (mine == null) {
            try {
                File own = new File(Roots.class.getProtectionDomain().getCodeSource().getLocation().toURI());
                mine = own.isFile() ? Hashing.sha256(own) : "";
            } catch (Exception ex) {
                mine = "";
            }
            selfSha = mine;
        }
        if (mine == null || mine.isEmpty()) {
            return false;
        }
        return mine.equals(Hashing.sha256(f));
    }

    private static String canon(File f) {
        try {
            return f.getCanonicalPath();
        } catch (Exception ex) {
            return f.getAbsolutePath();
        }
    }
}

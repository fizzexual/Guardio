package com.fizz.pluginguard;

import org.bukkit.Bukkit;
import org.bukkit.plugin.Plugin;
import org.bukkit.plugin.PluginManager;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Acts on an infection the moment it is found while the server runs: finds the loaded plugin(s) that came from
 * the infected jar and disables them right away (main thread), force-clearing listeners, tasks, services,
 * channels and commands and interrupting threads that run its code. The jar itself is quarantined at the next
 * shutdown by the staged remediation, and by the launcher/agent on the next boot.
 *
 * <p>Honest limit: Java cannot kill a thread that ignores interrupt, nor undo what code already did before it
 * was disabled. {@code on-infection: shutdown} is the answer for operators who cannot accept that.</p>
 */
final class LiveResponse {

    enum Mode {
        DISABLE, SHUTDOWN, REPORT;

        static Mode parse(String s, Mode def) {
            if (s == null) {
                return def;
            }
            return switch (s.trim().toLowerCase(Locale.ROOT)) {
                case "disable" -> DISABLE;
                case "shutdown" -> SHUTDOWN;
                case "report" -> REPORT;
                default -> def;
            };
        }
    }

    /** One infected jar found by a scan. */
    record Hit(File jar, String rel, String sha, String why, Roots.Tier tier) {
    }

    /** What was done for one hit. */
    record Outcome(Hit hit, List<String> disabled, List<String> stillEnabled, int threadsInterrupted) {
    }

    private LiveResponse() {
    }

    /** Main thread only. Disables every loaded plugin that runs the hit's jar (never Guardio itself). */
    static Outcome disable(Plugin self, Hit hit) {
        List<String> disabled = new ArrayList<>();
        List<String> still = new ArrayList<>();
        int threads = 0;
        PluginManager pm = Bukkit.getPluginManager();
        String jarPlugin = hit.tier() == Roots.Tier.LIBRARY ? null : pluginNameIn(hit.jar());
        for (Plugin p : pm.getPlugins()) {
            if (p == self || !p.isEnabled() || !runsFrom(p, hit.jar(), jarPlugin)) {
                continue;
            }
            ClassLoader cl = p.getClass().getClassLoader();
            List<String> notes = new ArrayList<>();
            try {
                pm.disablePlugin(p);
            } catch (Throwable t) {
                self.getLogger().severe("disabling " + p.getName() + " threw " + t);
            }
            try {
                // whatever its onDisable left (or re-registered): listeners, tasks, services, channels, commands
                Reloader.forcedTeardown(p, notes);
            } catch (Throwable ignored) {
                // best effort; pm.disablePlugin already tore down what Bukkit tracks
            }
            threads += interruptThreads(cl);
            if (p.isEnabled()) {
                still.add(p.getName());
            } else {
                disabled.add(p.getName());
            }
        }
        return new Outcome(hit, disabled, still, threads);
    }

    /** True if plugin {@code p} was loaded from {@code jar} (same file, its .paper-remapped twin, or the same
     *  plugin name inside the jar, which also covers a jar that was replaced after the plugin loaded). */
    private static boolean runsFrom(Plugin p, File jar, String jarPluginName) {
        File loc = locationOf(p);
        if (loc != null) {
            if (sameFile(loc, jar)) {
                return true;
            }
            String a = loc.getPath().replace('\\', '/');
            String b = jar.getPath().replace('\\', '/');
            if ((a.contains("/.paper-remapped/") || b.contains("/.paper-remapped/"))
                    && loc.getName().equalsIgnoreCase(jar.getName())) {
                return true;
            }
        }
        return jarPluginName != null && jarPluginName.equalsIgnoreCase(p.getName());
    }

    private static File locationOf(Plugin p) {
        try {
            File f = Reloader.getFile(p);
            if (f != null) {
                return f;
            }
        } catch (Throwable ignored) {
            // fall back to the code source
        }
        try {
            return new File(p.getClass().getProtectionDomain().getCodeSource().getLocation().toURI());
        } catch (Throwable t) {
            return null;
        }
    }

    private static boolean sameFile(File a, File b) {
        try {
            return a.getCanonicalFile().equals(b.getCanonicalFile());
        } catch (Exception ex) {
            return a.getAbsoluteFile().equals(b.getAbsoluteFile());
        }
    }

    /** The {@code name:} in the jar's plugin.yml / paper-plugin.yml (read capped), or null. */
    static String pluginNameIn(File jar) {
        try (ZipFile z = new ZipFile(jar)) {
            for (String n : new String[] {"paper-plugin.yml", "plugin.yml"}) {
                ZipEntry e = z.getEntry(n);
                if (e == null) {
                    continue;
                }
                try (InputStream in = z.getInputStream(e)) {
                    String body = new String(in.readNBytes(1 << 20), StandardCharsets.UTF_8);
                    for (String line : body.split("\n")) {
                        String s = line.trim();
                        if (s.startsWith("name:")) {
                            return s.substring(5).trim().replaceAll("^['\"]|['\"]$", "");
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
            // unreadable jar: match by location only
        }
        return null;
    }

    private static final List<String> HOST_PREFIXES = List.of("java.", "jdk.", "sun.", "net.minecraft.",
            "org.bukkit.", "io.papermc.", "org.spigotmc.", "com.mojang.", "io.netty.", "it.unimi.", "org.apache.",
            "com.google.", "com.destroystokyo.");

    /** Interrupts threads that run the plugin's code (a frame whose class came from its classloader). */
    private static int interruptThreads(ClassLoader cl) {
        if (cl == null) {
            return 0;
        }
        int n = 0;
        try {
            for (Map.Entry<Thread, StackTraceElement[]> e : Thread.getAllStackTraces().entrySet()) {
                Thread t = e.getKey();
                if (t == Thread.currentThread() || !t.isAlive()) {
                    continue;
                }
                boolean mine = t.getContextClassLoader() == cl;
                for (StackTraceElement f : e.getValue()) {
                    if (mine) {
                        break;
                    }
                    String cn = f.getClassName();
                    if (HOST_PREFIXES.stream().anyMatch(cn::startsWith)) {
                        continue;
                    }
                    try {
                        mine = Class.forName(cn, false, cl).getClassLoader() == cl;
                    } catch (Throwable ignored) {
                        // not resolvable through this loader
                    }
                }
                if (mine) {
                    t.interrupt();
                    n++;
                }
            }
        } catch (Throwable ignored) {
            // best effort
        }
        return n;
    }
}

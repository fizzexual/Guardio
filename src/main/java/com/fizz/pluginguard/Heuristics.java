package com.fizz.pluginguard;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Report-only behavioral analysis. Scans class bytes for backdoor-like patterns and returns human-readable
 * suspicions - it NEVER causes a quarantine on its own (too prone to false positives, since legit plugins use
 * reflection/exec). A jar is reported when it shows two+ distinct red flags, the strong combination of runtime class
 * definition + remote code loading (the shape of the infector that hit this server), or a Java-agent entry in its
 * manifest (a Bukkit/Paper plugin never needs one; the pluginstatstrack infector re-enters through one).
 *
 * <p>A reported plugin is NOT auto-trusted into the vault: it stays "unverified" and is reported on every scan until
 * an operator runs {@code /guardio trust <jar>}.</p>
 */
final class Heuristics {

    private static final long MAX_CLASS_BYTES = 16L * 1024 * 1024;
    /** fractureiser injected its loader as a static method named "_" + 32 hex digits into the plugin's main class. */
    private static final Pattern HEX_METHOD = Pattern.compile("(?<![A-Za-z0-9_$])_[0-9a-f]{32}(?![A-Za-z0-9_$])");
    /** What a hidden string must look like to matter: a loader/exec class name, a URL, or a bare IPv4 address. */
    private static final Pattern RISKY_HIDDEN = Pattern.compile(
            "(?i)(classloader|defineclass|processbuilder|java\\.lang\\.runtime|https?://|\\b\\d{1,3}(\\.\\d{1,3}){3}\\b)");

    private Heuristics() {
    }

    static List<String> analyze(File jar) {
        boolean defineClass = false;
        boolean remoteFetch = false;
        boolean exec = false;
        boolean natives = false;
        String agentManifest = null;
        String hexMethod = null;
        String hidden = null;
        try (ZipFile zip = new ZipFile(jar)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (e.isDirectory()) {
                    continue;
                }
                String name = e.getName().replace('\\', '/');
                String lname = name.toLowerCase(Locale.ROOT);
                if (lname.endsWith(".so") || lname.endsWith(".dll") || lname.endsWith(".dylib")
                        || lname.endsWith(".jnilib")) {
                    natives = true;
                    continue;
                }
                if (lname.equals("meta-inf/manifest.mf")) {
                    String mf = read(zip, e);
                    if (mf != null) {
                        for (String line : mf.split("\\r?\\n")) {
                            String l = line.toLowerCase(Locale.ROOT);
                            if (l.startsWith("premain-class:") || l.startsWith("agent-class:")
                                    || l.startsWith("launcher-agent-class:")) {
                                agentManifest = line.trim();
                            }
                        }
                    }
                    continue;
                }
                if (!lname.endsWith(".class") || e.getSize() > MAX_CLASS_BYTES) {
                    continue;
                }
                byte[] raw = readBytes(zip, e);
                if (raw == null) {
                    continue;
                }
                String body = new String(raw, StandardCharsets.ISO_8859_1);
                if (hexMethod == null) {
                    java.util.regex.Matcher m = HEX_METHOD.matcher(body);
                    if (m.find()) {
                        hexMethod = m.group() + " in " + name;
                    }
                }
                if (hidden == null) {
                    for (String str : ByteStrings.decode(raw)) {
                        if (RISKY_HIDDEN.matcher(str).find()) {
                            hidden = "'" + printable(str) + "' in " + name;
                            break;
                        }
                    }
                }
                if (body.contains("defineClass")
                        && (body.contains("java/lang/invoke/MethodHandles") || body.contains("MethodHandles$Lookup")
                        || body.contains("java.lang.invoke.MethodHandles"))) {
                    defineClass = true;
                }
                // slash form = a direct call; dotted form = the class name handed to Class.forName (reflection)
                if (body.contains("java/net/URLClassLoader") || body.contains("java.net.URLClassLoader")
                        || ((body.contains("java/net/URL") || body.contains("java.net.URL"))
                        && (body.contains("openStream") || body.contains("openConnection")))) {
                    remoteFetch = true;
                }
                if (((body.contains("java/lang/Runtime") || body.contains("java.lang.Runtime")) && body.contains("exec"))
                        || body.contains("java/lang/ProcessBuilder") || body.contains("java.lang.ProcessBuilder")) {
                    exec = true;
                }
            }
        } catch (Exception ex) {
            return new ArrayList<>();
        }

        List<String> hits = new ArrayList<>();
        if (agentManifest != null) {
            hits.add("Java agent entry in the manifest (" + agentManifest + ") - plugins never need one");
        }
        if (defineClass) {
            hits.add("runtime class definition (MethodHandles.defineClass) - classic stager");
        }
        if (remoteFetch) {
            hits.add("remote class/code loading (URLClassLoader / URL.openStream)");
        }
        if (exec) {
            hits.add("OS command execution (Runtime.exec / ProcessBuilder)");
        }
        if (hexMethod != null) {
            hits.add("injected-looking method name " + hexMethod + " (fractureiser stage-0 shape)");
        }
        if (hidden != null) {
            hits.add("hides a loader/URL/IP string in a byte array: " + hidden);
        }
        if (natives) {
            hits.add("bundles native code (.so/.dll/.dylib)");
        }
        boolean strongCombo = defineClass && remoteFetch;
        boolean alone = agentManifest != null || hidden != null || hexMethod != null;
        return (hits.size() >= 2 || strongCombo || alone) ? hits : new ArrayList<>();
    }

    private static byte[] readBytes(ZipFile zip, ZipEntry e) {
        try (InputStream in = zip.getInputStream(e)) {
            byte[] b = in.readNBytes((int) MAX_CLASS_BYTES + 1);
            return b.length > MAX_CLASS_BYTES ? null : b;
        } catch (Exception ex) {
            return null;
        }
    }

    private static String printable(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            b.append(c >= 0x20 && c < 0x7f ? c : '?');
            if (b.length() >= 60) {
                b.append("...");
                break;
            }
        }
        return b.toString();
    }

    private static String read(ZipFile zip, ZipEntry e) {
        try (InputStream in = zip.getInputStream(e)) {
            return new String(in.readNBytes(4 << 20), StandardCharsets.ISO_8859_1); // capped: a zip bomb must not exhaust the heap
        } catch (Exception ex) {
            return null;
        }
    }
}

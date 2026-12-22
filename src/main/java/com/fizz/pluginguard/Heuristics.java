package com.fizz.pluginguard;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Report-only behavioral analysis. Scans class bytes for backdoor-like patterns and returns human-readable
 * suspicions - it NEVER causes a quarantine on its own (too prone to false positives, since legit plugins use
 * reflection/exec). What a class can do comes from its real calls ({@link ClassFacts}), not from words in it.
 *
 * <p>Reading from the web alone is no red flag: nearly every plugin checks for updates. It counts when the code that
 * fetches is <em>close</em> to code that runs commands or defines classes (same class, same package, or one uses the
 * other), which is what a dropper looks like. Running commands, defining classes, loading extra jars and bundled
 * native code are reported when a plugin does two of them, wherever they are. A class loader opened straight on a web
 * address, a Java-agent entry in the manifest (a Bukkit/Paper plugin never needs one; the pluginstatstrack infector
 * re-enters through one), and the two fractureiser shapes are reported on their own.</p>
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
        List<ClassFacts> classes = new ArrayList<>(); // only the ones that can do something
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
                ClassFacts f = ClassFacts.read(raw);
                if (f == null) {
                    f = fromText(name, body);
                }
                if (f.exec || f.define || f.loader || f.web || f.opensUrl || f.makesUrl) {
                    classes.add(f);
                }
            }
        } catch (Exception ex) {
            return new ArrayList<>();
        }

        for (ClassFacts f : classes) {
            if (f.opensUrl && !f.web) { // it opens a URL somebody else built: web access if a class it works with builds one
                f.web = classes.stream().anyMatch(o -> o.makesUrl && o.httpText && linked(f, o));
            }
        }
        ClassFacts exec = first(classes, f -> f.exec);
        ClassFacts define = first(classes, f -> f.define);
        ClassFacts loader = first(classes, f -> f.loader);
        ClassFacts webLoader = first(classes, f -> f.loader && f.makesUrl && f.httpText);
        String fetchAndRun = pair(classes, f -> f.web, f -> f.exec);
        String fetchAndDefine = pair(classes, f -> f.web, f -> f.define);

        List<String> hits = new ArrayList<>();
        if (agentManifest != null) {
            hits.add("Java agent entry in the manifest (" + agentManifest + ") - plugins never need one");
        }
        if (fetchAndDefine != null) {
            hits.add("downloads data next to code that defines classes at run time (" + fetchAndDefine + ") - classic stager");
        }
        if (fetchAndRun != null) {
            hits.add("downloads data next to code that runs OS commands (" + fetchAndRun + ")");
        }
        if (webLoader != null) {
            hits.add("loads code straight from a web address (" + webLoader.name + ")");
        }
        if (hexMethod != null) {
            hits.add("injected-looking method name " + hexMethod + " (fractureiser stage-0 shape)");
        }
        if (hidden != null) {
            hits.add("hides a loader/URL/IP string in a byte array: " + hidden);
        }
        List<String> powers = new ArrayList<>();
        if (exec != null) {
            powers.add("runs OS commands (" + exec.name + ")");
        }
        if (define != null) {
            powers.add("defines classes at run time (" + define.name + ")");
        }
        if (loader != null) {
            powers.add("loads extra jars (" + loader.name + ")");
        }
        if (natives) {
            powers.add("bundles native code (.so/.dll/.dylib)");
        }
        if (powers.size() >= 2) {
            hits.addAll(powers);
        }
        return hits;
    }

    /** The text search, for a class file {@link ClassFacts} cannot read: better a false alarm than a blind spot. */
    private static ClassFacts fromText(String entry, String body) {
        ClassFacts f = new ClassFacts();
        f.name = entry.replaceAll("\\.class$", "").replace('/', '.');
        f.define = body.contains("defineClass");
        f.loader = body.contains("java/net/URLClassLoader") || body.contains("java.net.URLClassLoader");
        f.web = (body.contains("java/net/URL") || body.contains("java.net.URL"))
                && (body.contains("openStream") || body.contains("openConnection"));
        f.exec = ((body.contains("java/lang/Runtime") || body.contains("java.lang.Runtime")) && body.contains("exec"))
                || body.contains("java/lang/ProcessBuilder") || body.contains("java.lang.ProcessBuilder");
        return f;
    }

    private static ClassFacts first(List<ClassFacts> all, Predicate<ClassFacts> what) {
        return all.stream().filter(what).findFirst().orElse(null);
    }

    /** Names a class (or two close ones) that does both things, null if there is none. */
    private static String pair(List<ClassFacts> all, Predicate<ClassFacts> one, Predicate<ClassFacts> other) {
        List<ClassFacts> others = all.stream().filter(other).toList();
        for (ClassFacts a : all) {
            if (!one.test(a)) {
                continue;
            }
            for (ClassFacts b : others) {
                if (a == b) {
                    return a.name;
                }
                if (linked(a, b) || a.packageName().equals(b.packageName())) {
                    return a.name + " + " + b.name;
                }
            }
        }
        return null;
    }

    private static boolean linked(ClassFacts a, ClassFacts b) {
        return a.uses.contains(b.internalName()) || b.uses.contains(a.internalName());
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

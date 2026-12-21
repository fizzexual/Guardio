package com.fizz.pluginguard;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/**
 * Signature scanner. Reads a jar (read-only — works even while the jar is loaded/locked) and flags it if any entry
 * path contains an "entry signature" (injected/hidden package), an entry is a known malware drop file, or any entry
 * body contains a "content signature" (e.g. the C2 host). Pure detection — never modifies the jar.
 *
 * <p>Deep scan: every entry is read (resources too, not only {@code .class}), in overlapping windows so a marker in a
 * huge class is still found; content markers match in any letter case, reversed, and Base64-encoded; gzip blobs are
 * unpacked and nested jars/zips (jar-in-jar, shaded libs) are opened up to {@value #MAX_DEPTH} levels; entry names
 * with Windows backslashes are normalised. A jar that would need more than {@value #BUDGET_MB} MB of unpacking is
 * reported instead of silently skipped (zip-bomb evasion).</p>
 */
final class JarScanner {

    private static final int MAX_REASONS = 10;
    private static final int MAX_DEPTH = 3;
    private static final long BUDGET_MB = 1024;
    private static final long BUDGET = BUDGET_MB * 1024 * 1024;
    private static final long MAX_NESTED = 128L * 1024 * 1024; // a nested jar/gzip is buffered up to this size
    private static final int WINDOW = 1 << 20;
    private static final int MAX_CLASS = 16 * 1024 * 1024; // classes up to this are buffered so byte-array strings can be rebuilt
    static final String UNREADABLE_PREFIX = "unreadable jar";

    /** True if the only "reason" is that the jar couldn't be read (transient lock/IO) — NOT a malware match. */
    static boolean unreadableOnly(List<String> reasons) {
        return reasons.size() == 1 && reasons.get(0).startsWith(UNREADABLE_PREFIX);
    }

    private final List<String> entrySignatures;    // lower-case path fragments
    private final List<String> fileSignatures;     // lower-case exact file names
    private final List<String[]> foldNeedles;      // {needle(lower), label} matched case-insensitively
    private final List<String[]> exactNeedles;     // {needle, label} matched as-is (Base64 is case-sensitive)
    private final int overlap;

    /** Bump when the scanning LOGIC changes (not only the rules) so every jar is re-scanned once. */
    /** Bump when the scanning OR the heuristics logic changes: a new value makes every layer re-check trusted jars. */
    static final int ENGINE_REV = 3;

    /** SHA-256 over the sorted active rules (entry paths, drop-file names, content needles) plus
     *  {@link #ENGINE_REV}. Changes whenever a rule is added or removed, built-in or from config. */
    String fingerprint() {
        java.util.TreeSet<String> lines = new java.util.TreeSet<>();
        for (String s : entrySignatures) {
            lines.add("E:" + s);
        }
        for (String s : fileSignatures) {
            lines.add("F:" + s);
        }
        for (String[] n : foldNeedles) {
            lines.add("C:" + n[0] + "|" + n[1]);
        }
        for (String[] n : exactNeedles) {
            lines.add("X:" + n[0] + "|" + n[1]);
        }
        lines.add("REV:" + ENGINE_REV);
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            for (String l : lines) {
                md.update(l.getBytes(StandardCharsets.UTF_8));
                md.update((byte) '\n');
            }
            StringBuilder sb = new StringBuilder();
            for (byte b : md.digest()) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    JarScanner(List<String> entrySignatures, List<String> contentSignatures) {
        this(entrySignatures, contentSignatures, RulePack.EMPTY);
    }

    /** Same, plus the entry/file/content rules of the signed rule pack. */
    JarScanner(List<String> entrySignatures, List<String> contentSignatures, RulePack rules) {
        this.entrySignatures = lower(Signatures.merge(Signatures.merge(Signatures.ENTRY, entrySignatures), rules.entries));
        this.fileSignatures = lower(Signatures.merge(Signatures.ENTRY_FILES, rules.files));
        this.foldNeedles = new ArrayList<>();
        this.exactNeedles = new ArrayList<>();
        int longest = 16;
        for (String sig : Signatures.merge(Signatures.merge(Signatures.CONTENT, contentSignatures), rules.contents)) {
            String s = sig.toLowerCase(Locale.ROOT);
            foldNeedles.add(new String[] {s, sig});
            foldNeedles.add(new String[] {new StringBuilder(s).reverse().toString(), sig + " (reversed)"});
            for (String b : base64Forms(sig)) {
                exactNeedles.add(new String[] {b, sig + " (Base64)"});
                longest = Math.max(longest, b.length());
            }
            longest = Math.max(longest, s.length());
        }
        this.overlap = longest;
    }

    /** Returns the list of matched-signature reasons (empty = no signature hit). */
    List<String> scan(File jar) {
        Set<String> reasons = new LinkedHashSet<>();
        long[] budget = {BUDGET};
        try (ZipFile zip = new ZipFile(jar)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements() && reasons.size() < MAX_REASONS) {
                ZipEntry e = entries.nextElement();
                if (e.isDirectory()) {
                    checkName("", e.getName(), reasons);
                    continue;
                }
                try (InputStream in = zip.getInputStream(e)) {
                    scanEntry("", e.getName(), in, 0, reasons, budget);
                }
            }
        } catch (IOException ex) {
            if (reasons.isEmpty()) {
                return new ArrayList<>(List.of(UNREADABLE_PREFIX + " (" + ex.getMessage() + ")"));
            }
        } catch (BudgetExceeded ex) {
            reasons.add("too large to scan fully (over " + BUDGET_MB + " MB unpacked - possible zip bomb)");
        }
        List<String> out = new ArrayList<>(reasons);
        return out.size() > MAX_REASONS ? out.subList(0, MAX_REASONS) : out;
    }

    /** Scans a loose (non-jar) file - a stray .class, native library or script - as one entry. */
    List<String> scanLoose(File f) {
        Set<String> reasons = new LinkedHashSet<>();
        try (InputStream in = new java.io.FileInputStream(f)) {
            scanEntry("", f.getName(), in, 0, reasons, new long[] {BUDGET});
        } catch (IOException ex) {
            return new ArrayList<>(List.of(UNREADABLE_PREFIX + " (" + ex.getMessage() + ")"));
        } catch (BudgetExceeded ex) {
            reasons.add("too large to scan fully (over " + BUDGET_MB + " MB unpacked - possible zip bomb)");
        }
        return new ArrayList<>(reasons);
    }

    private void scanEntry(String prefix, String rawName, InputStream in, int depth, Set<String> reasons, long[] budget)
            throws IOException {
        String name = rawName.replace('\\', '/');
        checkName(prefix, name, reasons);
        String where = prefix + name;
        String lname = name.toLowerCase(Locale.ROOT);

        InputStream buffered = in.markSupported() ? in : new java.io.BufferedInputStream(in, 8);
        buffered.mark(4);
        byte[] magic = buffered.readNBytes(4);
        buffered.reset();
        boolean zipLike = magic.length >= 4 && magic[0] == 'P' && magic[1] == 'K' && magic[2] == 3 && magic[3] == 4;
        boolean gzip = magic.length >= 2 && (magic[0] & 0xff) == 0x1f && (magic[1] & 0xff) == 0x8b;
        boolean nestedByName = lname.endsWith(".jar") || lname.endsWith(".zip");

        if ((zipLike || gzip || nestedByName) && depth < MAX_DEPTH) {
            byte[] data = readCapped(buffered, MAX_NESTED, budget);
            scanBytes(where, data, reasons);
            if (data.length > MAX_NESTED) {
                return; // too big to unpack; its raw bytes were still searched
            }
            if (gzip) {
                try (InputStream g = new GZIPInputStream(new ByteArrayInputStream(data))) {
                    scanEntry(where + "!", "(gzip)", g, depth + 1, reasons, budget);
                } catch (IOException ignored) {
                    // not really gzip
                }
            } else if (zipLike) {
                try (ZipInputStream z = new ZipInputStream(new ByteArrayInputStream(data))) {
                    ZipEntry n;
                    while ((n = z.getNextEntry()) != null && reasons.size() < MAX_REASONS) {
                        if (n.isDirectory()) {
                            checkName(where + "!", n.getName(), reasons);
                        } else {
                            scanEntry(where + "!", n.getName(), z, depth + 1, reasons, budget);
                        }
                    }
                } catch (IOException ignored) {
                    // a broken nested archive is not evidence of anything; its raw bytes were searched
                }
            }
            return;
        }
        if (lname.endsWith(".class")) {
            byte[] head = buffered.readNBytes(MAX_CLASS + 1);
            if (head.length <= MAX_CLASS) {
                spend(budget, head.length);
                scanBytes(where, head, reasons);
                for (String s : ByteStrings.decode(head)) {
                    match(where + " (string built from a byte array)", s, reasons);
                }
                return;
            }
            // oversized class: plain windowed search over the whole thing, head included
            scanStream(where, new java.io.SequenceInputStream(new ByteArrayInputStream(head), buffered), reasons, budget);
            return;
        }
        scanStream(where, buffered, reasons, budget);
    }

    private void checkName(String prefix, String rawName, Set<String> reasons) {
        String name = rawName.replace('\\', '/');
        String lower = name.toLowerCase(Locale.ROOT);
        for (String sig : entrySignatures) {
            if (!sig.isEmpty() && lower.contains(sig)) {
                reasons.add("injected path: " + prefix + name);
                return;
            }
        }
        String base = lower.substring(lower.lastIndexOf('/') + 1);
        if (fileSignatures.contains(base)) {
            reasons.add("malware drop file: " + prefix + name);
        }
    }

    /** Searches a stream in overlapping windows (no size limit, no full buffering). */
    private void scanStream(String where, InputStream in, Set<String> reasons, long[] budget) throws IOException {
        byte[] buf = new byte[WINDOW + overlap];
        int carry = 0;
        while (true) {
            int n = in.readNBytes(buf, carry, WINDOW);
            if (n <= 0) {
                if (carry > 0) {
                    match(where, new String(buf, 0, carry, StandardCharsets.ISO_8859_1), reasons);
                }
                return;
            }
            spend(budget, n);
            int len = carry + n;
            match(where, new String(buf, 0, len, StandardCharsets.ISO_8859_1), reasons);
            carry = Math.min(overlap, len);
            System.arraycopy(buf, len - carry, buf, 0, carry);
            if (n < WINDOW) {
                return;
            }
        }
    }

    private void scanBytes(String where, byte[] data, Set<String> reasons) {
        try {
            scanStream(where, new ByteArrayInputStream(data), reasons, new long[] {Long.MAX_VALUE});
        } catch (IOException ignored) {
            // in-memory stream
        }
    }

    private void match(String where, String window, Set<String> reasons) {
        // ISO-8859-1 maps bytes 1:1, so ASCII signature substrings match reliably in bytecode.
        String folded = window.toLowerCase(Locale.ROOT);
        for (String[] n : foldNeedles) {
            if (folded.contains(n[0])) {
                reasons.add("malware string '" + n[1] + "' in " + where);
            }
        }
        for (String[] n : exactNeedles) {
            if (window.contains(n[0])) {
                reasons.add("malware string '" + n[1] + "' in " + where);
            }
        }
    }

    private static byte[] readCapped(InputStream in, long cap, long[] budget) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] b = new byte[64 * 1024];
        int n;
        long total = 0;
        while ((n = in.read(b)) > 0) {
            spend(budget, n);
            total += n;
            if (total <= cap + 1) {
                out.write(b, 0, n);
            }
        }
        return out.toByteArray();
    }

    private static void spend(long[] budget, long n) {
        budget[0] -= n;
        if (budget[0] < 0) {
            throw new BudgetExceeded();
        }
    }

    /** The parts of a string's Base64 text that do not depend on the bytes around it (all 3 byte alignments). */
    static List<String> base64Forms(String sig) {
        List<String> out = new ArrayList<>();
        byte[] s = sig.getBytes(StandardCharsets.ISO_8859_1);
        for (int pad = 0; pad < 3; pad++) {
            byte[] buf = new byte[pad + s.length];
            System.arraycopy(s, 0, buf, pad, s.length);
            String enc = Base64.getEncoder().withoutPadding().encodeToString(buf);
            int start = pad == 0 ? 0 : 4;                      // first group mixes padding bytes with the marker
            int fullGroups = (pad + s.length) / 3;
            int end = fullGroups * 4;                          // a trailing partial group depends on what follows
            if (end - start >= 8) {
                out.add(enc.substring(start, end));
            }
        }
        return out;
    }

    private static List<String> lower(List<String> in) {
        List<String> out = new ArrayList<>();
        for (String s : in) {
            out.add(s.replace('\\', '/').toLowerCase(Locale.ROOT));
        }
        return out;
    }

    private static final class BudgetExceeded extends RuntimeException {
        BudgetExceeded() {
            super(null, null, false, false);
        }
    }
}

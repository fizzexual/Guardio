package com.fizz.pluginguard;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Signed malware rule pack: lets new detections reach every server without a new Guardio jar.
 *
 * <p>The pack is a UTF-8 text file, one rule per line:</p>
 * <pre>
 * version:3              (required, exactly once; must be higher than the cached pack's)
 * entry:javassist/ws/    jar entry path contains this fragment
 * file:libwebgl64.jar    jar entry with exactly this file name (any folder)
 * content:somec2.example string inside any entry (any case, reversed, Base64, in nested jars)
 * sha256:&lt;64 hex&gt;        whole-jar SHA-256
 * sha1:&lt;40 hex&gt;          whole-jar SHA-1
 * # comment
 * </pre>
 * A bare 64-hex line is read as a sha256 rule (the old threat-feed format). Unknown {@code kind:} lines are skipped
 * so an older Guardio keeps working with a newer pack.
 *
 * <p>A pack is accepted only with a valid detached Ed25519 signature ({@code <name>.sig}, Base64) made with the
 * private key that belongs to {@link #PUBLIC_KEY_B64}. It must be fetched over https, and its version must be
 * higher than the cached copy's (no rollback). Anything else keeps the last good cached copy. The cached copy
 * is verified again every time it is loaded, so editing the cache on disk gains nothing.</p>
 */
final class RulePack {

    /** Ed25519 public key (X.509 / SubjectPublicKeyInfo, Base64). The matching private key never leaves the owner. */
    static final String PUBLIC_KEY_B64 = "MCowBQYDK2VwAyEAAOduNuvvGCgkVGYN5RznHeuvhxAe1rqoi04ZDBN687w=";

    static final String DEFAULT_URL = "https://raw.githubusercontent.com/fizzexual/Guardio/main/docs/rules/guardio-rules.txt";

    static final String PACK_FILE = "guardio-rules.txt";
    static final int MAX_PACK_BYTES = 2 * 1024 * 1024;
    private static final int MAX_SIG_BYTES = 4096;
    private static final int MAX_RULES = 200_000;
    /** A check at most this often: the launcher, the agent and the plugin all load the pack in one boot. */
    private static final long CHECK_EVERY_MS = 30L * 60 * 1000;

    static final RulePack EMPTY = new RulePack(0, List.of(), List.of(), List.of(), Set.of(), Set.of(), 0);

    final int version;
    final List<String> entries;
    final List<String> files;
    final List<String> contents;
    private final Set<String> sha256;
    private final Set<String> sha1;
    /** Lines that were not understood or were too short to be safe (reported, not fatal). */
    final int skipped;

    private RulePack(int version, List<String> entries, List<String> files, List<String> contents,
                     Set<String> sha256, Set<String> sha1, int skipped) {
        this.version = version;
        this.entries = entries;
        this.files = files;
        this.contents = contents;
        this.sha256 = sha256;
        this.sha1 = sha1;
        this.skipped = skipped;
    }

    int hashCount() {
        return sha256.size() + sha1.size();
    }

    int ruleCount() {
        return entries.size() + files.size() + contents.size() + hashCount();
    }

    boolean hasSha256(String hex) {
        return hex != null && sha256.contains(hex.toLowerCase(Locale.ROOT));
    }

    /** Whole-jar hash check (SHA-256, and SHA-1 when the pack has any). Returns a reason, or null if no hit. */
    String hashHit(File jar, String knownSha256) {
        String s256 = knownSha256 != null ? knownSha256 : (sha256.isEmpty() ? null : Hashing.sha256(jar));
        if (s256 != null && sha256.contains(s256.toLowerCase(Locale.ROOT))) {
            return "known-malware hash (rule pack, sha256)";
        }
        if (!sha1.isEmpty()) {
            String s1 = Hashing.hex(jar, "SHA-1");
            if (s1 != null && sha1.contains(s1)) {
                return "known-malware hash (rule pack, sha1)";
            }
        }
        return null;
    }

    // ---- parsing ------------------------------------------------------------

    /** Parses pack text. Throws IllegalArgumentException when the pack itself is unusable (bad UTF-8, no/duplicate version). */
    static RulePack parse(byte[] data) {
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(data)).toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("not valid UTF-8");
        }
        if (text.startsWith("\uFEFF")) {
            text = text.substring(1);
        }
        int version = -1;
        boolean haveVersion = false;
        Set<String> entries = new LinkedHashSet<>();
        Set<String> files = new LinkedHashSet<>();
        Set<String> contents = new LinkedHashSet<>();
        Set<String> s256 = new HashSet<>();
        Set<String> s1 = new HashSet<>();
        int skipped = 0;
        int count = 0;
        for (String raw : text.split("\n", -1)) {
            String line = raw.strip();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            if (++count > MAX_RULES) {
                throw new IllegalArgumentException("too many rules");
            }
            if (line.matches("[0-9a-fA-F]{64}(\\s.*)?")) {
                s256.add(line.substring(0, 64).toLowerCase(Locale.ROOT));
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                skipped++;
                continue;
            }
            String kind = line.substring(0, colon).strip().toLowerCase(Locale.ROOT);
            String val = line.substring(colon + 1).strip();
            switch (kind) {
                case "version" -> {
                    if (haveVersion) {
                        throw new IllegalArgumentException("more than one version line");
                    }
                    try {
                        version = Integer.parseInt(val);
                    } catch (NumberFormatException ex) {
                        throw new IllegalArgumentException("version is not a number");
                    }
                    if (version < 1) {
                        throw new IllegalArgumentException("version must be 1 or higher");
                    }
                    haveVersion = true;
                }
                case "entry" -> {
                    String v = val.replace('\\', '/').toLowerCase(Locale.ROOT);
                    if (safe(v, 4)) {
                        entries.add(v);
                    } else {
                        skipped++;
                    }
                }
                case "file" -> {
                    String v = val.replace('\\', '/').toLowerCase(Locale.ROOT);
                    if (safe(v, 3) && v.indexOf('/') < 0) {
                        files.add(v);
                    } else {
                        skipped++;
                    }
                }
                case "content" -> {
                    if (safe(val, 6)) {
                        contents.add(val);
                    } else {
                        skipped++;
                    }
                }
                case "sha256" -> {
                    if (val.matches("[0-9a-fA-F]{64}")) {
                        s256.add(val.toLowerCase(Locale.ROOT));
                    } else {
                        skipped++;
                    }
                }
                case "sha1" -> {
                    if (val.matches("[0-9a-fA-F]{40}")) {
                        s1.add(val.toLowerCase(Locale.ROOT));
                    } else {
                        skipped++;
                    }
                }
                default -> skipped++; // a rule type from a newer Guardio
            }
        }
        if (!haveVersion) {
            throw new IllegalArgumentException("no version line");
        }
        return new RulePack(version, List.copyOf(entries), List.copyOf(files), List.copyOf(contents), s256, s1, skipped);
    }

    /** A rule shorter than {@code min} chars (or with control characters) would match half the world: drop it. */
    private static boolean safe(String v, int min) {
        if (v.length() < min) {
            return false;
        }
        for (int i = 0; i < v.length(); i++) {
            if (v.charAt(i) < 0x20) {
                return false;
            }
        }
        return true;
    }

    // ---- signature ----------------------------------------------------------

    static PublicKey embeddedKey() {
        try {
            return publicKey(PUBLIC_KEY_B64);
        } catch (Exception ex) {
            throw new IllegalStateException("embedded rule-pack key is broken", ex);
        }
    }

    static PublicKey publicKey(String b64) throws Exception {
        byte[] der = Base64.getMimeDecoder().decode(b64.strip());
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(der));
    }

    /** True only when {@code sigB64} (Base64 text of the 64-byte Ed25519 signature) is valid for exactly these bytes. */
    static boolean verify(byte[] data, byte[] sigB64, PublicKey key) {
        try {
            if (sigB64 == null || sigB64.length == 0 || sigB64.length > MAX_SIG_BYTES) {
                return false;
            }
            byte[] sig = Base64.getMimeDecoder().decode(new String(sigB64, StandardCharsets.US_ASCII).strip());
            Signature v = Signature.getInstance("Ed25519");
            v.initVerify(key);
            v.update(data);
            return v.verify(sig);
        } catch (Exception ex) {
            return false;
        }
    }

    // ---- cache --------------------------------------------------------------

    static File dir(File home) {
        return new File(home, "rules");
    }

    /** The cached pack, verified again against {@code key}; {@link #EMPTY} when there is none or it fails. */
    static RulePack loadCached(File rulesDir, PublicKey key) {
        File p = new File(rulesDir, PACK_FILE);
        File s = new File(rulesDir, PACK_FILE + ".sig");
        if (!p.isFile() || !s.isFile()) {
            return EMPTY;
        }
        try {
            byte[] data = Files.readAllBytes(p.toPath());
            if (data.length > MAX_PACK_BYTES || !verify(data, Files.readAllBytes(s.toPath()), key)) {
                log("cached rule pack has no valid signature - ignored");
                return EMPTY;
            }
            return parse(data);
        } catch (IOException | IllegalArgumentException ex) {
            log("cached rule pack unusable (" + ex.getMessage() + ") - ignored");
            return EMPTY;
        }
    }

    /**
     * Checks a downloaded pack and, if it is signed, parses and is newer than the cached one, stores it.
     * Returns null on success, otherwise the reason it was refused (the cached copy is left alone).
     */
    static String ingest(File rulesDir, byte[] pack, byte[] sigB64, PublicKey key) {
        if (pack == null || pack.length == 0 || pack.length > MAX_PACK_BYTES) {
            return "pack missing or too large";
        }
        if (!verify(pack, sigB64, key)) {
            return "signature check failed";
        }
        RulePack fresh;
        try {
            fresh = parse(pack);
        } catch (IllegalArgumentException ex) {
            return "bad pack: " + ex.getMessage();
        }
        RulePack cached = loadCached(rulesDir, key);
        if (fresh.version <= cached.version) {
            return "version " + fresh.version + " is not newer than the cached " + cached.version;
        }
        try {
            rulesDir.mkdirs();
            File pt = new File(rulesDir, PACK_FILE + ".tmp");
            File st = new File(rulesDir, PACK_FILE + ".sig.tmp");
            Files.write(pt.toPath(), pack);
            Files.write(st.toPath(), sigB64);
            Files.move(pt.toPath(), new File(rulesDir, PACK_FILE).toPath(), StandardCopyOption.REPLACE_EXISTING);
            Files.move(st.toPath(), new File(rulesDir, PACK_FILE + ".sig").toPath(), StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException ex) {
            return "could not store the pack: " + ex.getMessage();
        }
        return null;
    }

    // ---- fetch --------------------------------------------------------------

    /**
     * Downloads {@code url} and {@code url + ".sig"} and ingests them. Returns null on success or the reason it
     * failed. Plain http is refused unless {@code allowPlainHttp} (tests only; never reachable from config).
     */
    static String refresh(File rulesDir, String url, PublicKey key, boolean allowPlainHttp) {
        if (!SecureUrl.allowed(url, allowPlainHttp)) {
            return "refusing non-https rule pack URL";
        }
        HttpClient http = null;
        try {
            // inside the try: a client that cannot even be built is a failed download, never a failed start
            http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL)
                    .connectTimeout(Duration.ofSeconds(8)).build();
            byte[] pack = fetch(http, url, MAX_PACK_BYTES, allowPlainHttp);
            byte[] sig = fetch(http, url + ".sig", MAX_SIG_BYTES, allowPlainHttp);
            return ingest(rulesDir, pack, sig, key);
        } catch (Exception ex) {
            return "download failed: " + ex.getMessage();
        } finally {
            close(http);
        }
    }

    /** A client can be closed from Java 21 on; an older one ends its thread when it is garbage collected. */
    private static void close(HttpClient http) {
        try {
            if (http instanceof AutoCloseable c) {
                c.close();
            }
        } catch (Exception ignored) {
            // the answer is already in hand
        }
    }

    private static byte[] fetch(HttpClient http, String url, int max, boolean allowPlainHttp) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(url)).header("User-Agent", "Guardio/1.0")
                .timeout(Duration.ofSeconds(10)).GET().build();
        HttpResponse<InputStream> resp = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
        try (InputStream in = resp.body()) {
            if (resp.statusCode() / 100 != 2) {
                throw new IOException("HTTP " + resp.statusCode() + " for " + url);
            }
            if (!SecureUrl.allowed(resp.uri().toString(), allowPlainHttp)) {
                throw new IOException("redirected to a non-https address");
            }
            byte[] data = in.readNBytes(max + 1);
            if (data.length > max) {
                throw new IOException("response larger than " + max + " bytes");
            }
            return data;
        }
    }

    // ---- the one loader (launcher, agent and plugin all call this) ------------

    /**
     * Loads the cached pack and, when the last check is older than 30 minutes, tries to fetch a newer one first.
     * {@code url}: null = cache only, "off" = no fetch (cache still used), blank = {@link #DEFAULT_URL}.
     */
    static RulePack load(File home, String url) {
        File dir = dir(home);
        PublicKey key = embeddedKey();
        String u = url == null ? null : url.strip();
        if (u != null && !u.equalsIgnoreCase("off") && !u.equalsIgnoreCase("none")) {
            if (u.isEmpty()) {
                u = DEFAULT_URL;
            }
            File stamp = new File(dir, "last-check");
            if (System.currentTimeMillis() - stamp.lastModified() > CHECK_EVERY_MS) {
                String err = refresh(dir, u, key, false);
                try {
                    dir.mkdirs();
                    Files.writeString(stamp.toPath(), Long.toString(System.currentTimeMillis()));
                } catch (IOException ignored) {
                    // a missing stamp only means the next layer checks again
                }
                if (err != null) {
                    log("not updated: " + err + " (keeping the cached copy)");
                }
            }
        }
        RulePack p = loadCached(dir, key);
        if (p.version > 0) {
            log("loaded v" + p.version + ": " + p.ruleCount() + " rules"
                    + (p.skipped > 0 ? ", " + p.skipped + " line(s) skipped" : ""));
        }
        return p;
    }

    private static void log(String s) {
        System.out.println("[Guardio] rule pack: " + s);
    }
}

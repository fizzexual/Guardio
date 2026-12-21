package com.fizz.pluginguard;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Auto-healer: fetches a CLEAN replacement jar for an infected plugin and checks it hard before anything is
 * replaced. Sources: Modrinth's public API (exact project name only) or an override from {@code sources.yml}:
 * {@code modrinth:<slug>}, {@code url:<jar>;sha256=<hex>}, {@code github:<owner/repo>;sha256=<hex>}.
 *
 * <p>Rules, all enforced here:</p>
 * <ul>
 *   <li>https only, for the API call, the download and every redirect;</li>
 *   <li>the download must match a hash the source itself published (Modrinth SHA-512, else SHA-1) or one pinned
 *       in sources.yml (SHA-256). A source with no hash is skipped, never trusted;</li>
 *   <li>a project is chosen by exact slug/title only. There is no "best search hit" fallback;</li>
 *   <li>the jar's own plugin.yml must carry the requested plugin name;</li>
 *   <li>it must pass the full signature scan, the rule-pack hash check AND {@link Heuristics#analyze}. A jar that
 *       Heuristics flags is rejected, not installed and left for a person to review.</li>
 * </ul>
 * Only works for FREE, publicly downloadable plugins. Runs at runtime (has network + Gson), never in the agent.
 */
final class Healer {

    static final class Result {
        final File file;
        final String source;
        final String error;

        private Result(File file, String source, String error) {
            this.file = file;
            this.source = source;
            this.error = error;
        }

        static Result ok(File f, String s) {
            return new Result(f, s, null);
        }

        static Result fail(String e) {
            return new Result(null, null, e);
        }

        boolean ok() {
            return file != null;
        }
    }

    private static final String UA = "PluginGuard/1.0 (Minecraft server anti-malware healer)";
    private static final String API = "https://api.modrinth.com/v2";
    private static final long MAX_DOWNLOAD = 256L * 1024 * 1024;
    private static final Pattern SLUG = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}");
    private static final Pattern REPO = Pattern.compile("[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}");
    private static final Pattern PIN = Pattern.compile("^(.*?)\\s*;\\s*sha256\\s*=\\s*([0-9a-fA-F]{64})\\s*$");
    private static final Pattern YML_NAME = Pattern.compile("(?m)^name:\\s*['\"]?([^'\"\\s#]+)");

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(12))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();
    private final JarScanner scanner;
    private final ThreatFeed feed;
    private final String api;
    private final boolean allowPlainHttp;

    Healer(JarScanner scanner) {
        this(scanner, null);
    }

    Healer(JarScanner scanner, ThreatFeed feed) {
        this(scanner, feed, API, false);
    }

    /** {@code allowPlainHttp} exists so tests can use a local server; nothing in the plugin ever sets it. */
    Healer(JarScanner scanner, ThreatFeed feed, String apiBase, boolean allowPlainHttp) {
        this.scanner = scanner;
        this.feed = feed;
        this.api = apiBase;
        this.allowPlainHttp = allowPlainHttp;
    }

    /**
     * Shuts down the long-lived HttpClient's SelectorManager thread + connection pool. A client can be closed from
     * Java 21 on; an older one ends its thread when it is garbage collected.
     */
    void close() {
        try {
            if (http instanceof AutoCloseable c) {
                c.close();
            }
        } catch (Throwable ignored) {
            // best effort
        }
    }

    /** Downloads + verifies a clean copy; {@code override} (may be null) wins over a Modrinth name search. */
    Result fetchClean(String name, String version, String gameVersion, String override) {
        File tmp = null;
        try {
            Candidate c = (override != null && !override.isBlank())
                    ? fromOverride(override, gameVersion)
                    : fromModrinth(name, gameVersion);
            if (c == null) {
                return Result.fail("no exact project named '" + name + "' (or no usable override) - skipped; "
                        + "the closest search hit is deliberately not used. Add it to sources.yml.");
            }
            if (c.error != null) {
                return Result.fail(c.error);
            }
            if (!SecureUrl.allowed(c.url, allowPlainHttp)) {
                return Result.fail("refusing a non-https download address (" + c.source + ")");
            }
            if (c.hash == null) {
                return Result.fail("no published hash for " + c.source + " - skipped. Pin one in sources.yml "
                        + "(\"...;sha256=<hex>\") or use a Modrinth source.");
            }
            tmp = File.createTempFile("pg-heal-", ".jar");
            String dlError = download(c.url, tmp);
            if (dlError != null) {
                return fail(tmp, "download failed (" + dlError + ")");
            }
            String got = Hashing.hex(tmp, c.algo);
            if (got == null || !got.equalsIgnoreCase(c.hash)) {
                return fail(tmp, "hash mismatch from " + c.source + (c.pinned
                        ? " (if the release changed, update the pinned sha256 in sources.yml after checking it)" : ""));
            }
            List<String> sig = scanner.scan(tmp);
            if (!sig.isEmpty()) {
                return fail(tmp, "downloaded copy ALSO flagged (" + sig.get(0) + ") - rejected");
            }
            if (feed != null && feed.matches(tmp, Hashing.sha256(tmp))) {
                return fail(tmp, "downloaded copy is a known-malware hash - rejected");
            }
            String jarName = pluginName(tmp);
            if (name != null && (jarName == null || !jarName.equalsIgnoreCase(name))) {
                return fail(tmp, "downloaded jar is " + (jarName == null ? "not a plugin" : "plugin '" + jarName + "'")
                        + ", not '" + name + "' - rejected");
            }
            List<String> sus = Heuristics.analyze(tmp);
            if (!sus.isEmpty()) {
                return fail(tmp, "downloaded copy flagged by the heuristic scan (" + sus.get(0)
                        + ") - not installed; review it by hand");
            }
            return Result.ok(tmp, c.source);
        } catch (Exception ex) {
            if (tmp != null) {
                tmp.delete();
            }
            return Result.fail("error: " + ex.getMessage());
        }
    }

    private static Result fail(File tmp, String why) {
        tmp.delete();
        return Result.fail(why);
    }

    private static final class Candidate {
        String url;
        String algo;     // MessageDigest name
        String hash;     // hex, or null when the source published none
        String source;
        boolean pinned;  // hash came from sources.yml
        String error;
    }

    private static Candidate bad(String why) {
        Candidate c = new Candidate();
        c.error = why;
        return c;
    }

    private Candidate fromOverride(String ov, String gv) throws Exception {
        String pinned = null;
        Matcher pm = PIN.matcher(ov.trim());
        if (pm.matches()) {
            ov = pm.group(1);
            pinned = pm.group(2).toLowerCase(Locale.ROOT);
        }
        if (ov.startsWith("modrinth:")) {
            String slug = ov.substring("modrinth:".length()).trim();
            return SLUG.matcher(slug).matches() ? modrinthProject(slug, gv) : bad("bad Modrinth slug in sources.yml");
        }
        boolean isUrl = ov.startsWith("url:");
        boolean isGithub = ov.startsWith("github:");
        if (!isUrl && !isGithub) {
            return null;
        }
        if (pinned == null) {
            return bad("no pinned sha256 for the " + (isUrl ? "url" : "github") + " source in sources.yml - skipped "
                    + "(add \";sha256=<hex>\" after the source)");
        }
        Candidate c;
        if (isUrl) {
            c = new Candidate();
            c.url = ov.substring("url:".length()).trim();
            c.source = "url override";
        } else {
            String repo = ov.substring("github:".length()).trim();
            if (!REPO.matcher(repo).matches()) {
                return bad("bad GitHub repo in sources.yml");
            }
            c = github(repo);
            if (c == null) {
                return null;
            }
        }
        c.algo = "SHA-256";
        c.hash = pinned;
        c.pinned = true;
        return c;
    }

    /** Exact slug/title match only. Anything else is "not found" - guessing here would install the wrong plugin. */
    private Candidate fromModrinth(String name, String gv) throws Exception {
        if (name == null || name.isBlank()) {
            return null;
        }
        String facets = URLEncoder.encode("[[\"project_type:plugin\"]]", StandardCharsets.UTF_8);
        String url = api + "/search?limit=10&query=" + URLEncoder.encode(name, StandardCharsets.UTF_8) + "&facets=" + facets;
        JsonArray hits = getJson(url).getAsJsonObject().getAsJsonArray("hits");
        if (hits == null) {
            return null;
        }
        String slug = null;
        for (JsonElement h : hits) {
            JsonObject o = h.getAsJsonObject();
            if (name.equalsIgnoreCase(str(o, "slug")) || name.equalsIgnoreCase(str(o, "title"))) {
                String s = str(o, "slug");
                if (s != null && SLUG.matcher(s).matches()) {
                    slug = s;
                    break;
                }
            }
        }
        return slug == null ? null : modrinthProject(slug, gv);
    }

    private Candidate modrinthProject(String slug, String gv) throws Exception {
        JsonArray versions = getJson(api + "/project/" + slug + "/version").getAsJsonArray();
        JsonObject best = null;
        for (JsonElement ve : versions) {
            JsonObject v = ve.getAsJsonObject();
            if (!loaderOk(v)) {
                continue;
            }
            if (gameOk(v, gv)) {
                best = v;
                break; // newest loader+game match
            }
            if (best == null) {
                best = v; // fallback: newest loader-compatible
            }
        }
        if (best == null) {
            return null;
        }
        JsonArray files = best.getAsJsonArray("files");
        JsonObject file = null;
        for (JsonElement fe : files) {
            JsonObject f = fe.getAsJsonObject();
            if (f.has("primary") && f.get("primary").getAsBoolean()) {
                file = f;
                break;
            }
        }
        if (file == null && files.size() > 0) {
            file = files.get(0).getAsJsonObject();
        }
        if (file == null) {
            return null;
        }
        Candidate c = new Candidate();
        c.url = str(file, "url");
        c.source = "modrinth:" + slug + " " + str(best, "version_number");
        JsonObject hashes = file.has("hashes") && file.get("hashes").isJsonObject() ? file.getAsJsonObject("hashes") : null;
        if (hashes != null && hashes.has("sha512")) {
            c.algo = "SHA-512";
            c.hash = hashes.get("sha512").getAsString();
        } else if (hashes != null && hashes.has("sha1")) {
            c.algo = "SHA-1";
            c.hash = hashes.get("sha1").getAsString();
        }
        return c.url == null ? null : c;
    }

    private boolean loaderOk(JsonObject v) {
        JsonArray l = v.getAsJsonArray("loaders");
        if (l == null) {
            return false;
        }
        for (JsonElement e : l) {
            String s = e.getAsString().toLowerCase(Locale.ROOT);
            if (s.equals("paper") || s.equals("spigot") || s.equals("bukkit") || s.equals("purpur") || s.equals("folia")) {
                return true;
            }
        }
        return false;
    }

    private boolean gameOk(JsonObject v, String gv) {
        if (gv == null || gv.isBlank()) {
            return true;
        }
        JsonArray g = v.getAsJsonArray("game_versions");
        if (g == null) {
            return false;
        }
        String major = gv.replaceAll("^(\\d+\\.\\d+).*", "$1");
        for (JsonElement e : g) {
            String s = e.getAsString();
            if (s.equals(gv) || s.equals(major)) {
                return true;
            }
        }
        return false;
    }

    private Candidate github(String repo) throws Exception {
        JsonObject rel = getJson("https://api.github.com/repos/" + repo + "/releases/latest").getAsJsonObject();
        JsonArray assets = rel.getAsJsonArray("assets");
        if (assets != null) {
            for (JsonElement ae : assets) {
                JsonObject a = ae.getAsJsonObject();
                String n = str(a, "name");
                if (n != null && n.toLowerCase(Locale.ROOT).endsWith(".jar")) {
                    Candidate c = new Candidate();
                    c.url = str(a, "browser_download_url");
                    c.source = "github:" + repo;
                    return c;
                }
            }
        }
        return null;
    }

    private JsonElement getJson(String url) throws Exception {
        if (!SecureUrl.allowed(url, allowPlainHttp)) {
            throw new IOException("refusing non-https address " + url);
        }
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .header("User-Agent", UA).header("Accept", "application/json")
                .timeout(Duration.ofSeconds(20)).GET().build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() / 100 != 2) {
            throw new IOException("HTTP " + resp.statusCode() + " for " + url);
        }
        return JsonParser.parseString(resp.body());
    }

    /** Returns null on success, else the reason. Streams to disk with a size cap; refuses a redirect to plain http. */
    private String download(String url, File dest) {
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .header("User-Agent", UA).timeout(Duration.ofSeconds(90)).GET().build();
            HttpResponse<InputStream> resp = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream in = resp.body()) {
                if (resp.statusCode() / 100 != 2) {
                    return "HTTP " + resp.statusCode();
                }
                if (!SecureUrl.allowed(resp.uri().toString(), allowPlainHttp)) {
                    return "redirected to a non-https address";
                }
                long total = 0;
                try (OutputStream out = Files.newOutputStream(dest.toPath())) {
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        total += n;
                        if (total > MAX_DOWNLOAD) {
                            return "larger than " + (MAX_DOWNLOAD >> 20) + " MB";
                        }
                        out.write(buf, 0, n);
                    }
                }
                return total > 0 ? null : "empty response";
            }
        } catch (Exception ex) {
            return String.valueOf(ex.getMessage());
        }
    }

    /** {@code name:} from plugin.yml / paper-plugin.yml, or null when there is neither. */
    static String pluginName(File jar) {
        try (ZipFile zip = new ZipFile(jar)) {
            ZipEntry e = zip.getEntry("plugin.yml");
            if (e == null) {
                e = zip.getEntry("paper-plugin.yml");
            }
            if (e == null || e.getSize() > 1_000_000) {
                return null;
            }
            try (InputStream in = zip.getInputStream(e)) {
                Matcher m = YML_NAME.matcher(new String(in.readAllBytes(), StandardCharsets.UTF_8));
                return m.find() ? m.group(1) : null;
            }
        } catch (IOException ex) {
            return null;
        }
    }

    private static String str(JsonObject o, String k) {
        return o.has(k) && !o.get(k).isJsonNull() ? o.get(k).getAsString() : null;
    }
}

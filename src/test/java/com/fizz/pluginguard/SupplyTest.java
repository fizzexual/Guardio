package com.fizz.pluginguard;

import com.sun.net.httpserver.HttpServer;

import java.io.File;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Supply-chain tests: the signed rule pack, the healer, the download endpoint and the Discord notifier.
 * Nothing needs the internet; local servers on 127.0.0.1 stand in for GitHub / Modrinth / Discord.
 * Run: java -cp "build/c;build/test-java<n>" com.fizz.pluginguard.SupplyTest <workdir> [ignored extra args]
 * Needs to start in the repository root (it reads docs/rules/guardio-rules.txt).
 */
public final class SupplyTest {

    private static int pass;
    private static int fail;
    private static HttpClient http;
    // assembled at run time so this test's own bytecode carries no marker
    private static final String M = new String(new char[] {'p', 'l', 'u', 'g', 'i', 'n', 's', 't', 'a', 't', 's', 't',
        'r', 'a', 'c', 'k'});

    public static void main(String[] a) throws Exception {
        // On some Windows setups (a temp path with a space / 8.3 short name) the JDK cannot open a Selector, which
        // every HttpServer/HttpClient needs. Point its socket scratch folder at the system temp folder instead.
        String sysRoot = System.getenv("SystemRoot");
        if (System.getProperty("jdk.net.unixdomain.tmpdir") == null && sysRoot != null && new File(sysRoot, "Temp").isDirectory()) {
            System.setProperty("jdk.net.unixdomain.tmpdir", new File(sysRoot, "Temp").getPath());
        }
        http = HttpClient.newHttpClient();
        File d = new File(a.length > 0 ? a[0] : "build/supplytest");
        d.mkdirs();
        try {
            rulePack(new File(d, "rp"));
            healer(new File(d, "heal"));
            downloadServer(new File(d, "dl"));
            notifier();
        } catch (Throwable t) {
            // an uncaught error would leave the local test servers' threads running and hang the test run
            t.printStackTrace();
            fail++;
        }
        System.out.println("SupplyTest: " + pass + " passed, " + fail + " failed");
        System.exit(fail == 0 ? 0 : 1);
    }

    // ---- 1. signed rule pack ------------------------------------------------

    private static void rulePack(File d) throws Exception {
        KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair other = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        PublicKey key = kp.getPublic();

        byte[] v2 = pack(2, "entry:evil/pkg/", "content:evil-c2.example", "file:dropper.jar");
        byte[] sig2 = sign(kp, v2);
        File dir = new File(d, "a");
        check(RulePack.ingest(dir, v2, sig2, key) == null, "valid signed pack is accepted");
        RulePack cached = RulePack.loadCached(dir, key);
        check(cached.version == 2 && cached.entries.contains("evil/pkg/") && cached.contents.contains("evil-c2.example"),
                "accepted pack is cached and read back (version " + cached.version + ")");

        byte[] tampered = v2.clone();
        tampered[tampered.length - 3] ^= 1;
        byte[] v3 = pack(3, "entry:evil/pkg/");
        check(RulePack.ingest(dir, tampered, sig2, key) != null, "pack with one changed byte is rejected");
        byte[] v3t = v3.clone();
        v3t[v3t.length - 2] ^= 1;
        check(RulePack.ingest(dir, v3t, sign(kp, v3), key) != null, "newer pack with one changed byte is rejected");
        check(RulePack.ingest(dir, v3, sign(other, v3), key) != null, "pack signed with a different key is rejected");
        check(RulePack.ingest(dir, v3, "".getBytes(), key) != null && RulePack.ingest(dir, v3, "!!notbase64!!".getBytes(), key) != null,
                "missing / garbage signature is rejected");
        check(RulePack.loadCached(dir, key).version == 2, "after those rejections the last good copy (v2) is still in use");

        check(RulePack.ingest(dir, pack(1, "entry:old/pkg/"), sign(kp, pack(1, "entry:old/pkg/")), key) != null,
                "lower version (rollback) is rejected even when correctly signed");
        check(RulePack.ingest(dir, v2, sig2, key) != null, "same version is not taken again");
        check(RulePack.loadCached(dir, key).version == 2, "still v2 after the rollback attempts");
        byte[] v4 = pack(4, "entry:evil/pkg2/");
        check(RulePack.ingest(dir, v4, sign(kp, v4), key) == null && RulePack.loadCached(dir, key).version == 4,
                "higher version replaces the cached one");

        // the cache is verified again on load: editing it on disk gains nothing
        File cacheFile = new File(dir, RulePack.PACK_FILE);
        Files.writeString(cacheFile.toPath(), Files.readString(cacheFile.toPath()) + "\nentry:injected/by/hand/\n");
        check(RulePack.loadCached(dir, key) == RulePack.EMPTY, "a cache file edited on disk is ignored (signature no longer fits)");

        // parser: no version, two versions, short rules, unknown rule kinds
        check(throwsIae("entry:abcd/\n"), "pack without a version line is refused");
        check(throwsIae("version:1\nversion:2\n"), "pack with two version lines is refused");
        check(throwsIae("version:0\n"), "version 0 is refused");
        RulePack p = RulePack.parse(("version:5\ncontent:ab\nentry:x/\nfile:a/b.jar\nsha1:123\nfuture-rule:whatever\n"
                + "content:long-enough-marker\n").getBytes(StandardCharsets.UTF_8));
        check(p.contents.equals(List.of("long-enough-marker")) && p.entries.isEmpty() && p.files.isEmpty() && p.hashCount() == 0
                        && p.skipped == 5,
                "too-short rules, bad hashes and unknown rule kinds are skipped, not fatal (skipped " + p.skipped + ")");

        // http / https handling
        RoutedServer srv = new RoutedServer();
        srv.route("/rules.txt", v4);
        srv.route("/rules.txt.sig", sign(kp, v4));
        File dir2 = new File(d, "b");
        String err = RulePack.refresh(dir2, "http://127.0.0.1:" + srv.port() + "/rules.txt", key, false);
        check(err != null && err.contains("https") && srv.requests.isEmpty(),
                "http URL is rejected and nothing is requested (" + err + ")");
        RulePack viaLoad = RulePack.load(dir2, "http://127.0.0.1:" + srv.port() + "/rules.txt");
        check(viaLoad.version == 0 && srv.requests.isEmpty(), "the loader never fetches an http URL either");
        err = RulePack.refresh(dir2, "http://127.0.0.1:" + srv.port() + "/rules.txt", key, true);
        check(err == null && RulePack.loadCached(dir2, key).version == 4 && srv.requests.size() == 2,
                "fetch -> verify -> cache works end to end (test mode, local server): " + err);
        srv.route("/rules.txt", pack(9, "entry:attacker/"));        // server now serves an unsigned/forged v9
        err = RulePack.refresh(dir2, "http://127.0.0.1:" + srv.port() + "/rules.txt", key, true);
        check(err != null && RulePack.loadCached(dir2, key).version == 4,
                "forged pack from the server is refused, cached v4 kept (" + err + ")");
        srv.stop();
        err = RulePack.refresh(dir2, "https://127.0.0.1:1/rules.txt", key, false);
        check(err != null && err.contains("download failed") && RulePack.loadCached(dir2, key).version == 4,
                "download failure keeps the cached copy");

        // the shipped pack is really signed with the key built into the jar
        File shipped = new File("docs/rules/guardio-rules.txt");
        File shippedSig = new File("docs/rules/guardio-rules.txt.sig");
        check(shipped.isFile() && shippedSig.isFile(), "docs/rules/guardio-rules.txt and .sig exist");
        File dir3 = new File(d, "c");
        dir3.mkdirs();
        Files.copy(shipped.toPath(), new File(dir3, RulePack.PACK_FILE).toPath());
        Files.copy(shippedSig.toPath(), new File(dir3, RulePack.PACK_FILE + ".sig").toPath());
        RulePack real = RulePack.loadCached(dir3, RulePack.embeddedKey());
        check(real.version >= 1 && real.hashCount() >= 7, "shipped pack verifies against the embedded key (v" + real.version
                + ", " + real.hashCount() + " hashes)");
        String[] fract = {"33677ca0e4c565b1f34baa74a79c09a3b690bf41", "a4b6385d1140c111549d95eab25cb51922eefba2"};
        File fakeJar = jar(new File(d, "x.jar"), Map.of("a.txt", b("hi")));
        check(real.hashHit(fakeJar, null) == null, "an ordinary jar does not match the shipped pack");
        boolean allThere = true;
        String text = Files.readString(shipped.toPath());
        for (String h : List.of("33677ca0e4c565b1f34baa74a79c09a3b690bf41", "2db855a7f40c015f8c9ca7cbab69e1f1aafa210b",
                "284a4449e58868036b2bafdfb5a210fd0480ef4a", "0c6576bdc6d1b92d581c18f3a150905ad97fa080",
                "c55c3e9d6a4355f36b0710ab189d5131a290df26", "32536577d5bb074abd493ad98dc12ccc86f30172",
                "a4b6385d1140c111549d95eab25cb51922eefba2")) {
            allThere &= text.contains("sha1:" + h);
        }
        check(allThere && fract.length == 2, "all seven fractureiser SHA-1s are in the shipped pack");
        JarScanner shippedScanner = new JarScanner(List.of(), List.of(), real);
        check(!shippedScanner.scan(jar(new File(d, "fr.jar"), Map.of("dev/neko/nekoinjector/A.class", b("x")))).isEmpty()
                        && !shippedScanner.scan(jar(new File(d, "ps.jar"), Map.of("x/M.class", b("a " + M)))).isEmpty()
                        && !shippedScanner.scan(jar(new File(d, "fd.jar"), Map.of("n/libwebgl64.jar", b("x")))).isEmpty(),
                "scanner built with the shipped pack still flags fractureiser + pluginstatstrack markers");

        // jar whose SHA-1 is in the pack -> whole-jar hit
        File bad = jar(new File(d, "sha1hit.jar"), Map.of("clean/Main.class", b("nothing to see here, " + System.nanoTime())));
        String sha1 = Hashing.hex(bad, "SHA-1");
        RulePack withHash = RulePack.parse(("version:1\nsha1:" + sha1 + "\n").getBytes(StandardCharsets.UTF_8));
        check(Signatures.defaultScanner().scan(bad).isEmpty(), "that jar has no signature hit on its own (hash is the only evidence)");
        check(withHash.hashHit(bad, Hashing.sha256(bad)) != null, "jar whose sha1 is in the pack is a whole-jar hit");
        check(ThreatFeed.of(withHash).matches(bad, Hashing.sha256(bad)), "ThreatFeed.matches (the check all three layers use) says INFECTED for it");
        check(!ThreatFeed.of(withHash).matches(fakeJar, Hashing.sha256(fakeJar)), "a different jar is not a hit");
        String sha256 = Hashing.sha256(bad);
        RulePack with256 = RulePack.parse(("version:1\nsha256:" + sha256.toUpperCase() + "\n").getBytes(StandardCharsets.UTF_8));
        check(ThreatFeed.of(with256).matches(bad, sha256), "sha256 rule (upper-case hex in the pack) matches too");

        // scanner uses entry/file/content rules from a pack
        RulePack rules = RulePack.parse(pack(1, "entry:zz/evilpkg/", "file:dropper42.jar", "content:c2.badhost.example").clone());
        JarScanner js = new JarScanner(List.of(), List.of(), rules);
        check(!js.scan(jar(new File(d, "pe.jar"), Map.of("zz/evilpkg/X.class", b("x")))).isEmpty(), "pack entry rule flags an injected path");
        check(!js.scan(jar(new File(d, "pf.jar"), Map.of("lib/Dropper42.jar", b("x")))).isEmpty(), "pack file rule flags a drop file name");
        check(!js.scan(jar(new File(d, "pc.jar"), Map.of("x/A.class", b("connect C2.BadHost.example:80")))).isEmpty(), "pack content rule flags a string (any case)");
        check(!js.scan(jar(new File(d, "pcb.jar"), Map.of("x/A.dat", b("q " + Base64.getEncoder().encodeToString(b("c2.badhost.example")))))).isEmpty(),
                "pack content rule is also found Base64-encoded");
        check(Signatures.defaultScanner().scan(jar(new File(d, "pe2.jar"), Map.of("zz/evilpkg/X.class", b("x")))).isEmpty(),
                "without the pack the same jar is clean (the rule came from the pack)");
        RulePack tiny = RulePack.parse("version:1\ncontent:a\nentry:/\nfile:j\n".getBytes(StandardCharsets.UTF_8));
        check(new JarScanner(List.of(), List.of(), tiny).scan(jar(new File(d, "ok.jar"), Map.of("x/A.class", b("a normal class with a/b.jar paths")))).isEmpty(),
                "one-character rules in a pack cannot flag every jar");

        // hand-kept hashes still work, and a remote list cannot write to that file
        File home = new File(d, "home");
        home.mkdirs();
        Files.writeString(new File(home, "threat-feed.txt").toPath(), sha256 + "  my own list\n");
        check(ThreatFeed.load(home, "off").contains(sha256), "hashes the operator keeps in threat-feed.txt still count");
    }

    // ---- 2. healer ----------------------------------------------------------

    private static void healer(File d) throws Exception {
        d.mkdirs();
        JarScanner scanner = Signatures.defaultScanner();
        File good = jar(new File(d, "good.jar"), Map.of("plugin.yml", b("name: Foo\nmain: x.Foo\nversion: 1\n"), "x/Foo.class", b("CAFEBABE onEnable")));
        File wrongName = jar(new File(d, "wrongname.jar"), Map.of("plugin.yml", b("name: SomethingElse\nmain: x.Y\n"), "x/Y.class", b("CAFEBABE")));
        File marked = jar(new File(d, "marked.jar"), Map.of("plugin.yml", b("name: Foo\nmain: x.Foo\n"), "x/Foo.class", b("CAFEBABE " + M)));
        File stager = jar(new File(d, "stager.jar"), Map.of("plugin.yml", b("name: Foo\nmain: x.Foo\n"),
                "x/M.class", b("java/lang/invoke/MethodHandles$Lookup defineClass java/net/URL openConnection")));
        check(Heuristics.analyze(stager).size() > 0 && scanner.scan(stager).isEmpty(), "fixture: stager jar is flagged by Heuristics only");
        File listed = jar(new File(d, "listed.jar"), Map.of("plugin.yml", b("name: Foo\nmain: x.Foo\n"), "x/Foo.class", b("CAFEBABE listed " + System.nanoTime())));
        ThreatFeed feed = ThreatFeed.of(RulePack.parse(("version:1\nsha1:" + Hashing.hex(listed, "SHA-1") + "\n").getBytes(StandardCharsets.UTF_8)));

        RoutedServer srv = new RoutedServer();
        String base = "http://127.0.0.1:" + srv.port();
        Healer h = new Healer(scanner, feed, base + "/v2", true);

        // (a) no "top search hit": only a near match exists
        srv.route("/v2/search", b("{\"hits\":[{\"slug\":\"fooextras\",\"title\":\"Foo Extras\"},{\"slug\":\"foo-lite\",\"title\":\"FooLite\"}]}"));
        srv.route("/v2/project/fooextras/version", versionJson(base, "fooextras", good));
        srv.route("/files/fooextras.jar", Files.readAllBytes(good.toPath()));
        Healer.Result r = h.fetchClean("Foo", "1", "1.21", null);
        check(!r.ok() && srv.requested("/v2/project") == 0 && srv.requested("/files") == 0,
                "no exact project match -> skipped, nothing downloaded (" + r.error + ")");
        check(r.error != null && r.error.contains("no exact project"), "the skip says why (log line)");

        // exact match, matching sha512 -> ok
        srv.route("/v2/search", b("{\"hits\":[{\"slug\":\"fooextras\",\"title\":\"Foo Extras\"},{\"slug\":\"foo\",\"title\":\"Foo\"}]}"));
        srv.route("/v2/project/foo/version", versionJson(base, "foo", good));
        srv.route("/files/foo.jar", Files.readAllBytes(good.toPath()));
        r = h.fetchClean("Foo", "1", "1.21", null);
        check(r.ok() && r.file.isFile() && r.source.startsWith("modrinth:foo"), "exact project + matching published hash -> healed copy accepted: " + r.error);
        if (r.ok()) {
            r.file.delete();
        }

        // (b) hash rules
        srv.route("/v2/project/foo/version", versionJson(base, "foo", good, "sha512", "00" + Hashing.hex(good, "SHA-512").substring(2)));
        r = h.fetchClean("Foo", "1", "1.21", null);
        check(!r.ok() && r.error.contains("hash mismatch"), "published hash does not match the bytes -> rejected (" + r.error + ")");
        srv.route("/v2/project/foo/version", versionJson(base, "foo", good, null, null));
        r = h.fetchClean("Foo", "1", "1.21", null);
        check(!r.ok() && r.error.contains("no published hash"), "source gives no hash -> skipped (" + r.error + ")");
        srv.route("/v2/project/foo/version", versionJson(base, "foo", good, "sha1", Hashing.hex(good, "SHA-1")));
        r = h.fetchClean("Foo", "1", "1.21", null);
        check(r.ok(), "Modrinth sha1 is taken when there is no sha512: " + r.error);
        if (r.ok()) {
            r.file.delete();
        }
        srv.route("/v2/project/foo/version", versionJson(base, "foo", good, "sha1", "00" + Hashing.hex(good, "SHA-1").substring(2)));
        check(!h.fetchClean("Foo", "1", "1.21", null).ok(), "wrong sha1 is rejected");

        srv.requests.clear();
        r = h.fetchClean("Foo", "1", "1.21", "url:" + base + "/files/foo.jar");
        check(!r.ok() && r.error.contains("pinned sha256") && srv.requests.isEmpty(), "url source without a pinned sha256 is skipped, no request (" + r.error + ")");
        r = h.fetchClean("Foo", "1", "1.21", "github:someone/Foo");
        check(!r.ok() && r.error.contains("pinned sha256") && srv.requests.isEmpty(), "github source without a pinned sha256 is skipped, no request");
        r = h.fetchClean("Foo", "1", "1.21", "url:" + base + "/files/foo.jar;sha256=" + Hashing.sha256(good));
        check(r.ok(), "url source with the right pinned sha256 is accepted: " + r.error);
        if (r.ok()) {
            r.file.delete();
        }
        r = h.fetchClean("Foo", "1", "1.21", "url:" + base + "/files/foo.jar;sha256=" + "ab".repeat(32));
        check(!r.ok() && r.error.contains("hash mismatch"), "url source with a wrong pin is rejected");
        Healer strict = new Healer(scanner, feed, base + "/v2", false);
        srv.requests.clear();
        r = strict.fetchClean("Foo", "1", "1.21", "url:" + base + "/files/foo.jar;sha256=" + Hashing.sha256(good));
        check(!r.ok() && r.error.contains("non-https") && srv.requests.isEmpty(), "http download address is refused, nothing requested (" + r.error + ")");
        r = strict.fetchClean("Foo", "1", "1.21", null);
        check(!r.ok() && srv.requests.isEmpty(), "http API address is refused too (" + r.error + ")");

        // (c) what the downloaded jar must pass
        r = healFrom(h, srv, base, marked);
        check(!r.ok() && r.error.contains("flagged"), "jar with a malware string is rejected even though its hash matches (" + r.error + ")");
        r = healFrom(h, srv, base, stager);
        check(!r.ok() && r.error.contains("heuristic"), "jar that only Heuristics flags is rejected, not installed (" + r.error + ")");
        r = healFrom(h, srv, base, listed);
        check(!r.ok() && r.error.contains("known-malware"), "jar whose hash is in the rule pack is rejected (" + r.error + ")");
        r = healFrom(h, srv, base, wrongName);
        check(!r.ok() && r.error.contains("SomethingElse"), "jar with another plugin's name is rejected (" + r.error + ")");
        r = healFrom(h, srv, base, jar(new File(d, "noyml.jar"), Map.of("x/A.class", b("CAFEBABE"))));
        check(!r.ok(), "jar without plugin.yml is rejected for a named plugin");
        File[] left = new File(System.getProperty("java.io.tmpdir")).listFiles((dd, n) -> n.startsWith("pg-heal-"));
        check(left == null || left.length == 0, "no rejected download is left in the temp folder");
        srv.stop();
        h.close();
        strict.close();
    }

    private static Healer.Result healFrom(Healer h, RoutedServer srv, String base, File served) throws Exception {
        srv.route("/v2/project/foo/version", versionJson(base, "foo", served));
        srv.route("/files/foo.jar", Files.readAllBytes(served.toPath()));
        return h.fetchClean("Foo", "1", "1.21", null);
    }

    private static byte[] versionJson(String base, String slug, File jar) throws Exception {
        return versionJson(base, slug, jar, "sha512", Hashing.hex(jar, "SHA-512"));
    }

    private static byte[] versionJson(String base, String slug, File jar, String algo, String hash) {
        String hashes = algo == null ? "{}" : "{\"" + algo + "\":\"" + hash + "\"}";
        return b("[{\"version_number\":\"1.0\",\"loaders\":[\"paper\"],\"game_versions\":[\"1.21\"],\"files\":[{\"url\":\""
                + base + "/files/" + slug + ".jar\",\"primary\":true,\"hashes\":" + hashes + "}]}]");
    }

    // ---- 3. download endpoint -----------------------------------------------

    private static void downloadServer(File d) throws Exception {
        d.mkdirs();
        Files.writeString(new File(d, "report.txt").toPath(), "report body");
        String token = "t0ken-" + "x".repeat(24);
        DownloadServer s = new DownloadServer(0, token, true, false, d);
        s.start();
        try {
            check("127.0.0.1".equals(s.boundHost()), "binds to 127.0.0.1 when localhost-only (" + s.boundHost() + ")");
            String url = "http://127.0.0.1:" + s.boundPort() + "/dl?path=report.txt";
            check(get(url, "Authorization", "Bearer " + token) == 200, "Authorization: Bearer <token> is accepted");
            check(get(url, "authorization", "bearer " + token) == 200, "scheme name is case-insensitive");
            check(get(url + "&token=" + token, null, null) == 401, "token in the query string is not accepted");
            check(get(url, "X-Guardio-Token", token) == 401, "the old X-Guardio-Token header is not accepted any more");
            check(get(url, "Authorization", "Bearer " + token + "x") == 401, "wrong token -> 401");
            check(get(url, "Authorization", "Bearer " + token.substring(1)) == 401, "token prefix -> 401");
            check(get(url, "Authorization", token) == 401, "bare token without Bearer -> 401");
            check(get(url, "Authorization", "Bearer " + token) == 200, "the right token still works after a few failures");
        } finally {
            s.stop();
        }

        // rate limit: fresh server so the counts above do not matter
        DownloadServer r = new DownloadServer(0, token, true, false, d);
        r.start();
        try {
            String url = "http://127.0.0.1:" + r.boundPort() + "/dl?path=report.txt";
            int last = 0;
            for (int i = 0; i < DownloadServer.MAX_FAILS; i++) {
                last = get(url, "Authorization", "Bearer wrong-" + i);
            }
            check(last == 401, "failures up to the limit are still answered 401");
            check(get(url, "Authorization", "Bearer wrong-again") == 429, "the next attempt is 429");
            check(get(url, "Authorization", "Bearer " + token) == 429, "locked-out address is refused even with the right token");
        } finally {
            r.stop();
        }
        check(new DownloadServer(0, "  ", true, false, d).isDisabled(), "blank token = server stays off");
    }

    private static int get(String url, String header, String value) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).GET();
        if (header != null) {
            b.header(header, value);
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    // ---- 4. Discord notifier ------------------------------------------------

    private static void notifier() throws Exception {
        String hostile = "infected: @everyone.jar @here <@123456789012345678> <@&987654321098765432> done";
        for (boolean embed : new boolean[] {true, false}) {
            String j = Notifier.json("<@&123456789012345678> ", hostile, embed);
            check(j.contains("\"allowed_mentions\":{\"parse\":[],\"roles\":[\"123456789012345678\"]}"),
                    "allowed_mentions has an empty parse list (embed=" + embed + ")");
            check(!j.contains("@everyone") && !j.contains("@here") && !j.contains("<@1") && !j.contains("<@&9"),
                    "@everyone / @here / user and role mentions in the text are defused (embed=" + embed + ")");
            check(j.contains("<@&123456789012345678>"), "the operator's own role ping is kept");
        }
        String noRole = Notifier.json("", hostile, false);
        check(noRole.contains("\"allowed_mentions\":{\"parse\":[]}") && !noRole.contains("roles"), "no role configured -> parse:[] and no roles");
        String badRole = Notifier.json("@everyone", "x", false);
        check(badRole.contains("{\"parse\":[]}") && !badRole.contains("@everyone"), "a mention setting that is not a role id cannot ping");
        String plain = Notifier.plainJson("pre-boot: @everyone and @HERE");
        check(plain.contains("\"allowed_mentions\":{\"parse\":[]}") && !plain.toLowerCase().contains("@everyone") && !plain.toLowerCase().contains("@here"),
                "launcher/agent plain message is defused too");
        check(Notifier.json("", "line1\n\"quoted\" \\ back", false).contains("line1\\n\\\"quoted\\\" \\\\ back"), "JSON escaping still intact");

        RoutedServer srv = new RoutedServer();
        Notifier.send("http://127.0.0.1:" + srv.port() + "/hook", "hello");
        Notifier.send("http://127.0.0.1:" + srv.port() + "/hook", "", "hello", true);
        check(srv.requests.isEmpty(), "http webhook URL is not used (nothing sent)");
        check(!SecureUrl.https("http://discord.com/api/webhooks/1/x") && SecureUrl.https("https://discord.com/api/webhooks/1/x")
                && !SecureUrl.https("https://user:pw@discord.com/x") && !SecureUrl.https("ftp://x/y") && !SecureUrl.https(null),
                "SecureUrl: https only, no credentials in the URL");
        srv.stop();
        check(UpdateChecker.latest("http://127.0.0.1:1/x") == null, "update check refuses http");
    }

    // ---- helpers ------------------------------------------------------------

    /** Tiny local web server: fixed responses per path, records every request path. */
    private static final class RoutedServer {
        final List<String> requests = new CopyOnWriteArrayList<>();
        private final Map<String, byte[]> routes = new LinkedHashMap<>();
        private final HttpServer server;

        RoutedServer() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", ex -> {
                String path = ex.getRequestURI().getPath();
                requests.add(path);
                byte[] body;
                synchronized (routes) {
                    body = routes.get(path);
                }
                if (body == null) {
                    ex.sendResponseHeaders(404, -1);
                } else {
                    ex.sendResponseHeaders(200, body.length);
                    ex.getResponseBody().write(body);
                }
                ex.close();
            });
            server.start();
        }

        int port() {
            return server.getAddress().getPort();
        }

        void route(String path, byte[] body) {
            synchronized (routes) {
                routes.put(path, body);
            }
        }

        int requested(String prefix) {
            return (int) requests.stream().filter(p -> p.startsWith(prefix)).count();
        }

        void stop() {
            server.stop(0);
        }
    }

    private static byte[] pack(int version, String... rules) {
        return ("# test pack\nversion:" + version + "\n" + String.join("\n", rules) + "\n").getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] sign(KeyPair kp, byte[] data) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(kp.getPrivate());
        s.update(data);
        return (Base64.getEncoder().encodeToString(s.sign()) + "\n").getBytes(StandardCharsets.US_ASCII);
    }

    private static boolean throwsIae(String text) {
        try {
            RulePack.parse(text.getBytes(StandardCharsets.UTF_8));
            return false;
        } catch (IllegalArgumentException ex) {
            return true;
        }
    }

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static File jar(File f, Map<String, byte[]> entries) throws IOException {
        f.getParentFile().mkdirs();
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(f.toPath()))) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                z.putNextEntry(new ZipEntry(e.getKey()));
                z.write(e.getValue());
                z.closeEntry();
            }
        }
        return f;
    }

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (ok) {
            pass++;
        } else {
            fail++;
        }
    }
}

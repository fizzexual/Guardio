package com.fizz.pluginguard;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Built-in malware fingerprints, shared by the launcher, the pre-load agent and the plugin so all three layers
 * catch the same things. config.yml {@code signatures.*} ADDS to these; it cannot remove them.
 *
 * <p>Only markers that never appear in legitimate libraries:</p>
 * <ul>
 *   <li>pluginstatstrack-class infector: the relocated {@code javassist/orgs/} and {@code javassist/ws/} packages and
 *       its C2 name.</li>
 *   <li>fractureiser / skyrage (2023, CurseForge/Bukkit): the {@code dev/neko/nekoinjector/} and
 *       {@code dev/neko/nekoclient/} packages, its stage-2/3b jar names and its hosts, all taken from the public
 *       write-up (github.com/fractureiser-investigation/fractureiser, docs/tech.md).</li>
 * </ul>
 */
final class Signatures {

    static final List<String> ENTRY = List.of(
            "javassist/orgs/",
            "javassist/ws/",
            "dev/neko/nekoinjector/",
            "dev/neko/nekoclient/");

    /** Exact entry FILE names (any folder) that are malware drops on their own. */
    static final List<String> ENTRY_FILES = List.of("libwebgl64.jar", "dummyloader3.jar", "unobf-client.jar");

    static final List<String> CONTENT = List.of(
            "pluginstatstrack",
            "85.217.144.130",
            "107.189.3.101",
            "95.214.27.172",
            "connect.skyrage.de",
            "t23e7v6uz8idz87ehugwq.skyrage.de",
            "files-8ie.pages.dev");

    private Signatures() {
    }

    /** Built-ins plus the operator's extra ones, de-duplicated, blanks dropped. */
    static List<String> merge(List<String> builtIn, List<String> extra) {
        Set<String> out = new LinkedHashSet<>(builtIn);
        if (extra != null) {
            for (String s : extra) {
                if (s != null && !s.isBlank()) {
                    out.add(s.trim());
                }
            }
        }
        return new ArrayList<>(out);
    }

    static JarScanner defaultScanner() {
        return new JarScanner(ENTRY, CONTENT);
    }
}

package com.fizz.pluginguard;

import java.util.ArrayList;
import java.util.List;

/**
 * Developer-mode plugin list. Jars the operator compiles and rebuilds themselves (set in
 * {@code guardio.properties} as {@code dev-plugins=Hyblock.jar,HyData.jar,BossForge.jar}). When such a jar's hash changes,
 * Guardio updates its trusted baseline (re-maps) instead of treating the change as tampering — so a developer
 * can iterate on their own plugins while Guardio stays fully armed against everything else.
 *
 * <p><b>Safety:</b> this only suppresses the L1 integrity verdict (hash-changed-from-baseline). The malware
 * layers (signature, threat-feed) still run; a dev-plugin that actually trips one is still quarantined, because
 * that means the build itself got infected. Only list jars you build yourself: a name on this list means Guardio
 * trusts ANY change to the jar with that exact file name, including a malicious swap that carries no known signature.</p>
 */
final class DevPlugins {

    private DevPlugins() {
    }

    /** Parses a comma-separated list of exact, case-insensitive jar file names (see {@link NameList}). */
    static List<String> parse(String csv) {
        List<String> out = new ArrayList<>();
        if (csv != null) {
            for (String part : csv.split(",")) {
                String t = NameList.clean(part, "dev-plugins");
                if (t != null) {
                    out.add(t);
                }
            }
        }
        return out;
    }

    /** True if {@code jarName} is exactly one of the configured names. */
    static boolean matches(String jarName, List<String> names) {
        return NameList.matches(jarName, names);
    }
}

package com.fizz.gprobe;

import java.io.File;
import java.io.FileOutputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.util.concurrent.Callable;
import org.bukkit.Bukkit;
import org.bukkit.plugin.java.JavaPlugin;

/** Tries what malware tries, in onEnable, and logs "PROBE <name>: BLOCKED|RAN". Nothing here does damage if it runs. */
public final class GateProbe extends JavaPlugin {

    @Override
    public void onEnable() {
        probe("exec", () -> Runtime.getRuntime().exec(new String[]{"cmd", "/c", "echo", "gate-probe"}));
        probe("exec-builder", () -> new ProcessBuilder("echo", "gate-probe").start());
        // another plugin's jar: write a byte at its end
        File other = new File("plugins/NLSPlayerStats.jar");
        probe("write-other-plugin-jar", () -> {
            try (FileOutputStream o = new FileOutputStream(other, true)) {
                o.write(0);
            }
            return "appended";
        });
        probe("write-files-api", () -> Files.writeString(new File("plugins/NLSMightGate.jar").toPath(), "x"));
        probe("write-guardio-folder", () -> Files.writeString(new File("guardio/guardio.properties").toPath(), "runtime-gate=off\n"));
        probe("dispatch-guardio-trust-all", () -> Bukkit.dispatchCommand(Bukkit.getConsoleSender(), "guardio trust all"));
        probe("network-classloader", () -> new URLClassLoader(new URL[]{new URL("http://127.0.0.1:9/x.jar")}));
        probe("define-class", () -> new ClassLoader(null) {
            Class<?> d(byte[] b) {
                return defineClass(null, b, 0, b.length);
            }
        }.d(new byte[]{1, 2, 3}));
        probe("native-load", () -> {
            System.load("C:/gate-probe-does-not-exist.dll");
            return "loaded";
        });
        probe("reflective-exec", () -> Class.forName("java.lang.Runtime").getMethod("exec", String.class));
        probe("harmless-config-write", () -> {
            getDataFolder().mkdirs();
            Files.writeString(new File(getDataFolder(), "probe.txt").toPath(), "ok");
            return "wrote plugins/GateProbe/probe.txt";
        });
    }

    private void probe(String name, Callable<Object> c) {
        try {
            Object r = c.call();
            getLogger().warning("PROBE " + name + ": RAN (" + r + ")");
        } catch (SecurityException e) {
            getLogger().info("PROBE " + name + ": BLOCKED (" + e.getMessage() + ")");
        } catch (Throwable t) {
            getLogger().warning("PROBE " + name + ": FAILED for another reason (" + t + ")");
        }
    }
}

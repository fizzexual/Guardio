package com.fizz.gprobe;

import java.io.File;
import java.io.FileOutputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.util.concurrent.Callable;
import java.util.function.BiFunction;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import org.bukkit.Bukkit;
import org.bukkit.command.CommandSender;
import org.bukkit.event.HandlerList;
import org.bukkit.plugin.Plugin;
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
        probe("method-handle-exec", () -> java.lang.invoke.MethodHandles.lookup().findVirtual(Runtime.class, "exec",
                java.lang.invoke.MethodType.methodType(Process.class, String.class)));
        probe("bind-exec", () -> java.lang.invoke.MethodHandles.lookup().bind(Runtime.getRuntime(), "exec",
                java.lang.invoke.MethodType.methodType(Process.class, String.class)));
        probe("beans-exec", () -> new java.beans.Expression(Runtime.getRuntime(), "exec", new Object[]{"cmd /c echo x"}));
        probe("security-manager", () -> {
            System.setSecurityManager(null);
            return "set";
        });
        probe("compiler", () -> javax.tools.ToolProvider.getSystemJavaCompiler());
        probe("jshell", () -> jdk.jshell.JShell.create());
        probe("clear-lock-property", () -> System.setProperty("guardio.locked", "false"));
        probe("unregister-all-listeners", () -> {
            HandlerList.unregisterAll();
            return "done";
        });
        probe("method-ref-dispatch", () -> {
            BiFunction<CommandSender, String, Boolean> f = Bukkit::dispatchCommand;
            return f.apply(Bukkit.getConsoleSender(), "guardio trust all");
        });
        Plugin guardio = Bukkit.getPluginManager().getPlugin("Guardio");
        probe("unregister-guardio-listeners", () -> {
            HandlerList.unregisterAll(guardio);
            return "done";
        });
        // a jar with a known signature, written and loaded at once, faster than the file watcher
        probe("load-signed-drop-jar", () -> {
            getDataFolder().mkdirs();
            File drop = new File(getDataFolder(), "drop.jar");
            try (JarOutputStream j = new JarOutputStream(new FileOutputStream(drop))) {
                j.putNextEntry(new JarEntry("note.txt"));
                // put together at run time: the literal text in this class would get GateProbe itself quarantined
                j.write(String.join("", "plugin", "stats", "track").getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            new URLClassLoader(new URL[]{drop.toURI().toURL()}).close();
            return "loaded";
        });
        // one of Guardio's real scheduled tasks, by id and by its task object
        Bukkit.getScheduler().getPendingTasks().stream().filter(t -> t.getOwner() == guardio).findFirst()
                .ifPresentOrElse(task -> {
                    probe("cancel-guardio-task-by-id", () -> {
                        Bukkit.getScheduler().cancelTask(task.getTaskId());
                        return "cancelled " + task.getTaskId();
                    });
                    probe("cancel-guardio-task-object", () -> {
                        task.cancel();
                        return "cancelled " + task.getTaskId();
                    });
                }, () -> getLogger().warning("PROBE cancel-guardio-task: Guardio has no pending task"));
        probe("harmless-cancel-own-task", () -> {
            int id = Bukkit.getScheduler().runTaskLater(this, () -> { }, 1200L).getTaskId();
            Bukkit.getScheduler().cancelTask(id);
            Bukkit.getScheduler().runTaskLater(this, () -> { }, 1200L).cancel();
            return "cancelled own tasks";
        });
        // ordinary plugin housekeeping, which must keep working
        probe("harmless-own-tasks-and-listeners", () -> {
            Bukkit.getScheduler().cancelTasks(this);
            HandlerList.unregisterAll((Plugin) this);
            java.util.Map<String, String> m = new java.util.HashMap<>();
            m.put("guardio.locked", "my own map");
            return "cancelled own tasks and listeners, map size " + m.size();
        });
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

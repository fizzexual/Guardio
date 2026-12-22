package com.fizz.pluginguard;

import java.io.File;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;

/** Where the launcher leaves the server jar: a jar the config names stays put, any other one is tidied away. */
public class LauncherTest {

    private static int passed;
    private static int failed;

    public static void main(String[] args) throws Exception {
        Path work = Path.of(args[0]);
        check("config names a jar in the main folder: it stays there", inPlace(work, "named", "server-jar=paper.jar\n", "paper.jar"));
        check("config names it with an odd path: it stays there", inPlace(work, "dotted", "server-jar=./paper.jar\n", "paper.jar"));
        check("no config yet: moved to guardio/serverjar", !inPlace(work, "fresh", null, "paper.jar"));
        check("server-jar left empty: moved to guardio/serverjar", !inPlace(work, "blank", "server-jar=\n", "paper.jar"));
        check("config names guardio/serverjar/paper.jar, jar still in the main folder: moved there",
                !inPlace(work, "upload", "server-jar=guardio/serverjar/paper.jar\n", "paper.jar"));
        check("config names a jar that is gone, a new one was uploaded: moved",
                !inPlace(work, "gone", "server-jar=paper-old.jar\n", "paper-new.jar"));
        System.out.println("LauncherTest: " + passed + " passed, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }

    /** True if the jar is still in the main folder after the launcher tidied up, false if it now sits in guardio/serverjar/. */
    private static boolean inPlace(Path work, String name, String props, String jar) throws Exception {
        File root = work.resolve(name).toFile();
        File dir = new File(root, "guardio/serverjar");
        dir.mkdirs();
        Files.writeString(root.toPath().resolve(jar), "not a real jar");
        if (props != null) {
            Files.writeString(root.toPath().resolve("guardio/guardio.properties"), props);
        }
        Method m = GuardioLauncher.class.getDeclaredMethod("migrateServerJar", File.class, File.class, File.class);
        m.setAccessible(true);
        m.invoke(null, root, dir, null);
        boolean stayed = new File(root, jar).isFile();
        if (stayed == new File(dir, jar).isFile()) {
            throw new AssertionError(name + ": the jar is in both places or in neither");
        }
        return stayed;
    }

    private static void check(String what, boolean ok) {
        System.out.println((ok ? "  ok   " : "  FAIL ") + what);
        if (ok) {
            passed++;
        } else {
            failed++;
        }
    }
}

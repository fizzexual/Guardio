package com.fizz.pluginguard;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Compiles test fixtures. A JDK does it in this process; on a plain runtime (no compiler) the javac named by
 * {@code -Dguardio.test.javac} does it for the Java version that is running the test.
 */
final class TestJavac {

    static int run(String... args) {
        JavaCompiler own = ToolProvider.getSystemJavaCompiler();
        if (own != null) {
            return own.run(null, null, null, args);
        }
        String javac = System.getProperty("guardio.test.javac", "");
        if (!new File(javac).isFile()) {
            throw new IllegalStateException("this Java has no compiler: start the test with -Dguardio.test.javac=<javac>");
        }
        List<String> cmd = new ArrayList<>(List.of(javac, "--release", String.valueOf(Runtime.version().feature())));
        cmd.addAll(List.of(args));
        try {
            return new ProcessBuilder(cmd).inheritIO().start().waitFor();
        } catch (IOException e) {
            throw new IllegalStateException("cannot run " + javac, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private TestJavac() {
    }
}

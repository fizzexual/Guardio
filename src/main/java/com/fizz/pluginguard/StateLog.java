package com.fizz.pluginguard;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Console output for the state classes (Vault, StateKey, SelfIntegrity, Whitelist, DevPlugins). They are used by
 * the launcher, the agent and the plugin, so this is plain JDK. The plugin can route the lines into its own
 * logger with {@link #setSink}; the lines are also kept in a small buffer so a test can check what was said.
 */
final class StateLog {

    private static final String RED = (char) 27 + "[1;31m";
    private static final String RESET = (char) 27 + "[0m";
    private static final List<String> RECENT = new CopyOnWriteArrayList<>();
    private static volatile Consumer<String> sink;

    private StateLog() {
    }

    static void setSink(Consumer<String> s) {
        sink = s;
    }

    static void red(String msg) {
        remember(msg);
        Consumer<String> s = sink;
        if (s != null) {
            s.accept(msg);
        } else {
            System.out.println(RED + "[Guardio] " + msg + RESET);
        }
    }

    static void info(String msg) {
        remember(msg);
        System.out.println("[Guardio] " + msg);
    }

    /** True if any recent line contains {@code part} (used by tests). */
    static boolean said(String part) {
        for (String l : RECENT) {
            if (l.contains(part)) {
                return true;
            }
        }
        return false;
    }

    static void clearRecent() {
        RECENT.clear();
    }

    private static void remember(String msg) {
        RECENT.add(msg);
        while (RECENT.size() > 200) {
            RECENT.remove(0);
        }
    }
}

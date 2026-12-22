package com.fizz.pluginguard;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

/**
 * What one class file can do, read from its constant pool: the methods it really calls and the class names it holds
 * as text (reflection). A plain text search cannot tell {@code Runtime.exec} from {@code Runtime.availableProcessors}
 * next to a method called {@code execute}; the constant pool can.
 */
final class ClassFacts {

    /** Dotted, e.g. {@code a.b.C}. */
    String name = "?";
    /** Internal names of every class this one mentions. */
    final Set<String> uses = new HashSet<>();
    /** Starts an OS command. */
    boolean exec;
    /** Turns bytes into a class. */
    boolean define;
    /** Creates a URLClassLoader. */
    boolean loader;
    /** Fetches from an address it builds itself. */
    boolean web;
    /** Opens a URL that may have come from anywhere, its own jar included. */
    boolean opensUrl;
    /** Builds a URL from text. */
    boolean makesUrl;
    /** Holds an http(s) address. */
    boolean httpText;

    String internalName() {
        return name.replace('.', '/');
    }

    String packageName() {
        int i = name.lastIndexOf('.');
        return i < 0 ? "" : name.substring(0, i);
    }

    /** Null if the bytes are not a class file this can read. */
    static ClassFacts read(byte[] b) {
        try {
            return parse(b);
        } catch (RuntimeException ex) {
            return null; // cut short, or an entry kind this does not know
        }
    }

    private static ClassFacts parse(byte[] b) {
        if (b.length < 10 || u2(b, 0) != 0xCAFE || u2(b, 2) != 0xBABE) {
            return null;
        }
        int n = u2(b, 8);
        int[] tag = new int[n];
        int[] at = new int[n];
        String[] text = new String[n];
        int p = 10;
        for (int i = 1; i < n; i++) {
            int t = b[p] & 0xff;
            tag[i] = t;
            at[i] = p + 1;
            switch (t) {
                case 1 -> {
                    int len = u2(b, p + 1);
                    if (p + 3 + len > b.length) {
                        return null;
                    }
                    text[i] = new String(b, p + 3, len, StandardCharsets.UTF_8);
                    p += 3 + len;
                }
                case 3, 4, 9, 10, 11, 12, 17, 18 -> p += 5;
                case 5, 6 -> {
                    p += 9;
                    i++; // long and double take two slots
                }
                case 7, 8, 16, 19, 20 -> p += 3;
                case 15 -> p += 4;
                default -> {
                    return null;
                }
            }
        }
        ClassFacts f = new ClassFacts();
        f.name = text[u2(b, at[u2(b, p + 2)])].replace('/', '.');
        boolean execText = false;
        boolean runtimeText = false;
        boolean openText = false;
        boolean urlText = false;
        for (int i = 1; i < n; i++) {
            if (tag[i] == 7) {
                f.uses.add(text[u2(b, at[i])]);
            } else if (tag[i] == 10 || tag[i] == 11) {
                f.call(text[u2(b, at[u2(b, at[i])])], text[u2(b, at[u2(b, at[i] + 2)])]);
            } else if (tag[i] == 1) {
                String s = text[i];
                execText |= s.equals("exec");
                openText |= s.equals("openStream") || s.equals("openConnection");
                f.define |= s.equals("defineClass") || s.equals("defineHiddenClass") || s.equals("defineAnonymousClass");
                f.httpText |= s.contains("http://") || s.contains("https://");
                if (s.contains("java.")) { // dotted names only appear as text, for Class.forName and the like
                    f.exec |= s.contains("java.lang.ProcessBuilder");
                    runtimeText |= names(s, "java.lang.Runtime");
                    f.loader |= s.contains("java.net.URLClassLoader");
                    urlText |= names(s, "java.net.URL");
                }
            }
        }
        f.exec |= runtimeText && execText;
        f.web |= urlText && openText || f.opensUrl && (f.makesUrl || f.httpText);
        return f;
    }

    private void call(String owner, String method) {
        switch (owner) {
            case "java/lang/Runtime" -> exec |= method.equals("exec");
            case "java/lang/ProcessBuilder" -> exec = true;
            case "java/net/URLClassLoader" -> loader |= method.equals("<init>") || method.equals("newInstance");
            case "java/net/URL" -> {
                opensUrl |= method.equals("openStream") || method.equals("openConnection") || method.equals("getContent");
                makesUrl |= method.equals("<init>");
            }
            case "java/net/URI" -> makesUrl |= method.equals("toURL");
            case "java/net/http/HttpClient" -> web |= method.equals("send") || method.equals("sendAsync");
            default -> {
                // not a call that matters here
            }
        }
    }

    /** True if the text holds exactly this class name, not a longer one such as java.lang.RuntimeException. */
    private static boolean names(String s, String cls) {
        for (int i = s.indexOf(cls); i >= 0; i = s.indexOf(cls, i + 1)) {
            int end = i + cls.length();
            if (end == s.length() || !Character.isJavaIdentifierPart(s.charAt(end))) {
                return true;
            }
        }
        return false;
    }

    private static int u2(byte[] b, int i) {
        return (b[i] & 0xff) << 8 | b[i + 1] & 0xff;
    }
}

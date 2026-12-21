package com.fizz.pluginguard;

import java.net.URI;

/** One rule for every download Guardio makes: https only (plain http is allowed to loopback in tests, never in use). */
final class SecureUrl {

    private SecureUrl() {
    }

    static boolean https(String url) {
        return allowed(url, false);
    }

    /** {@code testLoopbackHttp} lets unit tests talk to a local server; production callers pass false. */
    static boolean allowed(String url, boolean testLoopbackHttp) {
        if (url == null || url.isBlank()) {
            return false;
        }
        try {
            URI u = URI.create(url.strip());
            String host = u.getHost();
            if (host == null || u.getUserInfo() != null) {
                return false;
            }
            if ("https".equalsIgnoreCase(u.getScheme())) {
                return true;
            }
            return testLoopbackHttp && "http".equalsIgnoreCase(u.getScheme())
                    && (host.equals("127.0.0.1") || host.equalsIgnoreCase("localhost"));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }
}

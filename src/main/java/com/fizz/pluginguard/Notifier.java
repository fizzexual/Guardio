package com.fizz.pluginguard;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * Posts alerts to a Discord webhook. Pure JDK (no Gson) so the launcher, agent, and plugin can all use it.
 * Synchronous with a short timeout; callers on the main server thread should invoke it off-thread.
 */
final class Notifier {

    private Notifier() {
    }

    private static final java.util.regex.Pattern ROLE_MENTION = java.util.regex.Pattern.compile("^<@&(\\d{5,25})>\\s*$");

    /** Plain content line (used by the launcher/agent). */
    static void send(String webhook, String content) {
        if (content == null || content.isBlank()) {
            return;
        }
        post(webhook, plainJson(content));
    }

    /** Plugin send: optional role mention + plain-or-embed formatting. */
    static void send(String webhook, String roleMention, String text, boolean embed) {
        if (text == null || text.isBlank()) {
            return;
        }
        post(webhook, json(roleMention, text, embed));
    }

    static String plainJson(String content) {
        String c = defuse(content);
        c = c.length() > 1900 ? c.substring(0, 1900) + "…" : c;
        return "{\"content\":\"" + escape(c) + "\",\"allowed_mentions\":{\"parse\":[]}}";
    }

    /**
     * The webhook body. Nothing in {@code text} (jar names, file paths and reasons can be attacker-chosen) may ping
     * anyone: {@code allowed_mentions.parse} is empty and {@code @everyone}/{@code @here}/mentions are defused. The
     * operator's own configured role is the one exception: it is listed explicitly in {@code allowed_mentions.roles}.
     */
    static String json(String roleMention, String text, boolean embed) {
        String mention = roleMention == null ? "" : roleMention.strip();
        java.util.regex.Matcher m = ROLE_MENTION.matcher(mention);
        String allowed = m.matches()
                ? "{\"parse\":[],\"roles\":[\"" + m.group(1) + "\"]}"
                : "{\"parse\":[]}";
        if (!m.matches()) {
            mention = defuse(mention);
        } else {
            mention = "<@&" + m.group(1) + "> ";
        }
        if (embed) {
            String d = defuse(text);
            String desc = d.length() > 3900 ? d.substring(0, 3900) + "…" : d;
            return "{\"content\":\"" + escape(mention) + "\",\"embeds\":[{\"title\":\"Guardio\",\"description\":\""
                    + escape(desc) + "\",\"color\":15158332}],\"allowed_mentions\":" + allowed + "}";
        }
        String c = mention + defuse(text);
        if (c.length() > 1900) {
            c = c.substring(0, 1900) + "…";
        }
        return "{\"content\":\"" + escape(c) + "\",\"allowed_mentions\":" + allowed + "}";
    }

    /** Breaks @everyone / @here and &lt;@id&gt; / &lt;@&amp;id&gt; / &lt;#id&gt; mentions with a zero-width space. */
    static String defuse(String s) {
        return s.replaceAll("(?i)@(everyone|here)", "@\u200b$1").replace("<@", "<@\u200b").replace("<#", "<#\u200b");
    }

    private static void post(String webhook, String json) {
        if (webhook == null || webhook.isBlank()) {
            return;
        }
        if (!SecureUrl.https(webhook)) {
            System.err.println("[Guardio] Discord webhook ignored: it must be an https:// URL.");
            return;
        }
        try {
            HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
            HttpRequest req = HttpRequest.newBuilder(URI.create(webhook))
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "Guardio/1.0")
                    .timeout(Duration.ofSeconds(15))
                    .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                    .build();
            http.send(req, HttpResponse.BodyHandlers.discarding());
        } catch (Exception ignored) {
            // alerting is best-effort — never let it break a scan or a boot
        }
    }

    private static String escape(String s) {
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> { /* drop */ }
                case '\t' -> b.append("\\t");
                default -> {
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
                }
            }
        }
        return b.toString();
    }
}

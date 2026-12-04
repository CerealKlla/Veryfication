package com.github.cerealklla.veryfication.whitelist;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import org.slf4j.Logger;

import com.mojang.logging.LogUtils;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import net.minecraft.server.MinecraftServer;

/**
 * The page behind the Accept / Deny links in the Discord message ({@link DiscordWebhook}), served
 * on the public account port next to the Launchyr protocol: {@code GET /whitelist/<secret>} shows the
 * request and a confirm button; only the {@code POST} acts. Opening a link alone never changes
 * anything, so a link preview or a misclick can't. The secret is single-use (the request is removed
 * once answered) and expires with the request ({@link WhitelistRequests#TTL_MS}); only its hash is
 * stored. The port is plain HTTP, so the secret can be read on the network path while it's live:
 * acceptable for one request's yes/no, and it's why it is short-lived.
 */
public final class WhitelistPage implements HttpHandler {

    public static final String PATH = "/whitelist/";
    private static final String TOKEN = "[A-Za-z0-9_-]{43}";
    private static final int MAX_BODY = 1024;
    private static final Logger LOGGER = LogUtils.getLogger();
    private static final DateTimeFormatter WHEN = DateTimeFormatter.ofPattern("d MMM yyyy, HH:mm").withZone(ZoneId.systemDefault());

    private final MinecraftServer server;

    public WhitelistPage(MinecraftServer server) {
        this.server = server;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            String token = exchange.getRequestURI().getPath().substring(PATH.length());
            if (!token.matches(TOKEN)) {
                page(exchange, 404, "Not found", "<p>This isn't a whitelist answer link.</p>");
                return;
            }
            String hash = WhitelistGate.answerHash(token);
            Optional<WhitelistRequests.Request> request = WhitelistGate.requests(server).byAnswerHash(hash, System.currentTimeMillis());
            if (request.isEmpty()) {
                page(exchange, 410, "Already answered", "<p>This request was already answered, or its link expired.</p>"
                        + "<p>In game, an op can still use <code>/veryfication whitelist &lt;name&gt;</code> or "
                        + "<code>/veryfication block &lt;name&gt;</code>.</p>");
                return;
            }
            String name = escape(request.get().name);
            switch (exchange.getRequestMethod()) {
                case "GET" -> confirm(exchange, request.get(), name);
                case "POST" -> answer(exchange, hash, readAction(exchange));
                default -> page(exchange, 405, "Not allowed", "<p>Use the buttons on this page.</p>");
            }
        } catch (RuntimeException e) {
            LOGGER.warn("Veryfication: whitelist page failed for {}", exchange.getRequestURI().getPath().replaceAll("/whitelist/.*", "/whitelist/…"), e);
        }
    }

    private void confirm(HttpExchange exchange, WhitelistRequests.Request request, String name) throws IOException {
        String query = exchange.getRequestURI().getQuery();
        boolean deny = "a=deny".equals(query);
        String when = WHEN.format(Instant.ofEpochMilli(request.requestedAt));
        String acceptButton = "<button name=\"action\" value=\"accept\" class=\"" + (deny ? "plain" : "go") + "\">Accept " + name + "</button>";
        String denyButton = "<button name=\"action\" value=\"deny\" class=\"" + (deny ? "stop" : "plain") + "\">Deny and block " + name + "</button>";
        page(exchange, 200, (deny ? "Deny " : "Accept ") + name + "?",
                "<p><strong>" + name + "</strong> asked to join on " + when + ".</p>"
                        + "<p>Accept adds them to the whitelist. Deny blocks the name for good "
                        + "(undo in game with <code>/veryfication unblock " + name + "</code>).</p>"
                        + "<form method=\"post\">" + (deny ? denyButton + acceptButton : acceptButton + denyButton) + "</form>");
    }

    private void answer(HttpExchange exchange, String hash, String action) throws IOException {
        if (!"accept".equals(action) && !"deny".equals(action)) {
            page(exchange, 400, "No answer", "<p>Use the Accept or Deny button.</p>");
            return;
        }
        String result;
        try {
            // On the server thread: the whitelist isn't thread-safe. Re-checked there, so two admins
            // answering at once can't both act.
            result = server.submit(() -> {
                Optional<WhitelistRequests.Request> request = WhitelistGate.requests(server).byAnswerHash(hash, System.currentTimeMillis());
                if (request.isEmpty()) {
                    return null;
                }
                String name = request.get().name;
                if (action.equals("deny")) {
                    WhitelistGate.block(server, name, "the answer link");
                    return escape(name) + " is denied and blocked from asking again.";
                }
                return switch (WhitelistGate.approve(server, name, "the answer link")) {
                    case ADDED -> escape(name) + " is whitelisted and can join now.";
                    case ALREADY -> escape(name) + " was already whitelisted.";
                    case OTHER_CAPITALS -> "A different capitalisation of " + escape(name) + " is already whitelisted, so nothing changed.";
                    case BAD_NAME -> escape(name) + " isn't a valid name, so nothing changed.";
                };
            }).get(15, TimeUnit.SECONDS);
        } catch (Exception e) {
            LOGGER.warn("Veryfication: whitelist answer failed", e);
            page(exchange, 500, "Didn't work", "<p>The server couldn't apply the answer. Try again, or use the command in game.</p>");
            return;
        }
        if (result == null) {
            page(exchange, 410, "Already answered", "<p>Someone else answered this request a moment ago.</p>");
        } else {
            page(exchange, 200, "Done", "<p>" + result + "</p>");
        }
    }

    private static String readAction(HttpExchange exchange) throws IOException {
        try (InputStream in = exchange.getRequestBody()) {
            String body = new String(in.readNBytes(MAX_BODY), StandardCharsets.UTF_8);
            for (String pair : body.split("&")) {
                if (pair.startsWith("action=")) {
                    return pair.substring("action=".length());
                }
            }
            return "";
        }
    }

    private static void page(HttpExchange exchange, int status, String title, String body) throws IOException {
        String html = "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                + "<title>" + title + "</title><style>"
                + "body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#1d1d1f;background:#fff}"
                + "h1{font-size:1.6rem;margin:0 0 1rem}code{background:#f0f0f0;padding:0 .25rem;border-radius:3px}"
                + "form{display:flex;flex-wrap:wrap;gap:.75rem;margin-top:1.5rem}"
                + "button{font:inherit;padding:.6rem 1.1rem;border-radius:6px;border:1px solid #bbb;background:#fff;cursor:pointer}"
                + "button.go{background:#1f7a3a;border-color:#1f7a3a;color:#fff}button.stop{background:#b3261e;border-color:#b3261e;color:#fff}"
                + "@media (prefers-color-scheme:dark){body{background:#151515;color:#eee}code{background:#2a2a2a}button.plain{background:#222;color:#eee;border-color:#555}}"
                + "</style></head><body><h1>" + title + "</h1>" + body + "</body></html>";
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        var headers = exchange.getResponseHeaders();
        headers.set("Content-Type", "text/html; charset=utf-8");
        headers.set("Cache-Control", "no-store");
        headers.set("Referrer-Policy", "no-referrer");
        headers.set("X-Robots-Tag", "noindex");
        headers.set("X-Frame-Options", "DENY");
        headers.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }
}

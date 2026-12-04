package com.github.cerealklla.veryfication.whitelist;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.function.Consumer;

import org.slf4j.Logger;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.mojang.logging.LogUtils;

/**
 * Posts whitelist requests to a Discord channel through a webhook, with Accept / Deny link buttons
 * that open {@link WhitelistPage} on this server (decided 2026-12-04, design-document.md "Changed
 * 2026-12-04"). A webhook made in a channel's settings can't report button clicks back, only open
 * links, so anyone who can see the channel can answer: keep the channel admin-only.
 *
 * <p>Off unless {@code <server>/veryfication/whitelist-webhook.json} exists:
 * {@code {"webhookUrl": "https://discord.com/api/webhooks/...", "publicUrl": "http://<host>:<account port>"}}.
 * The webhook URL is a secret (anyone holding it can post as it): that file is never committed.
 * Everything runs on HTTP client threads: Discord being slow or down never delays a login.
 */
public final class DiscordWebhook {

    private static final Logger LOGGER = LogUtils.getLogger();
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private static final String CONFIG = "whitelist-webhook.json";
    /** Discord message flag: no link previews. */
    private static final int SUPPRESS_EMBEDS = 4;

    private record Config(String webhookUrl, String publicUrl) {
    }

    private DiscordWebhook() {
    }

    private static Config config(Path veryficationDir) {
        Path file = veryficationDir.resolve(CONFIG);
        if (!Files.isRegularFile(file)) {
            return null;
        }
        try {
            JsonObject json = JsonParser.parseString(Files.readString(file, StandardCharsets.UTF_8)).getAsJsonObject();
            return new Config(trimSlash(json.get("webhookUrl").getAsString()), trimSlash(json.get("publicUrl").getAsString()));
        } catch (Exception e) {
            LOGGER.warn("Veryfication: couldn't read {}: {}", file, e.toString());
            return null;
        }
    }

    private static String trimSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    /**
     * Announces a new request. {@code answerToken} is the secret part of the answer link (only its hash
     * is stored). {@code onPosted} gets the Discord message id, so the message can be updated later.
     */
    public static void post(Path veryficationDir, WhitelistRequests.Request request, String answerToken, Consumer<String> onPosted) {
        Config config = config(veryficationDir);
        if (config == null) {
            LOGGER.info("Veryfication: whitelist request from {} recorded; no {}, so no Discord message.", request.name, CONFIG);
            return;
        }
        String link = config.publicUrl() + WhitelistPage.PATH + answerToken;
        long expires = (request.requestedAt + WhitelistRequests.TTL_MS) / 1000;
        String text = "**Whitelist request:** `" + request.name + "` wants to join.\n"
                + "Accept adds them to the whitelist; Deny blocks the name for good. "
                + "The buttons open a confirm page and work once, until <t:" + expires + ":f>.";

        JsonObject body = baseBody(text);
        JsonArray row = new JsonArray();
        row.add(linkButton("Accept", link + "?a=accept"));
        row.add(linkButton("Deny", link + "?a=deny"));
        JsonObject actionRow = new JsonObject();
        actionRow.addProperty("type", 1);
        actionRow.add("components", row);
        JsonArray components = new JsonArray();
        components.add(actionRow);
        body.add("components", components);

        send("POST", config.webhookUrl() + "?wait=true&with_components=true", body).whenComplete((response, error) -> {
            if (error == null && response.statusCode() == 400) {
                // Discord refused the buttons (they depend on how the webhook was made): post the links as text.
                JsonObject plain = baseBody(text.replace("The buttons open", "The links open")
                        + "\n[Accept](" + link + "?a=accept) · [Deny](" + link + "?a=deny)");
                send("POST", config.webhookUrl() + "?wait=true", plain)
                        .whenComplete((retry, retryError) -> posted(request, retry, retryError, onPosted));
            } else {
                posted(request, response, error, onPosted);
            }
        });
    }

    private static void posted(WhitelistRequests.Request request, HttpResponse<String> response, Throwable error, Consumer<String> onPosted) {
        if (error != null) {
            LOGGER.warn("Veryfication: couldn't post {}'s whitelist request to Discord ({}); it's still listed in /veryfication requests.",
                    request.name, error.toString());
        } else if (response.statusCode() / 100 != 2) {
            LOGGER.warn("Veryfication: Discord answered {} to {}'s whitelist request: {}", response.statusCode(), request.name,
                    abbreviate(response.body()));
        } else {
            try {
                onPosted.accept(JsonParser.parseString(response.body()).getAsJsonObject().get("id").getAsString());
            } catch (Exception e) {
                LOGGER.warn("Veryfication: posted {}'s whitelist request, but couldn't read Discord's answer: {}", request.name, e.toString());
            }
        }
    }

    /** Replaces the request's message with how it was answered, and removes its buttons. */
    public static void answered(Path veryficationDir, WhitelistRequests.Request request, String outcome) {
        Config config = config(veryficationDir);
        if (config == null || request.messageId == null) {
            return;
        }
        JsonObject body = baseBody("**Whitelist request:** `" + request.name + "`: " + outcome);
        body.add("components", new JsonArray());
        send("PATCH", config.webhookUrl() + "/messages/" + request.messageId + "?with_components=true", body)
                .whenComplete((response, error) -> {
                    if (error != null || response.statusCode() / 100 != 2) {
                        LOGGER.warn("Veryfication: couldn't update the Discord message for {}'s whitelist request ({}).", request.name,
                                error != null ? error.toString() : response.statusCode() + " " + abbreviate(response.body()));
                    }
                });
    }

    private static JsonObject baseBody(String content) {
        JsonObject body = new JsonObject();
        body.addProperty("content", content);
        body.addProperty("flags", SUPPRESS_EMBEDS);
        JsonObject mentions = new JsonObject();
        mentions.add("parse", new JsonArray());
        body.add("allowed_mentions", mentions);
        return body;
    }

    private static JsonObject linkButton(String label, String url) {
        JsonObject button = new JsonObject();
        button.addProperty("type", 2);
        button.addProperty("style", 5);
        button.addProperty("label", label);
        button.addProperty("url", url);
        return button;
    }

    private static java.util.concurrent.CompletableFuture<HttpResponse<String>> send(String method, String url, JsonObject body) {
        HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(15))
                .header("Content-Type", "application/json")
                .method(method, HttpRequest.BodyPublishers.ofString(body.toString()))
                .build();
        return HTTP.sendAsync(request, HttpResponse.BodyHandlers.ofString());
    }

    private static String abbreviate(String text) {
        return text == null ? "" : text.length() > 300 ? text.substring(0, 300) + "..." : text;
    }
}

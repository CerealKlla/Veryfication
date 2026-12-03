package com.github.cerealklla.veryfication.whitelist;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

import org.slf4j.Logger;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.mojang.logging.LogUtils;

/**
 * Hands a new whitelist request to the Discord bot on this machine (Dyspatch's bot mode), which DMs
 * the admin with Accept / Deny. Off unless {@code <server>/veryfication/whitelist-bot.json} exists:
 * {@code {"url": "http://127.0.0.1:<port>/whitelist-request", "secret": "<shared secret>"}}. Fire and
 * forget on a background thread: a bot that's down never delays or fails the player's login, and the
 * request stays listed under {@code /veryfication requests}.
 */
public final class BotNotifier {

    private static final Logger LOGGER = LogUtils.getLogger();
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    private BotNotifier() {
    }

    public static void notify(Path veryficationDir, WhitelistRequests.Request request) {
        Path configFile = veryficationDir.resolve("whitelist-bot.json");
        if (!Files.isRegularFile(configFile)) {
            LOGGER.info("Veryfication: whitelist request from {} recorded; no whitelist-bot.json, so no Discord message.", request.name);
            return;
        }
        try {
            JsonObject config = JsonParser.parseString(Files.readString(configFile, StandardCharsets.UTF_8)).getAsJsonObject();
            String url = config.get("url").getAsString();
            String secret = config.get("secret").getAsString();
            JsonObject body = new JsonObject();
            body.addProperty("name", request.name);
            body.addProperty("uuid", request.uuid);
            body.addProperty("address", request.address);
            body.addProperty("requestedAt", request.requestedAt);
            HttpRequest http = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .header("X-Whitelist-Secret", secret)
                    .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
                    .build();
            HTTP.sendAsync(http, HttpResponse.BodyHandlers.discarding()).whenComplete((response, error) -> {
                if (error != null) {
                    LOGGER.warn("Veryfication: couldn't reach the whitelist bot at {} ({}); request from {} is still listed in /veryfication requests.",
                            url, error.toString(), request.name);
                } else if (response.statusCode() / 100 != 2) {
                    LOGGER.warn("Veryfication: whitelist bot answered {} for {}'s request.", response.statusCode(), request.name);
                }
            });
        } catch (Exception e) {
            LOGGER.warn("Veryfication: couldn't notify whitelist bot from {}: {}", configFile, e.toString());
        }
    }
}

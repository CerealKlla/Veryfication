package com.github.cerealklla.veryfication.client;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Locale;
import java.util.Optional;

import org.slf4j.Logger;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.mojang.logging.LogUtils;

/**
 * The one-time pass Launchyr leaves in the game folder ({@code launchyr-pass.json}) when it starts
 * the game for a player signed in to Launchyr. Used at most once, and only if it names this server,
 * this account and this server's key, and is fresh; the file is deleted whenever it is looked at for
 * a matching server, used or not. Plain Java: no game classes.
 *
 * <pre>
 * {"server": "kyngdoms.game-server.cc", "name": "Cyrael", "keyFingerprint": "...", "pass": b64 32 bytes, "created": ms}
 * </pre>
 */
public final class LaunchyrPass {

    public static final String FILE = "launchyr-pass.json";
    static final long MAX_AGE_MS = 5 * 60 * 1000;
    private static final Logger LOGGER = LogUtils.getLogger();

    private LaunchyrPass() {
    }

    /** The pass for this login, if Launchyr left a matching one (the file is then gone). */
    public static Optional<byte[]> take(Path gameDir, String serverAddress, String accountName, String keyFingerprint, long now) {
        Path file = gameDir.resolve(FILE);
        if (!Files.isRegularFile(file)) {
            return Optional.empty();
        }
        try {
            JsonObject json = JsonParser.parseString(Files.readString(file, StandardCharsets.UTF_8)).getAsJsonObject();
            if (!sameServer(json.get("server").getAsString(), serverAddress)) {
                return Optional.empty(); // for another server: leave it
            }
            Files.deleteIfExists(file);
            long created = json.get("created").getAsLong();
            byte[] pass = Base64.getDecoder().decode(json.get("pass").getAsString());
            if (!json.get("name").getAsString().equals(accountName)
                    || !json.get("keyFingerprint").getAsString().equalsIgnoreCase(keyFingerprint)
                    || now - created > MAX_AGE_MS || now < created - 60_000 || pass.length != 32) {
                LOGGER.info("Veryfication: Launchyr's sign-in doesn't fit this login (name, server key or age); asking for the password");
                return Optional.empty();
            }
            return Optional.of(pass);
        } catch (Exception e) {
            LOGGER.warn("Veryfication: couldn't read {} ({})", file, e.toString());
            try {
                Files.deleteIfExists(file);
            } catch (Exception ignored) {
                // nothing more to do
            }
            return Optional.empty();
        }
    }

    /** Host case-insensitive; a missing port means 25565. */
    static boolean sameServer(String a, String b) {
        return normalize(a).equals(normalize(b));
    }

    private static String normalize(String address) {
        String lower = address.trim().toLowerCase(Locale.ROOT);
        return lower.endsWith(":25565") ? lower.substring(0, lower.length() - ":25565".length()) : lower;
    }
}

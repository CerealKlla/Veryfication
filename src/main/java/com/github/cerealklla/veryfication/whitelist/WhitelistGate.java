package com.github.cerealklla.veryfication.whitelist;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import org.slf4j.Logger;

import com.mojang.logging.LogUtils;

import net.minecraft.network.chat.Component;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.players.NameAndId;
import net.minecraft.server.players.PlayerList;
import net.minecraft.server.players.UserWhiteListEntry;

/**
 * The whitelist side of Veryfication (design-document.md "Whitelist requests by Discord"). After a
 * player has logged in or registered on Veryfication's screen, {@link #check} decides whether they
 * may enter: whitelisted (or ops, or no whitelist) -> yes; blocked -> refused; otherwise a request is
 * recorded, posted to the admins' Discord channel ({@link DiscordWebhook}), and the player is told to
 * try again once approved. The vanilla whitelist check only runs after Veryfication's login step, so
 * this sees the player first.
 *
 * <p>{@link #approve} / {@link #block} are what the admin commands and the answer page
 * ({@link WhitelistPage}) call, on the server thread. They always use the player's offline id, never
 * Mojang's name lookup: in offline mode vanilla's {@code whitelist add} stores a Mojang account's id
 * (or an offline id of the lower-cased name), which never matches the id the player joins with
 * (confirmed on Production, 2026-12-02).
 */
public final class WhitelistGate {

    private static final Logger LOGGER = LogUtils.getLogger();
    public static final String VALID_NAME = "[A-Za-z0-9_]{3,16}";
    private static final SecureRandom RANDOM = new SecureRandom();

    private static WhitelistRequests requests;
    private static MinecraftServer requestsFor;

    private WhitelistGate() {
    }

    public static Path dir(MinecraftServer server) {
        return server.getServerDirectory().resolve("veryfication");
    }

    public static synchronized WhitelistRequests requests(MinecraftServer server) {
        if (requestsFor != server) {
            try {
                requests = WhitelistRequests.load(dir(server).resolve("whitelist-requests.json"));
            } catch (Exception e) {
                throw new IllegalStateException("Couldn't read whitelist-requests.json", e);
            }
            requestsFor = server;
        }
        return requests;
    }

    /** SHA-256 (hex) of an answer-link secret; only this is stored. */
    public static String answerHash(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Null if the player may enter; otherwise the message to disconnect them with. */
    public static Component check(MinecraftServer server, String name, String address) {
        PlayerList players = server.getPlayerList();
        NameAndId id = NameAndId.createOffline(name);
        if (players.isWhiteListed(id)) {
            return null;
        }
        WhitelistRequests store = requests(server);
        if (store.isBlocked(name)) {
            LOGGER.info("Veryfication: {} is blocked from whitelist requests; refused.", name);
            return Component.translatable("multiplayer.disconnect.not_whitelisted");
        }
        if (!name.matches(VALID_NAME)) {
            // Can't be whitelisted by the commands either; don't announce it.
            return Component.translatable("multiplayer.disconnect.not_whitelisted");
        }
        byte[] secret = new byte[32];
        RANDOM.nextBytes(secret);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
        WhitelistRequests.Request request = new WhitelistRequests.Request();
        request.name = name;
        request.uuid = id.id().toString();
        request.address = address;
        request.answerHash = answerHash(token);
        long now = System.currentTimeMillis();
        switch (store.addPending(request, now)) {
            case WAITING:
                return Component.literal("Your whitelist request is still waiting for an admin. Try again once you've been approved.");
            case FULL:
                LOGGER.warn("Veryfication: {} whitelist requests are already waiting; {}'s wasn't recorded.", WhitelistRequests.MAX_PENDING, name);
                return Component.literal("This server has too many waiting whitelist requests right now. Try again later.");
            case NEW:
            default:
                break;
        }
        saveQuietly(store);
        LOGGER.info("Veryfication: whitelist request from {} ({}) at {}", name, id.id(), address);
        DiscordWebhook.post(dir(server), request, token, messageId -> {
            store.setMessageId(name, request.requestedAt, messageId);
            saveQuietly(store);
        });
        return Component.literal("You're not on this server's whitelist yet. Your request has been sent to the admins"
                + " -- try again once you've been approved.");
    }

    public enum Outcome { ADDED, ALREADY, OTHER_CAPITALS, BAD_NAME }

    /**
     * Whitelists the exact name under its offline id; replaces a same-spelling entry with a wrong id.
     * {@code by} says who answered, for the Discord message (e.g. "the answer link", a command source).
     */
    public static Outcome approve(MinecraftServer server, String name, String by) {
        if (!name.matches(VALID_NAME)) {
            return Outcome.BAD_NAME;
        }
        PlayerList players = server.getPlayerList();
        NameAndId id = NameAndId.createOffline(name);
        Collection<UserWhiteListEntry> entries = List.copyOf(players.getWhiteList().getEntries());
        for (UserWhiteListEntry entry : entries) {
            NameAndId user = entry.getUser();
            if (user != null && user.name() != null && user.name().equalsIgnoreCase(name) && !user.name().equals(name)) {
                return Outcome.OTHER_CAPITALS;
            }
        }
        WhitelistRequests store = requests(server);
        Optional<WhitelistRequests.Request> pending = store.removePending(name);
        boolean wasBlocked = store.unblock(name);
        if (pending.isPresent() || wasBlocked) {
            saveQuietly(store);
        }
        pending.ifPresent(r -> DiscordWebhook.answered(dir(server), r, "**accepted** by " + by + "."));
        if (players.getWhiteList().isWhiteListed(id)) {
            return Outcome.ALREADY;
        }
        for (UserWhiteListEntry entry : entries) {
            NameAndId user = entry.getUser();
            if (user != null && name.equals(user.name()) && !id.id().equals(user.id())) {
                players.getWhiteList().remove(user);
            }
        }
        players.getWhiteList().add(new UserWhiteListEntry(id));
        LOGGER.info("Veryfication: whitelisted {} ({}), by {}", name, id.id(), by);
        return Outcome.ADDED;
    }

    /** Blocks the exact name from whitelist requests for good. Doesn't touch an existing whitelist entry. */
    public static boolean block(MinecraftServer server, String name, String by) {
        WhitelistRequests store = requests(server);
        Optional<WhitelistRequests.Request> pending = store.removePending(name);
        boolean changed = store.block(name, NameAndId.createOffline(name).id().toString(), System.currentTimeMillis());
        saveQuietly(store);
        pending.ifPresent(r -> DiscordWebhook.answered(dir(server), r, "**denied** (name blocked) by " + by + "."));
        LOGGER.info("Veryfication: blocked {} from whitelist requests, by {}", name, by);
        return changed;
    }

    /**
     * Takes the exact name off the whitelist: every entry with that spelling or its offline id (so a
     * wrong-id entry left by vanilla's {@code whitelist add} goes too), then kicks anyone no longer
     * allowed, like vanilla's {@code whitelist remove} -- which in offline mode looks the name up at
     * Mojang and misses offline-id entries (found 2026-12-04). Returns how many entries were removed.
     */
    public static int unwhitelist(MinecraftServer server, String name) {
        PlayerList players = server.getPlayerList();
        java.util.UUID offline = NameAndId.createOffline(name).id();
        int removed = 0;
        for (UserWhiteListEntry entry : List.copyOf(players.getWhiteList().getEntries())) {
            NameAndId user = entry.getUser();
            if (user != null && (name.equals(user.name()) || offline.equals(user.id()))) {
                players.getWhiteList().remove(user);
                removed++;
            }
        }
        if (removed > 0) {
            LOGGER.info("Veryfication: removed {} from the whitelist ({} entr{})", name, removed, removed == 1 ? "y" : "ies");
            server.kickUnlistedPlayers();
        }
        return removed;
    }

    public static boolean unblock(MinecraftServer server, String name) {
        WhitelistRequests store = requests(server);
        boolean changed = store.unblock(name);
        saveQuietly(store);
        return changed;
    }

    private static void saveQuietly(WhitelistRequests store) {
        try {
            store.save();
        } catch (Exception e) {
            LOGGER.error("Veryfication: couldn't save whitelist-requests.json", e);
        }
    }
}

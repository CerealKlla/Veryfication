package com.github.cerealklla.veryfication.whitelist;

import java.nio.file.Path;
import java.util.Collection;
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
 * recorded, handed to the Discord bot, and the player is told to try again once approved. The vanilla
 * whitelist check only runs after Veryfication's login step, so this sees the player first.
 *
 * <p>{@link #approve} / {@link #block} are what the admin commands (and so the bot, over RCON) call.
 * They always use the player's offline id, never Mojang's name lookup: in offline mode vanilla's
 * {@code whitelist add} stores a Mojang account's id (or an offline id of the lower-cased name),
 * which never matches the id the player joins with (confirmed on Production, 2026-12-02).
 */
public final class WhitelistGate {

    private static final Logger LOGGER = LogUtils.getLogger();
    public static final String VALID_NAME = "[A-Za-z0-9_]{3,16}";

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
        Optional<WhitelistRequests.Request> added = store.addPending(name, id.id().toString(), address, System.currentTimeMillis());
        if (added.isEmpty()) {
            return Component.literal("Your whitelist request is still waiting for the admin. Try again once you've been approved.");
        }
        saveQuietly(store);
        LOGGER.info("Veryfication: whitelist request from {} ({}) at {}", name, id.id(), address);
        BotNotifier.notify(dir(server), added.get());
        return Component.literal("You're not on this server's whitelist yet. Your request has been sent to the admin"
                + " -- try again once you've been approved.");
    }

    public enum Outcome { ADDED, ALREADY, OTHER_CAPITALS, BAD_NAME }

    /** Whitelists the exact name under its offline id; replaces a same-spelling entry with a wrong id. */
    public static Outcome approve(MinecraftServer server, String name) {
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
        boolean wasPending = store.removePending(name);
        boolean wasBlocked = store.unblock(name);
        if (wasPending || wasBlocked) {
            saveQuietly(store);
        }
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
        LOGGER.info("Veryfication: whitelisted {} ({})", name, id.id());
        return Outcome.ADDED;
    }

    /** Blocks the exact name from whitelist requests for good. Doesn't touch an existing whitelist entry. */
    public static boolean block(MinecraftServer server, String name) {
        WhitelistRequests store = requests(server);
        boolean changed = store.block(name, NameAndId.createOffline(name).id().toString(), System.currentTimeMillis());
        saveQuietly(store);
        LOGGER.info("Veryfication: blocked {} from whitelist requests", name);
        return changed;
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

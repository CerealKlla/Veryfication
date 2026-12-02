package com.github.cerealklla.veryfication.api;

import java.util.Optional;
import java.util.UUID;

import com.github.cerealklla.veryfication.server.VeryficationServer;

/**
 * Public facade for other mods. Purpose of the Mojang link (the user's words, 2026-12-02): "link a
 * persons details between authenticated and non-authenticated servers in the future."
 */
public final class Veryfication {

    /** A verified Mojang account linked to a Veryfication login. */
    public record MojangLink(UUID mojangId, String mojangName, long verifiedAt) {
    }

    private Veryfication() {
    }

    /** True when the server runs with online-mode=false and Veryfication is guarding logins. */
    public static boolean isActive() {
        return VeryficationServer.get() != null;
    }

    /** The verified Mojang account linked to this in-game name, if the player chose to link one. */
    public static Optional<MojangLink> mojangLink(String playerName) {
        VeryficationServer state = VeryficationServer.get();
        if (state == null) {
            return Optional.empty();
        }
        return state.accounts.find(playerName)
                .filter(a -> a.mojang != null)
                .map(a -> new MojangLink(UUID.fromString(a.mojang.uuid), a.mojang.name, a.mojang.verifiedAt));
    }
}

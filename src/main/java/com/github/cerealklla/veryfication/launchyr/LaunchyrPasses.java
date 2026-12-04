package com.github.cerealklla.veryfication.launchyr;

import java.security.MessageDigest;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.github.cerealklla.veryfication.crypto.Passwords;

/**
 * One-time passes Launchyr hands to the game, so a player signed in to Launchyr skips the in-game
 * password screen. Launchyr makes the random pass and sends it sealed ({@code pass} action); only
 * its SHA-256 is kept, in memory, for {@link #LIFETIME_MS}, one per account (a newer one replaces it)
 * and usable once. A server restart forgets them: the player then just types the password.
 */
public final class LaunchyrPasses {

    public static final int PASS_BYTES = 32;
    public static final long LIFETIME_MS = 5 * 60 * 1000;

    private record Pass(byte[] hash, long expiry) {
    }

    private final Map<String, Pass> byAccount = new ConcurrentHashMap<>();

    /** @param nameKey {@code AccountStore.key(name)} */
    public void issue(String nameKey, byte[] pass, long now) {
        byAccount.values().removeIf(p -> p.expiry <= now);
        byAccount.put(nameKey, new Pass(Passwords.sha256(pass), now + LIFETIME_MS));
    }

    /** True (and the pass is used up) if {@code pass} is this account's current, unexpired pass. */
    public boolean consume(String nameKey, byte[] pass, long now) {
        Pass stored = byAccount.get(nameKey);
        if (stored == null || stored.expiry <= now || pass == null || pass.length != PASS_BYTES
                || !MessageDigest.isEqual(stored.hash, Passwords.sha256(pass))) {
            return false;
        }
        return byAccount.remove(nameKey, stored);
    }
}

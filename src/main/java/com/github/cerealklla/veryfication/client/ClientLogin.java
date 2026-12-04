package com.github.cerealklla.veryfication.client;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.security.PublicKey;
import java.util.Base64;

import org.slf4j.Logger;

import com.github.cerealklla.veryfication.crypto.Passwords;
import com.github.cerealklla.veryfication.crypto.Rsa;
import com.github.cerealklla.veryfication.net.ChallengePayload;
import com.github.cerealklla.veryfication.net.RememberedLoginPayload;
import com.github.cerealklla.veryfication.net.PassLoginPayload;
import com.mojang.logging.LogUtils;

import net.minecraft.client.Minecraft;
import net.minecraft.client.multiplayer.ClientCommonPacketListenerImpl;
import net.neoforged.neoforge.network.handling.IPayloadContext;

/**
 * Handles the server's login challenge (client main thread). If this computer is remembered for
 * this server, and the server's key is still the one pinned on first login, it answers with the
 * saved device token and the player never sees a screen. Otherwise it opens {@link LoginScreen}.
 */
public final class ClientLogin {

    private static final Logger LOGGER = LogUtils.getLogger();

    private static final String LEGACY_UNKNOWN = "unknown";

    private ClientLogin() {
    }

    /**
     * The address the player is joining, as they typed it (e.g. "kyngdoms.game-server.cc"), used to
     * file the pinned server key and saved login per server. {@code Minecraft#getCurrentServer()} can't
     * be used: it reads the game-phase connection, which doesn't exist yet while this login runs in the
     * configuration phase, so it was always null and every server shared one "unknown" entry (found
     * 2026-12-02 as a false "server's identity changed" warning on Production after a Dev Server login).
     * The configuration listener holds the server details instead (made readable by
     * META-INF/accesstransformer.cfg); the connection's address is the fallback.
     */
    static String serverAddress(IPayloadContext context) {
        if (context.listener() instanceof ClientCommonPacketListenerImpl listener && listener.serverData != null
                && listener.serverData.ip != null && !listener.serverData.ip.isBlank()) {
            return listener.serverData.ip;
        }
        SocketAddress remote = context.connection().getRemoteAddress();
        if (remote instanceof InetSocketAddress inet) {
            return inet.getHostString() + ":" + inet.getPort();
        }
        return String.valueOf(remote);
    }

    public static void onChallenge(ChallengePayload payload, IPayloadContext context) {
        Minecraft minecraft = Minecraft.getInstance();
        String address = serverAddress(context);
        RememberedServers vault = RememberedServers.load();
        if (vault.remove(LEGACY_UNKNOWN)) {
            // Before 2026-12-02 every server was filed under "unknown" (see serverAddress), so that
            // entry mixes servers: drop it. A remembered login there just asks for the password once.
            vault.save();
        }
        RememberedServers.Entry entry = vault.get(address);
        String fingerprint = Rsa.fingerprint(payload.serverKey());
        boolean keyChanged = entry != null && entry.keyFingerprint != null && !entry.keyFingerprint.equals(fingerprint);

        // Started by Launchyr, which signed the player in: use its one-time pass (first challenge only).
        if (payload.allowRemembered() && payload.registered()) {
            var pass = LaunchyrPass.take(minecraft.gameDirectory.toPath(), address, payload.accountName(), fingerprint,
                    System.currentTimeMillis());
            if (pass.isPresent()) {
                try {
                    byte[] blob = Rsa.seal(Rsa.publicKey(payload.serverKey()), payload.nonce(), pass.get());
                    java.util.Arrays.fill(pass.get(), (byte) 0);
                    context.reply(new PassLoginPayload(blob));
                    return;
                } catch (Exception e) {
                    LOGGER.warn("Veryfication: Launchyr sign-in failed locally ({}); asking for the password", e.toString());
                }
            }
        }
        if (!payload.allowRemembered() && entry != null && entry.token != null) {
            entry.token = null;
            vault.save();
        }
        if (payload.allowRemembered() && payload.registered() && !keyChanged && entry != null && entry.token != null
                && payload.accountName().equals(entry.accountName)) {
            try {
                PublicKey key = Rsa.publicKey(payload.serverKey());
                byte[] old = Base64.getDecoder().decode(entry.token);
                byte[] fresh = Passwords.randomBytes(32);
                byte[] both = new byte[64];
                System.arraycopy(old, 0, both, 0, 32);
                System.arraycopy(fresh, 0, both, 32, 32);
                byte[] blob = Rsa.seal(key, payload.nonce(), both);
                entry.token = Base64.getEncoder().encodeToString(fresh);
                vault.save();
                context.reply(new RememberedLoginPayload(blob));
                return;
            } catch (Exception e) {
                LOGGER.warn("Veryfication: remembered login failed locally ({}); asking for the password", e.toString());
            }
        }
        minecraft.setScreen(new LoginScreen(payload, address, keyChanged, context));
    }
}

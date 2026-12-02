package com.github.cerealklla.veryfication.client;

import java.security.PublicKey;
import java.util.Base64;

import org.slf4j.Logger;

import com.github.cerealklla.veryfication.crypto.Passwords;
import com.github.cerealklla.veryfication.crypto.Rsa;
import com.github.cerealklla.veryfication.net.ChallengePayload;
import com.github.cerealklla.veryfication.net.RememberedLoginPayload;
import com.mojang.logging.LogUtils;

import net.minecraft.client.Minecraft;
import net.minecraft.client.multiplayer.ServerData;
import net.neoforged.neoforge.network.handling.IPayloadContext;

/**
 * Handles the server's login challenge (client main thread). If this computer is remembered for
 * this server, and the server's key is still the one pinned on first login, it answers with the
 * saved device token and the player never sees a screen. Otherwise it opens {@link LoginScreen}.
 */
public final class ClientLogin {

    private static final Logger LOGGER = LogUtils.getLogger();

    private ClientLogin() {
    }

    public static void onChallenge(ChallengePayload payload, IPayloadContext context) {
        Minecraft minecraft = Minecraft.getInstance();
        ServerData server = minecraft.getCurrentServer();
        String address = server != null ? server.ip : "unknown";
        RememberedServers vault = RememberedServers.load();
        RememberedServers.Entry entry = vault.get(address);
        String fingerprint = Rsa.fingerprint(payload.serverKey());
        boolean keyChanged = entry != null && entry.keyFingerprint != null && !entry.keyFingerprint.equals(fingerprint);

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

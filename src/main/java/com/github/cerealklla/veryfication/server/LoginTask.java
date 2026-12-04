package com.github.cerealklla.veryfication.server;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import org.slf4j.Logger;

import com.github.cerealklla.veryfication.VeryficationMod;
import com.github.cerealklla.veryfication.crypto.Passwords;
import com.github.cerealklla.veryfication.crypto.Rsa;
import com.github.cerealklla.veryfication.net.ChallengePayload;
import com.github.cerealklla.veryfication.net.CredentialsPayload;
import com.github.cerealklla.veryfication.net.RememberedLoginPayload;
import com.github.cerealklla.veryfication.net.PassLoginPayload;
import com.mojang.authlib.yggdrasil.ProfileResult;
import com.mojang.logging.LogUtils;

import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.network.protocol.configuration.ServerConfigurationPacketListener;
import net.minecraft.resources.Identifier;
import net.minecraft.server.network.ConfigurationTask;
import net.minecraft.util.Util;
import net.neoforged.neoforge.network.configuration.ICustomConfigurationTask;
import net.neoforged.neoforge.network.handling.IPayloadContext;

/**
 * One player's login, run as a configuration task: the connection stays in the configuration phase
 * (the player is not in the world yet) until this task finishes, which only happens after a correct
 * password or a valid remembered-device token. Every failure re-sends a fresh challenge; too many
 * failures, a locked name/address, or 2 minutes without logging in disconnects.
 *
 * <p>Payload handlers run on the server thread; PBKDF2 and the Mojang check run on a worker thread
 * and hop back with {@code server.execute}.
 */
public final class LoginTask implements ICustomConfigurationTask {

    public static final ConfigurationTask.Type TYPE =
            new ConfigurationTask.Type(Identifier.fromNamespaceAndPath(VeryficationMod.MODID, "login"));
    public static final long TIMEOUT_SECONDS = 120;

    private static final Logger LOGGER = LogUtils.getLogger();
    private static final Map<ServerConfigurationPacketListener, LoginTask> ACTIVE = new ConcurrentHashMap<>();

    private final ServerConfigurationPacketListener listener;
    private Consumer<CustomPacketPayload> sender;
    private String name;
    private String nameKey;
    private String ipKey;
    private byte[] nonce;
    private String mojangServerId;
    private boolean busy;
    private boolean done;
    private ScheduledFuture<?> timeout;

    public LoginTask(ServerConfigurationPacketListener listener) {
        this.listener = listener;
    }

    @Override
    public ConfigurationTask.Type type() {
        return TYPE;
    }

    @Override
    public void run(Consumer<CustomPacketPayload> sender) {
        this.sender = sender;
        VeryficationServer state = VeryficationServer.get();
        if (state == null) {
            // Only registered when active; reaching here means the data failed to load.
            listener.disconnect(Component.literal("This server's login system isn't working right now. Please tell an admin."));
            return;
        }
        this.name = ((net.minecraft.server.network.ServerCommonPacketListenerImpl) listener).getOwner().name();
        this.nameKey = AccountStore.key(name);
        this.ipKey = ipOf(listener.getConnection().getRemoteAddress());

        if (!listener.hasChannel(ChallengePayload.TYPE)) {
            listener.disconnect(Component.literal("This server needs the Veryfication mod to log in. "
                    + "Install the server's mod pack (AutoModpack) and try again."));
            return;
        }
        Optional<AccountStore.Account> account = state.accounts.find(name);
        if (account.isPresent() && !account.get().name.equals(name)) {
            listener.disconnect(Component.literal("The name \"" + account.get().name
                    + "\" is registered with exactly that capitalisation. Join as " + account.get().name + "."));
            return;
        }
        long locked = state.guard.lockedFor(nameKey, ipKey, System.currentTimeMillis());
        if (locked > 0) {
            listener.disconnect(lockedMessage(locked));
            return;
        }
        ACTIVE.put(listener, this);
        timeout = VeryficationServer.TIMERS.schedule(
                () -> state.server.execute(this::timedOut), TIMEOUT_SECONDS, TimeUnit.SECONDS);
        challenge(state, "", true);
    }

    // ---- payload entry points (server thread) --------------------------------------------------

    public static void handleCredentials(CredentialsPayload payload, IPayloadContext context) {
        LoginTask task = ACTIVE.get(context.listener());
        if (task != null) {
            task.onCredentials(payload);
        }
    }

    public static void handleRemembered(RememberedLoginPayload payload, IPayloadContext context) {
        LoginTask task = ACTIVE.get(context.listener());
        if (task != null) {
            task.onRemembered(payload);
        }
    }

    public static void handlePass(PassLoginPayload payload, IPayloadContext context) {
        LoginTask task = ACTIVE.get(context.listener());
        if (task != null) {
            task.onPass(payload);
        }
    }

    /** The one-time pass Launchyr handed the game (it signed the player in there). */
    private void onPass(PassLoginPayload payload) {
        VeryficationServer state = VeryficationServer.get();
        if (state == null || busy || done || nonce == null) {
            return;
        }
        byte[] usedNonce = nonce;
        nonce = null;
        byte[] pass;
        try {
            pass = Rsa.open(state.keys.privateKey(), usedNonce, payload.blob());
        } catch (Exception e) {
            pass = null;
        }
        long now = System.currentTimeMillis();
        boolean ok = pass != null && state.passes.consume(nameKey, pass, now);
        if (pass != null) {
            Arrays.fill(pass, (byte) 0);
        }
        if (ok) {
            succeed(state, "logged in through Launchyr");
            return;
        }
        // Expired (slow start, server restarted) or not this account's: ask for the password. Counts as a
        // failure, like a bad remembered token, so passes can't be guessed.
        int left = state.guard.fail(nameKey, ipKey, now);
        if (left == 0) {
            disconnectLocked(state);
            return;
        }
        challenge(state, "Launchyr's sign-in had expired. Please log in with your password.", false);
    }

    private void onCredentials(CredentialsPayload payload) {
        VeryficationServer state = VeryficationServer.get();
        if (state == null || busy || done || nonce == null) {
            return;
        }
        byte[] usedNonce = nonce;
        String usedMojangId = mojangServerId;
        nonce = null;
        byte[] passwordBytes;
        byte[] newToken = null;
        try {
            passwordBytes = Rsa.open(state.keys.privateKey(), usedNonce, payload.passwordBlob());
            if (payload.newDeviceToken().length > 0) {
                newToken = Rsa.open(state.keys.privateKey(), usedNonce, payload.newDeviceToken());
            }
        } catch (Exception e) {
            LOGGER.warn("Veryfication: unreadable login from {} ({})", name, ipKey);
            fail(state, "That login couldn't be read. Try again.");
            return;
        }
        String password = new String(passwordBytes, StandardCharsets.UTF_8);
        Arrays.fill(passwordBytes, (byte) 0);
        Optional<AccountStore.Account> account = state.accounts.find(name);

        if (payload.register()) {
            if (account.isPresent()) {
                challenge(state, "That name is already registered. Log in instead.", false);
                return;
            }
            String problem = Passwords.problemWith(password);
            if (problem != null) {
                challenge(state, problem, false);
                return;
            }
        } else if (account.isEmpty()) {
            challenge(state, "That name isn't registered yet. Choose a password to register it.", false);
            return;
        }

        busy = true;
        byte[] tokenHash = newToken == null ? null : Passwords.sha256(newToken);
        String mojangName = payload.mojangName().trim();
        CompletableFuture.supplyAsync(() -> {
            char[] chars = password.toCharArray();
            try {
                if (payload.register()) {
                    byte[] salt = Passwords.newSalt();
                    return new PasswordResult(true, salt, Passwords.hash(chars, salt, Passwords.ITERATIONS), null);
                }
                AccountStore.Account a = account.get();
                boolean ok = Passwords.verify(chars, AccountStore.salt(a), a.iterations, AccountStore.hash(a));
                return new PasswordResult(ok, null, null, null);
            } finally {
                Arrays.fill(chars, '\0');
            }
        }, Util.backgroundExecutor()).thenApplyAsync(result -> {
            if (!result.ok || mojangName.isEmpty()) {
                return result;
            }
            return result.withMojang(verifyMojang(state, mojangName, usedMojangId));
        }, Util.backgroundExecutor()).whenComplete((result, error) -> state.server.execute(() -> {
            busy = false;
            if (done || !listener.getConnection().isConnected()) {
                return;
            }
            if (error != null) {
                LOGGER.error("Veryfication: login check failed for {}", name, error);
                challenge(state, "Something went wrong checking that. Try again.", false);
                return;
            }
            if (!result.ok) {
                fail(state, "Wrong password.");
                return;
            }
            if (!mojangName.isEmpty() && result.mojang == null) {
                challenge(state, "Mojang couldn't confirm that account. Untick \"Verify my Mojang account\" to log in without it.", false);
                return;
            }
            long now = System.currentTimeMillis();
            if (payload.register() && !state.accounts.create(name, result.salt, result.hash, Passwords.ITERATIONS, now)) {
                challenge(state, "That name was just registered by someone else.", false);
                return;
            }
            if (tokenHash != null) {
                state.accounts.addDevice(name, tokenHash, now);
            }
            if (result.mojang != null) {
                state.accounts.linkMojang(name, result.mojang.profile().id(), result.mojang.profile().name(), now);
                LOGGER.info("Veryfication: {} linked Mojang account {} ({})", name,
                        result.mojang.profile().name(), result.mojang.profile().id());
            }
            succeed(state, payload.register() ? "registered" : "logged in with password");
        }));
    }

    private void onRemembered(RememberedLoginPayload payload) {
        VeryficationServer state = VeryficationServer.get();
        if (state == null || busy || done || nonce == null) {
            return;
        }
        byte[] usedNonce = nonce;
        nonce = null;
        byte[] secret;
        try {
            secret = Rsa.open(state.keys.privateKey(), usedNonce, payload.blob());
        } catch (Exception e) {
            fail(state, "Please log in with your password.");
            return;
        }
        if (secret.length != 64) {
            fail(state, "Please log in with your password.");
            return;
        }
        byte[] oldHash = Passwords.sha256(Arrays.copyOfRange(secret, 0, 32));
        byte[] newHash = Passwords.sha256(Arrays.copyOfRange(secret, 32, 64));
        Arrays.fill(secret, (byte) 0);
        if (state.accounts.rotateDevice(name, oldHash, newHash, System.currentTimeMillis())) {
            succeed(state, "logged in (remembered device)");
        } else {
            // Expired, revoked or reused: ask for the password; counts as a failure (token guessing).
            int left = state.guard.fail(nameKey, ipKey, System.currentTimeMillis());
            if (left == 0) {
                disconnectLocked(state);
                return;
            }
            challenge(state, "This computer's saved login has expired. Please log in with your password.", false);
        }
    }

    // ---- outcomes ------------------------------------------------------------------------------

    private void challenge(VeryficationServer state, String message, boolean allowRemembered) {
        nonce = Passwords.randomBytes(Rsa.NONCE_BYTES);
        mojangServerId = HexFormat.of().formatHex(Passwords.randomBytes(20));
        Optional<AccountStore.Account> account = state.accounts.find(name);
        sender.accept(new ChallengePayload(state.keys.publicX509(), nonce, name, account.isPresent(),
                account.map(a -> a.mojang != null).orElse(false), mojangServerId, message, allowRemembered));
    }

    private void fail(VeryficationServer state, String message) {
        int left = state.guard.fail(nameKey, ipKey, System.currentTimeMillis());
        if (left == 0) {
            disconnectLocked(state);
            return;
        }
        challenge(state, message + " " + left + (left == 1 ? " attempt" : " attempts") + " left.", false);
    }

    private void succeed(VeryficationServer state, String how) {
        done = true;
        state.guard.succeed(nameKey, ipKey);
        state.accounts.recordLogin(name, System.currentTimeMillis());
        state.saveQuietly();
        cleanup();
        LOGGER.info("Veryfication: {} {}", name, how);
        // Whitelist after the password, so every request comes from a real account (user's choice,
        // design-document.md "Whitelist requests by Discord").
        Component refusal = com.github.cerealklla.veryfication.whitelist.WhitelistGate.check(state.server, name, ipKey);
        if (refusal != null) {
            listener.disconnect(refusal);
            return;
        }
        listener.finishCurrentTask(TYPE);
    }

    private void disconnectLocked(VeryficationServer state) {
        done = true;
        cleanup();
        LOGGER.warn("Veryfication: too many failed logins for {} from {} -- locked", name, ipKey);
        listener.disconnect(lockedMessage(AttemptGuard.LOCK_MS));
    }

    private void timedOut() {
        if (done) {
            return;
        }
        done = true;
        cleanup();
        listener.disconnect(Component.literal("You didn't log in within " + TIMEOUT_SECONDS / 60 + " minutes."));
    }

    private void cleanup() {
        ACTIVE.remove(listener);
        if (timeout != null) {
            timeout.cancel(false);
        }
    }

    private static Component lockedMessage(long ms) {
        long minutes = Math.max(1, (ms + 59_999) / 60_000);
        return Component.literal("Too many failed logins. Try again in " + minutes + (minutes == 1 ? " minute." : " minutes."));
    }

    private static String ipOf(SocketAddress address) {
        return address instanceof InetSocketAddress inet && inet.getAddress() != null
                ? inet.getAddress().getHostAddress() : String.valueOf(address);
    }

    /** Asks Mojang whether {@code mojangName} just did a session join with our id. Null if not. */
    private static ProfileResult verifyMojang(VeryficationServer state, String mojangName, String serverId) {
        try {
            return state.server.services().sessionService().hasJoinedServer(mojangName, serverId, null);
        } catch (Exception e) {
            LOGGER.warn("Veryfication: Mojang check for {} failed: {}", mojangName, e.toString());
            return null;
        }
    }

    private record PasswordResult(boolean ok, byte[] salt, byte[] hash, ProfileResult mojang) {
        PasswordResult withMojang(ProfileResult mojang) {
            return new PasswordResult(ok, salt, hash, mojang);
        }
    }
}

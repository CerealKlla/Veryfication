package com.github.cerealklla.veryfication.server;

import java.nio.file.Path;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;

import org.slf4j.Logger;

import com.mojang.logging.LogUtils;

import net.minecraft.server.MinecraftServer;

/**
 * The mod's server-side state, created at server start <b>only</b> when the server is a dedicated
 * server with Mojang authentication turned off ({@code online-mode=false}). While {@link #get()} is
 * null the mod does nothing: no login task, no files, no keys.
 */
public final class VeryficationServer {

    private static final Logger LOGGER = LogUtils.getLogger();
    private static volatile VeryficationServer instance;

    /** One daemon thread, used only for the per-connection login timeout (a single scheduled run each). */
    public static final ScheduledExecutorService TIMERS = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread thread = new Thread(r, "Veryfication timer");
        thread.setDaemon(true);
        return thread;
    });

    public final MinecraftServer server;
    public final AccountStore accounts;
    public final ServerKeys keys;
    public final AttemptGuard guard = new AttemptGuard();

    private VeryficationServer(MinecraftServer server, AccountStore accounts, ServerKeys keys) {
        this.server = server;
        this.accounts = accounts;
        this.keys = keys;
    }

    public static VeryficationServer get() {
        return instance;
    }

    public static boolean shouldBeActive(MinecraftServer server) {
        return server.isDedicatedServer() && !server.usesAuthentication();
    }

    /**
     * Starts (once per server) if not already started. Called at server start and again from the
     * first incoming connection, because ServerStartingEvent can land after the server already
     * accepts connections -- seen on the Dev Server, 2026-12-02 -- and letting a player through in
     * that gap without a login would defeat the mod.
     */
    public static synchronized void ensureStarted(MinecraftServer server) {
        if (startedFor != server) {
            start(server);
        }
    }

    private static volatile MinecraftServer startedFor;

    private static synchronized void start(MinecraftServer server) {
        startedFor = server;
        if (!shouldBeActive(server)) {
            LOGGER.info("Veryfication inactive: the server uses Mojang authentication (online-mode=true).");
            instance = null;
            return;
        }
        Path dir = server.getServerDirectory().resolve("veryfication");
        try {
            AccountStore accounts = AccountStore.load(dir.resolve("accounts.json"));
            ServerKeys keys = ServerKeys.loadOrCreate(dir);
            instance = new VeryficationServer(server, accounts, keys);
            LOGGER.info("Veryfication active (online-mode=false): {} registered account(s).", accounts.all().size());
        } catch (Exception e) {
            // Failing open would let anyone in under any name, so refuse logins instead.
            instance = null;
            failed = true;
            LOGGER.error("Veryfication couldn't load its data from {} -- all logins will be refused until fixed.", dir, e);
        }
    }

    public static synchronized void stop() {
        instance = null;
        failed = false;
        startedFor = null;
    }

    private static volatile boolean failed;

    /** True if the mod should be active but its data couldn't be loaded; logins are refused. */
    public static boolean failedToStart() {
        return failed;
    }

    public void saveQuietly() {
        try {
            accounts.save();
        } catch (Exception e) {
            LOGGER.error("Veryfication couldn't save accounts.json", e);
        }
    }
}

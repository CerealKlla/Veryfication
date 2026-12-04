package com.github.cerealklla.veryfication.whitelist;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

/**
 * Whitelist requests waiting for an admin, and names an admin blocked for good
 * ({@code <server>/veryfication/whitelist-requests.json}). Names are exact (offline ids depend on
 * capitals); lookups compare exactly. All methods are synchronized.
 *
 * <p>A request expires after {@link #TTL_MS}: its answer link stops working, and the player's next
 * join makes a fresh request (and a fresh Discord message). At most {@link #MAX_PENDING} wait at once,
 * so someone registering many names can't flood the admin channel.
 */
public final class WhitelistRequests {

    public static final long TTL_MS = 3L * 24 * 60 * 60 * 1000;
    public static final int MAX_PENDING = 25;

    public static final class Request {
        public String name;
        public String uuid;
        public String address;
        public long requestedAt;
        /** SHA-256 (hex) of the secret in the answer link; the link itself is never stored. */
        public String answerHash;
        /** The Discord message announcing it, so it can be updated once answered; null if not posted. */
        public String messageId;

        public boolean expired(long now) {
            return now - requestedAt > TTL_MS;
        }
    }

    public static final class Blocked {
        public String name;
        public String uuid;
        public long blockedAt;
    }

    /** Result of {@link #addPending}. */
    public enum Added { NEW, WAITING, FULL }

    private static final class Data {
        List<Request> pending = new ArrayList<>();
        List<Blocked> blocked = new ArrayList<>();
    }

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

    private final Path file;
    private final Data data;

    private WhitelistRequests(Path file, Data data) {
        this.file = file;
        this.data = data;
    }

    public static WhitelistRequests load(Path file) throws IOException {
        Data data = null;
        if (Files.exists(file)) {
            data = GSON.fromJson(Files.readString(file, StandardCharsets.UTF_8), Data.class);
        }
        if (data == null) {
            data = new Data();
        }
        if (data.pending == null) {
            data.pending = new ArrayList<>();
        }
        if (data.blocked == null) {
            data.blocked = new ArrayList<>();
        }
        return new WhitelistRequests(file, data);
    }

    public synchronized boolean isBlocked(String name) {
        return data.blocked.stream().anyMatch(b -> b.name.equals(name));
    }

    public synchronized Optional<Request> pending(String name) {
        return data.pending.stream().filter(r -> r.name.equals(name)).findFirst();
    }

    /** The unexpired request whose answer link hashes to {@code answerHash}. */
    public synchronized Optional<Request> byAnswerHash(String answerHash, long now) {
        return data.pending.stream()
                .filter(r -> answerHash.equals(r.answerHash) && !r.expired(now))
                .findFirst();
    }

    /**
     * Adds a pending request, replacing an expired one for the same name. WAITING if an unexpired one
     * already exists, FULL if {@link #MAX_PENDING} unexpired requests are waiting; only NEW adds.
     */
    public synchronized Added addPending(Request request, long now) {
        Optional<Request> existing = pending(request.name);
        if (existing.isPresent() && !existing.get().expired(now)) {
            return Added.WAITING;
        }
        existing.ifPresent(data.pending::remove);
        if (data.pending.stream().filter(r -> !r.expired(now)).count() >= MAX_PENDING) {
            return Added.FULL;
        }
        request.requestedAt = now;
        data.pending.add(request);
        return Added.NEW;
    }

    public synchronized void setMessageId(String name, long requestedAt, String messageId) {
        data.pending.stream().filter(r -> r.name.equals(name) && r.requestedAt == requestedAt)
                .findFirst().ifPresent(r -> r.messageId = messageId);
    }

    /** Removes and returns the name's pending request, if any. */
    public synchronized Optional<Request> removePending(String name) {
        Optional<Request> found = pending(name);
        found.ifPresent(data.pending::remove);
        return found;
    }

    /** Blocks the name for good. Returns false if already blocked. Pending requests: see {@link #removePending}. */
    public synchronized boolean block(String name, String uuid, long now) {
        if (isBlocked(name)) {
            return false;
        }
        Blocked blocked = new Blocked();
        blocked.name = name;
        blocked.uuid = uuid;
        blocked.blockedAt = now;
        data.blocked.add(blocked);
        return true;
    }

    public synchronized boolean unblock(String name) {
        return data.blocked.removeIf(b -> b.name.equals(name));
    }

    public synchronized List<Request> allPending() {
        return List.copyOf(data.pending);
    }

    public synchronized List<Blocked> allBlocked() {
        return List.copyOf(data.blocked);
    }

    public synchronized void save() throws IOException {
        Files.createDirectories(file.getParent());
        Path temp = file.resolveSibling(file.getFileName() + ".tmp");
        Files.writeString(temp, GSON.toJson(data), StandardCharsets.UTF_8);
        Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }
}

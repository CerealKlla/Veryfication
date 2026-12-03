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
 * Whitelist requests waiting for the admin, and names the admin blocked for good
 * ({@code <server>/veryfication/whitelist-requests.json}). Names are exact (offline ids depend on
 * capitals); lookups compare exactly. All methods are synchronized.
 */
public final class WhitelistRequests {

    public static final class Request {
        public String name;
        public String uuid;
        public String address;
        public long requestedAt;
    }

    public static final class Blocked {
        public String name;
        public String uuid;
        public long blockedAt;
    }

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

    /** Adds a pending request; returns it, or empty if one was already waiting for this name. */
    public synchronized Optional<Request> addPending(String name, String uuid, String address, long now) {
        if (pending(name).isPresent()) {
            return Optional.empty();
        }
        Request request = new Request();
        request.name = name;
        request.uuid = uuid;
        request.address = address;
        request.requestedAt = now;
        data.pending.add(request);
        return Optional.of(request);
    }

    public synchronized boolean removePending(String name) {
        return data.pending.removeIf(r -> r.name.equals(name));
    }

    /** Blocks the name for good and drops its pending request. Returns false if already blocked. */
    public synchronized boolean block(String name, String uuid, long now) {
        removePending(name);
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

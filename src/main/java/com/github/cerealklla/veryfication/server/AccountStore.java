package com.github.cerealklla.veryfication.server;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.reflect.TypeToken;

/**
 * Every registered account, kept in {@code <server>/veryfication/accounts.json} -- outside the world
 * save on purpose, so a world wipe keeps logins. Keyed by lower-case name; {@link Account#name} keeps
 * the exact capitalisation the player registered with (offline mode treats "Name" and "name" as
 * different players, so only the registered spelling is accepted).
 *
 * <p>Only hashes are stored: the password as PBKDF2, each remembered device as SHA-256 of its token.
 * All methods are synchronized; callers may use it from worker threads.
 */
public final class AccountStore {

    public static final long DEVICE_LIFETIME_MS = 30L * 24 * 60 * 60 * 1000;

    /** A verified Mojang account linked to this login -- id and name only, never credentials. */
    public static final class MojangLink {
        public String uuid;
        public String name;
        public long verifiedAt;
    }

    public static final class Device {
        public String tokenHash;
        public long createdAt;
        public long lastUsedAt;
        public long expiresAt;
    }

    public static final class Account {
        public String name;
        public String salt;
        public String hash;
        public int iterations;
        public long createdAt;
        public long lastLoginAt;
        public MojangLink mojang;
        public List<Device> devices = new ArrayList<>();
    }

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
    private static final Base64.Encoder B64 = Base64.getEncoder();
    private static final Base64.Decoder B64D = Base64.getDecoder();

    private final Path file;
    private final Map<String, Account> accounts;

    private AccountStore(Path file, Map<String, Account> accounts) {
        this.file = file;
        this.accounts = accounts;
    }

    public static AccountStore load(Path file) throws IOException {
        Map<String, Account> accounts = new TreeMap<>();
        if (Files.exists(file)) {
            Map<String, Account> read = GSON.fromJson(Files.readString(file, StandardCharsets.UTF_8),
                    new TypeToken<Map<String, Account>>() { }.getType());
            if (read != null) {
                read.forEach((key, account) -> {
                    if (account.devices == null) {
                        account.devices = new ArrayList<>();
                    }
                    accounts.put(key(account.name), account);
                });
            }
        }
        return new AccountStore(file, accounts);
    }

    public static String key(String name) {
        return name.toLowerCase(Locale.ROOT);
    }

    public synchronized Optional<Account> find(String name) {
        return Optional.ofNullable(accounts.get(key(name)));
    }

    public synchronized List<Account> all() {
        return List.copyOf(accounts.values());
    }

    public synchronized boolean create(String name, byte[] salt, byte[] hash, int iterations, long now) {
        if (accounts.containsKey(key(name))) {
            return false;
        }
        Account account = new Account();
        account.name = name;
        account.salt = B64.encodeToString(salt);
        account.hash = B64.encodeToString(hash);
        account.iterations = iterations;
        account.createdAt = now;
        accounts.put(key(name), account);
        return true;
    }

    public static byte[] salt(Account account) {
        return B64D.decode(account.salt);
    }

    public static byte[] hash(Account account) {
        return B64D.decode(account.hash);
    }

    public synchronized void recordLogin(String name, long now) {
        find(name).ifPresent(a -> a.lastLoginAt = now);
    }

    public synchronized void addDevice(String name, byte[] tokenHash, long now) {
        find(name).ifPresent(account -> {
            account.devices.removeIf(d -> d.expiresAt <= now);
            Device device = new Device();
            device.tokenHash = B64.encodeToString(tokenHash);
            device.createdAt = now;
            device.lastUsedAt = now;
            device.expiresAt = now + DEVICE_LIFETIME_MS;
            account.devices.add(device);
        });
    }

    /**
     * If {@code oldHash} matches a live device on the account, replaces it with {@code newHash},
     * extends its expiry and returns true. Each token therefore works exactly once.
     */
    public synchronized boolean rotateDevice(String name, byte[] oldHash, byte[] newHash, long now) {
        Optional<Account> account = find(name);
        if (account.isEmpty()) {
            return false;
        }
        account.get().devices.removeIf(d -> d.expiresAt <= now);
        for (Device device : account.get().devices) {
            if (MessageDigest.isEqual(B64D.decode(device.tokenHash), oldHash)) {
                device.tokenHash = B64.encodeToString(newHash);
                device.lastUsedAt = now;
                device.expiresAt = now + DEVICE_LIFETIME_MS;
                return true;
            }
        }
        return false;
    }

    /** Removes the one device whose token hashes to {@code tokenHash} (signing out on that computer). */
    public synchronized boolean removeDevice(String name, byte[] tokenHash) {
        return find(name).map(a -> a.devices.removeIf(d -> MessageDigest.isEqual(B64D.decode(d.tokenHash), tokenHash)))
                .orElse(false);
    }

    public synchronized int forgetDevices(String name) {
        return find(name).map(a -> {
            int count = a.devices.size();
            a.devices.clear();
            return count;
        }).orElse(0);
    }

    public synchronized void linkMojang(String name, UUID mojangId, String mojangName, long now) {
        find(name).ifPresent(account -> {
            MojangLink link = new MojangLink();
            link.uuid = mojangId.toString();
            link.name = mojangName;
            link.verifiedAt = now;
            account.mojang = link;
        });
    }

    public synchronized boolean delete(String name) {
        return accounts.remove(key(name)) != null;
    }

    /** Writes to a temp file then swaps it in, so a crash mid-write never leaves a half file. */
    public synchronized void save() throws IOException {
        Files.createDirectories(file.getParent());
        Path temp = file.resolveSibling(file.getFileName() + ".tmp");
        Files.writeString(temp, GSON.toJson(accounts), StandardCharsets.UTF_8);
        Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }
}

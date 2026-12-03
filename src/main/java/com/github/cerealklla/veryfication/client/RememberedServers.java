package com.github.cerealklla.veryfication.client;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Map;
import java.util.TreeMap;

import org.slf4j.Logger;

import com.github.cerealklla.veryfication.crypto.LocalVault;
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import com.mojang.logging.LogUtils;

/**
 * The player's own encrypted file of servers they've logged in to:
 * {@code <home>/.veryfication/remembered.dat}. Deliberately in the player's home folder, not the
 * game folder: AutoModpack manages the game folder and rewriting files there breaks its updates.
 *
 * <p>Per server address it keeps the server's key fingerprint (pinned on first login, so a changed
 * key gets a warning), the account name, and -- only if "remember me" was ticked -- this computer's
 * current device token. Encrypted with {@link LocalVault}. Plain Java: no game classes.
 */
public final class RememberedServers {

    public static final class Entry {
        public String keyFingerprint;
        public String accountName;
        public String token;
    }

    private static final Logger LOGGER = LogUtils.getLogger();
    private static final Gson GSON = new Gson();

    private final Path file;
    private final String machineSecret;
    private final Map<String, Entry> entries;

    private RememberedServers(Path file, String machineSecret, Map<String, Entry> entries) {
        this.file = file;
        this.machineSecret = machineSecret;
        this.entries = entries;
    }

    public static Path defaultFile() {
        return Path.of(System.getProperty("user.home"), ".veryfication", "remembered.dat");
    }

    public static RememberedServers load() {
        return load(defaultFile(), LocalVault.machineSecret());
    }

    /** Never throws: an unreadable file (other machine, corrupted) just starts empty. */
    public static RememberedServers load(Path file, String machineSecret) {
        Map<String, Entry> entries = new TreeMap<>();
        if (Files.exists(file)) {
            try {
                String json = new String(LocalVault.decrypt(Files.readAllBytes(file), machineSecret), StandardCharsets.UTF_8);
                Map<String, Entry> read = GSON.fromJson(json, new TypeToken<Map<String, Entry>>() { }.getType());
                if (read != null) {
                    entries.putAll(read);
                }
            } catch (Exception e) {
                LOGGER.warn("Veryfication: couldn't read {} ({}); starting fresh", file, e.toString());
            }
        }
        return new RememberedServers(file, machineSecret, entries);
    }

    public Entry get(String address) {
        return entries.get(address);
    }

    public Entry getOrCreate(String address) {
        return entries.computeIfAbsent(address, a -> new Entry());
    }

    /** Forgets one server's entry; true if there was one. */
    public boolean remove(String address) {
        return entries.remove(address) != null;
    }

    public void save() {
        try {
            Files.createDirectories(file.getParent());
            Path temp = file.resolveSibling(file.getFileName() + ".tmp");
            Files.write(temp, LocalVault.encrypt(GSON.toJson(entries).getBytes(StandardCharsets.UTF_8), machineSecret));
            Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (Exception e) {
            LOGGER.warn("Veryfication: couldn't save {} ({})", file, e.toString());
        }
    }
}

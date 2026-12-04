package com.github.cerealklla.veryfication;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.github.cerealklla.veryfication.client.LaunchyrPass;

class LaunchyrPassFileTest {

    @TempDir
    Path game;

    private void write(String server, String name, String fingerprint, long created) throws Exception {
        Files.writeString(game.resolve(LaunchyrPass.FILE), "{\"server\":\"" + server + "\",\"name\":\"" + name
                + "\",\"keyFingerprint\":\"" + fingerprint + "\",\"pass\":\"" + Base64.getEncoder().encodeToString(new byte[32])
                + "\",\"created\":" + created + "}");
    }

    @Test
    void usedOnlyForTheRightServerAccountKeyAndAge() throws Exception {
        write("Kyngdoms.game-server.cc", "Cyrael", "abcd", 1000);
        assertTrue(LaunchyrPass.take(game, "kyngdoms.game-server.cc:25565", "Cyrael", "ABCD", 2000).isPresent());
        assertFalse(Files.exists(game.resolve(LaunchyrPass.FILE)), "used up");

        write("kyngdoms.game-server.cc", "Cyrael", "abcd", 1000);
        assertFalse(LaunchyrPass.take(game, "localhost:25566", "Cyrael", "abcd", 2000).isPresent());
        assertTrue(Files.exists(game.resolve(LaunchyrPass.FILE)), "another server's pass stays");

        assertFalse(LaunchyrPass.take(game, "kyngdoms.game-server.cc", "Someone", "abcd", 2000).isPresent());
        assertFalse(Files.exists(game.resolve(LaunchyrPass.FILE)), "looked at for this server: gone");

        write("kyngdoms.game-server.cc", "Cyrael", "abcd", 1000);
        assertFalse(LaunchyrPass.take(game, "kyngdoms.game-server.cc", "Cyrael", "ffff", 2000).isPresent(), "other key");
        write("kyngdoms.game-server.cc", "Cyrael", "abcd", 1000);
        assertFalse(LaunchyrPass.take(game, "kyngdoms.game-server.cc", "Cyrael", "abcd", 1000 + 6 * 60_000).isPresent(), "too old");
    }
}

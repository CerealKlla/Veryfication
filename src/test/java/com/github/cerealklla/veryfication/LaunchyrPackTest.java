package com.github.cerealklla.veryfication;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.github.cerealklla.veryfication.launchyr.LaunchyrPack;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

class LaunchyrPackTest {

    @TempDir
    Path server;

    private void file(String path) throws Exception {
        Path p = server.resolve(path);
        Files.createDirectories(p.getParent());
        Files.writeString(p, path);
    }

    @Test
    void listsTheSameFilesAsAutoModpackAndSigns() throws Exception {
        for (String path : List.of("mods/kyt-0.1.0.jar", "mods/automodpack-5.0.0-rc.3.jar", "mods/readme.txt",
                "mods/old.jar.disabled", "mods/.hidden.jar", "kubejs/client_scripts/a.js", "kubejs/server_scripts/secret.js",
                "kubejs/assets/.cache/x", "emotes/wave.json", "config/server.toml", "world/level.dat")) {
            file(path);
        }
        LaunchyrPack pack = LaunchyrPack.build(server, server.resolve("veryfication"), "26.1.2", "26.1.2.109");

        JsonObject json = JsonParser.parseString(new String(pack.manifest(), StandardCharsets.UTF_8)).getAsJsonObject();
        assertEquals("26.1.2.109", json.get("neoforge").getAsString());
        List<String> paths = json.getAsJsonArray("files").asList().stream()
                .map(JsonElement::getAsJsonObject).map(f -> f.get("path").getAsString()).toList();
        assertEquals(List.of("emotes/wave.json", "kubejs/client_scripts/a.js", "mods/kyt-0.1.0.jar"), paths);

        Signature check = Signature.getInstance("Ed25519");
        check.initVerify(KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(pack.publicKey())));
        check.update(pack.manifest());
        assertTrue(check.verify(pack.signature()));

        String sha = json.getAsJsonArray("files").get(2).getAsJsonObject().get("sha256").getAsString();
        assertNotNull(pack.file(sha));
        assertNull(pack.file("00".repeat(32)), "only listed files are served");

        // Transfers are scrambled with the key in the signed list; CTR again gives the file back.
        byte[] plain = Files.readAllBytes(pack.file(sha));
        byte[] scrambled = pack.transferCipher(sha).doFinal(plain);
        assertTrue(!java.util.Arrays.equals(plain, scrambled));
        assertTrue(json.has("transferKey"));
        assertArrayEquals(plain, pack.transferCipher(sha).doFinal(scrambled));

        assertEquals(java.util.Map.of(sha, "kyt-0.1.0.jar"), pack.requiredMods(), "only mod jars are required at join");

        // Same key on the next start.
        LaunchyrPack again = LaunchyrPack.build(server, server.resolve("veryfication"), "26.1.2", "26.1.2.109");
        assertArrayEquals(pack.publicKey(), again.publicKey());
    }
}

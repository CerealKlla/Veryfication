package com.github.cerealklla.veryfication;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;

import org.junit.jupiter.api.Test;

import com.github.cerealklla.veryfication.crypto.LocalVault;
import com.github.cerealklla.veryfication.crypto.Passwords;
import com.github.cerealklla.veryfication.crypto.Rsa;
import com.github.cerealklla.veryfication.server.AccountStore;
import com.github.cerealklla.veryfication.server.AttemptGuard;
import com.github.cerealklla.veryfication.server.ServerKeys;

class CryptoTest {

    @Test
    void passwordHashVerifies() {
        byte[] salt = Passwords.newSalt();
        byte[] hash = Passwords.hash("hunter22".toCharArray(), salt, 1000);
        assertTrue(Passwords.verify("hunter22".toCharArray(), salt, 1000, hash));
        assertFalse(Passwords.verify("Hunter22".toCharArray(), salt, 1000, hash));
    }

    @Test
    void passwordRules() {
        assertNotNull(Passwords.problemWith("abc"));
        assertNull(Passwords.problemWith("abcdef"));
        assertNotNull(Passwords.problemWith("x".repeat(Passwords.MAX_BYTES + 1)));
    }

    @Test
    void rsaRoundTripNeedsTheRightNonce() throws GeneralSecurityException {
        KeyPair pair = Rsa.generate();
        byte[] nonce = Passwords.randomBytes(Rsa.NONCE_BYTES);
        byte[] secret = "x".repeat(Passwords.MAX_BYTES).getBytes(StandardCharsets.UTF_8);
        byte[] blob = Rsa.seal(Rsa.publicKey(pair.getPublic().getEncoded()), nonce, secret);
        assertArrayEquals(secret, Rsa.open(pair.getPrivate(), nonce, blob));
        assertThrows(GeneralSecurityException.class,
                () -> Rsa.open(pair.getPrivate(), Passwords.randomBytes(Rsa.NONCE_BYTES), blob));
    }

    @Test
    void rememberedLoginBlobFitsOneRsaBlock() throws GeneralSecurityException {
        KeyPair pair = Rsa.generate();
        byte[] nonce = Passwords.randomBytes(Rsa.NONCE_BYTES);
        byte[] blob = Rsa.seal(pair.getPublic(), nonce, Passwords.randomBytes(64));
        assertEquals(64, Rsa.open(pair.getPrivate(), nonce, blob).length);
    }

    @Test
    void vaultOnlyOpensWithTheSameMachineSecret() throws GeneralSecurityException {
        byte[] file = LocalVault.encrypt("hello".getBytes(StandardCharsets.UTF_8), "me|home|os");
        assertEquals("hello", new String(LocalVault.decrypt(file, "me|home|os"), StandardCharsets.UTF_8));
        assertThrows(GeneralSecurityException.class, () -> LocalVault.decrypt(file, "someone|else|os"));
    }

    @Test
    void accountStoreRoundTripAndDeviceRotation(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        Path file = dir.resolve("accounts.json");
        AccountStore store = AccountStore.load(file);
        assertTrue(store.create("CyraelKilla", new byte[16], new byte[32], 1000, 1));
        assertFalse(store.create("cyraelkilla", new byte[16], new byte[32], 1000, 1));
        byte[] first = Passwords.sha256(new byte[] {1});
        byte[] second = Passwords.sha256(new byte[] {2});
        store.addDevice("CyraelKilla", first, 10);
        store.save();

        AccountStore reloaded = AccountStore.load(file);
        assertEquals("CyraelKilla", reloaded.find("CYRAELKILLA").orElseThrow().name);
        assertTrue(reloaded.rotateDevice("CyraelKilla", first, second, 20));
        assertFalse(reloaded.rotateDevice("CyraelKilla", first, second, 30), "a token works only once");
        assertTrue(reloaded.rotateDevice("CyraelKilla", second, first, 40));
        assertFalse(reloaded.rotateDevice("CyraelKilla", first, second, 40 + AccountStore.DEVICE_LIFETIME_MS + 1),
                "expired tokens are refused");
    }

    @Test
    void serverKeyPersists(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        ServerKeys first = ServerKeys.loadOrCreate(dir);
        ServerKeys second = ServerKeys.loadOrCreate(dir);
        assertArrayEquals(first.publicX509(), second.publicX509());
        assertTrue(Files.exists(dir.resolve("server-key.key")));
    }

    @Test
    void guardLocksAfterFiveFailures() {
        AttemptGuard guard = new AttemptGuard();
        for (int i = 1; i < AttemptGuard.MAX_FAILURES; i++) {
            assertEquals(AttemptGuard.MAX_FAILURES - i, guard.fail("name", "1.2.3.4", 0));
        }
        assertEquals(0, guard.fail("name", "1.2.3.4", 0));
        assertTrue(guard.lockedFor("name", "9.9.9.9", 1) > 0, "the name is locked from any address");
        assertTrue(guard.lockedFor("other", "1.2.3.4", 1) > 0, "the address is locked for any name");
        assertEquals(0, guard.lockedFor("name", "1.2.3.4", AttemptGuard.LOCK_MS + 1));
    }
}

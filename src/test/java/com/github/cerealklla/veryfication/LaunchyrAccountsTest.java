package com.github.cerealklla.veryfication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.github.cerealklla.veryfication.crypto.Passwords;
import com.github.cerealklla.veryfication.crypto.Rsa;
import com.github.cerealklla.veryfication.launchyr.LaunchyrAccounts;
import com.github.cerealklla.veryfication.server.AccountStore;
import com.github.cerealklla.veryfication.server.AttemptGuard;
import com.github.cerealklla.veryfication.server.ServerKeys;

class LaunchyrAccountsTest {

    private static final String IP = "1.2.3.4";

    @TempDir
    Path dir;
    private AccountStore store;
    private LaunchyrAccounts accounts;
    private int saves;

    @BeforeEach
    void setUp() throws Exception {
        store = AccountStore.load(dir.resolve("accounts.json"));
        ServerKeys keys = ServerKeys.loadOrCreate(dir);
        accounts = new LaunchyrAccounts(store, keys, new AttemptGuard(), () -> saves++);
    }

    /** What Launchyr sends: secrets sealed to the server key with the challenge's nonce. */
    private record Sealed(byte[] nonce, byte[] first, byte[] second) {
    }

    private Sealed seal(byte[] first, byte[] second) throws GeneralSecurityException {
        LaunchyrAccounts.Challenge challenge = accounts.challenge(0);
        PublicKey key = Rsa.publicKey(challenge.publicKey());
        return new Sealed(challenge.nonce(), Rsa.seal(key, challenge.nonce(), first),
                second == null ? null : Rsa.seal(key, challenge.nonce(), second));
    }

    private LaunchyrAccounts.Result register(String name, String password, byte[] token) throws Exception {
        Sealed s = seal(password.getBytes(StandardCharsets.UTF_8), token);
        return accounts.register(name, s.nonce, s.first, s.second, IP, 0);
    }

    private LaunchyrAccounts.Result login(String name, String password, byte[] token) throws Exception {
        Sealed s = seal(password.getBytes(StandardCharsets.UTF_8), token);
        return accounts.login(name, s.nonce, s.first, s.second, IP, 0);
    }

    @Test
    void registerThenLoginWithAnyCapitalisation() throws Exception {
        assertEquals(200, register("CyraelKilla", "hunter22", Passwords.randomBytes(32)).status());
        assertTrue(store.find("cyraelkilla").isPresent());
        LaunchyrAccounts.Result result = login("cyraelkilla", "hunter22", Passwords.randomBytes(32));
        assertEquals(200, result.status());
        assertEquals("CyraelKilla", result.name(), "the account's exact spelling comes back");
        assertEquals(401, login("CyraelKilla", "wrong-one", Passwords.randomBytes(32)).status());
        assertEquals(2, saves);
    }

    @Test
    void takenNamesAndBadInputAreRefused() throws Exception {
        assertEquals(200, register("Steve_1", "password1", Passwords.randomBytes(32)).status());
        assertEquals(409, register("steve_1", "password1", Passwords.randomBytes(32)).status());
        assertEquals(400, register("x", "password1", Passwords.randomBytes(32)).status());
        assertEquals(400, register("Alex", "abc", Passwords.randomBytes(32)).status());
    }

    @Test
    void aNonceWorksOnce() throws Exception {
        Sealed s = seal("password1".getBytes(StandardCharsets.UTF_8), Passwords.randomBytes(32));
        assertEquals(200, accounts.register("Alex", s.nonce, s.first, s.second, IP, 0).status());
        assertEquals(400, accounts.login("Alex", s.nonce, s.first, s.second, IP, 0).status(), "replayed request");
    }

    @Test
    void resumeRotatesTheDeviceTokenAndLogoutForgetsIt() throws Exception {
        byte[] first = Passwords.randomBytes(32);
        byte[] second = Passwords.randomBytes(32);
        assertEquals(200, register("Alex", "password1", first).status());

        Sealed s = seal(first, second);
        assertEquals(200, accounts.resume("alex", s.nonce, s.first, s.second, IP, 0).status());
        Sealed again = seal(first, Passwords.randomBytes(32));
        assertEquals(401, accounts.resume("Alex", again.nonce, again.first, again.second, IP, 0).status(),
                "the old token no longer works");

        Sealed out = seal(second, null);
        assertEquals(200, accounts.logout("Alex", out.nonce, out.first, 0).status());
        Sealed afterLogout = seal(second, Passwords.randomBytes(32));
        assertEquals(401, accounts.resume("Alex", afterLogout.nonce, afterLogout.first, afterLogout.second, IP, 0).status());
    }

    @Test
    void fiveWrongPasswordsLockTheName() throws Exception {
        register("Alex", "password1", Passwords.randomBytes(32));
        for (int i = 0; i < AttemptGuard.MAX_FAILURES - 1; i++) {
            assertEquals(401, login("Alex", "nope-nope", Passwords.randomBytes(32)).status());
        }
        assertEquals(429, login("Alex", "nope-nope", Passwords.randomBytes(32)).status());
        assertEquals(429, login("Alex", "password1", Passwords.randomBytes(32)).status(), "locked even with the right password");
    }

    @Test
    void oldFailuresStopCounting() {
        AttemptGuard guard = new AttemptGuard();
        for (int i = 0; i < AttemptGuard.MAX_FAILURES - 1; i++) {
            guard.fail("name", "ip", 0);
        }
        assertEquals(AttemptGuard.MAX_FAILURES - 1, guard.fail("name", "ip", AttemptGuard.LOCK_MS),
                "a failure after the window starts a fresh count");
        assertEquals(0, guard.lockedFor("name", "ip", AttemptGuard.LOCK_MS));
    }
}

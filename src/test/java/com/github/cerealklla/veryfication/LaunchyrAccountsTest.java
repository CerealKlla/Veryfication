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
    private ServerKeys keys;
    private com.github.cerealklla.veryfication.launchyr.LaunchyrPasses passes;

    @BeforeEach
    void setUp() throws Exception {
        store = AccountStore.load(dir.resolve("accounts.json"));
        keys = ServerKeys.loadOrCreate(dir);
        passes = new com.github.cerealklla.veryfication.launchyr.LaunchyrPasses();
        accounts = new LaunchyrAccounts(store, keys, new AttemptGuard(), passes, () -> saves++);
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
    void passIsIssuedWithAResumeAndWorksOnce() throws Exception {
        byte[] token = Passwords.randomBytes(32);
        assertEquals(200, register("Alex", "password1", token).status());
        byte[] pass = Passwords.randomBytes(32);
        byte[] newToken = Passwords.randomBytes(32);
        LaunchyrAccounts.Challenge c = accounts.challenge(0);
        PublicKey key = Rsa.publicKey(c.publicKey());
        LaunchyrAccounts.Result result = accounts.pass("alex", c.nonce(), Rsa.seal(key, c.nonce(), token),
                Rsa.seal(key, c.nonce(), newToken), Rsa.seal(key, c.nonce(), pass), IP, 0);
        assertEquals(200, result.status());
        assertEquals("Alex", result.name());

        String nameKey = com.github.cerealklla.veryfication.server.AccountStore.key("Alex");
        assertEquals(false, passes.consume(nameKey, Passwords.randomBytes(32), 1000), "a different pass");
        assertEquals(true, passes.consume(nameKey, pass, 1000));
        assertEquals(false, passes.consume(nameKey, pass, 1000), "single use");

        // The old device token is used up; a pass request with it gets nothing.
        LaunchyrAccounts.Challenge c2 = accounts.challenge(0);
        PublicKey key2 = Rsa.publicKey(c2.publicKey());
        byte[] pass2 = Passwords.randomBytes(32);
        assertEquals(401, accounts.pass("Alex", c2.nonce(), Rsa.seal(key2, c2.nonce(), token),
                Rsa.seal(key2, c2.nonce(), Passwords.randomBytes(32)), Rsa.seal(key2, c2.nonce(), pass2), IP, 0).status());
        assertEquals(false, passes.consume(nameKey, pass2, 1000));
    }

    @Test
    void passesExpire() {
        var store = new com.github.cerealklla.veryfication.launchyr.LaunchyrPasses();
        byte[] pass = Passwords.randomBytes(32);
        store.issue("alex", pass, 0);
        assertEquals(false, store.consume("alex", pass, com.github.cerealklla.veryfication.launchyr.LaunchyrPasses.LIFETIME_MS));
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

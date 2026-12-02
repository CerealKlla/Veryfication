package com.github.cerealklla.veryfication.crypto;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.KeySpec;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Password hashing (PBKDF2-HMAC-SHA256, per-account random salt) and token hashing (SHA-256).
 * Plain JDK crypto, no extra libraries. Hashing a password takes a noticeable fraction of a second
 * by design, so callers run it off the server thread.
 */
public final class Passwords {

    public static final int ITERATIONS = 210_000;
    public static final int MIN_LENGTH = 6;
    /** Keeps the RSA-encrypted blob (nonce + UTF-8 password) inside one OAEP block. */
    public static final int MAX_BYTES = 120;

    private static final SecureRandom RANDOM = new SecureRandom();

    private Passwords() {
    }

    public static byte[] newSalt() {
        return randomBytes(16);
    }

    public static byte[] randomBytes(int count) {
        byte[] bytes = new byte[count];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    public static byte[] hash(char[] password, byte[] salt, int iterations) {
        try {
            KeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable", e);
        }
    }

    public static boolean verify(char[] password, byte[] salt, int iterations, byte[] expected) {
        return MessageDigest.isEqual(hash(password, salt, iterations), expected);
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** Null if acceptable, otherwise a player-facing reason. */
    public static String problemWith(String password) {
        if (password.length() < MIN_LENGTH) {
            return "Your password needs at least " + MIN_LENGTH + " characters.";
        }
        if (password.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_BYTES) {
            return "That password is too long.";
        }
        return null;
    }
}

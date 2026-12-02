package com.github.cerealklla.veryfication.crypto;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/**
 * RSA-OAEP (SHA-256) for the few secrets that cross an offline-mode connection, which Minecraft
 * leaves unencrypted. Every encrypted blob starts with the server's single-use nonce, so a captured
 * blob can't be replayed on a later connection.
 */
public final class Rsa {

    public static final int NONCE_BYTES = 32;

    private static final OAEPParameterSpec OAEP = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    private Rsa() {
    }

    public static KeyPair generate() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("RSA unavailable", e);
        }
    }

    public static PublicKey publicKey(byte[] x509) throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(x509));
    }

    public static PrivateKey privateKey(byte[] pkcs8) throws GeneralSecurityException {
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    }

    /** Encrypts {@code nonce || secret}. */
    public static byte[] seal(PublicKey key, byte[] nonce, byte[] secret) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, OAEP);
        byte[] plain = new byte[nonce.length + secret.length];
        System.arraycopy(nonce, 0, plain, 0, nonce.length);
        System.arraycopy(secret, 0, plain, nonce.length, secret.length);
        try {
            return cipher.doFinal(plain);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** Decrypts a {@link #seal} blob and returns the secret, or throws if the nonce doesn't match. */
    public static byte[] open(PrivateKey key, byte[] expectedNonce, byte[] blob) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, OAEP);
        byte[] plain = cipher.doFinal(blob);
        try {
            if (plain.length < expectedNonce.length
                    || !java.security.MessageDigest.isEqual(Arrays.copyOf(plain, expectedNonce.length), expectedNonce)) {
                throw new GeneralSecurityException("nonce mismatch");
            }
            return Arrays.copyOfRange(plain, expectedNonce.length, plain.length);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** Short, human-comparable fingerprint of a public key (first 16 bytes of its SHA-256, hex). */
    public static String fingerprint(byte[] x509) {
        return HexFormat.of().formatHex(Arrays.copyOf(Passwords.sha256(x509), 16));
    }
}

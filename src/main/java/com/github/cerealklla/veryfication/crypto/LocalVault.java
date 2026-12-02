package com.github.cerealklla.veryfication.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Encrypts the client's "remember me" file (AES-256-GCM). The key is derived from this computer's
 * user account (user name, home folder, OS) plus a random salt stored in the file, so a copy of the
 * file is useless on another account or machine. It is not a secret the player types, so anyone
 * already running code as that user could derive it too; the real protection is server-side
 * (tokens are hashed, single-device, rotated on every use, expiring and revocable).
 *
 * <p>File layout: magic "VRF1" | 16-byte salt | 12-byte IV | ciphertext+tag.
 */
public final class LocalVault {

    private static final byte[] MAGIC = "VRF1".getBytes(StandardCharsets.US_ASCII);
    private static final int KEY_ITERATIONS = 100_000;

    private LocalVault() {
    }

    public static String machineSecret() {
        return System.getProperty("user.name", "") + "|" + System.getProperty("user.home", "") + "|"
                + System.getProperty("os.name", "") + "|veryfication";
    }

    public static byte[] encrypt(byte[] plain, String machineSecret) throws GeneralSecurityException {
        byte[] salt = Passwords.randomBytes(16);
        byte[] iv = Passwords.randomBytes(12);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key(machineSecret, salt), new GCMParameterSpec(128, iv));
        byte[] sealed = cipher.doFinal(plain);
        return ByteBuffer.allocate(MAGIC.length + salt.length + iv.length + sealed.length)
                .put(MAGIC).put(salt).put(iv).put(sealed).array();
    }

    public static byte[] decrypt(byte[] file, String machineSecret) throws GeneralSecurityException {
        if (file.length < MAGIC.length + 16 + 12 + 16) {
            throw new GeneralSecurityException("file too short");
        }
        ByteBuffer in = ByteBuffer.wrap(file);
        byte[] magic = new byte[MAGIC.length];
        in.get(magic);
        if (!java.util.Arrays.equals(magic, MAGIC)) {
            throw new GeneralSecurityException("not a Veryfication vault");
        }
        byte[] salt = new byte[16];
        byte[] iv = new byte[12];
        in.get(salt).get(iv);
        byte[] sealed = new byte[in.remaining()];
        in.get(sealed);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(machineSecret, salt), new GCMParameterSpec(128, iv));
        return cipher.doFinal(sealed);
    }

    private static SecretKeySpec key(String machineSecret, byte[] salt) {
        return new SecretKeySpec(Passwords.hash(machineSecret.toCharArray(), salt, KEY_ITERATIONS), "AES");
    }
}

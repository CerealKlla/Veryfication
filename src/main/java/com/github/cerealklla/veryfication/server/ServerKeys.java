package com.github.cerealklla.veryfication.server;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;

import com.github.cerealklla.veryfication.crypto.Rsa;

/**
 * The server's own long-lived RSA key pair ({@code <server>/veryfication/server-key.pub|.key}).
 * Not vanilla's login key: that one is regenerated on every start, and clients pin this one per
 * server address to notice an impostor server. Generated once on first activation.
 */
public final class ServerKeys {

    private final byte[] publicX509;
    private final PrivateKey privateKey;

    private ServerKeys(byte[] publicX509, PrivateKey privateKey) {
        this.publicX509 = publicX509;
        this.privateKey = privateKey;
    }

    public static ServerKeys loadOrCreate(Path dir) throws IOException, GeneralSecurityException {
        Path pub = dir.resolve("server-key.pub");
        Path key = dir.resolve("server-key.key");
        if (Files.exists(pub) && Files.exists(key)) {
            byte[] publicX509 = Files.readAllBytes(pub);
            Rsa.publicKey(publicX509);
            return new ServerKeys(publicX509, Rsa.privateKey(Files.readAllBytes(key)));
        }
        Files.createDirectories(dir);
        KeyPair pair = Rsa.generate();
        Files.write(key, pair.getPrivate().getEncoded());
        Files.write(pub, pair.getPublic().getEncoded());
        return new ServerKeys(pair.getPublic().getEncoded(), pair.getPrivate());
    }

    public byte[] publicX509() {
        return publicX509.clone();
    }

    public PrivateKey privateKey() {
        return privateKey;
    }
}

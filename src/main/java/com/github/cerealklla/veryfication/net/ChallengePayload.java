package com.github.cerealklla.veryfication.net;

import io.netty.buffer.ByteBuf;

import com.github.cerealklla.veryfication.VeryficationMod;

import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/**
 * Server to client, during the configuration phase: "log in (or register) before you can join".
 * Sent again with a fresh nonce and a {@code message} after any failed attempt.
 *
 * @param serverKey      the server's persistent RSA public key (X.509); the client pins it per server
 * @param nonce          single-use value every encrypted reply must start with
 * @param accountName    the player's name, exactly as registered (or as they joined, if new)
 * @param registered     false = show the register form (password twice)
 * @param mojangLinked   true = this account already has a verified Mojang account
 * @param mojangServerId random id for the optional Mojang session check
 * @param message        an error or notice to show, empty for none
 * @param allowRemembered false = ignore any saved device token and ask for the password
 */
public record ChallengePayload(byte[] serverKey, byte[] nonce, String accountName, boolean registered,
                               boolean mojangLinked, String mojangServerId, String message,
                               boolean allowRemembered) implements CustomPacketPayload {

    public static final Type<ChallengePayload> TYPE =
            new Type<>(Identifier.fromNamespaceAndPath(VeryficationMod.MODID, "challenge"));

    public static final StreamCodec<ByteBuf, ChallengePayload> STREAM_CODEC = StreamCodec.composite(
            ByteBufCodecs.BYTE_ARRAY, ChallengePayload::serverKey,
            ByteBufCodecs.BYTE_ARRAY, ChallengePayload::nonce,
            ByteBufCodecs.STRING_UTF8, ChallengePayload::accountName,
            ByteBufCodecs.BOOL, ChallengePayload::registered,
            ByteBufCodecs.BOOL, ChallengePayload::mojangLinked,
            ByteBufCodecs.STRING_UTF8, ChallengePayload::mojangServerId,
            ByteBufCodecs.STRING_UTF8, ChallengePayload::message,
            ByteBufCodecs.BOOL, ChallengePayload::allowRemembered,
            ChallengePayload::new);

    @Override
    public Type<? extends CustomPacketPayload> type() {
        return TYPE;
    }
}

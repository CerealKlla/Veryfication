package com.github.cerealklla.veryfication.net;

import io.netty.buffer.ByteBuf;

import com.github.cerealklla.veryfication.VeryficationMod;

import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/**
 * Client to server: a typed password, to register or log in.
 *
 * @param register       true = create the account (the client already checked the two entries match)
 * @param passwordBlob   RSA-sealed nonce + UTF-8 password
 * @param newDeviceToken RSA-sealed nonce + a fresh random token to remember this computer, or empty
 * @param mojangName     the player's real Mojang account name if they chose to verify it (the
 *                       client has already done Mojang's session join), or empty
 */
public record CredentialsPayload(boolean register, byte[] passwordBlob, byte[] newDeviceToken, String mojangName)
        implements CustomPacketPayload {

    public static final Type<CredentialsPayload> TYPE =
            new Type<>(Identifier.fromNamespaceAndPath(VeryficationMod.MODID, "credentials"));

    public static final StreamCodec<ByteBuf, CredentialsPayload> STREAM_CODEC = StreamCodec.composite(
            ByteBufCodecs.BOOL, CredentialsPayload::register,
            ByteBufCodecs.BYTE_ARRAY, CredentialsPayload::passwordBlob,
            ByteBufCodecs.BYTE_ARRAY, CredentialsPayload::newDeviceToken,
            ByteBufCodecs.STRING_UTF8, CredentialsPayload::mojangName,
            CredentialsPayload::new);

    @Override
    public Type<? extends CustomPacketPayload> type() {
        return TYPE;
    }
}

package com.github.cerealklla.veryfication.net;

import io.netty.buffer.ByteBuf;

import com.github.cerealklla.veryfication.VeryficationMod;

import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/**
 * Client to server: log in with the one-time pass Launchyr handed this game (see
 * {@code LaunchyrPasses}) instead of a password.
 *
 * @param blob RSA-sealed nonce + the 32-byte pass
 */
public record PassLoginPayload(byte[] blob) implements CustomPacketPayload {

    public static final Type<PassLoginPayload> TYPE =
            new Type<>(Identifier.fromNamespaceAndPath(VeryficationMod.MODID, "pass_login"));

    public static final StreamCodec<ByteBuf, PassLoginPayload> STREAM_CODEC = StreamCodec.composite(
            ByteBufCodecs.BYTE_ARRAY, PassLoginPayload::blob,
            PassLoginPayload::new);

    @Override
    public Type<? extends CustomPacketPayload> type() {
        return TYPE;
    }
}

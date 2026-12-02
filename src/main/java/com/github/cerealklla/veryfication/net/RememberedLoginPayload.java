package com.github.cerealklla.veryfication.net;

import io.netty.buffer.ByteBuf;

import com.github.cerealklla.veryfication.VeryficationMod;

import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/**
 * Client to server: log in with this computer's saved device token instead of a password.
 *
 * @param blob RSA-sealed nonce + the saved token (32 bytes) + its replacement (32 bytes); the
 *             server swaps the stored hash to the replacement, so each token works exactly once
 */
public record RememberedLoginPayload(byte[] blob) implements CustomPacketPayload {

    public static final Type<RememberedLoginPayload> TYPE =
            new Type<>(Identifier.fromNamespaceAndPath(VeryficationMod.MODID, "remembered_login"));

    public static final StreamCodec<ByteBuf, RememberedLoginPayload> STREAM_CODEC = StreamCodec.composite(
            ByteBufCodecs.BYTE_ARRAY, RememberedLoginPayload::blob,
            RememberedLoginPayload::new);

    @Override
    public Type<? extends CustomPacketPayload> type() {
        return TYPE;
    }
}

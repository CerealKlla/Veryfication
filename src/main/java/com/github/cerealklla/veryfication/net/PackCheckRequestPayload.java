package com.github.cerealklla.veryfication.net;

import io.netty.buffer.ByteBuf;

import com.github.cerealklla.veryfication.VeryficationMod;

import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/** Server to client, during the configuration phase: "which mod files are you running?" */
public record PackCheckRequestPayload() implements CustomPacketPayload {

    public static final Type<PackCheckRequestPayload> TYPE =
            new Type<>(Identifier.fromNamespaceAndPath(VeryficationMod.MODID, "pack_check_request"));

    public static final StreamCodec<ByteBuf, PackCheckRequestPayload> STREAM_CODEC = StreamCodec.unit(new PackCheckRequestPayload());

    @Override
    public Type<? extends CustomPacketPayload> type() {
        return TYPE;
    }
}

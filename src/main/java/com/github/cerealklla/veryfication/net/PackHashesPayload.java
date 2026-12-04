package com.github.cerealklla.veryfication.net;

import java.util.List;

import io.netty.buffer.ByteBuf;

import com.github.cerealklla.veryfication.VeryficationMod;

import net.minecraft.network.codec.ByteBufCodecs;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/**
 * Client to server: the SHA-256 (lower-case hex) of every mod file the game loaded, wherever it
 * came from (Launchyr's mods folder, AutoModpack's, a dev run). At most 512 entries.
 */
public record PackHashesPayload(List<String> sha256s) implements CustomPacketPayload {

    public static final int MAX = 512;

    public static final Type<PackHashesPayload> TYPE =
            new Type<>(Identifier.fromNamespaceAndPath(VeryficationMod.MODID, "pack_hashes"));

    public static final StreamCodec<ByteBuf, PackHashesPayload> STREAM_CODEC = StreamCodec.composite(
            ByteBufCodecs.stringUtf8(64).apply(ByteBufCodecs.list(MAX)), PackHashesPayload::sha256s,
            PackHashesPayload::new);

    @Override
    public Type<? extends CustomPacketPayload> type() {
        return TYPE;
    }
}

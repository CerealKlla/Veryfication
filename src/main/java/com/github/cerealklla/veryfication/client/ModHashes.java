package com.github.cerealklla.veryfication.client;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import org.slf4j.Logger;

import com.github.cerealklla.veryfication.net.PackCheckRequestPayload;
import com.github.cerealklla.veryfication.net.PackHashesPayload;
import com.mojang.logging.LogUtils;

import net.neoforged.fml.ModList;
import net.neoforged.neoforge.network.handling.IPayloadContext;

/**
 * Answers the server's join-time pack check: the SHA-256 of every mod file this game loaded. Worked
 * out once per game start (the mods can't change while it runs).
 */
public final class ModHashes {

    private static final Logger LOGGER = LogUtils.getLogger();
    private static volatile List<String> cached;

    private ModHashes() {
    }

    public static void onRequest(PackCheckRequestPayload payload, IPayloadContext context) {
        context.reply(new PackHashesPayload(hashes()));
    }

    static List<String> hashes() {
        List<String> result = cached;
        if (result != null) {
            return result;
        }
        List<String> out = new ArrayList<>();
        for (var info : ModList.get().getModFiles()) {
            Path path = info.getFile().getFilePath();
            if (out.size() >= PackHashesPayload.MAX || !Files.isRegularFile(path)) {
                continue;
            }
            try (InputStream in = Files.newInputStream(path)) {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                byte[] buffer = new byte[1 << 16];
                int read;
                while ((read = in.read(buffer)) > 0) {
                    digest.update(buffer, 0, read);
                }
                out.add(HexFormat.of().formatHex(digest.digest()));
            } catch (Exception e) {
                LOGGER.warn("Veryfication couldn't read mod file {} for the server's pack check", path, e);
            }
        }
        cached = List.copyOf(out);
        return cached;
    }
}

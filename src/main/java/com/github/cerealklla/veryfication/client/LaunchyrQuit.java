package com.github.cerealklla.veryfication.client;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import org.slf4j.Logger;

import com.github.cerealklla.veryfication.VeryficationMod;
import com.google.gson.JsonObject;
import com.mojang.logging.LogUtils;

import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.DisconnectedScreen;
import net.minecraft.client.gui.screens.PauseScreen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.client.gui.screens.multiplayer.JoinMultiplayerScreen;
import net.minecraft.client.multiplayer.ClientLevel;
import net.minecraft.network.chat.CommonComponents;
import net.minecraft.network.chat.Component;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.SubscribeEvent;
import net.neoforged.fml.common.EventBusSubscriber;
import net.neoforged.neoforge.client.event.ScreenEvent;

/**
 * Quit to Launchyr (design item 7): in a game Launchyr started ({@code -Dminecraft.launcher.brand=Launchyr}),
 * the pause menu's Disconnect becomes "Quit to Launchyr", and any way of leaving the server -- that
 * button, a kick, a server restart, a refused join -- closes the game, so Launchyr comes back (it
 * shows its window when the game exits) and updates before the next Play. A disconnect reason is
 * left in {@code launchyr-exit.json} for Launchyr to show. Client only; a game started any other way
 * is untouched.
 */
@EventBusSubscriber(modid = VeryficationMod.MODID, value = Dist.CLIENT)
public final class LaunchyrQuit {

    public static final String EXIT_FILE = "launchyr-exit.json";
    private static final Logger LOGGER = LogUtils.getLogger();
    /** Set once the game starts joining a server: from then on, ending up on the title or server list means "left". */
    private static boolean joining;
    private static boolean quitting;

    private LaunchyrQuit() {
    }

    public static boolean startedByLaunchyr() {
        return "Launchyr".equals(System.getProperty("minecraft.launcher.brand"));
    }

    @SubscribeEvent
    static void onPauseMenu(ScreenEvent.Init.Post event) {
        if (!startedByLaunchyr() || !(event.getScreen() instanceof PauseScreen) || Minecraft.getInstance().isLocalServer()) {
            return;
        }
        Component disconnect = CommonComponents.disconnectButtonLabel(false);
        for (var child : java.util.List.copyOf(event.getListenersList())) {
            if (child instanceof Button button && button.getMessage().getString().equals(disconnect.getString())) {
                event.removeListener(button);
                event.addListener(Button.builder(Component.literal("Quit to Launchyr"), b -> {
                    b.active = false;
                    quit(null);
                }).bounds(button.getX(), button.getY(), button.getWidth(), button.getHeight()).build());
                return;
            }
        }
    }

    @SubscribeEvent
    static void onScreen(ScreenEvent.Opening event) {
        if (!startedByLaunchyr() || quitting) {
            return;
        }
        var screen = event.getNewScreen();
        if (screen instanceof ConnectScreen) {
            joining = true;
        } else if (screen instanceof DisconnectedScreen disconnected) {
            quit(disconnected.details.reason().getString());
        } else if (joining && (screen instanceof TitleScreen || screen instanceof JoinMultiplayerScreen)) {
            quit(null);
        }
    }

    /** Leaves the server (if still on it) and closes the game; {@code reason} goes to Launchyr. */
    private static void quit(String reason) {
        quitting = true;
        Minecraft minecraft = Minecraft.getInstance();
        if (reason != null && !reason.isBlank()) {
            try {
                JsonObject json = new JsonObject();
                json.addProperty("reason", reason);
                Files.writeString(minecraft.gameDirectory.toPath().resolve(EXIT_FILE), json.toString(), StandardCharsets.UTF_8);
            } catch (Exception e) {
                LOGGER.warn("Veryfication: couldn't leave the disconnect reason for Launchyr ({})", e.toString());
            }
        }
        if (minecraft.level != null) {
            minecraft.disconnectFromWorld(ClientLevel.DEFAULT_QUIT_MESSAGE);
        }
        minecraft.stop();
    }
}

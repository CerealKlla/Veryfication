package com.github.cerealklla.veryfication;

import com.github.cerealklla.veryfication.client.ClientLogin;
import com.github.cerealklla.veryfication.client.LoginScreen;
import com.github.cerealklla.veryfication.net.ChallengePayload;
import com.github.cerealklla.veryfication.net.PackCheckRequestPayload;
import com.github.cerealklla.veryfication.client.ModHashes;

import net.minecraft.client.Minecraft;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.SubscribeEvent;
import net.neoforged.fml.ModContainer;
import net.neoforged.fml.common.EventBusSubscriber;
import net.neoforged.fml.common.Mod;
import net.neoforged.neoforge.client.event.ClientPlayerNetworkEvent;
import net.neoforged.neoforge.client.network.event.RegisterClientPayloadHandlersEvent;

/** Client-only half: the login screen and the "remember me" file. Never loaded on a server. */
@Mod(value = VeryficationMod.MODID, dist = Dist.CLIENT)
@EventBusSubscriber(modid = VeryficationMod.MODID, value = Dist.CLIENT)
public class VeryficationModClient {

    public VeryficationModClient(ModContainer container) {
    }

    @SubscribeEvent
    static void onRegisterClientPayloads(RegisterClientPayloadHandlersEvent event) {
        event.register(ChallengePayload.TYPE, ClientLogin::onChallenge);
        event.register(PackCheckRequestPayload.TYPE, ModHashes::onRequest);
    }

    /** Login accepted and the player is entering the world: drop the login screen if it's still up. */
    @SubscribeEvent
    static void onLoggingIn(ClientPlayerNetworkEvent.LoggingIn event) {
        Minecraft minecraft = Minecraft.getInstance();
        if (minecraft.screen instanceof LoginScreen) {
            minecraft.setScreen(null);
        }
    }
}

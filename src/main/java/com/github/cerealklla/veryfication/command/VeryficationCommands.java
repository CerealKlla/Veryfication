package com.github.cerealklla.veryfication.command;

import java.text.SimpleDateFormat;
import java.util.Date;

import com.github.cerealklla.veryfication.server.AccountStore;
import com.github.cerealklla.veryfication.server.VeryficationServer;
import com.mojang.brigadier.CommandDispatcher;
import com.mojang.brigadier.arguments.StringArgumentType;

import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.network.chat.Component;

/**
 * Admin commands (op level: admin). {@code list}, {@code info <name>}, {@code reset <name>} (delete
 * the account so the player registers again, e.g. a forgotten password) and {@code forget <name>}
 * (revoke every remembered computer, so the next login asks for the password).
 */
public final class VeryficationCommands {

    private VeryficationCommands() {
    }

    public static void register(CommandDispatcher<CommandSourceStack> dispatcher) {
        dispatcher.register(Commands.literal("veryfication")
                .requires(Commands.hasPermission(Commands.LEVEL_ADMINS))
                .then(Commands.literal("list").executes(ctx -> list(ctx.getSource())))
                .then(Commands.literal("info")
                        .then(Commands.argument("name", StringArgumentType.word())
                                .executes(ctx -> info(ctx.getSource(), StringArgumentType.getString(ctx, "name")))))
                .then(Commands.literal("reset")
                        .then(Commands.argument("name", StringArgumentType.word())
                                .executes(ctx -> reset(ctx.getSource(), StringArgumentType.getString(ctx, "name")))))
                .then(Commands.literal("forget")
                        .then(Commands.argument("name", StringArgumentType.word())
                                .executes(ctx -> forget(ctx.getSource(), StringArgumentType.getString(ctx, "name"))))));
    }

    private static VeryficationServer active(CommandSourceStack source) {
        VeryficationServer state = VeryficationServer.get();
        if (state == null) {
            source.sendFailure(Component.literal("Veryfication is inactive: this server uses Mojang authentication (online-mode=true)."));
        }
        return state;
    }

    private static int list(CommandSourceStack source) {
        VeryficationServer state = active(source);
        if (state == null) {
            return 0;
        }
        var accounts = state.accounts.all();
        source.sendSuccess(() -> Component.literal(accounts.size() + " registered account(s)"), false);
        for (AccountStore.Account a : accounts) {
            source.sendSuccess(() -> Component.literal("  " + a.name + (a.mojang != null ? " (Mojang: " + a.mojang.name + ")" : "")
                    + ", last login " + date(a.lastLoginAt)), false);
        }
        return accounts.size();
    }

    private static int info(CommandSourceStack source, String name) {
        VeryficationServer state = active(source);
        if (state == null) {
            return 0;
        }
        var account = state.accounts.find(name);
        if (account.isEmpty()) {
            source.sendFailure(Component.literal("No account named " + name + "."));
            return 0;
        }
        AccountStore.Account a = account.get();
        long now = System.currentTimeMillis();
        long devices = a.devices.stream().filter(d -> d.expiresAt > now).count();
        source.sendSuccess(() -> Component.literal(a.name + ": registered " + date(a.createdAt) + ", last login "
                + date(a.lastLoginAt) + ", " + devices + " remembered computer(s)"), false);
        source.sendSuccess(() -> Component.literal(a.mojang == null ? "  No Mojang account linked."
                : "  Mojang: " + a.mojang.name + " (" + a.mojang.uuid + "), verified " + date(a.mojang.verifiedAt)), false);
        return 1;
    }

    private static int reset(CommandSourceStack source, String name) {
        VeryficationServer state = active(source);
        if (state == null) {
            return 0;
        }
        if (!state.accounts.delete(name)) {
            source.sendFailure(Component.literal("No account named " + name + "."));
            return 0;
        }
        state.saveQuietly();
        source.sendSuccess(() -> Component.literal("Deleted " + name + "'s login. They'll choose a new password next time they join."), true);
        return 1;
    }

    private static int forget(CommandSourceStack source, String name) {
        VeryficationServer state = active(source);
        if (state == null) {
            return 0;
        }
        int count = state.accounts.forgetDevices(name);
        state.saveQuietly();
        source.sendSuccess(() -> Component.literal("Revoked " + count + " remembered computer(s) for " + name + "."), true);
        return count;
    }

    private static String date(long millis) {
        return millis == 0 ? "never" : new SimpleDateFormat("yyyy-MM-dd HH:mm").format(new Date(millis));
    }
}

package com.github.cerealklla.veryfication.launchyr;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.slf4j.Logger;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.mojang.logging.LogUtils;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * The Launchyr account service: a small HTTP server (the JDK's own) on the game port + 4
 * ({@code -Dveryfication.launchyrPort=<port>} overrides it; 0 turns it off). Runs on every dedicated
 * server, also with online-mode on, because Launchyr accounts are needed by people who never play
 * Minecraft. The rules live in {@link LaunchyrAccounts}; this class only reads and writes JSON.
 *
 * <pre>
 * GET  /launchyr/v1/challenge -> {"key": b64 X.509 public key, "nonce": b64}
 * POST /launchyr/v1/register  {"name","nonce","password": sealed,"token": sealed}  -> {"name"}
 * POST /launchyr/v1/login     {"name","nonce","password": sealed,"token": sealed}  -> {"name"}
 * POST /launchyr/v1/resume    {"name","nonce","token": sealed old,"newToken": sealed new} -> {"name"}
 * POST /launchyr/v1/logout    {"name","nonce","token": sealed}                     -> {"name"}
 * POST /launchyr/v1/pass      {"name","nonce","token": sealed old,"newToken": sealed new,"pass": sealed 32 bytes} -> {"name"}
 * GET  /launchyr/v1/pack     -> {"manifest": b64 JSON, "signature": b64 Ed25519, "key": b64 X.509}  (see {@link LaunchyrPack})
 * GET  /launchyr/v1/pack/file/<sha256> -> the file's bytes, scrambled with LaunchyrPack#transferCipher (only files in the pack list)
 * errors: 4xx {"error": player-facing message}
 * </pre>
 * "sealed" = base64 of {@code Rsa.seal(serverKey, nonce, value)}.
 */
public final class LaunchyrAccountService {

    public static final int PORT_OFFSET = 4;
    private static final int MAX_BODY_BYTES = 8 * 1024;
    private static final Logger LOGGER = LogUtils.getLogger();
    private static final Base64.Decoder B64D = Base64.getDecoder();
    private static final Base64.Encoder B64 = Base64.getEncoder();

    private final HttpServer http;
    private final ExecutorService workers;

    private LaunchyrAccountService(HttpServer http, ExecutorService workers) {
        this.http = http;
        this.workers = workers;
    }

    public static int portFor(int gamePort) {
        return Integer.getInteger("veryfication.launchyrPort", gamePort + PORT_OFFSET);
    }

    /** Starts the service, or returns null (and logs why) if it is turned off or the port is taken. */
    public static LaunchyrAccountService start(LaunchyrAccounts accounts, LaunchyrPack pack, int port) {
        if (port <= 0) {
            LOGGER.info("Launchyr account service turned off (veryfication.launchyrPort={}).", port);
            return null;
        }
        try {
            HttpServer http = HttpServer.create(new InetSocketAddress(port), 32);
            // Few workers: password hashing is deliberately slow, and this must never crowd the game. Three, so
            // pack downloads (several MB each) don't hold up logins.
            ExecutorService workers = Executors.newFixedThreadPool(3, r -> {
                Thread thread = new Thread(r, "Veryfication Launchyr accounts");
                thread.setDaemon(true);
                return thread;
            });
            http.setExecutor(workers);
            http.createContext("/launchyr/v1/", exchange -> handle(accounts, pack, exchange));
            http.start();
            LOGGER.info("Launchyr account service listening on port {}.", port);
            return new LaunchyrAccountService(http, workers);
        } catch (IOException e) {
            LOGGER.error("Launchyr account service couldn't open port {}; Launchyr logins won't work on this server.", port, e);
            return null;
        }
    }

    /**
     * Serves another part of Veryfication on this public port, under its own path, apart from the
     * Launchyr protocol (used by the whitelist answer page, {@code whitelist.WhitelistPage}). Shares the
     * same few workers, so handlers must be quick and catch their own exceptions.
     */
    public void addContext(String path, com.sun.net.httpserver.HttpHandler handler) {
        http.createContext(path, handler);
    }

    public void stop() {
        http.stop(0);
        workers.shutdownNow();
    }

    private static void handle(LaunchyrAccounts accounts, LaunchyrPack pack, HttpExchange exchange) throws IOException {
        try (exchange) {
            String path = exchange.getRequestURI().getPath();
            String action = path.substring("/launchyr/v1/".length());
            String ip = exchange.getRemoteAddress().getAddress().getHostAddress();
            long now = System.currentTimeMillis();
            if (action.equals("challenge") && exchange.getRequestMethod().equals("GET")) {
                LaunchyrAccounts.Challenge challenge = accounts.challenge(now);
                JsonObject out = new JsonObject();
                out.addProperty("key", B64.encodeToString(challenge.publicKey()));
                out.addProperty("nonce", B64.encodeToString(challenge.nonce()));
                send(exchange, 200, out);
                return;
            }
            if ((action.equals("pack") || action.startsWith("pack/file/")) && exchange.getRequestMethod().equals("GET")) {
                servePack(pack, action, exchange);
                return;
            }
            if (!exchange.getRequestMethod().equals("POST")) {
                send(exchange, 404, error("Not found."));
                return;
            }
            JsonObject in = readBody(exchange);
            if (in == null) {
                send(exchange, 400, error("Bad request."));
                return;
            }
            String name = string(in, "name");
            byte[] nonce = bytes(in, "nonce");
            LaunchyrAccounts.Result result = switch (action) {
                case "register" -> accounts.register(name, nonce, bytes(in, "password"), bytes(in, "token"), ip, now);
                case "login" -> accounts.login(name, nonce, bytes(in, "password"), bytes(in, "token"), ip, now);
                case "resume" -> accounts.resume(name, nonce, bytes(in, "token"), bytes(in, "newToken"), ip, now);
                case "pass" -> accounts.pass(name, nonce, bytes(in, "token"), bytes(in, "newToken"), bytes(in, "pass"), ip, now);
                case "logout" -> accounts.logout(name, nonce, bytes(in, "token"), now);
                default -> null;
            };
            if (result == null) {
                send(exchange, 404, error("Not found."));
            } else if (result.error() != null) {
                send(exchange, result.status(), error(result.error()));
            } else {
                JsonObject out = new JsonObject();
                out.addProperty("name", result.name());
                send(exchange, 200, out);
            }
        } catch (RuntimeException e) {
            LOGGER.warn("Launchyr account request failed", e);
        }
    }

    private static void servePack(LaunchyrPack pack, String action, HttpExchange exchange) throws IOException {
        if (pack == null) {
            send(exchange, 503, error("This server couldn't build its pack list; see its log."));
            return;
        }
        if (action.equals("pack")) {
            JsonObject out = new JsonObject();
            out.addProperty("manifest", B64.encodeToString(pack.manifest()));
            out.addProperty("signature", B64.encodeToString(pack.signature()));
            out.addProperty("key", B64.encodeToString(pack.publicKey()));
            send(exchange, 200, out);
            return;
        }
        String sha256 = action.substring("pack/file/".length());
        Path file = pack.file(sha256);
        if (file == null || !Files.isRegularFile(file)) {
            send(exchange, 404, error("Not in the pack."));
            return;
        }
        exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");
        exchange.sendResponseHeaders(200, Files.size(file));
        // Sent scrambled (see LaunchyrPack#transferCipher): same length, so Content-Length still holds.
        try (OutputStream out = new javax.crypto.CipherOutputStream(exchange.getResponseBody(), pack.transferCipher(sha256))) {
            Files.copy(file, out);
        } catch (java.security.GeneralSecurityException e) {
            throw new IOException(e);
        }
    }

    private static JsonObject readBody(HttpExchange exchange) throws IOException {
        try (InputStream body = exchange.getRequestBody()) {
            byte[] bytes = body.readNBytes(MAX_BODY_BYTES + 1);
            if (bytes.length > MAX_BODY_BYTES) {
                return null;
            }
            var parsed = JsonParser.parseString(new String(bytes, StandardCharsets.UTF_8));
            return parsed.isJsonObject() ? parsed.getAsJsonObject() : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String string(JsonObject json, String key) {
        return json.has(key) && json.get(key).isJsonPrimitive() ? json.get(key).getAsString() : null;
    }

    private static byte[] bytes(JsonObject json, String key) {
        String value = string(json, key);
        try {
            return value == null ? null : B64D.decode(value);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static JsonObject error(String message) {
        JsonObject out = new JsonObject();
        out.addProperty("error", message);
        return out;
    }

    private static void send(HttpExchange exchange, int status, JsonObject body) throws IOException {
        byte[] bytes = body.toString().getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}

package com.github.cerealklla.veryfication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.github.cerealklla.veryfication.whitelist.WhitelistRequests;
import com.github.cerealklla.veryfication.whitelist.WhitelistRequests.Added;

class WhitelistRequestsTest {

    private static WhitelistRequests.Request request(String name, String answerHash) {
        WhitelistRequests.Request request = new WhitelistRequests.Request();
        request.name = name;
        request.uuid = "id-" + name;
        request.address = "1.2.3.4";
        request.answerHash = answerHash;
        return request;
    }

    @Test
    void onePendingRequestPerNameAndBlockingDropsIt(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("whitelist-requests.json");
        WhitelistRequests store = WhitelistRequests.load(file);
        assertEquals(Added.NEW, store.addPending(request("Steve_1", "h1"), 1));
        assertEquals(Added.WAITING, store.addPending(request("Steve_1", "h2"), 2), "no second message while one is waiting");
        assertEquals(Added.NEW, store.addPending(request("steve_1", "h3"), 2), "names are exact: capitals make a different player");

        assertTrue(store.removePending("Steve_1").isPresent());
        assertTrue(store.block("Steve_1", "id", 3));
        assertFalse(store.block("Steve_1", "id", 4));
        assertTrue(store.isBlocked("Steve_1"));
        assertTrue(store.pending("Steve_1").isEmpty());
        store.setMessageId("steve_1", 2, "999");
        store.save();

        WhitelistRequests reloaded = WhitelistRequests.load(file);
        assertTrue(reloaded.isBlocked("Steve_1"));
        assertFalse(reloaded.isBlocked("steve_1"));
        assertEquals(1, reloaded.allPending().size());
        assertEquals("999", reloaded.pending("steve_1").orElseThrow().messageId);
        assertTrue(reloaded.unblock("Steve_1"));
        assertFalse(reloaded.isBlocked("Steve_1"));
    }

    @Test
    void answerLinksFindTheirRequestUntilItExpires(@TempDir Path dir) throws Exception {
        WhitelistRequests store = WhitelistRequests.load(dir.resolve("w.json"));
        long now = 1_000_000;
        store.addPending(request("Alex", "hash-a"), now);
        assertEquals("Alex", store.byAnswerHash("hash-a", now + 1).orElseThrow().name);
        assertTrue(store.byAnswerHash("other", now + 1).isEmpty());
        long later = now + WhitelistRequests.TTL_MS + 1;
        assertTrue(store.byAnswerHash("hash-a", later).isEmpty(), "expired links stop working");
        assertEquals(Added.NEW, store.addPending(request("Alex", "hash-b"), later), "an expired request is replaced by a fresh one");
        assertEquals(1, store.allPending().size());
        assertTrue(store.byAnswerHash("hash-a", later).isEmpty());
        assertEquals("Alex", store.byAnswerHash("hash-b", later).orElseThrow().name);
        assertTrue(store.removePending("Alex").isPresent());
        assertTrue(store.byAnswerHash("hash-b", later).isEmpty(), "answered links are single-use");
    }

    @Test
    void tooManyWaitingRequestsAreRefused(@TempDir Path dir) throws Exception {
        WhitelistRequests store = WhitelistRequests.load(dir.resolve("w.json"));
        for (int i = 0; i < WhitelistRequests.MAX_PENDING; i++) {
            assertEquals(Added.NEW, store.addPending(request("Name" + i, "h" + i), 5));
        }
        assertEquals(Added.FULL, store.addPending(request("OneMore", "x"), 6));
        assertEquals(Added.NEW, store.addPending(request("OneMore", "x"), 5 + WhitelistRequests.TTL_MS + 1),
                "expired requests don't count toward the limit");
    }
}

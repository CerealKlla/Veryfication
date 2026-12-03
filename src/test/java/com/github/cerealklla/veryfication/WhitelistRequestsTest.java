package com.github.cerealklla.veryfication;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.github.cerealklla.veryfication.whitelist.WhitelistRequests;

class WhitelistRequestsTest {

    @Test
    void onePendingRequestPerNameAndBlockingDropsIt(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("whitelist-requests.json");
        WhitelistRequests store = WhitelistRequests.load(file);
        assertTrue(store.addPending("Steve_1", "id", "1.2.3.4", 1).isPresent());
        assertTrue(store.addPending("Steve_1", "id", "1.2.3.4", 2).isEmpty(), "no second DM while one is waiting");
        assertTrue(store.addPending("steve_1", "id2", "1.2.3.4", 2).isPresent(), "names are exact: capitals make a different player");

        assertTrue(store.block("Steve_1", "id", 3));
        assertFalse(store.block("Steve_1", "id", 4));
        assertTrue(store.isBlocked("Steve_1"));
        assertTrue(store.pending("Steve_1").isEmpty());
        store.save();

        WhitelistRequests reloaded = WhitelistRequests.load(file);
        assertTrue(reloaded.isBlocked("Steve_1"));
        assertFalse(reloaded.isBlocked("steve_1"));
        assertEquals(1, reloaded.allPending().size());
        assertTrue(reloaded.unblock("Steve_1"));
        assertFalse(reloaded.isBlocked("Steve_1"));
    }
}

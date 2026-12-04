package com.github.cerealklla.veryfication;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.github.cerealklla.veryfication.server.PackCheckTask;

class PackCheckTest {

    private static final String A = "aa".repeat(32);
    private static final String B = "bb".repeat(32);
    private static final String C = "cc".repeat(32);

    @Test
    void missingOrChangedModsAreReported() {
        Map<String, String> required = Map.of(A, "kyt-0.1.0.jar", B, "lyfe-0.1.0.jar");
        assertEquals(List.of(), PackCheckTask.missing(required, List.of(A, B, C)), "extra client mods are fine");
        assertEquals(List.of(), PackCheckTask.missing(required, List.of(A.toUpperCase(), B)), "hex case doesn't matter");
        assertEquals(List.of("lyfe-0.1.0.jar"), PackCheckTask.missing(required, List.of(A, C)), "old lyfe build");
        assertEquals(List.of("kyt-0.1.0.jar", "lyfe-0.1.0.jar"), PackCheckTask.missing(required, List.of()));
    }
}

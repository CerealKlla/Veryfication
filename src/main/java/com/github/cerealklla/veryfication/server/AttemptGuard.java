package com.github.cerealklla.veryfication.server;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Brute-force limit: {@link #MAX_FAILURES} failures for one name, or from one IP address, within
 * {@link #LOCK_MS} locks that name/address out for {@link #LOCK_MS}. Failures older than that window
 * no longer count (fixed 2026-12-02: they used to accumulate until a lock or a success, so old
 * mistakes could lock someone out days later). In memory only -- a server restart clears it, which is
 * fine for its purpose.
 *
 * <p>Also used as a plain rate limit (e.g. new Launchyr accounts per address) by calling
 * {@link #fail} for each counted event.
 */
public final class AttemptGuard {

    public static final int MAX_FAILURES = 5;
    public static final long LOCK_MS = 10L * 60 * 1000;

    private record Record(int failures, long windowStart, long lockedUntil) {
    }

    private final Map<String, Record> records = new ConcurrentHashMap<>();

    /** Milliseconds left on a lock for either key, or 0. */
    public long lockedFor(String nameKey, String ipKey, long now) {
        return Math.max(remaining("name:" + nameKey, now), remaining("ip:" + ipKey, now));
    }

    /** Records a failure for both keys; returns attempts left before a lock (0 = now locked). */
    public int fail(String nameKey, String ipKey, long now) {
        return Math.min(bump("name:" + nameKey, now), bump("ip:" + ipKey, now));
    }

    public void succeed(String nameKey, String ipKey) {
        records.remove("name:" + nameKey);
        records.remove("ip:" + ipKey);
    }

    private long remaining(String key, long now) {
        Record record = records.get(key);
        if (record == null) {
            return 0;
        }
        if (record.lockedUntil == 0) {
            if (now - record.windowStart >= LOCK_MS) {
                records.remove(key);
            }
            return 0;
        }
        if (record.lockedUntil <= now) {
            records.remove(key);
            return 0;
        }
        return record.lockedUntil - now;
    }

    private int bump(String key, long now) {
        Record updated = records.compute(key, (k, old) -> {
            boolean fresh = old == null
                    || (old.lockedUntil != 0 && old.lockedUntil <= now)
                    || (old.lockedUntil == 0 && now - old.windowStart >= LOCK_MS);
            int failures = fresh ? 1 : old.failures + 1;
            long windowStart = fresh ? now : old.windowStart;
            return new Record(failures, windowStart, failures >= MAX_FAILURES ? now + LOCK_MS : 0);
        });
        return Math.max(0, MAX_FAILURES - updated.failures);
    }
}

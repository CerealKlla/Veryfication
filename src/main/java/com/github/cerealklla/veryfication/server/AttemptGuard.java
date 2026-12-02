package com.github.cerealklla.veryfication.server;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Brute-force limit: {@link #MAX_FAILURES} wrong passwords (or bad device tokens) for one name, or
 * from one IP address, locks that name/address out for {@link #LOCK_MS}. In memory only -- a server
 * restart clears it, which is fine for its purpose. Each record also forgets itself once its lock
 * has passed, so nothing needs sweeping.
 */
public final class AttemptGuard {

    public static final int MAX_FAILURES = 5;
    public static final long LOCK_MS = 10L * 60 * 1000;

    private record Record(int failures, long lockedUntil) {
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
        if (record == null || record.lockedUntil == 0) {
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
            int failures = (old == null || (old.lockedUntil != 0 && old.lockedUntil <= now)) ? 1 : old.failures + 1;
            return new Record(failures, failures >= MAX_FAILURES ? now + LOCK_MS : 0);
        });
        return Math.max(0, MAX_FAILURES - updated.failures);
    }
}

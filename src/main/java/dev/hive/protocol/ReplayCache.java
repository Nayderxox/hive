package dev.hive.protocol;

import dev.hive.security.Security;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Thread-safe bounded replay cache with monotonic-clock expiration and fail-closed saturation.
 * Active (unexpired) nonces are never evicted under load.
 */
public final class ReplayCache {
    public static final long MAX_CLOCK_SKEW_MS = 30_000L;
    public static final long DEFAULT_TTL_MS = 90_000L;
    public static final int DEFAULT_MAX_ENTRIES = 4096;

    private final long ttlNanos;
    private final int maxEntries;
    private final LongSupplier nanoClock;
    private final LongSupplier epochMsClock;
    private final Object lock = new Object();
    private final Map<String, Long> seenExpiresNanos = new HashMap<>();

    public ReplayCache() {
        this(DEFAULT_TTL_MS, DEFAULT_MAX_ENTRIES, System::nanoTime, System::currentTimeMillis);
    }

    public ReplayCache(long ttlMs, int maxEntries) {
        this(ttlMs, maxEntries, System::nanoTime, System::currentTimeMillis);
    }

    public ReplayCache(long ttlMs, int maxEntries, LongSupplier nanoClock, LongSupplier epochMsClock) {
        if (ttlMs <= 0L) {
            throw new IllegalArgumentException("ttlMs must be positive");
        }
        if (maxEntries < 1) {
            throw new IllegalArgumentException("maxEntries must be positive");
        }
        this.ttlNanos = Math.multiplyExact(ttlMs, 1_000_000L);
        this.maxEntries = maxEntries;
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
        this.epochMsClock = Objects.requireNonNull(epochMsClock, "epochMsClock");
    }

    public void checkAndRecord(byte[] nonce, long timestampMs) {
        checkAndRecord(nonce, timestampMs, epochMsClock.getAsLong());
    }

    public void checkAndRecord(byte[] nonce, long timestampMs, long nowEpochMs) {
        if (nonce == null || nonce.length == 0) {
            throw new ProtocolAuthException("Missing nonce");
        }
        long skew = Math.abs(nowEpochMs - timestampMs);
        // Guard against signed overflow when timestampMs is far from nowEpochMs
        boolean outOfWindow = (nowEpochMs >= timestampMs)
            ? (nowEpochMs - timestampMs) > MAX_CLOCK_SKEW_MS || (nowEpochMs - timestampMs) < 0L
            : (timestampMs - nowEpochMs) > MAX_CLOCK_SKEW_MS || (timestampMs - nowEpochMs) < 0L;
        if (outOfWindow || skew > MAX_CLOCK_SKEW_MS) {
            throw new ProtocolAuthException("Stale or future timestamp rejected (replay protection)");
        }

        String key = Security.bytesToHex(nonce);
        long nowNanos = nanoClock.getAsLong();

        synchronized (lock) {
            Long existingExp = seenExpiresNanos.get(key);
            if (existingExp != null && (existingExp - nowNanos) > 0L) {
                throw new ProtocolAuthException("Replayed nonce rejected");
            }
            if (seenExpiresNanos.size() >= maxEntries) {
                purgeExpiredLocked(nowNanos);
                if (seenExpiresNanos.size() >= maxEntries) {
                    throw new ProtocolAuthException("Replay cache saturated (fail-closed)");
                }
            }
            seenExpiresNanos.put(key, nowNanos + ttlNanos);
        }
    }

    public int activeSize() {
        long nowNanos = nanoClock.getAsLong();
        synchronized (lock) {
            purgeExpiredLocked(nowNanos);
            return seenExpiresNanos.size();
        }
    }

    private void purgeExpiredLocked(long nowNanos) {
        Iterator<Map.Entry<String, Long>> it = seenExpiresNanos.entrySet().iterator();
        while (it.hasNext()) {
            if ((it.next().getValue() - nowNanos) <= 0L) {
                it.remove();
            }
        }
    }
}

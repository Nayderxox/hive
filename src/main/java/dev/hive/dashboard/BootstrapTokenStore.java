package dev.hive.dashboard;

import dev.hive.security.Security;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Thread-safe store of single-use, short-lived (30s) dashboard bootstrap nonces
 * using a monotonic clock so wall-clock jumps cannot extend token lifetime.
 */
public final class BootstrapTokenStore {
    public static final long DEFAULT_TTL_MS = 30_000L;
    public static final int DEFAULT_MAX_ACTIVE = 32;

    private final long ttlNanos;
    private final int maxActive;
    private final LongSupplier nanoClock;
    private final Object lock = new Object();
    private final Map<String, Long> activeTokens = new LinkedHashMap<>();

    public BootstrapTokenStore() {
        this(DEFAULT_TTL_MS, DEFAULT_MAX_ACTIVE, System::nanoTime);
    }

    public BootstrapTokenStore(long ttlMs, int maxActive, LongSupplier nanoClock) {
        if (ttlMs <= 0L) {
            throw new IllegalArgumentException("ttlMs must be positive");
        }
        if (maxActive < 1) {
            throw new IllegalArgumentException("maxActive must be positive");
        }
        this.ttlNanos = Math.multiplyExact(ttlMs, 1_000_000L);
        this.maxActive = maxActive;
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
    }

    public long getTtlSeconds() {
        return Math.max(1L, ttlNanos / 1_000_000_000L);
    }

    /** Mints a fresh 256-bit single-use bootstrap nonce. */
    public String issue() {
        long now = nanoClock.getAsLong();
        String nonce = Security.randomHex(32);
        synchronized (lock) {
            purgeExpiredLocked(now);
            if (activeTokens.size() >= maxActive) {
                throw new IllegalStateException("Too many active bootstrap tokens (wait for expiry)");
            }
            activeTokens.put(nonce, now + ttlNanos);
        }
        return nonce;
    }

    /**
     * Atomically verifies and burns {@code candidate} in constant time.
     *
     * @return true only if the nonce matched an unexpired token (which is immediately burned)
     */
    public boolean consume(String candidate) {
        if (candidate == null || candidate.isEmpty()) {
            return false;
        }
        byte[] candBytes = candidate.getBytes(StandardCharsets.UTF_8);
        long now = nanoClock.getAsLong();
        synchronized (lock) {
            String matchedKey = null;
            long matchedExp = 0L;
            for (Map.Entry<String, Long> entry : activeTokens.entrySet()) {
                byte[] keyBytes = entry.getKey().getBytes(StandardCharsets.UTF_8);
                if (MessageDigest.isEqual(keyBytes, candBytes)) {
                    matchedKey = entry.getKey();
                    matchedExp = entry.getValue();
                }
            }
            if (matchedKey != null) {
                activeTokens.remove(matchedKey);
                return (matchedExp - now) > 0L;
            }
            purgeExpiredLocked(now);
            return false;
        }
    }

    private void purgeExpiredLocked(long now) {
        Iterator<Map.Entry<String, Long>> it = activeTokens.entrySet().iterator();
        while (it.hasNext()) {
            if ((it.next().getValue() - now) <= 0L) {
                it.remove();
            }
        }
    }
}

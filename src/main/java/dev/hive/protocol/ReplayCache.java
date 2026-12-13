package dev.hive.protocol;

import dev.hive.security.Security;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/** Thread-safe bounded sliding-window cache rejecting replayed or stale nonces. */
public final class ReplayCache {
    public static final double MAX_CLOCK_SKEW_SECONDS = 30.0;
    public static final double DEFAULT_TTL_SECONDS = 90.0;
    public static final int DEFAULT_MAX_ENTRIES = 4096;

    private final double ttlSeconds;
    private final int maxEntries;
    private final Object lock = new Object();
    private final Map<String, Double> seen = new HashMap<>();

    public ReplayCache() {
        this(DEFAULT_TTL_SECONDS, DEFAULT_MAX_ENTRIES);
    }

    public ReplayCache(double ttlSeconds, int maxEntries) {
        this.ttlSeconds = ttlSeconds;
        this.maxEntries = maxEntries;
    }

    public void checkAndRecord(byte[] nonce, double ts) {
        checkAndRecord(nonce, ts, System.currentTimeMillis() / 1000.0);
    }

    public void checkAndRecord(byte[] nonce, double ts, double now) {
        if (!Double.isFinite(ts) || Math.abs(now - ts) > MAX_CLOCK_SKEW_SECONDS) {
            throw new ProtocolAuthException("Stale or future timestamp rejected (replay protection)");
        }
        String key = Security.bytesToHex(nonce);
        synchronized (lock) {
            if (seen.size() >= maxEntries) {
                double cutoff = now - ttlSeconds;
                Iterator<Map.Entry<String, Double>> it = seen.entrySet().iterator();
                while (it.hasNext()) {
                    if (it.next().getValue() < cutoff) {
                        it.remove();
                    }
                }
                if (seen.size() >= maxEntries) {
                    List<Map.Entry<String, Double>> entries = new ArrayList<>(seen.entrySet());
                    entries.sort(Comparator.comparingDouble(Map.Entry::getValue));
                    int removeCount = entries.size() / 2;
                    for (int i = 0; i < removeCount; i++) {
                        seen.remove(entries.get(i).getKey());
                    }
                }
            }
            if (seen.containsKey(key)) {
                throw new ProtocolAuthException("Replayed nonce rejected");
            }
            seen.put(key, now);
        }
    }
}

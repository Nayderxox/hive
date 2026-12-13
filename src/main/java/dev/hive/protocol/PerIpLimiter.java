package dev.hive.protocol;

import java.util.HashMap;
import java.util.Map;

/** Caps concurrent connections globally and per source IP. */
public final class PerIpLimiter {
    private final int maxGlobal;
    private final int maxPerIp;
    private final Object lock = new Object();
    private int total;
    private final Map<String, Integer> counts = new HashMap<>();

    public PerIpLimiter(int maxGlobal, int maxPerIp) {
        if (maxGlobal < 1 || maxPerIp < 1) {
            throw new IllegalArgumentException("Connection limits must be positive");
        }
        this.maxGlobal = maxGlobal;
        this.maxPerIp = maxPerIp;
    }

    public boolean acquire(String ip) {
        String key = ip == null ? "" : ip;
        synchronized (lock) {
            if (total >= maxGlobal) {
                return false;
            }
            int cur = counts.getOrDefault(key, 0);
            if (cur >= maxPerIp) {
                return false;
            }
            total++;
            counts.put(key, cur + 1);
            return true;
        }
    }

    public void release(String ip) {
        String key = ip == null ? "" : ip;
        synchronized (lock) {
            total = Math.max(0, total - 1);
            Integer existing = counts.get(key);
            if (existing == null || existing <= 1) {
                counts.remove(key);
            } else {
                counts.put(key, existing - 1);
            }
        }
    }
}

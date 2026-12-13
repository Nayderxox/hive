package dev.hive.protocol;

import java.util.HashMap;
import java.util.Map;

/** Caps concurrent connections globally and per source IP. */
public final class PerIpLimiter {
    private final int maxGlobal;
    private final int maxPerIp;
    private final Object lock = new Object();
    private int total = 0;
    private final Map<String, Integer> counts = new HashMap<>();

    public PerIpLimiter(int maxGlobal, int maxPerIp) {
        this.maxGlobal = maxGlobal;
        this.maxPerIp = maxPerIp;
    }

    public boolean acquire(String ip) {
        synchronized (lock) {
            if (total >= maxGlobal) {
                return false;
            }
            int cur = counts.getOrDefault(ip, 0);
            if (cur >= maxPerIp) {
                return false;
            }
            total++;
            counts.put(ip, cur + 1);
            return true;
        }
    }

    public void release(String ip) {
        synchronized (lock) {
            total = Math.max(0, total - 1);
            int cur = counts.getOrDefault(ip, 0) - 1;
            if (cur <= 0) {
                counts.remove(ip);
            } else {
                counts.put(ip, cur);
            }
        }
    }
}

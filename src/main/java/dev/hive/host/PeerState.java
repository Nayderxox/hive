package dev.hive.host;

import dev.hive.config.HiveConfig;
import dev.hive.security.Security;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Thread-safe peer state tracking paired macOS satellite liveness using monotonic {@link System#nanoTime()}.
 * Exposes only immutable {@link PeerSnapshot} copies to callers and JSON serializers.
 */
public final class PeerState {
    public static final long ONLINE_TTL_NANOS = 12_000_000_000L;

    public record PeerSnapshot(
        String nodeName,
        String ip,
        int rpcPort,
        int benchPort,
        boolean online,
        Double lastSeenAgoSeconds,
        Map<String, Object> satelliteInfo
    ) {
        public PeerSnapshot {
            nodeName = nodeName != null ? nodeName : "";
            ip = ip != null ? ip : "";
            satelliteInfo = deepCopyMap(satelliteInfo);
        }

        @Override
        public Map<String, Object> satelliteInfo() {
            return deepCopyMap(satelliteInfo);
        }
    }

    private final Object lock = new Object();
    private final LongSupplier nanoClock;

    private String nodeName = "";
    private String ip;
    private int rpcPort;
    private int benchPort;
    private boolean hasBeenSeen;
    private long lastSeenNanos;
    private Map<String, Object> satelliteInfo = Map.of();

    public PeerState(String initialIp) {
        this(initialIp, HiveConfig.DEFAULT_RPC_PORT, HiveConfig.DEFAULT_BENCH_PORT, System::nanoTime);
    }

    public PeerState(String initialIp, int defaultRpcPort, int defaultBenchPort, LongSupplier nanoClock) {
        this.ip = initialIp != null ? initialIp : "";
        this.rpcPort = defaultRpcPort;
        this.benchPort = defaultBenchPort;
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
    }

    public boolean isOnline() {
        long now = nanoClock.getAsLong();
        synchronized (lock) {
            return isOnlineLocked(now);
        }
    }

    public PeerSnapshot snapshot() {
        long now = nanoClock.getAsLong();
        synchronized (lock) {
            boolean online = isOnlineLocked(now);
            Double ago = null;
            if (hasBeenSeen) {
                long elapsedNanos = Math.max(0L, now - lastSeenNanos);
                ago = Math.round((elapsedNanos / 1_000_000_000.0) * 10.0) / 10.0;
            }
            return new PeerSnapshot(nodeName, ip, rpcPort, benchPort, online, ago, satelliteInfo);
        }
    }

    public void updateConfiguredIp(String configuredIp) {
        long now = nanoClock.getAsLong();
        synchronized (lock) {
            if (configuredIp != null && !configuredIp.isEmpty()) {
                this.ip = configuredIp;
            } else if (!isOnlineLocked(now)) {
                this.ip = "";
            }
        }
    }

    /**
     * Updates peer state from an authenticated discovery beacon or hello RPC.
     *
     * @return true if the peer transitioned from offline to online or changed IP
     */
    public boolean recordPeerContact(
        String safeIp,
        String safeNodeName,
        int validRpcPort,
        int validBenchPort,
        Map<String, Object> optionalInfo
    ) {
        Security.validateTcpPort(validRpcPort);
        Security.validateTcpPort(validBenchPort);
        long now = nanoClock.getAsLong();
        synchronized (lock) {
            boolean wasOnline = isOnlineLocked(now);
            boolean ipChanged = !safeIp.equals(this.ip);
            this.ip = safeIp;
            if (safeNodeName != null && !safeNodeName.isEmpty()) {
                this.nodeName = safeNodeName;
            }
            this.rpcPort = validRpcPort;
            this.benchPort = validBenchPort;
            this.hasBeenSeen = true;
            this.lastSeenNanos = now;
            if (optionalInfo != null) {
                this.satelliteInfo = deepCopyMap(optionalInfo);
            }
            return !wasOnline || ipChanged;
        }
    }

    public void updateSatelliteInfo(Map<String, Object> info, String sanitizedName) {
        long now = nanoClock.getAsLong();
        synchronized (lock) {
            this.satelliteInfo = deepCopyMap(info);
            if (sanitizedName != null && !sanitizedName.isEmpty()) {
                this.nodeName = sanitizedName;
            }
            this.hasBeenSeen = true;
            this.lastSeenNanos = now;
        }
    }

    private boolean isOnlineLocked(long now) {
        if (!hasBeenSeen || ip == null || ip.isEmpty()) {
            return false;
        }
        long elapsed = now - lastSeenNanos;
        return elapsed >= 0L && elapsed < ONLINE_TTL_NANOS;
    }

    private static Map<String, Object> deepCopyMap(Map<?, ?> src) {
        if (src == null || src.isEmpty()) {
            return Map.of();
        }
        Map<String, Object> copy = new LinkedHashMap<>(src.size());
        for (Map.Entry<?, ?> entry : src.entrySet()) {
            copy.put(String.valueOf(entry.getKey()), deepCopyValue(entry.getValue()));
        }
        return Collections.unmodifiableMap(copy);
    }

    private static Object deepCopyValue(Object val) {
        if (val instanceof Map<?, ?> map) {
            return deepCopyMap(map);
        }
        if (val instanceof List<?> list) {
            List<Object> copy = new ArrayList<>(list.size());
            for (Object item : list) {
                copy.add(deepCopyValue(item));
            }
            return Collections.unmodifiableList(copy);
        }
        return val;
    }
}

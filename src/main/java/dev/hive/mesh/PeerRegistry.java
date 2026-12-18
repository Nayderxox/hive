package dev.hive.mesh;

import dev.hive.security.Security;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/** Thread-safe registry of discovered and connected Hive Fabric peers with TTL liveness tracking. */
public final class PeerRegistry {
    public static final long ONLINE_TTL_NANOS = 12_000_000_000L;

    private final ConcurrentHashMap<String, NodeInfo> peers = new ConcurrentHashMap<>();
    private final LongSupplier nanoClock;

    public PeerRegistry() {
        this(System::nanoTime);
    }

    public PeerRegistry(LongSupplier nanoClock) {
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
    }

    public NodeInfo upsertPeer(
        String nodeId,
        String nodeName,
        String osName,
        String primaryIp,
        List<String> candidateIps,
        int rpcPort,
        int benchPort,
        int udpMediaPort,
        int udpInputPort,
        long term,
        String role
    ) {
        String validId = Security.validateNodeId(nodeId);
        String cleanName = Security.sanitizeNodeName(nodeName);
        String cleanOs = osName == null ? "Unknown" : osName;
        String cleanPrimary = primaryIp == null ? "" : primaryIp;
        List<String> cleanCandidates = candidateIps == null ? List.of() : new ArrayList<>(candidateIps);
        int validRpcPort = Security.validateTcpPort(rpcPort);
        int validBenchPort = Security.validateTcpPort(benchPort);
        if (udpMediaPort < 0 || udpMediaPort > 65535) {
            throw new IllegalArgumentException("Invalid udpMediaPort: " + udpMediaPort);
        }
        if (udpInputPort < 0 || udpInputPort > 65535) {
            throw new IllegalArgumentException("Invalid udpInputPort: " + udpInputPort);
        }
        String cleanRole = role == null ? "peer" : role;
        long now = nanoClock.getAsLong();

        NodeInfo info = new NodeInfo(
            validId,
            cleanName,
            cleanOs,
            cleanPrimary,
            cleanCandidates,
            validRpcPort,
            validBenchPort,
            udpMediaPort,
            udpInputPort,
            now,
            true,
            term,
            cleanRole
        );
        peers.put(validId, info);
        return info;
    }

    public Optional<NodeInfo> getPeer(String nodeId) {
        if (nodeId == null) {
            return Optional.empty();
        }
        String validId = Security.validateNodeId(nodeId);
        NodeInfo stored = peers.get(validId);
        if (stored == null) {
            return Optional.empty();
        }
        return Optional.of(refreshOnline(stored, nanoClock.getAsLong()));
    }

    public List<NodeInfo> getOnlinePeers() {
        long now = nanoClock.getAsLong();
        List<NodeInfo> online = new ArrayList<>();
        for (NodeInfo info : peers.values()) {
            NodeInfo current = refreshOnline(info, now);
            if (current.online()) {
                online.add(current);
            }
        }
        online.sort(Comparator.comparing(NodeInfo::nodeId));
        return online;
    }

    public List<NodeInfo> getAllPeersSnapshot() {
        long now = nanoClock.getAsLong();
        List<NodeInfo> all = new ArrayList<>(peers.size());
        for (NodeInfo info : peers.values()) {
            all.add(refreshOnline(info, now));
        }
        all.sort(Comparator.comparing(NodeInfo::nodeId));
        return all;
    }

    public boolean removePeer(String nodeId) {
        if (nodeId == null) {
            return false;
        }
        String validId = Security.validateNodeId(nodeId);
        return peers.remove(validId) != null;
    }

    public int pruneStale(long staleNanos) {
        if (staleNanos <= 0L) {
            throw new IllegalArgumentException("staleNanos must be positive");
        }
        long now = nanoClock.getAsLong();
        int removed = 0;
        for (var entry : peers.entrySet()) {
            if ((now - entry.getValue().lastSeenNanos()) > staleNanos) {
                if (peers.remove(entry.getKey(), entry.getValue())) {
                    removed++;
                }
            }
        }
        return removed;
    }

    private static NodeInfo refreshOnline(NodeInfo info, long nowNanos) {
        long elapsed = nowNanos - info.lastSeenNanos();
        boolean isOnline = elapsed >= 0L && elapsed <= ONLINE_TTL_NANOS;
        if (isOnline == info.online()) {
            return info;
        }
        return new NodeInfo(
            info.nodeId(),
            info.nodeName(),
            info.osName(),
            info.primaryIp(),
            info.candidateIps(),
            info.rpcPort(),
            info.benchPort(),
            info.udpMediaPort(),
            info.udpInputPort(),
            info.lastSeenNanos(),
            isOnline,
            info.term(),
            info.role()
        );
    }
}

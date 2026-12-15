package dev.hive.mesh;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Immutable descriptor of a Hive Fabric mesh node. */
public record NodeInfo(
    String nodeId,
    String nodeName,
    String osName,
    String primaryIp,
    List<String> candidateIps,
    int rpcPort,
    int benchPort,
    int udpMediaPort,
    int udpInputPort,
    long lastSeenNanos,
    boolean online,
    long term,
    String role
) {
    public NodeInfo {
        Objects.requireNonNull(nodeId, "nodeId");
        Objects.requireNonNull(nodeName, "nodeName");
        Objects.requireNonNull(osName, "osName");
        Objects.requireNonNull(primaryIp, "primaryIp");
        Objects.requireNonNull(role, "role");
        candidateIps = candidateIps == null
            ? List.of()
            : Collections.unmodifiableList(new ArrayList<>(candidateIps));
    }

    @Override
    public List<String> candidateIps() {
        return Collections.unmodifiableList(new ArrayList<>(candidateIps));
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("node_id", nodeId);
        map.put("node_name", nodeName);
        map.put("os_name", osName);
        map.put("primary_ip", primaryIp);
        map.put("candidate_ips", new ArrayList<>(candidateIps));
        map.put("rpc_port", rpcPort);
        map.put("bench_port", benchPort);
        map.put("udp_media_port", udpMediaPort);
        map.put("udp_input_port", udpInputPort);
        map.put("last_seen_nanos", lastSeenNanos);
        map.put("online", online);
        map.put("term", term);
        map.put("role", role);
        return map;
    }
}

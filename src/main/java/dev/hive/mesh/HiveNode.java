package dev.hive.mesh;

import dev.hive.config.HiveConfig;
import dev.hive.config.NodeRole;
import dev.hive.protocol.BenchServer;
import dev.hive.protocol.DiscoveryBeacon;
import dev.hive.protocol.HiveCrypto;
import dev.hive.protocol.Protocol;
import dev.hive.protocol.ProtocolAuthException;
import dev.hive.protocol.RpcServer;
import dev.hive.protocol.SessionKeyExchange;
import dev.hive.security.Security;
import dev.hive.transport.LinkCandidate;
import dev.hive.transport.LinkProber;
import dev.hive.util.Json;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * Symmetric N-node Hive Fabric daemon supporting X25519 PFS key exchange,
 * lease-based leader election, and physical-millimeter scene graph replication.
 */
public final class HiveNode implements AutoCloseable {
    private final HiveConfig config;
    private final HiveCrypto.KeyRing keyRing;
    private final boolean allowLoopbackPeers;
    private final LongSupplier nanoClock;
    private final boolean enableDiscovery;
    private final PeerRegistry peerRegistry;
    private final LeaderElection leaderElection;
    private final GlobalSceneGraph sceneGraph;
    private final LinkProber linkProber;
    private final ConcurrentHashMap<String, SessionKeyExchange.SessionKeys> peerSessions = new ConcurrentHashMap<>();
    private final Set<String> connectingPeers = ConcurrentHashMap.newKeySet();

    private volatile RpcServer rpcServer;
    private volatile BenchServer benchServer;
    private volatile DiscoveryBeacon beacon;
    private volatile CountDownLatch meshStopLatch;
    private Thread meshLoopThread;
    private volatile int activeRpcPort;
    private volatile int activeBenchPort;

    public HiveNode(HiveConfig config) {
        this(config, false, System::nanoTime, true);
    }

    public HiveNode(HiveConfig config, boolean allowLoopbackPeers, LongSupplier nanoClock) {
        this(config, allowLoopbackPeers, nanoClock, true);
    }

    public HiveNode(
        HiveConfig config,
        boolean allowLoopbackPeers,
        LongSupplier nanoClock,
        boolean enableDiscovery
    ) {
        Objects.requireNonNull(config, "config");
        this.config = config.copy();
        this.config.validate(allowLoopbackPeers);
        this.keyRing = HiveCrypto.KeyRing.forToken(this.config.getPairToken());
        this.allowLoopbackPeers = allowLoopbackPeers;
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
        this.enableDiscovery = enableDiscovery;
        this.peerRegistry = new PeerRegistry(this.nanoClock);
        this.leaderElection = new LeaderElection(this.config.getNodeId(), this.nanoClock);
        this.sceneGraph = new GlobalSceneGraph();
        this.linkProber = new LinkProber();
        this.activeRpcPort = this.config.getRpcPort();
        this.activeBenchPort = this.config.getBenchPort();
    }

    public synchronized void start() throws IOException {
        if (rpcServer != null) {
            return;
        }
        String bind = config.effectiveBindAddress();
        BenchServer bench = new BenchServer(bind, config.getBenchPort(), config.getPairToken(), 4,
            BenchServer.DEFAULT_CLIENT_DEADLINE_MS, allowLoopbackPeers);
        RpcServer rpc = new RpcServer(bind, config.getRpcPort(), config.getPairToken(),
            this::handleRpc, 16, 6, allowLoopbackPeers);
        try {
            bench.start();
            rpc.start();
        } catch (IOException e) {
            bench.close();
            rpc.close();
            throw e;
        }
        this.benchServer = bench;
        this.rpcServer = rpc;
        this.activeRpcPort = rpc.getPort();
        this.activeBenchPort = bench.getPort();

        if (enableDiscovery && config.isEnableUdpDiscovery()) {
            DiscoveryBeacon created = new DiscoveryBeacon(
                config.getDiscoveryPort(),
                NodeRole.PEER.wireValue(),
                config.getNodeName(),
                config.getNodeId(),
                config.getPairToken(),
                activeRpcPort,
                activeBenchPort,
                true,
                this::onBeaconPeer
            );
            created.start();
            this.beacon = created;
        }

        CountDownLatch stopLatch = new CountDownLatch(1);
        this.meshStopLatch = stopLatch;
        Thread loop = new Thread(() -> runMeshLoop(stopLatch), "hive-mesh-loop");
        loop.setDaemon(true);
        loop.start();
        this.meshLoopThread = loop;
    }

    public synchronized int[] startLoopbackServers() throws IOException {
        if (rpcServer != null) {
            return new int[] { activeRpcPort, activeBenchPort };
        }
        BenchServer bench = new BenchServer("127.0.0.1", 0, config.getPairToken());
        RpcServer rpc = new RpcServer("127.0.0.1", 0, config.getPairToken(), this::handleRpc, 16, 6, true);
        try {
            bench.start();
            rpc.start();
        } catch (IOException e) {
            bench.close();
            rpc.close();
            throw e;
        }
        this.benchServer = bench;
        this.rpcServer = rpc;
        this.activeRpcPort = rpc.getPort();
        this.activeBenchPort = bench.getPort();
        return new int[] { activeRpcPort, activeBenchPort };
    }

    public SessionKeyExchange.SessionKeys connectPeer(String ip, int rpcPort) throws IOException {
        String validIp = Security.validateIpAddress(ip, false, true, allowLoopbackPeers);
        int validPort = Security.validateTcpPort(rpcPort);

        Map<String, Object> helloParams = localDescriptorMap();
        Map<String, Object> helloResp = unwrapRpcResult(Protocol.rpcCall(
            validIp,
            validPort,
            keyRing,
            "mesh_hello",
            helloParams,
            5.0,
            localSenderId()
        ));
        String peerNodeId = Security.validateNodeId(Json.asString(helloResp.get("node_id"), ""));
        peerRegistry.upsertPeer(
            peerNodeId,
            Json.asString(helloResp.get("node_name"), "Hive-Node"),
            Json.asString(helloResp.get("os_name"), "Unknown"),
            validIp,
            List.of(validIp),
            Security.validateTcpPort(Json.asInt(helloResp.get("rpc_port"), validPort)),
            Security.validateTcpPort(Json.asInt(helloResp.get("bench_port"), config.getBenchPort())),
            0,
            0,
            Json.asLong(helloResp.get("term"), 0L),
            Json.asString(helloResp.get("role"), NodeRole.PEER.wireValue())
        );

        SessionKeyExchange.EphemeralKeyPair localEph = SessionKeyExchange.generateEphemeralKeyPair();
        byte[] nonceA = Security.randomBytes(16);
        Map<String, Object> kexParams = new LinkedHashMap<>();
        kexParams.put("node_id", config.getNodeId());
        kexParams.put("eph_pub_b64", Base64.getEncoder().encodeToString(localEph.x509PublicKey()));
        kexParams.put("nonce_b64", Base64.getEncoder().encodeToString(nonceA));

        Map<String, Object> kexResp = unwrapRpcResult(Protocol.rpcCall(
            validIp,
            validPort,
            keyRing,
            "mesh_key_exchange",
            kexParams,
            5.0,
            localSenderId()
        ));
        byte[] remotePub = Base64.getDecoder().decode(Json.asString(kexResp.get("eph_pub_b64"), ""));
        byte[] nonceB = Base64.getDecoder().decode(Json.asString(kexResp.get("nonce_b64"), ""));
        String remoteSessionId = Json.asString(kexResp.get("session_id"), "");

        byte[] sharedSecret = SessionKeyExchange.computeSharedSecret(localEph.keyPair().getPrivate(), remotePub);
        SessionKeyExchange.SessionKeys keys = SessionKeyExchange.deriveSessionKeys(
            config.getPairToken(),
            sharedSecret,
            localEph.x509PublicKey(),
            remotePub,
            nonceA,
            nonceB,
            nanoClock.getAsLong(),
            SessionKeyExchange.DEFAULT_SESSION_TTL_NANOS
        );
        if (!SessionKeyExchange.verifySessionId(keys.sessionIdHex(), remoteSessionId)) {
            throw new ProtocolAuthException("Session ID mismatch during X25519 key exchange");
        }
        peerSessions.put(peerNodeId, keys);
        return keys;
    }

    public LeaderElection.ElectionSnapshot tickElection() {
        List<String> onlineIds = new ArrayList<>();
        for (NodeInfo info : peerRegistry.getOnlinePeers()) {
            onlineIds.add(info.nodeId());
        }
        return leaderElection.tick(onlineIds);
    }

    public long pushTopologyToPeer(String ip, int rpcPort) throws IOException {
        String validIp = Security.validateIpAddress(ip, false, true, allowLoopbackPeers);
        int validPort = Security.validateTcpPort(rpcPort);
        Map<String, Object> resp = unwrapRpcResult(Protocol.rpcCall(
            validIp,
            validPort,
            keyRing,
            "mesh_topology_update",
            sceneGraph.toMap(),
            5.0,
            localSenderId()
        ));
        return Json.asLong(resp.get("revision"), sceneGraph.getRevision());
    }

    private static Map<String, Object> unwrapRpcResult(Map<String, Object> resp) throws IOException {
        if (!Json.asBoolean(resp.get("ok"), false)) {
            throw new IOException("RPC call failed: " + Json.asString(resp.get("error"), "unknown error"));
        }
        return Json.asMap(resp.get("result"));
    }

    public Map<String, Object> handleRpc(String method, Map<String, Object> params, String peerIp) {
        String validPeerIp = Security.validateIpAddress(peerIp, false, true, allowLoopbackPeers);
        Map<String, Object> safeParams = params != null ? params : Map.of();
        return switch (method) {
            case "mesh_hello" -> handleMeshHello(safeParams, validPeerIp);
            case "mesh_heartbeat" -> handleMeshHeartbeat(safeParams, validPeerIp);
            case "mesh_key_exchange" -> handleMeshKeyExchange(safeParams);
            case "mesh_lease_claim" -> handleMeshLeaseClaim(safeParams);
            case "mesh_topology_get" -> sceneGraph.toMap();
            case "mesh_topology_update" -> {
                sceneGraph.mergeRemoteSnapshot(safeParams);
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("revision", sceneGraph.getRevision());
                yield out;
            }
            case "status" -> buildStatusSnapshot();
            default -> throw new IllegalArgumentException("Unknown RPC method: " + method);
        };
    }

    public HiveConfig getConfig() {
        return config.copy();
    }

    public List<NodeInfo> getOnlinePeers() {
        return peerRegistry.getOnlinePeers();
    }

    public List<NodeInfo> getAllPeersSnapshot() {
        return peerRegistry.getAllPeersSnapshot();
    }

    public LeaderElection.ElectionSnapshot electionSnapshot() {
        return leaderElection.snapshot();
    }

    public long updateLocalMonitors(List<MonitorRect> monitors) {
        return sceneGraph.updateNodeMonitors(config.getNodeId(), monitors);
    }

    public List<MonitorRect> allMonitorsSnapshot() {
        return sceneGraph.allMonitorsSnapshot();
    }

    public Optional<LinkCandidate> selectBestPeerLink(List<LinkCandidate> candidates, LinkCandidate currentActive) {
        return linkProber.selectBestLink(candidates, currentActive);
    }

    public Optional<SessionKeyExchange.SessionKeys> getSessionKeys(String peerNodeId) {
        if (peerNodeId == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(peerSessions.get(Security.validateNodeId(peerNodeId)));
    }

    public int getRpcPort() {
        return activeRpcPort;
    }

    public int getBenchPort() {
        return activeBenchPort;
    }

    @Override
    public synchronized void close() {
        CountDownLatch stopLatch = this.meshStopLatch;
        if (stopLatch != null) {
            stopLatch.countDown();
            this.meshStopLatch = null;
        }
        Thread loop = this.meshLoopThread;
        if (loop != null && loop != Thread.currentThread()) {
            try {
                loop.join(2000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            this.meshLoopThread = null;
        }
        if (beacon != null) {
            beacon.close();
            beacon = null;
        }
        if (rpcServer != null) {
            rpcServer.close();
            rpcServer = null;
        }
        if (benchServer != null) {
            benchServer.close();
            benchServer = null;
        }
    }

    private Map<String, Object> handleMeshHello(Map<String, Object> params, String validPeerIp) {
        String rawId = Json.asString(params.get("node_id"), "");
        if (!rawId.isEmpty()) {
            String validId = Security.validateNodeId(rawId);
            List<String> filteredCandidates = new ArrayList<>();
            for (String candidate : Json.asStringList(params.get("candidate_ips"))) {
                if (candidate != null && Security.isAllowedPeerAddress(candidate.trim(), allowLoopbackPeers)) {
                    filteredCandidates.add(candidate.trim());
                }
            }
            if (filteredCandidates.isEmpty()) {
                filteredCandidates.add(validPeerIp);
            }
            int rpcPort = Security.validateTcpPort(Json.asInt(params.get("rpc_port"), HiveConfig.DEFAULT_RPC_PORT));
            int benchPort = Security.validateTcpPort(Json.asInt(params.get("bench_port"), HiveConfig.DEFAULT_BENCH_PORT));
            int udpMediaPort = validateOptionalUdpPort(Json.asInt(params.get("udp_media_port"), 0), "udp_media_port");
            int udpInputPort = validateOptionalUdpPort(Json.asInt(params.get("udp_input_port"), 0), "udp_input_port");
            peerRegistry.upsertPeer(
                validId,
                Json.asString(params.get("node_name"), "Hive-Node"),
                Json.asString(params.get("os_name"), "Unknown"),
                validPeerIp,
                filteredCandidates,
                rpcPort,
                benchPort,
                udpMediaPort,
                udpInputPort,
                Json.asLong(params.get("term"), 0L),
                Json.asString(params.get("role"), NodeRole.PEER.wireValue())
            );
        }
        return localDescriptorMap();
    }

    private Map<String, Object> handleMeshHeartbeat(Map<String, Object> params, String peerIp) {
        String rawId = Json.asString(params.get("node_id"), "");
        if (!rawId.isEmpty()) {
            handleMeshHello(params, peerIp);
        }
        LeaderElection.ElectionSnapshot snap = leaderElection.snapshot();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("node_id", config.getNodeId());
        out.put("leader_node_id", snap.leaderNodeId());
        out.put("term", snap.term());
        out.put("local_leader", snap.localLeader());
        return out;
    }

    private Map<String, Object> handleMeshKeyExchange(Map<String, Object> params) {
        String peerNodeId = Security.validateNodeId(Json.asString(params.get("node_id"), ""));
        byte[] remotePub = Base64.getDecoder().decode(Json.asString(params.get("eph_pub_b64"), ""));
        byte[] nonceA = Base64.getDecoder().decode(Json.asString(params.get("nonce_b64"), ""));

        SessionKeyExchange.EphemeralKeyPair localEph = SessionKeyExchange.generateEphemeralKeyPair();
        byte[] nonceB = Security.randomBytes(16);
        byte[] sharedSecret = SessionKeyExchange.computeSharedSecret(localEph.keyPair().getPrivate(), remotePub);
        SessionKeyExchange.SessionKeys keys = SessionKeyExchange.deriveSessionKeys(
            config.getPairToken(),
            sharedSecret,
            localEph.x509PublicKey(),
            remotePub,
            nonceA,
            nonceB,
            nanoClock.getAsLong(),
            SessionKeyExchange.DEFAULT_SESSION_TTL_NANOS
        );
        peerSessions.put(peerNodeId, keys);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("node_id", config.getNodeId());
        out.put("eph_pub_b64", Base64.getEncoder().encodeToString(localEph.x509PublicKey()));
        out.put("nonce_b64", Base64.getEncoder().encodeToString(nonceB));
        out.put("session_id", keys.sessionIdHex());
        out.put("expires_at_nanos", keys.expiresAtNanos());
        return out;
    }

    private Map<String, Object> handleMeshLeaseClaim(Map<String, Object> params) {
        String candidateId = Json.asString(params.get("candidate_node_id"), "");
        long term = Json.asLong(params.get("term"), 0L);
        long leaseMs = Json.asLong(params.get("lease_duration_ms"), 450L);
        boolean granted = leaderElection.onLeaseClaim(candidateId, term, leaseMs);
        LeaderElection.ElectionSnapshot snap = leaderElection.snapshot();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("granted", granted);
        out.put("term", snap.term());
        out.put("leader_node_id", snap.leaderNodeId());
        return out;
    }

    private Map<String, Object> buildStatusSnapshot() {
        LeaderElection.ElectionSnapshot snap = leaderElection.snapshot();
        List<Map<String, Object>> peersList = new ArrayList<>();
        for (NodeInfo info : peerRegistry.getAllPeersSnapshot()) {
            peersList.add(info.toMap());
        }
        Map<String, Object> leaderMap = new LinkedHashMap<>();
        leaderMap.put("leader_node_id", snap.leaderNodeId());
        leaderMap.put("term", snap.term());
        leaderMap.put("local_leader", snap.localLeader());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("node_id", config.getNodeId());
        out.put("node_name", config.getNodeName());
        out.put("os", Security.osDisplayName());
        out.put("role", NodeRole.PEER.wireValue());
        out.put("leader", leaderMap);
        out.put("peers", peersList);
        out.put("topology_revision", sceneGraph.getRevision());
        out.put("active_sessions", peerSessions.size());
        return out;
    }

    private Map<String, Object> localDescriptorMap() {
        LeaderElection.ElectionSnapshot snap = leaderElection.snapshot();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("node_id", config.getNodeId());
        out.put("node_name", config.getNodeName());
        out.put("os_name", Security.osDisplayName());
        out.put("primary_ip", Protocol.getPrimaryLanIp());
        out.put("rpc_port", activeRpcPort);
        out.put("bench_port", activeBenchPort);
        out.put("role", NodeRole.PEER.wireValue());
        out.put("leader_node_id", snap.leaderNodeId());
        out.put("term", snap.term());
        out.put("local_leader", snap.localLeader());
        return out;
    }

    private void onBeaconPeer(Map<String, Object> body, String sourceIp) {
        String rawId = Json.asString(body.get("node_id"), "");
        if (rawId.isEmpty() || rawId.equals(config.getNodeId())) {
            return;
        }
        try {
            String validId = Security.validateNodeId(rawId);
            String validIp = Security.validateIpAddress(sourceIp, false, true, allowLoopbackPeers);
            int peerRpcPort = Security.validateTcpPort(Json.asInt(body.get("rpc_port"), HiveConfig.DEFAULT_RPC_PORT));
            int peerBenchPort = Security.validateTcpPort(Json.asInt(body.get("bench_port"), HiveConfig.DEFAULT_BENCH_PORT));
            peerRegistry.upsertPeer(
                validId,
                Json.asString(body.get("node_name"), "Hive-Node"),
                "Unknown",
                validIp,
                List.of(validIp),
                peerRpcPort,
                peerBenchPort,
                0,
                0,
                0L,
                Json.asString(body.get("role"), NodeRole.PEER.wireValue())
            );
            SessionKeyExchange.SessionKeys existing = peerSessions.get(validId);
            long now = nanoClock.getAsLong();
            if ((existing == null || existing.needsRotation(now)) && connectingPeers.add(validId)) {
                Thread.ofVirtual().name("hive-peer-connect-" + validId).start(() -> {
                    try {
                        connectPeer(validIp, peerRpcPort);
                    } catch (IOException | IllegalArgumentException ignored) {
                        // Peer may be transiently unreachable; next beacon will retry
                    } finally {
                        connectingPeers.remove(validId);
                    }
                });
            }
        } catch (IllegalArgumentException ignored) {
            // Ignore malformed or disallowed peer beacons
        }
    }

    private void runMeshLoop(CountDownLatch stopLatch) {
        while (stopLatch.getCount() > 0L) {
            try {
                LeaderElection.ElectionSnapshot snap = tickElection();
                List<NodeInfo> onlinePeers = peerRegistry.getOnlinePeers();
                for (NodeInfo peer : onlinePeers) {
                    if (stopLatch.getCount() == 0L) {
                        break;
                    }
                    if (peer.primaryIp().isBlank() || peer.nodeId().equals(config.getNodeId())) {
                        continue;
                    }
                    try {
                        if (snap.localLeader()) {
                            Map<String, Object> claimParams = new LinkedHashMap<>();
                            claimParams.put("candidate_node_id", config.getNodeId());
                            claimParams.put("term", snap.term());
                            claimParams.put("lease_duration_ms", LeaderElection.LEASE_DURATION_NANOS / 1_000_000L);
                            Protocol.rpcCall(
                                peer.primaryIp(),
                                peer.rpcPort(),
                                keyRing,
                                "mesh_lease_claim",
                                claimParams,
                                1.0,
                                localSenderId()
                            );
                        }
                        Protocol.rpcCall(
                            peer.primaryIp(),
                            peer.rpcPort(),
                            keyRing,
                            "mesh_heartbeat",
                            localDescriptorMap(),
                            1.0,
                            localSenderId()
                        );
                    } catch (IOException | IllegalArgumentException ignored) {
                        // Peer may be transiently unreachable; TTL tracking handles offline state
                    }
                }
                if (stopLatch.await(LeaderElection.HEARTBEAT_INTERVAL_MS, TimeUnit.MILLISECONDS)) {
                    break;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    private byte[] localSenderId() {
        RpcServer srv = this.rpcServer;
        return srv != null ? srv.getInstanceId() : HiveCrypto.localSenderId();
    }

    private static int validateOptionalUdpPort(int port, String name) {
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("Invalid " + name + ": " + port);
        }
        return port;
    }
}

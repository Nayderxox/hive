package dev.hive.protocol;

import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.StandardSocketOptions;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * HIVE_V4 ChaCha20-Poly1305 encrypted, replay- & reflection-protected UDP LAN beacon
 * broadcasting across all active LAN subnet broadcast addresses.
 */
public final class DiscoveryBeacon implements AutoCloseable {
    @FunctionalInterface
    public interface PeerListener {
        void onPeer(Map<String, Object> body, String sourceIp);
    }

    private final int port;
    private final String role;
    private final String nodeName;
    private final String nodeId;
    private final HiveCrypto.KeyRing keyRing;
    private final int rpcPort;
    private final int benchPort;
    private final boolean allowSameRole;
    private final PeerListener onPeer;
    private final byte[] instanceId = Security.randomBytes(8);
    private final CountDownLatch stopLatch = new CountDownLatch(1);
    private final ReplayCache replayCache = new ReplayCache();
    private volatile boolean stopped;
    private volatile DatagramSocket listenSocket;

    public DiscoveryBeacon(
        int port,
        String role,
        String nodeName,
        String token,
        int rpcPort,
        int benchPort,
        PeerListener onPeer
    ) {
        this(port, role, nodeName, "", token, rpcPort, benchPort, false, onPeer);
    }

    public DiscoveryBeacon(
        int port,
        String role,
        String nodeName,
        String nodeId,
        String token,
        int rpcPort,
        int benchPort,
        boolean allowSameRole,
        PeerListener onPeer
    ) {
        this.keyRing = HiveCrypto.KeyRing.forToken(token);
        this.port = Security.validateTcpPort(port);
        this.role = Objects.requireNonNull(role, "role");
        this.nodeName = Security.sanitizeNodeName(nodeName);
        this.nodeId = (nodeId == null || nodeId.isEmpty()) ? "" : Security.validateNodeId(nodeId);
        this.rpcPort = Security.validateTcpPort(rpcPort);
        this.benchPort = Security.validateTcpPort(benchPort);
        this.allowSameRole = allowSameRole;
        this.onPeer = Objects.requireNonNull(onPeer, "onPeer");
    }

    public synchronized void start() throws IOException {
        if (listenSocket != null && !listenSocket.isClosed()) {
            return;
        }
        DatagramSocket sock = new DatagramSocket(null);
        sock.setReuseAddress(true);
        try {
            sock.setOption(StandardSocketOptions.SO_REUSEPORT, true);
        } catch (UnsupportedOperationException | IOException ignored) {
            // Optional socket option on Windows
        }
        sock.bind(new InetSocketAddress(port));
        sock.setSoTimeout(500);
        this.listenSocket = sock;
        this.stopped = false;

        Thread.ofPlatform().daemon(true).name("hive-disc-rx").start(() -> listenLoop(sock));
        Thread.ofPlatform().daemon(true).name("hive-disc-tx").start(this::broadcastLoop);
    }

    private void listenLoop(DatagramSocket sock) {
        byte[] buf = new byte[4096];
        while (!stopped) {
            DatagramPacket packet = new DatagramPacket(buf, buf.length);
            try {
                sock.receive(packet);
            } catch (SocketTimeoutException ignored) {
                continue;
            } catch (IOException e) {
                break;
            }
            byte[] data = Arrays.copyOfRange(packet.getData(), packet.getOffset(), packet.getOffset() + packet.getLength());
            String sourceIp = packet.getAddress() != null ? packet.getAddress().getHostAddress() : "";
            try {
                Map<String, Object> body = HiveCrypto.openMessage(
                    data,
                    keyRing,
                    HiveCrypto.DIR_DISC,
                    instanceId,
                    replayCache,
                    "disc"
                );
                if (!HiveCrypto.MAGIC.equals(body.get("magic"))
                    || (!allowSameRole && role.equals(body.get("role")))) {
                    continue;
                }
                int discoveredRpc = Json.asInt(body.get("rpc_port"), -1);
                int discoveredBench = Json.asInt(body.get("bench_port"), -1);
                Security.validateTcpPort(discoveredRpc);
                Security.validateTcpPort(discoveredBench);
                body.put("node_name", Security.sanitizeNodeName(Json.asString(body.get("node_name"), "")));
                onPeer.onPeer(body, sourceIp);
            } catch (RuntimeException ignored) {
                // Drop invalid, spoofed, replayed, or wrong-token UDP datagrams
            }
        }
    }

    private void broadcastLoop() {
        try (DatagramSocket tx = new DatagramSocket()) {
            tx.setBroadcast(true);
            while (!stopped) {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("magic", HiveCrypto.MAGIC);
                body.put("role", role);
                body.put("node_name", nodeName);
                if (!nodeId.isEmpty()) {
                    body.put("node_id", nodeId);
                    body.put("protocol_version", allowSameRole ? HiveCrypto.MAGIC_V5 : HiveCrypto.MAGIC);
                }
                body.put("rpc_port", rpcPort);
                body.put("bench_port", benchPort);

                for (InetAddress target : discoverBroadcastAddresses()) {
                    byte[] packet = HiveCrypto.sealMessage(
                        body,
                        keyRing,
                        HiveCrypto.DIR_DISC,
                        instanceId,
                        null,
                        "disc"
                    );
                    try {
                        tx.send(new DatagramPacket(packet, packet.length, target, port));
                    } catch (IOException ignored) {
                        // Interface broadcast may be unavailable
                    }
                }
                try {
                    if (stopLatch.await(2500L, TimeUnit.MILLISECONDS)) {
                        break;
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        } catch (IOException ignored) {
            // UDP transmit unavailable
        }
    }

    /** Returns active non-loopback IPv4 subnet broadcast addresses with 255.255.255.255 fallback. */
    static Set<InetAddress> discoverBroadcastAddresses() {
        Set<InetAddress> targets = new LinkedHashSet<>();
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface iface = ifaces.nextElement();
                if (!iface.isUp() || iface.isLoopback() || iface.isPointToPoint()) {
                    continue;
                }
                for (InterfaceAddress ifAddr : iface.getInterfaceAddresses()) {
                    InetAddress addr = ifAddr.getAddress();
                    InetAddress bcast = ifAddr.getBroadcast();
                    if (addr instanceof Inet4Address && bcast != null && !addr.isLinkLocalAddress()) {
                        targets.add(bcast);
                    }
                }
            }
        } catch (SocketException ignored) {
            // Fall through to global broadcast
        }
        if (targets.isEmpty()) {
            try {
                targets.add(InetAddress.getByName("255.255.255.255"));
            } catch (IOException ignored) {
                // Should never fail for literal IPv4 broadcast
            }
        }
        return targets;
    }

    public synchronized void stop() {
        stopped = true;
        stopLatch.countDown();
        DatagramSocket sock = this.listenSocket;
        this.listenSocket = null;
        if (sock != null) {
            sock.close();
        }
    }

    @Override
    public void close() {
        stop();
    }
}

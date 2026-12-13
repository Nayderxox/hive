package dev.hive.protocol;

import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.StandardSocketOptions;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** ChaCha20-Poly1305 encrypted, replay- & reflection-protected UDP LAN beacon. */
public final class DiscoveryBeacon {
    @FunctionalInterface
    public interface PeerListener {
        void onPeer(Map<String, Object> body, String sourceIp);
    }

    private final int port;
    private final String role;
    private final String nodeName;
    private final String token;
    private final int rpcPort;
    private final int benchPort;
    private final PeerListener onPeer;
    private final byte[] instanceId = Security.randomBytes(8);
    private final CountDownLatch stopLatch = new CountDownLatch(1);
    private final ReplayCache replayCache = new ReplayCache();
    private volatile boolean stopped = false;
    private DatagramSocket listenSocket;

    public DiscoveryBeacon(
        int port,
        String role,
        String nodeName,
        String token,
        int rpcPort,
        int benchPort,
        PeerListener onPeer
    ) {
        Security.validatePairToken(token);
        this.port = port;
        this.role = role;
        this.nodeName = Security.sanitizeNodeName(nodeName);
        this.token = token;
        this.rpcPort = rpcPort;
        this.benchPort = benchPort;
        this.onPeer = onPeer;
    }

    public void start() throws IOException {
        DatagramSocket sock = new DatagramSocket(null);
        sock.setReuseAddress(true);
        try {
            sock.setOption(StandardSocketOptions.SO_REUSEPORT, true);
        } catch (UnsupportedOperationException | IOException ignored) {
        }
        sock.bind(new InetSocketAddress(port));
        sock.setSoTimeout(500);
        this.listenSocket = sock;
        this.stopped = false;

        Thread.ofPlatform().daemon(true).name("hive-disc-rx").start(this::listenLoop);
        Thread.ofPlatform().daemon(true).name("hive-disc-tx").start(this::broadcastLoop);
    }

    private void listenLoop() {
        DatagramSocket sock = this.listenSocket;
        if (sock == null) {
            return;
        }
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
                    token,
                    HiveCrypto.DIR_DISC,
                    instanceId,
                    replayCache,
                    "disc"
                );
                if (!HiveCrypto.MAGIC.equals(body.get("magic")) || role.equals(body.get("role"))) {
                    continue;
                }
                body.put("node_name", Security.sanitizeNodeName(Json.asString(body.get("node_name"), "")));
                onPeer.onPeer(body, sourceIp);
            } catch (RuntimeException ignored) {
            }
        }
    }

    private void broadcastLoop() {
        try (DatagramSocket tx = new DatagramSocket()) {
            tx.setBroadcast(true);
            InetAddress bcast = InetAddress.getByName("255.255.255.255");
            while (!stopped) {
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("magic", HiveCrypto.MAGIC);
                body.put("role", role);
                body.put("node_name", nodeName);
                body.put("rpc_port", rpcPort);
                body.put("bench_port", benchPort);

                byte[] packet = HiveCrypto.sealMessage(
                    body,
                    token,
                    HiveCrypto.DIR_DISC,
                    instanceId,
                    null,
                    "disc"
                );
                try {
                    tx.send(new DatagramPacket(packet, packet.length, bcast, port));
                } catch (IOException ignored) {
                }
                try {
                    if (stopLatch.await(2500, TimeUnit.MILLISECONDS)) {
                        break;
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        } catch (IOException ignored) {
        }
    }

    public void stop() {
        stopped = true;
        stopLatch.countDown();
        if (listenSocket != null) {
            listenSocket.close();
        }
    }
}

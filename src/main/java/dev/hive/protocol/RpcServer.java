package dev.hive.protocol;

import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.LinkedHashMap;
import java.util.Map;

/** ChaCha20-Poly1305 encrypted, replay- & reflection-protected, Slowloris-proof RPC server. */
public final class RpcServer {
    @FunctionalInterface
    public interface RpcHandler {
        Map<String, Object> handle(String method, Map<String, Object> params, String peerIp) throws Exception;
    }

    private final String bindHost;
    private int port;
    private final String token;
    private final RpcHandler handler;
    private final byte[] instanceId = Security.randomBytes(8);
    private final PerIpLimiter limiter;
    private final ReplayCache replayCache = new ReplayCache();
    private volatile boolean stopped = false;
    private ServerSocket serverSocket;
    private Thread acceptThread;

    public RpcServer(String bindHost, int port, String token, RpcHandler handler) {
        this(bindHost, port, token, handler, 16, 6);
    }

    public RpcServer(String bindHost, int port, String token, RpcHandler handler, int maxConcurrent, int maxPerIp) {
        Security.validatePairToken(token);
        this.bindHost = bindHost;
        this.port = port;
        this.token = token;
        this.handler = handler;
        this.limiter = new PerIpLimiter(maxConcurrent, maxPerIp);
    }

    public int getPort() {
        return port;
    }

    public byte[] getInstanceId() {
        return instanceId.clone();
    }

    public int start() throws IOException {
        ServerSocket ss = new ServerSocket(port, 16, InetAddress.getByName(bindHost));
        ss.setReuseAddress(true);
        ss.setSoTimeout(500);
        this.serverSocket = ss;
        this.port = ss.getLocalPort();
        this.stopped = false;
        this.acceptThread = Thread.ofPlatform().daemon(true).name("hive-rpc").start(this::serveLoop);
        return this.port;
    }

    private void serveLoop() {
        ServerSocket ss = this.serverSocket;
        if (ss == null) {
            return;
        }
        while (!stopped) {
            try {
                Socket conn = ss.accept();
                String peerIp = conn.getInetAddress().getHostAddress();
                if (!limiter.acquire(peerIp)) {
                    try {
                        conn.close();
                    } catch (IOException ignored) {
                    }
                    continue;
                }
                Thread.ofVirtual().name("hive-rpc-conn").start(() -> handleClient(conn, peerIp));
            } catch (SocketTimeoutException ignored) {
            } catch (IOException e) {
                if (!stopped) {
                    break;
                }
            }
        }
    }

    private void handleClient(Socket conn, String peerIp) {
        try (conn) {
            Map<String, Object> req;
            try {
                req = Protocol.recvFrame(
                    conn,
                    conn.getInputStream(),
                    token,
                    HiveCrypto.DIR_REQ,
                    instanceId,
                    HiveCrypto.MAX_RPC_BODY_BYTES,
                    replayCache,
                    15.0
                );
            } catch (IOException | RuntimeException e) {
                return;
            }

            try {
                String method = Json.asString(req.get("method"), "");
                Object rawParams = req.get("params");
                Map<String, Object> params;
                if (rawParams == null) {
                    params = Map.of();
                } else {
                    params = Json.asMap(rawParams);
                }
                Map<String, Object> result = handler.handle(method, params, peerIp);
                Map<String, Object> resp = new LinkedHashMap<>();
                resp.put("ok", true);
                resp.put("result", result != null ? result : Map.of());
                Protocol.sendFrame(conn.getOutputStream(), resp, token, HiveCrypto.DIR_RES, instanceId);
            } catch (Exception exc) {
                try {
                    Map<String, Object> errResp = new LinkedHashMap<>();
                    errResp.put("ok", false);
                    errResp.put("error", exc.getMessage() != null ? exc.getMessage() : exc.getClass().getSimpleName());
                    Protocol.sendFrame(conn.getOutputStream(), errResp, token, HiveCrypto.DIR_RES, instanceId);
                } catch (IOException ignored) {
                }
            }
        } catch (IOException ignored) {
        } finally {
            limiter.release(peerIp);
        }
    }

    public void stop() {
        stopped = true;
        if (serverSocket != null) {
            try {
                serverSocket.close();
            } catch (IOException ignored) {
            }
        }
        if (acceptThread != null) {
            acceptThread.interrupt();
        }
    }
}

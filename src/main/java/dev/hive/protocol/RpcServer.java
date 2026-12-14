package dev.hive.protocol;

import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.IOException;
import java.net.Socket;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** HIVE_V4 ChaCha20-Poly1305 encrypted, replay- & reflection-protected, Slowloris-proof RPC server. */
public final class RpcServer implements AutoCloseable {
    @FunctionalInterface
    public interface RpcHandler {
        Map<String, Object> handle(String method, Map<String, Object> params, String peerIp) throws Exception;
    }

    private final HiveCrypto.KeyRing keyRing;
    private final RpcHandler handler;
    private final byte[] instanceId = Security.randomBytes(8);
    private final ReplayCache replayCache = new ReplayCache();
    private final TcpServerSupport transport;

    public RpcServer(String bindHost, int port, String token, RpcHandler handler) {
        this(bindHost, port, token, handler, 16, 6);
    }

    public RpcServer(String bindHost, int port, String token, RpcHandler handler, int maxConcurrent, int maxPerIp) {
        this(
            bindHost,
            port,
            token,
            handler,
            maxConcurrent,
            maxPerIp,
            Security.parseLiteralBindAddress(bindHost, true).isLoopbackAddress()
        );
    }

    public RpcServer(
        String bindHost,
        int port,
        String token,
        RpcHandler handler,
        int maxConcurrent,
        int maxPerIp,
        boolean allowLoopbackPeers
    ) {
        this.keyRing = HiveCrypto.KeyRing.forToken(token);
        this.handler = Objects.requireNonNull(handler, "handler");
        this.transport = new TcpServerSupport(
            "hive-rpc",
            bindHost,
            port,
            16,
            maxConcurrent,
            maxPerIp,
            this::handleClient,
            true,
            allowLoopbackPeers
        );
    }

    public int getPort() {
        return transport.getPort();
    }

    public String getBindHost() {
        return transport.getBindHost();
    }

    public byte[] getInstanceId() {
        return instanceId.clone();
    }

    public int start() throws IOException {
        return transport.start();
    }

    private void handleClient(Socket conn, String peerIp) {
        Map<String, Object> req;
        try {
            req = Protocol.recvFrame(
                conn,
                conn.getInputStream(),
                keyRing,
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
            if (method.isEmpty()) {
                throw new IllegalArgumentException("RPC method cannot be empty");
            }
            Object rawParams = req.get("params");
            Map<String, Object> params = rawParams == null ? Map.of() : Json.asMap(rawParams);
            Map<String, Object> result = handler.handle(method, params, peerIp);
            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("ok", true);
            resp.put("result", result != null ? result : Map.of());
            Protocol.sendFrame(conn.getOutputStream(), resp, keyRing, HiveCrypto.DIR_RES, instanceId);
        } catch (Exception exc) {
            try {
                Map<String, Object> errResp = new LinkedHashMap<>();
                errResp.put("ok", false);
                errResp.put("error", exc.getMessage() != null ? exc.getMessage() : exc.getClass().getSimpleName());
                Protocol.sendFrame(conn.getOutputStream(), errResp, keyRing, HiveCrypto.DIR_RES, instanceId);
            } catch (IOException ignored) {
                // Client disconnected before error response could be sent
            }
        }
    }

    public void stop() {
        transport.stop();
    }

    @Override
    public void close() {
        stop();
    }
}

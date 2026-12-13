package dev.hive.protocol;

import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Wire framing, authenticated RPC calls, and LAN benchmark client operations. */
public final class Protocol {
    private Protocol() {}

    public static String getPrimaryLanIp() {
        try (DatagramSocket sock = new DatagramSocket()) {
            sock.connect(new InetSocketAddress("192.0.2.1", 80));
            if (sock.getLocalAddress() != null) {
                return sock.getLocalAddress().getHostAddress();
            }
        } catch (IOException ignored) {
        }
        return "127.0.0.1";
    }

    public static byte[] recvExact(Socket sock, InputStream in, int size, Long deadlineNanos) throws IOException {
        byte[] buf = new byte[size];
        int offset = 0;
        while (offset < size) {
            if (deadlineNanos != null) {
                long remNanos = deadlineNanos - System.nanoTime();
                if (remNanos <= 0L) {
                    throw new SocketTimeoutException("Total read deadline exceeded (anti-Slowloris)");
                }
                int remMs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L));
                sock.setSoTimeout(remMs);
            }
            int n = in.read(buf, offset, size - offset);
            if (n < 0) {
                throw new EOFException("Peer closed connection");
            }
            offset += n;
        }
        return buf;
    }

    public static void sendFrame(
        OutputStream out,
        Map<String, Object> message,
        String token,
        int direction,
        byte[] senderId
    ) throws IOException {
        byte[] sealed = HiveCrypto.sealMessage(message, token, direction, senderId, null, "rpc");
        out.write(sealed);
        out.flush();
    }

    public static Map<String, Object> recvFrame(
        Socket sock,
        InputStream in,
        String token,
        Integer expectedDirection,
        byte[] rejectSenderId,
        int maxBytes,
        ReplayCache replayCache,
        double totalTimeoutSeconds
    ) throws IOException {
        long deadlineNanos = System.nanoTime() + Math.round(totalTimeoutSeconds * 1_000_000_000.0);
        byte[] headerBytes = recvExact(sock, in, HiveCrypto.HEADER_TOTAL_LEN, deadlineNanos);
        HiveCrypto.VerifiedHeader hdr = HiveCrypto.verifyHeader(
            headerBytes,
            token,
            expectedDirection,
            rejectSenderId,
            maxBytes,
            replayCache,
            "rpc"
        );
        byte[] ciphertext = recvExact(sock, in, hdr.ctLen(), deadlineNanos);
        byte[] aeadKey = HiveCrypto.deriveSubkey(token, "rpc-aead");
        byte[] plaintext = HiveCrypto.decryptChaCha20Poly1305(aeadKey, hdr.nonce(), hdr.headerCore(), ciphertext);
        return Json.parseObject(new String(plaintext, StandardCharsets.UTF_8));
    }

    public static Map<String, Object> rpcCall(
        String host,
        int port,
        String token,
        String method,
        Map<String, Object> params,
        double timeoutSeconds,
        byte[] senderId
    ) throws IOException {
        byte[] sid = senderId != null ? senderId : Security.randomBytes(8);
        int timeoutMs = (int) Math.max(100L, Math.round(timeoutSeconds * 1000.0));
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress(host, port), timeoutMs);
            sock.setSoTimeout(timeoutMs);
            Map<String, Object> req = new LinkedHashMap<>();
            req.put("method", method);
            req.put("params", params != null ? params : Map.of());
            sendFrame(sock.getOutputStream(), req, token, HiveCrypto.DIR_REQ, sid);
            return recvFrame(
                sock,
                sock.getInputStream(),
                token,
                HiveCrypto.DIR_RES,
                sid,
                HiveCrypto.MAX_RPC_BODY_BYTES,
                HiveCrypto.DEFAULT_REPLAY_CACHE,
                Math.max(timeoutSeconds, 15.0)
            );
        }
    }

    public static LanBenchmarkResult runLanBenchmark(
        String targetIp,
        int benchPort,
        String token,
        int pingCount,
        int bulkMegabytes,
        double timeoutSeconds
    ) throws IOException {
        Security.validatePairToken(token);
        int pings = Math.max(1, Math.min(pingCount, 50));
        int bulkMb = Math.max(1, Math.min(bulkMegabytes, 32));
        int timeoutMs = (int) Math.max(100L, Math.round(timeoutSeconds * 1000.0));

        List<Double> samplesMs = new ArrayList<>(pings);
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress(targetIp, benchPort), timeoutMs);
            sock.setTcpNoDelay(true);
            sock.setSoTimeout(timeoutMs);
            long deadlineNanos = System.nanoTime() + Math.round(timeoutSeconds * 1_000_000_000.0);

            double stamp = System.currentTimeMillis() / 1000.0;
            byte[] nonce = Security.randomBytes(16);
            byte[] tag = HiveCrypto.benchAuthTag(token, HiveCrypto.BENCH_MAGIC_PING, stamp, nonce);

            ByteBuffer reqHdr = ByteBuffer.allocate(64).order(ByteOrder.BIG_ENDIAN);
            reqHdr.put(HiveCrypto.BENCH_MAGIC_PING);
            reqHdr.putDouble(stamp);
            reqHdr.put(nonce);
            reqHdr.put(tag);
            reqHdr.putInt(pings);

            OutputStream out = sock.getOutputStream();
            InputStream in = sock.getInputStream();
            out.write(reqHdr.array());
            out.flush();

            for (int i = 0; i < pings; i++) {
                byte[] payload = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(i).array();
                long t0 = System.nanoTime();
                out.write(payload);
                out.flush();
                byte[] echo = recvExact(sock, in, 8, deadlineNanos);
                long t1 = System.nanoTime();
                if (!Arrays.equals(echo, payload)) {
                    throw new IllegalStateException("Ping payload mismatch");
                }
                samplesMs.add((t1 - t0) / 1_000_000.0);
            }
        }

        long totalBytes = (long) bulkMb * 1024L * 1024L;
        long received = 0L;
        double elapsedSec;
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress(targetIp, benchPort), timeoutMs);
            sock.setSoTimeout(timeoutMs);
            double stamp = System.currentTimeMillis() / 1000.0;
            byte[] nonce = Security.randomBytes(16);
            byte[] tag = HiveCrypto.benchAuthTag(token, HiveCrypto.BENCH_MAGIC_BULK, stamp, nonce);

            ByteBuffer reqHdr = ByteBuffer.allocate(68).order(ByteOrder.BIG_ENDIAN);
            reqHdr.put(HiveCrypto.BENCH_MAGIC_BULK);
            reqHdr.putDouble(stamp);
            reqHdr.put(nonce);
            reqHdr.put(tag);
            reqHdr.putLong(totalBytes);

            OutputStream out = sock.getOutputStream();
            InputStream in = sock.getInputStream();
            long t0 = System.nanoTime();
            out.write(reqHdr.array());
            out.flush();

            long bulkDeadline = System.nanoTime() + Math.round(Math.max(timeoutSeconds, 12.0) * 1_000_000_000.0);
            byte[] buf = new byte[65536];
            while (received < totalBytes) {
                long remNanos = bulkDeadline - System.nanoTime();
                if (remNanos <= 0L) {
                    break;
                }
                int remMs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remNanos + 999_999L) / 1_000_000L));
                sock.setSoTimeout(remMs);
                int n = in.read(buf);
                if (n < 0) {
                    break;
                }
                received += n;
            }
            elapsedSec = Math.max((System.nanoTime() - t0) / 1_000_000_000.0, 1e-6);
            if (received < totalBytes) {
                throw new ProtocolAuthException("Benchmark rejected by peer (check pair_token)");
            }
        }

        double throughputMbps = (received * 8.0) / (elapsedSec * 1_000_000.0);
        double minMs = Double.POSITIVE_INFINITY;
        double maxMs = Double.NEGATIVE_INFINITY;
        double sumMs = 0.0;
        for (double s : samplesMs) {
            if (s < minMs) minMs = s;
            if (s > maxMs) maxMs = s;
            sumMs += s;
        }
        double avgMs = sumMs / samplesMs.size();
        double jitterMs = 0.0;
        if (samplesMs.size() > 1) {
            double sqSum = 0.0;
            for (double s : samplesMs) {
                double diff = s - avgMs;
                sqSum += diff * diff;
            }
            jitterMs = Math.sqrt(sqSum / samplesMs.size());
        }

        String verdictMic = (avgMs < 15.0 && jitterMs < 8.0)
            ? "Seamless (imperceptible)"
            : "Usable (minor Wi-Fi jitter)";
        String verdictKvm = (avgMs < 10.0 && jitterMs < 5.0)
            ? "Seamless (instant cursor)"
            : "Noticeable cursor drag";
        String verdictDisplay;
        if (throughputMbps >= 80.0 && avgMs < 10.0) {
            verdictDisplay = "Smooth 60 Hz extended screen";
        } else if (throughputMbps >= 30.0 && avgMs < 20.0) {
            verdictDisplay = "Good for 1080p/Retina productivity";
        } else {
            verdictDisplay = "Congested Wi-Fi (check 5 GHz band)";
        }

        return new LanBenchmarkResult(
            targetIp,
            minMs,
            avgMs,
            maxMs,
            jitterMs,
            throughputMbps,
            verdictMic,
            verdictKvm,
            verdictDisplay
        );
    }
}

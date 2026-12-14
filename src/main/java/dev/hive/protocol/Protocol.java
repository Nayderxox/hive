package dev.hive.protocol;

import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** HIVE_V4 wire framing, authenticated RPC client, LAN IP discovery, and BenchV4 client. */
public final class Protocol {
    private Protocol() {}

    /**
     * Returns the host's primary private LAN IP address, using a UDP routing lookup
     * with a {@link NetworkInterface} fallback for air-gapped / no-default-gateway LANs.
     */
    public static String getPrimaryLanIp() {
        try (DatagramSocket sock = new DatagramSocket()) {
            sock.connect(new InetSocketAddress("192.0.2.1", 80));
            InetAddress local = sock.getLocalAddress();
            if (local != null
                && !local.isAnyLocalAddress()
                && !local.isLoopbackAddress()
                && !local.isLinkLocalAddress()) {
                return local.getHostAddress();
            }
        } catch (IOException ignored) {
            // Fall through to NetworkInterface enumeration
        }
        String fallback = findPrimaryInterfaceLanIp();
        return fallback != null ? fallback : "127.0.0.1";
    }

    private static String findPrimaryInterfaceLanIp() {
        String tailscaleCandidate = null;
        String ulaCandidate = null;
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface iface = ifaces.nextElement();
                if (!iface.isUp() || iface.isLoopback()) {
                    continue;
                }
                Enumeration<InetAddress> addrs = iface.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isAnyLocalAddress()) {
                        continue;
                    }
                    if (addr instanceof Inet4Address) {
                        if (addr.isSiteLocalAddress()) {
                            return addr.getHostAddress();
                        }
                        byte[] b = addr.getAddress();
                        if (tailscaleCandidate == null && (b[0] & 0xFF) == 100 && (b[1] & 0xC0) == 64) {
                            tailscaleCandidate = addr.getHostAddress();
                        }
                    } else if (addr instanceof Inet6Address) {
                        byte[] b = addr.getAddress();
                        if (ulaCandidate == null && (b[0] & 0xFE) == 0xFC) {
                            ulaCandidate = addr.getHostAddress();
                        }
                    }
                }
            }
        } catch (SocketException ignored) {
            // Ignore interface enumeration failures
        }
        return tailscaleCandidate != null ? tailscaleCandidate : ulaCandidate;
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
        HiveCrypto.KeyRing keys,
        int direction,
        byte[] senderId
    ) throws IOException {
        byte[] sealed = HiveCrypto.sealMessage(message, keys, direction, senderId, null, "rpc");
        out.write(sealed);
        out.flush();
    }

    public static void sendFrame(
        OutputStream out,
        Map<String, Object> message,
        String token,
        int direction,
        byte[] senderId
    ) throws IOException {
        sendFrame(out, message, HiveCrypto.KeyRing.forToken(token), direction, senderId);
    }

    public static Map<String, Object> recvFrame(
        Socket sock,
        InputStream in,
        HiveCrypto.KeyRing keys,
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
            keys,
            expectedDirection,
            rejectSenderId,
            maxBytes,
            replayCache,
            "rpc"
        );
        byte[] ciphertext = recvExact(sock, in, hdr.ctLen(), deadlineNanos);
        byte[] plaintext = HiveCrypto.decryptPayload(keys, "rpc", hdr, ciphertext);
        return Json.parseObject(new String(plaintext, StandardCharsets.UTF_8));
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
        return recvFrame(
            sock,
            in,
            HiveCrypto.KeyRing.forToken(token),
            expectedDirection,
            rejectSenderId,
            maxBytes,
            replayCache,
            totalTimeoutSeconds
        );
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
        return rpcCall(host, port, HiveCrypto.KeyRing.forToken(token), method, params, timeoutSeconds, senderId);
    }

    public static Map<String, Object> rpcCall(
        String host,
        int port,
        HiveCrypto.KeyRing keys,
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
            sendFrame(sock.getOutputStream(), req, keys, HiveCrypto.DIR_REQ, sid);
            return recvFrame(
                sock,
                sock.getInputStream(),
                keys,
                HiveCrypto.DIR_RES,
                sid,
                HiveCrypto.MAX_RPC_BODY_BYTES,
                HiveCrypto.defaultReplayCache(),
                Math.max(timeoutSeconds, 0.25)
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
        return runLanBenchmark(
            targetIp,
            benchPort,
            HiveCrypto.KeyRing.forToken(token),
            pingCount,
            bulkMegabytes,
            timeoutSeconds
        );
    }

    public static LanBenchmarkResult runLanBenchmark(
        String targetIp,
        int benchPort,
        HiveCrypto.KeyRing keys,
        int pingCount,
        int bulkMegabytes,
        double timeoutSeconds
    ) throws IOException {
        int pings = Math.max(1, Math.min(pingCount, HiveCrypto.BENCH_MAX_PINGS));
        int bulkMb = Math.max(1, Math.min(bulkMegabytes, 32));
        int timeoutMs = (int) Math.max(100L, Math.round(timeoutSeconds * 1000.0));
        byte[] clientSenderId = Security.randomBytes(8);

        List<Double> samplesMs = new ArrayList<>(pings);
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress(targetIp, benchPort), timeoutMs);
            sock.setTcpNoDelay(true);
            sock.setSoTimeout(timeoutMs);
            long deadlineNanos = System.nanoTime() + Math.round(timeoutSeconds * 1_000_000_000.0);

            byte[] reqHdr = HiveCrypto.buildBenchHeader(
                keys,
                HiveCrypto.benchMagicPing(),
                clientSenderId,
                System.currentTimeMillis(),
                Security.randomBytes(16),
                pings
            );

            OutputStream out = sock.getOutputStream();
            InputStream in = sock.getInputStream();
            out.write(reqHdr);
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

            byte[] reqHdr = HiveCrypto.buildBenchHeader(
                keys,
                HiveCrypto.benchMagicBulk(),
                clientSenderId,
                System.currentTimeMillis(),
                Security.randomBytes(16),
                totalBytes
            );

            OutputStream out = sock.getOutputStream();
            InputStream in = sock.getInputStream();
            long t0 = System.nanoTime();
            out.write(reqHdr);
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
            if (s < minMs) {
                minMs = s;
            }
            if (s > maxMs) {
                maxMs = s;
            }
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

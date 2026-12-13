package dev.hive.protocol;

import dev.hive.security.Security;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Arrays;

/** Authenticated, Slowloris-proof LAN RTT + raw throughput server. */
public final class BenchServer {
    private final String bindHost;
    private int port;
    private final String token;
    private final PerIpLimiter limiter;
    private final ReplayCache replayCache = new ReplayCache();
    private volatile boolean stopped = false;
    private ServerSocket serverSocket;
    private Thread acceptThread;

    public BenchServer(String bindHost, int port, String token) {
        this(bindHost, port, token, 4);
    }

    public BenchServer(String bindHost, int port, String token, int maxConcurrent) {
        Security.validatePairToken(token);
        this.bindHost = bindHost;
        this.port = port;
        this.token = token;
        this.limiter = new PerIpLimiter(maxConcurrent, 2);
    }

    public int getPort() {
        return port;
    }

    public int start() throws IOException {
        ServerSocket ss = new ServerSocket(port, 8, InetAddress.getByName(bindHost));
        ss.setReuseAddress(true);
        ss.setSoTimeout(500);
        this.serverSocket = ss;
        this.port = ss.getLocalPort();
        this.stopped = false;
        this.acceptThread = Thread.ofPlatform().daemon(true).name("hive-bench").start(this::serveLoop);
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
                Thread.ofVirtual().name("hive-bench-conn").start(() -> handleClient(conn, peerIp));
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
            conn.setTcpNoDelay(true);
            long deadlineNanos = System.nanoTime() + 12_000_000_000L;
            InputStream in = conn.getInputStream();
            OutputStream out = conn.getOutputStream();

            byte[] auth = Protocol.recvExact(conn, in, 60, deadlineNanos);
            byte[] mode = Arrays.copyOfRange(auth, 0, 4);
            double stamp = ByteBuffer.wrap(auth, 4, 8).order(ByteOrder.BIG_ENDIAN).getDouble();
            byte[] nonce = Arrays.copyOfRange(auth, 12, 28);
            byte[] tag = Arrays.copyOfRange(auth, 28, 60);

            boolean isPing = MessageDigest.isEqual(mode, HiveCrypto.BENCH_MAGIC_PING);
            boolean isBulk = MessageDigest.isEqual(mode, HiveCrypto.BENCH_MAGIC_BULK);
            if (!isPing && !isBulk) {
                return;
            }
            byte[] expected = HiveCrypto.benchAuthTag(token, mode, stamp, nonce);
            if (!MessageDigest.isEqual(expected, tag)) {
                return;
            }
            replayCache.checkAndRecord(nonce, stamp);

            if (isPing) {
                long count = ByteBuffer.wrap(Protocol.recvExact(conn, in, 4, deadlineNanos))
                    .order(ByteOrder.BIG_ENDIAN)
                    .getInt() & 0xFFFFFFFFL;
                long capped = Math.min(count, 50L);
                for (long i = 0; i < capped; i++) {
                    byte[] pingTok = Protocol.recvExact(conn, in, 8, deadlineNanos);
                    out.write(pingTok);
                    out.flush();
                }
            } else {
                long totalBytes = ByteBuffer.wrap(Protocol.recvExact(conn, in, 8, deadlineNanos))
                    .order(ByteOrder.BIG_ENDIAN)
                    .getLong();
                if (totalBytes < 0L) {
                    return;
                }
                long remaining = Math.min(totalBytes, 32L * 1024L * 1024L);
                byte[] chunk = new byte[65536];
                Arrays.fill(chunk, (byte) 0x5a);
                while (remaining > 0L) {
                    if (System.nanoTime() > deadlineNanos) {
                        return;
                    }
                    int toSend = (int) Math.min(chunk.length, remaining);
                    out.write(chunk, 0, toSend);
                    remaining -= toSend;
                }
                out.flush();
            }
        } catch (IOException | RuntimeException ignored) {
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

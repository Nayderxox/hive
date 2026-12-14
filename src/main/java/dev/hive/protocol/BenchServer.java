package dev.hive.protocol;

import dev.hive.security.Security;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.util.Arrays;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * HIVE_V4 authenticated, parameter-MAC'd, read/write Slowloris-proof LAN RTT & bulk throughput server.
 */
public final class BenchServer implements AutoCloseable {
    public static final long DEFAULT_CLIENT_DEADLINE_MS = 12_000L;

    private final HiveCrypto.KeyRing keyRing;
    private final byte[] instanceId = Security.randomBytes(8);
    private final ReplayCache replayCache = new ReplayCache();
    private final long clientDeadlineMs;
    private final TcpServerSupport transport;
    private volatile ScheduledExecutorService watchdog;

    public BenchServer(String bindHost, int port, String token) {
        this(bindHost, port, token, 4, DEFAULT_CLIENT_DEADLINE_MS);
    }

    public BenchServer(String bindHost, int port, String token, int maxConcurrent) {
        this(bindHost, port, token, maxConcurrent, DEFAULT_CLIENT_DEADLINE_MS);
    }

    public BenchServer(String bindHost, int port, String token, int maxConcurrent, long clientDeadlineMs) {
        this(
            bindHost,
            port,
            token,
            maxConcurrent,
            clientDeadlineMs,
            Security.parseLiteralBindAddress(bindHost, true).isLoopbackAddress()
        );
    }

    public BenchServer(
        String bindHost,
        int port,
        String token,
        int maxConcurrent,
        long clientDeadlineMs,
        boolean allowLoopbackPeers
    ) {
        if (clientDeadlineMs < 50L) {
            throw new IllegalArgumentException("clientDeadlineMs must be >= 50ms");
        }
        this.keyRing = HiveCrypto.KeyRing.forToken(token);
        this.clientDeadlineMs = clientDeadlineMs;
        this.transport = new TcpServerSupport(
            "hive-bench",
            bindHost,
            port,
            8,
            maxConcurrent,
            2,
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

    public synchronized int start() throws IOException {
        boolean createdWatchdog = false;
        if (watchdog == null || watchdog.isShutdown()) {
            watchdog = Executors.newSingleThreadScheduledExecutor(r ->
                Thread.ofPlatform().daemon(true).name("hive-bench-watchdog").unstarted(r)
            );
            createdWatchdog = true;
        }
        try {
            return transport.start();
        } catch (IOException | RuntimeException e) {
            if (createdWatchdog && watchdog != null) {
                watchdog.shutdownNow();
                watchdog = null;
            }
            throw e;
        }
    }

    private void handleClient(Socket conn, String peerIp) {
        ScheduledFuture<?> killFuture = null;
        try {
            ScheduledExecutorService wd = this.watchdog;
            if (wd == null || wd.isShutdown()) {
                return;
            }
            killFuture = wd.schedule(() -> TcpServerSupport.closeQuietly(conn), clientDeadlineMs, TimeUnit.MILLISECONDS);
            conn.setTcpNoDelay(true);
            long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(clientDeadlineMs);
            InputStream in = conn.getInputStream();
            OutputStream out = conn.getOutputStream();

            byte[] headerBytes = Protocol.recvExact(conn, in, HiveCrypto.BENCH_HEADER_TOTAL_LEN, deadlineNanos);
            HiveCrypto.VerifiedBenchHeader hdr = HiveCrypto.verifyBenchHeader(
                headerBytes,
                keyRing,
                instanceId,
                replayCache
            );

            if (hdr.isPing()) {
                long count = hdr.param();
                for (long i = 0; i < count; i++) {
                    byte[] pingTok = Protocol.recvExact(conn, in, 8, deadlineNanos);
                    out.write(pingTok);
                    out.flush();
                }
            } else {
                long remaining = hdr.param();
                byte[] chunk = new byte[65536];
                Arrays.fill(chunk, (byte) 0x5a);
                while (remaining > 0L) {
                    if ((deadlineNanos - System.nanoTime()) <= 0L) {
                        return;
                    }
                    int toSend = (int) Math.min(chunk.length, remaining);
                    out.write(chunk, 0, toSend);
                    remaining -= toSend;
                }
                out.flush();
            }
        } catch (IOException | RuntimeException ignored) {
            // Unauthenticated, tampered, replayed, or timed-out client dropped silently
        } finally {
            if (killFuture != null) {
                killFuture.cancel(false);
            }
        }
    }

    public synchronized void stop() {
        transport.stop();
        if (watchdog != null) {
            watchdog.shutdownNow();
            watchdog = null;
        }
    }

    @Override
    public void close() {
        stop();
    }
}

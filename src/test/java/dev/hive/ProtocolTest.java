package dev.hive;

import dev.hive.protocol.BenchServer;
import dev.hive.protocol.HiveCrypto;
import dev.hive.protocol.LanBenchmarkResult;
import dev.hive.protocol.PerIpLimiter;
import dev.hive.protocol.Protocol;
import dev.hive.protocol.RpcServer;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Protocol integration & adversarial tests for HIVE_V4 RPC, BenchServer parameter MACs, and Slowloris deadlines. */
class ProtocolTest {
    private static final String TEST_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String WRONG_TOKEN = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    @Test
    void rpcRoundTripRejectsWrongTokenAndReflectedSender() throws IOException {
        try (RpcServer srv = new RpcServer("127.0.0.1", 0, TEST_TOKEN, (m, p, ip) -> Map.of("echo", m, "p", p))) {
            int port = srv.start();

            Map<String, Object> ok = Protocol.rpcCall("127.0.0.1", port, TEST_TOKEN, "ping", Map.of("x", 42), 5.0, null);
            assertEquals(true, ok.get("ok"));
            assertEquals(42L, Json.asMap(Json.asMap(ok.get("result")).get("p")).get("x"));

            assertThrows(
                Exception.class,
                () -> Protocol.rpcCall("127.0.0.1", port, WRONG_TOKEN, "ping", Map.of(), 5.0, null)
            );

            // Reflected own instanceId rejected
            assertThrows(
                Exception.class,
                () -> Protocol.rpcCall("127.0.0.1", port, TEST_TOKEN, "ping", Map.of(), 5.0, srv.getInstanceId())
            );
        }
    }

    @Test
    void benchServerRejectsWrongTokenTamperedParamsAndReplay() throws IOException {
        try (BenchServer bench = new BenchServer("127.0.0.1", 0, TEST_TOKEN)) {
            int port = bench.start();

            LanBenchmarkResult res = Protocol.runLanBenchmark("127.0.0.1", port, TEST_TOKEN, 4, 2, 8.0);
            assertTrue(res.throughputMbps() > 50.0);

            assertThrows(
                Exception.class,
                () -> Protocol.runLanBenchmark("127.0.0.1", port, WRONG_TOKEN, 2, 1, 5.0)
            );

            // Tampered bulk totalBytes after MAC must be rejected immediately (0 bytes returned, EOF)
            byte[] validBulk = HiveCrypto.buildBenchHeader(
                TEST_TOKEN,
                HiveCrypto.benchMagicBulk(),
                Security.randomBytes(8),
                System.currentTimeMillis(),
                Security.randomBytes(16),
                1024L
            );
            byte[] tamperedBulk = validBulk.clone();
            tamperedBulk[43] ^= 0x0F;
            try (Socket sock = new Socket("127.0.0.1", port)) {
                sock.setSoTimeout(3000);
                sock.getOutputStream().write(tamperedBulk);
                sock.getOutputStream().flush();
                assertEquals(-1, sock.getInputStream().read());
            }

            // Tampered ping count after MAC must be rejected immediately
            byte[] validPing = HiveCrypto.buildBenchHeader(
                TEST_TOKEN,
                HiveCrypto.benchMagicPing(),
                Security.randomBytes(8),
                System.currentTimeMillis(),
                Security.randomBytes(16),
                1L
            );
            byte[] tamperedPing = validPing.clone();
            tamperedPing[43] = 50;
            try (Socket sock = new Socket("127.0.0.1", port)) {
                sock.setSoTimeout(3000);
                sock.getOutputStream().write(tamperedPing);
                sock.getOutputStream().flush();
                assertEquals(-1, sock.getInputStream().read());
            }

            // Replayed valid header rejected on second connection
            try (Socket s1 = new Socket("127.0.0.1", port)) {
                s1.setSoTimeout(3000);
                s1.getOutputStream().write(validBulk);
                s1.getOutputStream().flush();
                byte[] received = s1.getInputStream().readAllBytes();
                assertEquals(1024, received.length);
            }
            try (Socket s2 = new Socket("127.0.0.1", port)) {
                s2.setSoTimeout(3000);
                s2.getOutputStream().write(validBulk);
                s2.getOutputStream().flush();
                assertEquals(-1, s2.getInputStream().read());
            }
        }
    }

    @Test
    void benchServerWriteSideSlowlorisWatchdogClosesStalledReader() throws Exception {
        // Short 300ms watchdog deadline to verify write-side Slowloris protection rapidly
        try (BenchServer bench = new BenchServer("127.0.0.1", 0, TEST_TOKEN, 4, 300L)) {
            int port = bench.start();
            byte[] bigBulk = HiveCrypto.buildBenchHeader(
                TEST_TOKEN,
                HiveCrypto.benchMagicBulk(),
                Security.randomBytes(8),
                System.currentTimeMillis(),
                Security.randomBytes(16),
                HiveCrypto.BENCH_MAX_BULK_BYTES
            );

            try (Socket sock = new Socket("127.0.0.1", port)) {
                sock.setReceiveBufferSize(4096);
                sock.setSoTimeout(3000);
                OutputStream out = sock.getOutputStream();
                out.write(bigBulk);
                out.flush();

                // Stall completely past the 300ms deadline so the server's blocking write stalls & watchdog closes it
                Thread.sleep(650L);
                InputStream in = sock.getInputStream();
                long drained = 0L;
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    drained += n;
                }
                assertTrue(
                    drained < HiveCrypto.BENCH_MAX_BULK_BYTES,
                    "Expected watchdog to abort 32 MiB stream early, got " + drained
                );
            }
        }
    }

    @Test
    void slowlorisReadDeadlineEnforced() throws IOException {
        try (ServerSocket srv = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            try (Socket cli = new Socket("127.0.0.1", srv.getLocalPort());
                 Socket conn = srv.accept()) {
                cli.getOutputStream().write('A');
                cli.getOutputStream().flush();
                long t0 = System.nanoTime();
                assertThrows(
                    SocketTimeoutException.class,
                    () -> Protocol.recvExact(conn, conn.getInputStream(), 10, t0 + 250_000_000L)
                );
                double elapsedSec = (System.nanoTime() - t0) / 1_000_000_000.0;
                assertTrue(elapsedSec < 1.5, "Expected timeout < 1.5s, got " + elapsedSec);
            }
        }
    }

    @Test
    void perIpLimiterAndPrimaryLanIpWork() {
        PerIpLimiter limiter = new PerIpLimiter(3, 2);
        assertTrue(limiter.acquire("10.0.0.1"));
        assertTrue(limiter.acquire("10.0.0.1"));
        assertFalse(limiter.acquire("10.0.0.1")); // per-IP limit hit
        assertTrue(limiter.acquire("10.0.0.2"));
        assertFalse(limiter.acquire("10.0.0.3")); // global limit hit
        limiter.release("10.0.0.1");
        assertTrue(limiter.acquire("10.0.0.3"));

        String ip = Protocol.getPrimaryLanIp();
        assertEquals(ip, Security.validateIpAddress(ip, false, false, true));
    }

    @Test
    void rpcCallRespectsShortTimeoutAndServersHandleBindFailureAndRapidRestart() throws Exception {
        // 1. Short caller timeout (0.3s) must NOT be overridden to 15s when peer stalls
        try (ServerSocket stalled = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int stallPort = stalled.getLocalPort();
            Thread acceptor = Thread.ofVirtual().start(() -> {
                try (Socket accepted = stalled.accept()) {
                    accepted.setSoTimeout(2000);
                    Thread.sleep(2000L);
                } catch (IOException | InterruptedException ignored) {
                    // Expected on test shutdown
                }
            });
            long t0 = System.nanoTime();
            assertThrows(
                SocketTimeoutException.class,
                () -> Protocol.rpcCall("127.0.0.1", stallPort, TEST_TOKEN, "status", Map.of(), 0.3, null)
            );
            double elapsedSec = (System.nanoTime() - t0) / 1_000_000_000.0;
            assertTrue(elapsedSec < 2.0, "Expected rpcCall to respect 0.3s timeout, took " + elapsedSec + "s");
            acceptor.interrupt();
        }

        // 2. Rapid stop + rebind on same port works cleanly (SO_REUSEADDR set before bind)
        int reusedPort;
        try (RpcServer first = new RpcServer("127.0.0.1", 0, TEST_TOKEN, (m, p, ip) -> Map.of("ok", true))) {
            reusedPort = first.start();
            Map<String, Object> resp = Protocol.rpcCall("127.0.0.1", reusedPort, TEST_TOKEN, "ping", Map.of(), 2.0, null);
            assertEquals(true, resp.get("ok"));
        }
        try (RpcServer second = new RpcServer("127.0.0.1", reusedPort, TEST_TOKEN, (m, p, ip) -> Map.of("ok", true))) {
            assertEquals(reusedPort, second.start());
        }

        // 3. BenchServer bind failure cleans up cleanly without leaking
        try (ServerSocket blocker = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
             BenchServer conflicting = new BenchServer("127.0.0.1", blocker.getLocalPort(), TEST_TOKEN)) {
            assertThrows(IOException.class, conflicting::start);
        }
    }
}

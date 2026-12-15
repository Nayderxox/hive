package dev.hive;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.ipc.EngineState;
import dev.hive.ipc.IpcFrame;
import dev.hive.ipc.IpcMessageType;
import dev.hive.ipc.NativeEngineLocator;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.protocol.SessionKeyExchange;
import dev.hive.security.Security;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class IpcFrameAndSupervisorTest {
    private static final String TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    void unixLoopbackRoundTripBadMagicOversizedAndTimeout(@TempDir Path tempDir) throws Exception {
        Path sock = tempDir.resolve("t-" + Security.randomHex(4) + ".sock");
        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(sock));

            try (SocketChannel client = SocketChannel.open(UnixDomainSocketAddress.of(sock));
                 SocketChannel accepted = server.accept()) {
                byte[] payload = "hello-hipc".getBytes(StandardCharsets.UTF_8);
                IpcFrame outbound = new IpcFrame(IpcMessageType.PING, IpcMessageType.FLAG_ACK_REQUIRED, payload);
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L);
                outbound.writeTo(client, deadline);

                IpcFrame inbound = IpcFrame.readFrom(accepted, deadline);
                assertEquals(IpcMessageType.PING, inbound.type());
                assertEquals(IpcMessageType.FLAG_ACK_REQUIRED, inbound.flags());
                assertArrayEquals(payload, inbound.payload());

                // Timeout check when no bytes are available
                long shortDeadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(60L);
                assertThrows(SocketTimeoutException.class, () -> IpcFrame.readFrom(accepted, shortDeadline));

                // Bad magic rejection
                ByteBuffer badMagic = ByteBuffer.allocate(IpcFrame.HEADER_LEN).order(ByteOrder.BIG_ENDIAN);
                badMagic.putInt(0xDEADBEEF);
                badMagic.putShort((short) IpcMessageType.PING);
                badMagic.putShort((short) 0);
                badMagic.putInt(0);
                badMagic.flip();
                while (badMagic.hasRemaining()) {
                    client.write(badMagic);
                }
                long nextDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L);
                assertThrows(IOException.class, () -> IpcFrame.readFrom(accepted, nextDeadline));
            }
        }

        // Oversized payload rejection
        assertThrows(
            IllegalArgumentException.class,
            () -> new IpcFrame(IpcMessageType.PING, 0, new byte[IpcFrame.MAX_PAYLOAD_BYTES + 1])
        );
    }

    @Test
    void rejectsWrongHmacAndClosesChannel(@TempDir Path tempDir) throws Exception {
        Path sock = tempDir.resolve("auth-" + Security.randomHex(4) + ".sock");
        byte[] secret = Security.randomBytes(32);

        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(sock));

            Thread fakeClient = Thread.ofVirtual().start(() -> {
                try (SocketChannel ch = SocketChannel.open(UnixDomainSocketAddress.of(sock))) {
                    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L);
                    IpcFrame challenge = IpcFrame.readFrom(ch, deadline);
                    if (challenge.type() == IpcMessageType.AUTH_CHALLENGE) {
                        byte[] wrongMac = new byte[32];
                        new IpcFrame(IpcMessageType.AUTH_RESPONSE, 0, wrongMac).writeTo(ch, deadline);
                    }
                } catch (IOException ignored) {
                    /* expected close */
                }
            });

            try (SocketChannel accepted = server.accept()) {
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L);
                assertThrows(
                    SecurityException.class,
                    () -> NativeEngineSupervisor.authenticateServerChannel(accepted, secret, deadline)
                );
            }
            fakeClient.join(2000L);
        }
    }

    @Test
    void liveNativeEngineE2ePingSessionKeysAndCrashRecovery(@TempDir Path tempDir) throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

        long[] fastBackoff = {50L, 100L, 200L};
        Path sockPath;
        try (NativeEngineSupervisor supervisor = new NativeEngineSupervisor(
            enginePath.get(),
            tempDir,
            fastBackoff
        )) {
            supervisor.start();
            assertEquals(EngineState.READY, supervisor.getState());
            sockPath = supervisor.getActiveSocketPath();
            assertTrue(Files.exists(sockPath));

            for (int i = 0; i < 20; i++) {
                long rttNanos = supervisor.ping(1000L);
                assertTrue(rttNanos > 0L, "Expected positive RTT");
                assertTrue(rttNanos < TimeUnit.MILLISECONDS.toNanos(50L), "Expected RTT < 50 ms, got " + rttNanos);
            }

            SessionKeyExchange.EphemeralKeyPair alice = SessionKeyExchange.generateEphemeralKeyPair();
            SessionKeyExchange.EphemeralKeyPair bob = SessionKeyExchange.generateEphemeralKeyPair();
            byte[] secret = SessionKeyExchange.computeSharedSecret(
                alice.keyPair().getPrivate(),
                bob.x509PublicKey()
            );
            SessionKeyExchange.SessionKeys keys = SessionKeyExchange.deriveSessionKeys(
                TOKEN,
                secret,
                alice.x509PublicKey(),
                bob.x509PublicKey(),
                Security.randomBytes(16),
                Security.randomBytes(16),
                System.nanoTime(),
                SessionKeyExchange.DEFAULT_SESSION_TTL_NANOS
            );
            supervisor.pushSessionKeys("0000000000000002", keys);

            // Forcibly crash child process and verify watchdog restarts it back to READY
            ProcessHandle handle = supervisor.childHandle().orElseThrow();
            handle.destroyForcibly();

            long waitUntil = System.nanoTime() + TimeUnit.SECONDS.toNanos(8L);
            while (System.nanoTime() < waitUntil) {
                if (supervisor.getRestartCount() >= 1 && supervisor.getState() == EngineState.READY) {
                    break;
                }
                Thread.sleep(50L);
            }
            assertTrue(supervisor.getRestartCount() >= 1, "Expected watchdog restartCount >= 1");
            assertEquals(EngineState.READY, supervisor.getState());
            assertTrue(supervisor.ping(1000L) > 0L);

            sockPath = supervisor.getActiveSocketPath();
            supervisor.stop();
            assertEquals(EngineState.STOPPED, supervisor.getState());
            assertFalse(Files.exists(sockPath), "Socket file must be deleted on stop");
        }
    }
}

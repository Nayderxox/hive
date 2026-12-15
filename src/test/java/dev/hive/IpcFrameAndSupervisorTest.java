package dev.hive;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.ipc.EngineState;
import dev.hive.ipc.InputEvent;
import dev.hive.ipc.IpcFrame;
import dev.hive.ipc.IpcMessageType;
import dev.hive.ipc.NativeEngineLocator;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.ipc.PopupWindowSpec;
import dev.hive.ipc.ProxyWindowSpec;
import dev.hive.ipc.TeleportCommand;
import dev.hive.protocol.SessionKeyExchange;
import dev.hive.security.Security;
import java.io.IOException;
import java.io.OutputStream;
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
import java.util.Map;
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

    @Test
    void inputEventEncodeDecodeAndInvalidRejection() {
        InputEvent ev = new InputEvent(
            123456789L,
            InputEvent.Type.MOUSE_SCROLL,
            1920,
            1080,
            -10,
            25,
            3,
            0x04
        );
        byte[] encoded = ev.encode();
        assertEquals(InputEvent.WIRE_LEN, encoded.length);
        InputEvent decoded = InputEvent.decode(encoded);
        assertEquals(ev, decoded);

        assertThrows(IllegalArgumentException.class, () -> InputEvent.decode(new byte[10]));
        byte[] badType = encoded.clone();
        badType[8] = 99;
        assertThrows(IllegalArgumentException.class, () -> InputEvent.decode(badType));
    }

    @Test
    void liveNativeEngineInputSinkTargetAndStats(@TempDir Path tempDir) throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

        try (NativeEngineSupervisor supervisor = new NativeEngineSupervisor(
            enginePath.get(),
            tempDir,
            new long[] {50L}
        )) {
            supervisor.start();
            supervisor.setInputTarget("0000000000000002", "display-1", "sink", true);
            boolean injected = supervisor.sendInputEvent(
                new InputEvent(999L, InputEvent.Type.MOUSE_MOVE_ABS, 640, 480, 0, 0, 0, 0),
                true
            );
            assertTrue(injected);
            Map<String, Object> stats = supervisor.getInputStats(1000L);
            assertEquals("sink", stats.get("mode"));
            assertEquals(1L, ((Number) stats.get("events_injected")).longValue());
            assertEquals(0L, ((Number) stats.get("events_dropped")).longValue());
        }
    }

    @Test
    void nativeEngineRejectsMalformedSessionKeysPushWithError() throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

        Path sock = Path.of(System.getProperty("java.io.tmpdir"), "hive-badkeys-" + Security.randomHex(4) + ".sock");
        Files.deleteIfExists(sock);
        byte[] secret = Security.randomBytes(32);

        try (ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
            server.bind(UnixDomainSocketAddress.of(sock));
            server.configureBlocking(false);
            Process proc = new ProcessBuilder(
                enginePath.get().toString(),
                "--ipc-socket",
                sock.toString()
            ).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();

            try {
                try (OutputStream stdin = proc.getOutputStream()) {
                    stdin.write((Security.bytesToHex(secret) + "\n").getBytes(StandardCharsets.US_ASCII));
                    stdin.flush();
                }

                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L);
                SocketChannel accepted = null;
                try (java.nio.channels.Selector sel = java.nio.channels.Selector.open()) {
                    server.register(sel, java.nio.channels.SelectionKey.OP_ACCEPT);
                    while (accepted == null) {
                        long remMs = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
                        assertTrue(remMs > 0L, "Timed out waiting for hive-engine connection");
                        if (sel.select(remMs) > 0) {
                            sel.selectedKeys().clear();
                            accepted = server.accept();
                        }
                    }
                }
                try (SocketChannel channel = accepted) {
                    channel.configureBlocking(false);
                    NativeEngineSupervisor.authenticateServerChannel(channel, secret, deadline);

                    String badJson = "{\"peer_node_id\":\"0000000000000002\","
                        + "\"session_id\":\"abcd1234\","
                        + "\"media_key_hex\":\"not-valid-hex\","
                        + "\"input_key_hex\":\"1234\"}";
                    new IpcFrame(
                        IpcMessageType.SESSION_KEYS_PUSH,
                        IpcMessageType.FLAG_ACK_REQUIRED,
                        badJson.getBytes(StandardCharsets.UTF_8)
                    ).writeTo(channel, deadline);

                    IpcFrame resp = IpcFrame.readFrom(channel, deadline);
                    assertEquals(IpcMessageType.ERROR, resp.type());
                    assertTrue((resp.flags() & IpcMessageType.FLAG_ERROR) != 0);

                    new IpcFrame(IpcMessageType.SHUTDOWN, 0, new byte[0]).writeTo(channel, deadline);
                }
                assertTrue(proc.waitFor(2, TimeUnit.SECONDS));
            } finally {
                proc.destroyForcibly();
                Files.deleteIfExists(sock);
            }
        }
    }

    @Test
    void setInputTargetRejectsQuotesAndBackslashesInDisplayId(@TempDir Path tempDir) {
        NativeEngineSupervisor supervisor = new NativeEngineSupervisor(
            Path.of("/nonexistent/hive-engine"),
            tempDir,
            new long[] {50L}
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> supervisor.setInputTarget("0000000000000002", "disp\"1", "sink", true)
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> supervisor.setInputTarget("0000000000000002", "disp\\1", "sink", true)
        );
    }

    @Test
    void liveEncryptedUdpLoopbackBetweenTwoEngines(@TempDir Path tempDir) throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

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

        Path sinkDir = Files.createDirectories(tempDir.resolve("sink"));
        Path capDir = Files.createDirectories(tempDir.resolve("capture"));

        try (
            NativeEngineSupervisor sinkSup = new NativeEngineSupervisor(enginePath.get(), sinkDir, new long[] {50L});
            NativeEngineSupervisor capSup = new NativeEngineSupervisor(enginePath.get(), capDir, new long[] {50L})
        ) {
            sinkSup.start();
            capSup.start();

            sinkSup.pushSessionKeys("0000000000000002", keys);
            capSup.pushSessionKeys("0000000000000001", keys);

            Map<String, Object> sinkUdp = sinkSup.configureUdpInput(
                keys.sessionIdHex(),
                "127.0.0.1",
                0,
                null,
                0,
                1L,
                true
            );
            int sinkPort = ((Number) sinkUdp.get("listen_port")).intValue();
            assertTrue(sinkPort > 0);

            capSup.configureUdpInput(
                keys.sessionIdHex(),
                "127.0.0.1",
                0,
                "127.0.0.1",
                sinkPort,
                1L,
                true
            );

            sinkSup.setInputTarget("0000000000000002", "display-1", "sink", true);
            capSup.setInputTarget("0000000000000001", "display-1", "capture", true, true);

            boolean sent = capSup.sendInputEvent(
                new InputEvent(777L, InputEvent.Type.KEY_DOWN, 0, 0, 0, 0, 0x04, 0),
                true
            );
            assertTrue(sent, "Capture engine must send encrypted UDP packet");

            long injected = 0L;
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3L);
            while (System.nanoTime() < deadline) {
                Map<String, Object> stats = sinkSup.getInputStats(1000L);
                injected = ((Number) stats.get("events_injected")).longValue();
                if (injected >= 1L) {
                    break;
                }
                Thread.sleep(20L);
            }
            assertEquals(1L, injected, "Sink engine must decrypt and inject UDP input event");

            // Epoch rollback must be rejected by hive-engine without tearing down the live UDP channel
            assertThrows(
                IOException.class,
                () -> capSup.configureUdpInput(
                    keys.sessionIdHex(),
                    "127.0.0.1",
                    0,
                    "127.0.0.1",
                    sinkPort,
                    0L,
                    true
                )
            );
            boolean sentAfterRollback = capSup.sendInputEvent(
                new InputEvent(778L, InputEvent.Type.KEY_UP, 0, 0, 0, 0, 0x04, 0),
                true
            );
            assertTrue(sentAfterRollback, "Live UDP socket must stay intact after rejected epoch rollback");

            long injectedAfter = 0L;
            long deadline2 = System.nanoTime() + TimeUnit.SECONDS.toNanos(3L);
            while (System.nanoTime() < deadline2) {
                Map<String, Object> stats = sinkSup.getInputStats(1000L);
                injectedAfter = ((Number) stats.get("events_injected")).longValue();
                if (injectedAfter >= 2L) {
                    break;
                }
                Thread.sleep(20L);
            }
            assertEquals(2L, injectedAfter, "Sink engine must still receive packets after rollback rejection");

            Map<String, Object> gg = sinkSup.getGameGuardStatus(1000L);
            assertNotNull(gg.get("platform"));
            assertTrue(gg.get("accessibility_granted") instanceof Boolean);
            assertTrue(gg.get("game_guard_suspended") instanceof Boolean);
            assertNotNull(gg.get("reason"));

            assertThrows(
                IllegalArgumentException.class,
                () -> capSup.configureUdpInput(
                    keys.sessionIdHex(),
                    "127.0.0.1",
                    0,
                    "8.8.8.8",
                    sinkPort,
                    2L,
                    true
                )
            );
        }
    }

    @Test
    void liveEncryptedUdpStreamWithFecBetweenTwoEngines(@TempDir Path tempDir) throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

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

        Path receiverDir = Files.createDirectories(tempDir.resolve("stream-rx"));
        Path senderDir = Files.createDirectories(tempDir.resolve("stream-tx"));

        try (
            NativeEngineSupervisor receiverSup = new NativeEngineSupervisor(
                enginePath.get(),
                receiverDir,
                new long[] {50L}
            );
            NativeEngineSupervisor senderSup = new NativeEngineSupervisor(
                enginePath.get(),
                senderDir,
                new long[] {50L}
            )
        ) {
            receiverSup.start();
            senderSup.start();

            receiverSup.pushSessionKeys("0000000000000002", keys);
            senderSup.pushSessionKeys("0000000000000001", keys);

            Map<String, Object> rxCfg = receiverSup.configureUdpStream(
                keys.sessionIdHex(),
                "127.0.0.1",
                0,
                null,
                0,
                1L,
                true,
                1200,
                2
            );
            int rxPort = ((Number) rxCfg.get("listen_port")).intValue();
            assertTrue(rxPort > 0);

            senderSup.configureUdpStream(
                keys.sessionIdHex(),
                "127.0.0.1",
                0,
                "127.0.0.1",
                rxPort,
                1L,
                true,
                1200,
                2
            );

            byte[] framePayload = new byte[12288];
            for (int i = 0; i < framePayload.length; i++) {
                framePayload[i] = (byte) ((i * 31 + 7) & 0xFF);
            }

            Map<String, Object> sendAck = senderSup.sendStreamFrame(1, 1, framePayload);
            assertEquals(1L, ((Number) sendAck.get("frame_id")).longValue());
            assertTrue(((Number) sendAck.get("shards_sent")).longValue() >= 13L);

            Map<String, Object> rxStats = Map.of();
            long completed = 0L;
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3L);
            while (System.nanoTime() < deadline) {
                rxStats = receiverSup.getStreamStats(1000L);
                completed = ((Number) rxStats.get("frames_completed")).longValue();
                if (completed >= 1L) {
                    break;
                }
                Thread.sleep(20L);
            }
            assertEquals(1L, completed, "Receiver must decrypt, FEC-reassemble, and complete frame");
            assertEquals(12288L, ((Number) rxStats.get("last_frame_bytes")).longValue());
            assertEquals(1L, ((Number) rxStats.get("last_stream_kind")).longValue());

            assertThrows(
                IllegalArgumentException.class,
                () -> senderSup.configureUdpStream(
                    keys.sessionIdHex(),
                    "127.0.0.1",
                    0,
                    "8.8.8.8",
                    rxPort,
                    2L,
                    true,
                    1200,
                    2
                )
            );

            assertThrows(
                IllegalArgumentException.class,
                () -> senderSup.configureUdpStream(
                    keys.sessionIdHex(),
                    "127.0.0.1",
                    0,
                    "127.0.0.1",
                    0,
                    2L,
                    true,
                    1200,
                    2
                )
            );

            assertThrows(
                IllegalArgumentException.class,
                () -> senderSup.configureUdpStream(
                    keys.sessionIdHex(),
                    "127.0.0.1",
                    0,
                    null,
                    rxPort,
                    2L,
                    true,
                    1200,
                    2
                )
            );

            assertThrows(
                IOException.class,
                () -> senderSup.configureUdpStream(
                    keys.sessionIdHex(),
                    "127.0.0.1",
                    0,
                    "127.0.0.1",
                    rxPort,
                    0L,
                    true,
                    1200,
                    2
                )
            );

            Map<String, Object> sendAfterRollback = senderSup.sendStreamFrame(1, 0, framePayload);
            assertEquals(2L, ((Number) sendAfterRollback.get("frame_id")).longValue());

            long completedAfter = 0L;
            long deadline2 = System.nanoTime() + TimeUnit.SECONDS.toNanos(3L);
            while (System.nanoTime() < deadline2) {
                Map<String, Object> statsAfter = receiverSup.getStreamStats(1000L);
                completedAfter = ((Number) statsAfter.get("frames_completed")).longValue();
                if (completedAfter >= 2L) {
                    break;
                }
                Thread.sleep(20L);
            }
            assertEquals(2L, completedAfter, "Active stream channel must stay alive after rejected epoch rollback");

            // Send a valid minimal 1x1 QOI dirty-tile packet over StreamKind::kDirtyTileQoi (3)
            ByteBuffer tileBuf = ByteBuffer.allocate(16 + 14 + 5 + 8).order(ByteOrder.BIG_ENDIAN);
            tileBuf.putShort((short) 0);          // x
            tileBuf.putShort((short) 0);          // y
            tileBuf.putShort((short) 1);          // tile_w
            tileBuf.putShort((short) 1);          // tile_h
            tileBuf.putLong(42_000L);             // pts_us
            tileBuf.putInt(0x716F6966);           // "qoif"
            tileBuf.putInt(1);                    // width
            tileBuf.putInt(1);                    // height
            tileBuf.put((byte) 4);                // channels
            tileBuf.put((byte) 0);                // colorspace
            tileBuf.put((byte) 0xFF);             // QOI_OP_RGBA
            tileBuf.put((byte) 0x11);
            tileBuf.put((byte) 0x22);
            tileBuf.put((byte) 0x33);
            tileBuf.put((byte) 0xFF);
            tileBuf.putLong(1L);                  // 8-byte QOI end marker (00..01)

            Map<String, Object> tileAck = senderSup.sendStreamFrame(3, 0, tileBuf.array());
            assertTrue(((Number) tileAck.get("frame_id")).longValue() >= 3L);

            long qoiDecoded = 0L;
            long qoiErrors = -1L;
            long deadline3 = System.nanoTime() + TimeUnit.SECONDS.toNanos(3L);
            while (System.nanoTime() < deadline3) {
                Map<String, Object> tileStats = receiverSup.getStreamStats(1000L);
                qoiDecoded = ((Number) tileStats.get("qoi_tiles_decoded")).longValue();
                qoiErrors = ((Number) tileStats.get("qoi_tile_errors")).longValue();
                if (qoiDecoded >= 1L) {
                    break;
                }
                Thread.sleep(20L);
            }
            assertTrue(qoiDecoded >= 1L, "Receiver must decode valid QOI dirty-tile packet");
            assertEquals(0L, qoiErrors, "Receiver must report zero QOI tile errors");
        }
    }

    @Test
    void liveEncryptedVideoPipelineLoopbackBetweenTwoEngines(@TempDir Path tempDir) throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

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

        Path receiverDir = Files.createDirectories(tempDir.resolve("video-rx"));
        Path senderDir = Files.createDirectories(tempDir.resolve("video-tx"));

        try (
            NativeEngineSupervisor engineA = new NativeEngineSupervisor(
                enginePath.get(),
                receiverDir,
                new long[] {50L}
            );
            NativeEngineSupervisor engineB = new NativeEngineSupervisor(
                enginePath.get(),
                senderDir,
                new long[] {50L}
            )
        ) {
            engineA.start();
            engineB.start();

            Map<String, Object> caps = engineA.getStreamCapabilities(2000L);
            assertNotNull(caps.get("platform"));
            assertNotNull(caps.get("capture_backend"));
            assertNotNull(caps.get("encoder_backend"));
            assertNotNull(caps.get("decoder_backend"));
            assertTrue(caps.get("screen_capture_granted") instanceof Boolean);
            assertTrue(caps.get("hw_hevc_available") instanceof Boolean);
            assertTrue(caps.get("hw_h264_available") instanceof Boolean);

            engineA.pushSessionKeys("0000000000000002", keys);
            engineB.pushSessionKeys("0000000000000001", keys);

            Map<String, Object> rxCfg = engineA.configureUdpStream(
                keys.sessionIdHex(),
                "127.0.0.1",
                0,
                null,
                0,
                1L,
                true,
                1200,
                2
            );
            int rxPort = ((Number) rxCfg.get("listen_port")).intValue();
            assertTrue(rxPort > 0);

            engineB.configureUdpStream(
                keys.sessionIdHex(),
                "127.0.0.1",
                0,
                "127.0.0.1",
                rxPort,
                1L,
                true,
                1200,
                2
            );

            Map<String, Object> rxAck = engineA.startStreamPipeline(
                "receiver",
                "h264",
                320,
                180,
                30,
                1000,
                0,
                true
            );
            assertEquals("receiver", rxAck.get("role"));

            Map<String, Object> txAck = engineB.startStreamPipeline(
                "sender",
                "h264",
                320,
                180,
                30,
                1000,
                0,
                true
            );
            assertEquals("sender", txAck.get("role"));

            Map<String, Object> rxStats = Map.of();
            long framesCompleted = 0L;
            long framesDecoded = 0L;
            long lastDecodedWidth = 0L;
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L);
            while (System.nanoTime() < deadline) {
                rxStats = engineA.getStreamStats(1000L);
                framesCompleted = ((Number) rxStats.get("frames_completed")).longValue();
                framesDecoded = ((Number) rxStats.get("frames_decoded")).longValue();
                lastDecodedWidth = ((Number) rxStats.get("last_decoded_width")).longValue();
                if (framesCompleted >= 2L && framesDecoded >= 2L && lastDecodedWidth == 320L) {
                    break;
                }
                Thread.sleep(25L);
            }
            assertTrue(framesCompleted >= 2L, "Receiver must complete >= 2 encrypted video frames");
            assertTrue(framesDecoded >= 2L, "Receiver must decode >= 2 video frames");
            assertEquals(320L, lastDecodedWidth, "Decoded width must match 320");
            assertEquals(180L, ((Number) rxStats.get("last_decoded_height")).longValue());

            engineB.stopStreamPipeline();
            engineA.stopStreamPipeline();

            Map<String, Object> txStopped = engineB.getStreamStats(1000L);
            Map<String, Object> rxStopped = engineA.getStreamStats(1000L);
            assertEquals(Boolean.FALSE, txStopped.get("capturing"));
            assertEquals(Boolean.FALSE, rxStopped.get("decoding"));

            assertThrows(
                IllegalArgumentException.class,
                () -> engineB.startStreamPipeline("invalid", "h264", 320, 180, 30, 1000, 0, true)
            );
            assertThrows(
                IllegalArgumentException.class,
                () -> engineB.startStreamPipeline("sender", "vp9", 320, 180, 30, 1000, 0, true)
            );
            assertThrows(
                IllegalArgumentException.class,
                () -> engineB.startStreamPipeline("sender", "h264", 32, 180, 30, 1000, 0, true)
            );
            assertThrows(
                IllegalArgumentException.class,
                () -> engineB.startStreamPipeline("sender", "h264", 320, 180, 0, 1000, 0, true)
            );
        }
    }

    @Test
    void liveAudioPipelineFollowMeBetweenTwoEngines(@TempDir Path tempDir) throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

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

        Path receiverDir = Files.createDirectories(tempDir.resolve("audio-rx"));
        Path senderDir = Files.createDirectories(tempDir.resolve("audio-tx"));

        try (
            NativeEngineSupervisor receiverSup = new NativeEngineSupervisor(
                enginePath.get(),
                receiverDir,
                new long[] {50L}
            );
            NativeEngineSupervisor senderSup = new NativeEngineSupervisor(
                enginePath.get(),
                senderDir,
                new long[] {50L}
            )
        ) {
            receiverSup.start();
            senderSup.start();

            receiverSup.pushSessionKeys("0000000000000002", keys);
            senderSup.pushSessionKeys("0000000000000001", keys);

            Map<String, Object> rxCfg = receiverSup.configureUdpStream(
                keys.sessionIdHex(),
                "127.0.0.1",
                0,
                null,
                0,
                1L,
                true,
                1200,
                2
            );
            int rxPort = ((Number) rxCfg.get("listen_port")).intValue();
            assertTrue(rxPort > 0);

            senderSup.configureUdpStream(
                keys.sessionIdHex(),
                "127.0.0.1",
                0,
                "127.0.0.1",
                rxPort,
                1L,
                true,
                1200,
                2
            );

            Map<String, Object> routeAck = receiverSup.setAudioRoute("follow_focus", "mac-studio", false);
            assertEquals("follow_focus", routeAck.get("route_mode"));
            assertEquals("mac-studio", routeAck.get("active_node_id"));
            assertEquals(Boolean.FALSE, routeAck.get("muted"));

            Map<String, Object> rxAck = receiverSup.startAudioPipeline(
                "playback",
                "ima_adpcm",
                48000,
                2,
                10,
                0L,
                true
            );
            assertEquals("playback", rxAck.get("role"));
            assertEquals("ima_adpcm", rxAck.get("codec"));

            Map<String, Object> txAck = senderSup.startAudioPipeline(
                "capture",
                "ima_adpcm",
                48000,
                2,
                10,
                0L,
                true
            );
            assertEquals("capture", txAck.get("role"));

            Map<String, Object> rxStats = Map.of();
            long audioDecoded = 0L;
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L);
            while (System.nanoTime() < deadline) {
                rxStats = receiverSup.getStreamStats(1000L);
                audioDecoded = ((Number) rxStats.get("audio_frames_decoded")).longValue();
                if (audioDecoded >= 3L) {
                    break;
                }
                Thread.sleep(20L);
            }

            assertTrue(audioDecoded >= 3L, "Receiver must decode >= 3 encrypted 10ms audio frames");
            assertEquals(0L, ((Number) rxStats.get("audio_decode_errors")).longValue());
            assertEquals("follow_focus", rxStats.get("audio_route_mode"));
            assertEquals("mac-studio", rxStats.get("audio_active_node"));
            assertEquals(Boolean.FALSE, rxStats.get("audio_muted"));
            assertNotNull(rxStats.get("audio_backend"));

            senderSup.stopAudioPipeline();
            receiverSup.stopAudioPipeline();

            Map<String, Object> txStopped = senderSup.getStreamStats(1000L);
            Map<String, Object> rxStopped = receiverSup.getStreamStats(1000L);
            assertEquals(Boolean.FALSE, txStopped.get("audio_capturing"));
            assertEquals(Boolean.FALSE, rxStopped.get("audio_playing"));
            assertTrue(((Number) txStopped.get("audio_frames_sent")).longValue() >= 3L);

            assertThrows(
                IllegalArgumentException.class,
                () -> senderSup.startAudioPipeline("invalid", "ima_adpcm", 48000, 2, 10, 0L, true)
            );
            assertThrows(
                IllegalArgumentException.class,
                () -> senderSup.startAudioPipeline("capture", "mp3", 48000, 2, 10, 0L, true)
            );
            assertThrows(
                IllegalArgumentException.class,
                () -> receiverSup.setAudioRoute("invalid_mode", "mac-studio", false)
            );
        }
    }

    @Test
    void liveNativeEngineE2eVirtualDisplayAndTeleportState(@TempDir Path tempDir) throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

        try (NativeEngineSupervisor sup = new NativeEngineSupervisor(enginePath.get(), tempDir, new long[]{50L})) {
            sup.start();

            Map<String, Object> created = sup.createVirtualDisplay(
                "vd-e2e-1",
                "bbbb2222cccc3333",
                2560,
                1600,
                2000,
                60,
                true,
                true
            );
            assertEquals("vd-e2e-1", created.get("display_key"));
            assertEquals(1280, ((Number) created.get("logical_width")).intValue());
            assertEquals(800, ((Number) created.get("logical_height")).intValue());
            assertEquals(Boolean.TRUE, created.get("hidpi"));
            assertEquals(Boolean.TRUE, created.get("dry_run"));

            Map<String, Object> listed = sup.listVirtualDisplays(1000L);
            @SuppressWarnings("unchecked")
            java.util.List<Map<String, Object>> displays =
                (java.util.List<Map<String, Object>>) listed.get("displays");
            assertEquals(1, displays.size());

            Map<String, Object> dragAck = sup.sendTeleportCommand(new TeleportCommand(
                "begin_drag",
                "win-e2e",
                "aaaa1111bbbb2222",
                "aaaa1111bbbb2222",
                "disp-1",
                "",
                777L,
                100,
                200,
                1200,
                800,
                2000
            ));
            assertEquals("dragging_edge", dragAck.get("state"));

            Map<String, Object> provAck = sup.sendTeleportCommand(new TeleportCommand(
                "provision",
                "win-e2e",
                "aaaa1111bbbb2222",
                "bbbb2222cccc3333",
                "disp-1",
                "vd-e2e-1",
                777L,
                100,
                200,
                1200,
                800,
                2000
            ));
            assertEquals("provisioning_vdisplay", provAck.get("state"));

            Map<String, Object> commitAck = sup.sendTeleportCommand(new TeleportCommand(
                "commit_remote",
                "win-e2e",
                "aaaa1111bbbb2222",
                "bbbb2222cccc3333",
                "disp-1",
                "vd-e2e-1",
                777L,
                -240,
                50,
                1200,
                800,
                2000
            ));
            assertEquals("active_remote_proxy", commitAck.get("state"));
            assertEquals(-240, ((Number) commitAck.get("x")).intValue());
            assertEquals(Boolean.FALSE, commitAck.get("zero_ms_native"));

            // Engine rejects destroying virtual display while a window is committed to it
            IOException vdBusy = assertThrows(IOException.class, () -> sup.destroyVirtualDisplay("vd-e2e-1"));
            assertTrue(vdBusy.getMessage().contains("referenced"));

            Map<String, Object> retAck = sup.sendTeleportCommand(new TeleportCommand(
                "return_home",
                "win-e2e",
                "aaaa1111bbbb2222",
                "aaaa1111bbbb2222",
                "",
                "",
                777L,
                100,
                200,
                1200,
                800,
                2000
            ));
            assertEquals("local_native", retAck.get("state"));
            assertEquals(Boolean.TRUE, retAck.get("zero_ms_native"));

            Map<String, Object> stateResp = sup.getTeleportState(1000L);
            @SuppressWarnings("unchecked")
            java.util.List<Map<String, Object>> windows =
                (java.util.List<Map<String, Object>>) stateResp.get("windows");
            assertEquals(1, windows.size());
            assertEquals("local_native", windows.get(0).get("state"));

            Map<String, Object> destroyed = sup.destroyVirtualDisplay("vd-e2e-1");
            assertEquals(Boolean.TRUE, destroyed.get("destroyed"));
        }
    }

    @Test
    void liveNativeEngineE2eProxyWindowLifecycle(@TempDir Path tempDir) throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

        try (NativeEngineSupervisor sup = new NativeEngineSupervisor(enginePath.get(), tempDir, new long[]{50L})) {
            sup.start();

            Map<String, Object> created = sup.createProxyWindow(new ProxyWindowSpec(
                "pw-e2e-1",
                "aaaa1111bbbb2222",
                "Hive Proxy\u0007 Test",
                -150,
                80,
                1280,
                800,
                2000,
                true,
                true,
                true,
                true
            ));
            assertEquals("pw-e2e-1", created.get("window_id"));
            assertEquals("Hive Proxy Test", created.get("title"));
            assertEquals(Boolean.TRUE, created.get("dry_run"));
            assertTrue(((Number) created.get("native_handle_id")).longValue() > 0L);

            Map<String, Object> updated = sup.updateProxyWindow(
                "pw-e2e-1",
                -300,
                120,
                1440,
                900,
                true,
                false,
                true,
                42000L
            );
            assertEquals(-300, ((Number) updated.get("x")).intValue());
            assertEquals(1440, ((Number) updated.get("width")).intValue());
            assertEquals(Boolean.FALSE, updated.get("focused"));
            assertEquals(1L, ((Number) updated.get("frames_presented")).longValue());
            assertEquals(42000L, ((Number) updated.get("last_pts_us")).longValue());

            Map<String, Object> listed = sup.listProxyWindows(1000L);
            @SuppressWarnings("unchecked")
            java.util.List<Map<String, Object>> windows =
                (java.util.List<Map<String, Object>>) listed.get("windows");
            assertEquals(1, windows.size());
            assertEquals("pw-e2e-1", windows.get(0).get("window_id"));

            Map<String, Object> destroyed = sup.destroyProxyWindow("pw-e2e-1");
            assertEquals(Boolean.TRUE, destroyed.get("destroyed"));

            @SuppressWarnings("unchecked")
            java.util.List<Map<String, Object>> afterDestroy =
                (java.util.List<Map<String, Object>>) sup.listProxyWindows(1000L).get("windows");
            assertTrue(afterDestroy.isEmpty());
        }
    }

    @Test
    void liveNativeEngineE2ePopupSyncAndDrmGuard(@TempDir Path tempDir) throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

        try (NativeEngineSupervisor sup = new NativeEngineSupervisor(enginePath.get(), tempDir, new long[]{50L})) {
            sup.start();

            sup.createProxyWindow(new ProxyWindowSpec(
                "pw-pop-parent",
                "aaaa1111bbbb2222",
                "Editor",
                400,
                200,
                1280,
                800,
                2000,
                true,
                true,
                true,
                true
            ));

            Map<String, Object> upserted = sup.upsertPopupWindow(new PopupWindowSpec(
                "pop-e2e-1",
                "pw-pop-parent",
                "aaaa1111bbbb2222",
                "dropdown",
                25,
                35,
                240,
                160,
                3,
                true,
                true,
                true
            ));
            assertEquals("pop-e2e-1", upserted.get("popup_id"));
            assertEquals(425, ((Number) upserted.get("screen_x")).intValue());
            assertEquals(235, ((Number) upserted.get("screen_y")).intValue());

            java.io.IOException ownerMismatchErr = assertThrows(java.io.IOException.class, () -> sup.upsertPopupWindow(
                new dev.hive.ipc.PopupWindowSpec(
                    "pop-e2e-bad-owner",
                    "pw-pop-parent",
                    "cccc3333dddd4444",
                    "dropdown",
                    10,
                    10,
                    120,
                    80,
                    2,
                    true,
                    true,
                    true
                )
            ));
            assertTrue(ownerMismatchErr.getMessage().contains("owner_node_id"));

            @SuppressWarnings("unchecked")
            java.util.List<Map<String, Object>> popups =
                (java.util.List<Map<String, Object>>) sup.listPopupWindows("pw-pop-parent", 1000L).get("popups");
            assertEquals(1, popups.size());

            Map<String, Object> dismissed = sup.dismissPopupWindow("pop-e2e-1");
            assertEquals(Boolean.TRUE, dismissed.get("dismissed"));

            @SuppressWarnings("unchecked")
            java.util.List<Map<String, Object>> popupsAfter =
                (java.util.List<Map<String, Object>>) sup.listPopupWindows("pw-pop-parent", 1000L).get("popups");
            assertTrue(popupsAfter.isEmpty());

            Map<String, Object> allowedDrm = sup.checkDrmGuard(
                "win-ide",
                5001L,
                "Code",
                "main.cpp - Hive",
                false,
                false,
                0,
                true
            );
            assertEquals(Boolean.FALSE, allowedDrm.get("protected_content"));
            assertEquals("allow", allowedDrm.get("action"));
            assertEquals(Boolean.TRUE, allowedDrm.get("popup_hook_ready"));

            Map<String, Object> blockedDrm = sup.checkDrmGuard(
                "win-netflix",
                5002L,
                "Google Chrome",
                "Netflix",
                false,
                true,
                0,
                true
            );
            assertEquals(Boolean.TRUE, blockedDrm.get("protected_content"));
            assertEquals("block_with_toast", blockedDrm.get("action"));
            assertEquals("hdcp_protected", blockedDrm.get("reason"));
            assertFalse(((String) blockedDrm.get("toast_message")).isEmpty());
        }
    }
}

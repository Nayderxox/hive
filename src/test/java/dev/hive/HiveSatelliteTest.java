package dev.hive;

import dev.hive.config.HiveConfig;
import dev.hive.config.NodeRole;
import dev.hive.host.HiveHost;
import dev.hive.host.HostTestFactory;
import dev.hive.satellite.HiveSatellite;
import dev.hive.satellite.MacOsTelemetry;
import dev.hive.satellite.SatelliteMediaController;
import dev.hive.satellite.SatelliteTestFactory;
import dev.hive.security.Security;
import dev.hive.transfer.FileTransferService;
import dev.hive.util.Json;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Tests for {@link HiveSatellite} SSRF lock, concurrent process safety, shared inbox, clipboard, and E2E RPC. */
class HiveSatelliteTest {
    private static final String TEST_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    void enforcesSsrfLockAndFailClosedLoopbackOnlyKvm(@TempDir Path tmp) {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.SATELLITE);
        cfg.setPairToken(TEST_TOKEN);

        SatelliteMediaController media = new SatelliteMediaController(
            tmp.resolve("state"),
            (cmd, log) -> new FakeProcess(true),
            () -> null,
            () -> "/usr/local/bin/micbridge",
            () -> "/Applications/Moonlight.app/Contents/MacOS/Moonlight",
            () -> "/Applications/Deskflow.app/Contents/MacOS/deskflow-core"
        );
        HiveSatellite sat = SatelliteTestFactory.create(
            cfg,
            new MacOsTelemetry((c, in, t) -> new ProcessUtil.CommandResult(0, "", ""), System::nanoTime, () -> "", s -> { }),
            media,
            new FileTransferService(tmp.resolve("inbox")),
            false
        );

        // Public, link-local, and loopback peers rejected when allowLoopbackPeers=false
        assertThrows(IllegalArgumentException.class, () -> sat.handleRpc("status", Map.of(), "8.8.8.8"));
        assertThrows(IllegalArgumentException.class, () -> sat.handleRpc("status", Map.of(), "169.254.169.254"));
        assertThrows(IllegalArgumentException.class, () -> sat.handleRpc("status", Map.of(), "fe80::1"));
        assertThrows(IllegalArgumentException.class, () -> sat.handleRpc("status", Map.of(), "127.0.0.1"));

        // Non-loopback KVM LAN fallback fails closed
        IllegalArgumentException kvmEx = assertThrows(
            IllegalArgumentException.class,
            () -> sat.handleRpc("kvm_start", Map.of("use_loopback", false), "10.0.0.5")
        );
        assertTrue(kvmEx.getMessage().contains("Fail-closed"));
    }

    @Test
    void synchronizesConcurrentSubprocessRpcsWithZeroZombieLeaks(@TempDir Path tmp) throws Exception {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.SATELLITE);
        cfg.setPairToken(TEST_TOKEN);

        List<FakeProcess> allSpawned = new CopyOnWriteArrayList<>();
        SatelliteMediaController media = new SatelliteMediaController(
            tmp.resolve("state"),
            (cmd, log) -> {
                FakeProcess fp = new FakeProcess(true);
                allSpawned.add(fp);
                return fp;
            },
            () -> null,
            () -> "/usr/local/bin/micbridge",
            () -> "/Applications/Moonlight.app/Contents/MacOS/Moonlight",
            () -> "/Applications/Deskflow.app/Contents/MacOS/deskflow-core"
        );
        HiveSatellite sat = SatelliteTestFactory.create(
            cfg,
            new MacOsTelemetry((c, in, t) -> new ProcessUtil.CommandResult(0, "", ""), System::nanoTime, () -> "", s -> { }),
            media,
            new FileTransferService(tmp.resolve("inbox")),
            false
        );

        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch startGate = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(16);
        List<Throwable> errors = Collections.synchronizedList(new CopyOnWriteArrayList<>());
        try {
            for (int i = 0; i < 16; i++) {
                final int idx = i;
                pool.submit(() -> {
                    try {
                        startGate.await();
                        if (idx % 2 == 0) {
                            sat.handleRpc("kvm_start", Map.of("use_loopback", true, "mac_name", "MacBook"), "10.0.0.5");
                        } else {
                            sat.handleRpc("mic_start", Map.of("backend", "micbridge"), "10.0.0.5");
                        }
                    } catch (Throwable t) {
                        errors.add(t);
                    } finally {
                        done.countDown();
                    }
                });
            }
            startGate.countDown();
            assertTrue(done.await(5L, TimeUnit.SECONDS));
            assertTrue(errors.isEmpty(), "Unexpected concurrent RPC errors: " + errors);

            sat.stop();
            assertEquals(16, allSpawned.size());
            for (FakeProcess fp : allSpawned) {
                assertFalse(fp.isAlive(), "No subprocess may leak after concurrent RPCs + stop()");
                assertTrue(fp.wasDestroyed());
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void handlesClipboardDedupOversizedSkipAndSharedFileTransfer(@TempDir Path tmp) throws IOException {
        String oversized = "B".repeat(Security.MAX_CLIPBOARD_BYTES + 1024);
        AtomicBoolean writeCalled = new AtomicBoolean(false);
        AtomicReference<String> clipRef = new AtomicReference<>("hello-mac");

        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.SATELLITE);
        cfg.setPairToken(TEST_TOKEN);

        Path inbox = tmp.resolve("inbox");
        HiveSatellite sat = SatelliteTestFactory.create(
            cfg,
            new MacOsTelemetry(
                (c, in, t) -> new ProcessUtil.CommandResult(0, "", ""),
                System::nanoTime,
                clipRef::get,
                s -> writeCalled.set(true)
            ),
            null,
            new FileTransferService(inbox),
            true
        );

        Map<String, Object> skipped = sat.handleRpc("clipboard_set", Map.of("text", oversized), "127.0.0.1");
        assertEquals(true, skipped.get("skipped"));
        assertEquals(false, skipped.get("ok"));
        assertFalse(writeCalled.get());

        assertThrows(
            IllegalArgumentException.class,
            () -> sat.handleRpc("clipboard_set", Map.of("text", oversized, "strict", true), "127.0.0.1")
        );

        Map<String, Object> first = sat.handleRpc("clipboard_get", Map.of(), "127.0.0.1");
        assertEquals("hello-mac", first.get("text"));
        Map<String, Object> second = sat.handleRpc(
            "clipboard_get",
            Map.of("known_sha256", Json.asString(first.get("sha256"), "")),
            "127.0.0.1"
        );
        assertEquals(true, second.get("unchanged"));
        assertFalse(second.containsKey("text"));

        clipRef.set(oversized);
        Map<String, Object> big = sat.handleRpc("clipboard_get", Map.of(), "127.0.0.1");
        assertEquals(true, big.get("skipped"));
        assertEquals("", big.get("text"));

        // Shared FileTransferService writes atomically into injected @TempDir inbox
        String b64 = Base64.getEncoder().encodeToString("hello-inbox".getBytes(StandardCharsets.UTF_8));
        Map<String, Object> fileRes = sat.handleRpc(
            "file_receive",
            Map.of("filename", "notes.txt", "content_b64", b64),
            "127.0.0.1"
        );
        assertEquals(11, fileRes.get("bytes"));
        Path saved = Path.of(Json.asString(fileRes.get("saved_to"), ""));
        assertEquals(inbox.toRealPath(), saved.getParent());
        assertEquals("hello-inbox", Files.readString(saved, StandardCharsets.UTF_8));

        // Reserved Windows filename rejected
        assertThrows(
            IllegalArgumentException.class,
            () -> sat.handleRpc("file_receive", Map.of("filename", "CON.txt", "content_b64", b64), "127.0.0.1")
        );
    }

    @Test
    void endToEndEncryptedHostAndSatelliteHandshakeAndFileDrop(@TempDir Path tmp) throws IOException {
        HiveConfig hostCfg = new HiveConfig();
        hostCfg.setRole(NodeRole.HOST);
        hostCfg.setNodeName("WinHost");
        hostCfg.setPairToken(TEST_TOKEN);

        HiveConfig satCfg = new HiveConfig();
        satCfg.setRole(NodeRole.SATELLITE);
        satCfg.setNodeName("MacSatellite");
        satCfg.setPairToken(TEST_TOKEN);

        Path inbox = tmp.resolve("e2e-inbox");
        try (HiveHost host = HostTestFactory.createLoopback(hostCfg, tmp.resolve("host.json"), inbox);
             HiveSatellite sat = SatelliteTestFactory.createLoopback(satCfg, inbox)) {
            int[] hostPorts = HostTestFactory.startLoopbackServers(host);
            SatelliteTestFactory.startLoopbackServers(sat);
            SatelliteTestFactory.setHostEndpoint(sat, "127.0.0.1", hostPorts[0]);
            sat.sendHello();

            assertTrue(host.getPeerSnapshot().online());
            assertEquals("MacSatellite", host.getPeerSnapshot().nodeName());

            String payloadB64 = Base64.getEncoder().encodeToString("hive-v4-secret-drop".getBytes(StandardCharsets.UTF_8));
            Map<String, Object> drop = host.sendFileToMac("drop.bin", payloadB64);
            assertEquals(19L, drop.get("bytes"));
            Path dropped = Path.of(Json.asString(drop.get("saved_to"), ""));
            assertTrue(Files.exists(dropped));
            assertEquals("hive-v4-secret-drop", Files.readString(dropped, StandardCharsets.UTF_8));
        }
    }
}

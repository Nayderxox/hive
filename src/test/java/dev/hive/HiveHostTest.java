package dev.hive;

import dev.hive.config.HiveConfig;
import dev.hive.config.MicBackend;
import dev.hive.config.NodeRole;
import dev.hive.host.ClipboardSyncController;
import dev.hive.host.HiveHost;
import dev.hive.host.HostStatusService;
import dev.hive.host.HostTestFactory;
import dev.hive.host.PeerState;
import dev.hive.security.Security;
import dev.hive.transfer.FileTransferService;
import dev.hive.util.Json;
import java.io.IOException;
import java.net.DatagramSocket;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Tests for {@link HiveHost} atomicity, fail-closed KVM rollback, non-blocking status, clipboard, and CLI overrides. */
class HiveHostTest {
    private static final String TEST_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    void atomicUpdateConfigPreventsPartialMutationOnError(@TempDir Path tmp) throws IOException {
        Path cfgPath = tmp.resolve("host.json");
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);
        cfg.setMacSshUser("original_user");
        cfg.setPeerIp("10.0.0.10");
        cfg.save(cfgPath);

        HiveHost host = new HiveHost(cfg, cfgPath);

        Map<String, Object> badPatch = new LinkedHashMap<>();
        badPatch.put("mac_ssh_user", "new_user");
        badPatch.put("peer_ip", "8.8.8.8"); // public IP invalid

        assertThrows(IllegalArgumentException.class, () -> host.updateConfig(badPatch));

        // Neither in-memory config nor disk file may reflect the partial mutation
        assertEquals("original_user", host.getConfigSnapshot().getMacSshUser());
        assertEquals("10.0.0.10", host.getConfigSnapshot().getPeerIp());
        HiveConfig onDisk = HiveConfig.load(cfgPath, false);
        assertEquals("original_user", onDisk.getMacSshUser());
        assertEquals("10.0.0.10", onDisk.getPeerIp());

        // Unknown field rejected cleanly
        assertThrows(IllegalArgumentException.class, () -> host.updateConfig(Map.of("nonexistent", true)));
    }

    @Test
    void runtimeCliOverridesDoNotPersistToConfigFile(@TempDir Path tmp) throws IOException {
        Path cfgPath = tmp.resolve("host.json");
        HiveConfig saved = new HiveConfig();
        saved.setRole(NodeRole.HOST);
        saved.setPairToken(TEST_TOKEN);
        saved.setPeerIp("10.0.0.10");
        saved.setEnableUdpDiscovery(true);
        saved.save(cfgPath);

        HiveConfig runtimeHost = HiveMain.applyHostCliOverrides(saved, "10.0.0.99", null, 48000, true);
        assertEquals("10.0.0.99", runtimeHost.getPeerIp());
        assertEquals(48000, runtimeHost.getDashboardPort());
        assertFalse(runtimeHost.isEnableUdpDiscovery());

        // Original on-disk config untouched
        HiveConfig reloaded = HiveConfig.load(cfgPath, false);
        assertEquals("10.0.0.10", reloaded.getPeerIp());
        assertEquals(HiveConfig.DEFAULT_DASHBOARD_PORT, reloaded.getDashboardPort());
        assertTrue(reloaded.isEnableUdpDiscovery());
    }

    @Test
    void kvmFailsClosedAndCleansUpSubprocessesOnPartialFailure(@TempDir Path tmp) {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);
        cfg.setPeerIp("10.0.0.9");
        cfg.setMacSshUser("");

        // 1. Missing SSH user fails closed immediately
        HiveHost noSshHost = new HiveHost(cfg, tmp.resolve("no-ssh.json"));
        IllegalStateException ex = assertThrows(IllegalStateException.class, noSshHost::startKvmRaw);
        assertTrue(ex.getMessage().contains("Fail-closed"));

        // 2. Deskflow + SSH tunnel started, then satellite RPC fails -> BOTH processes MUST be terminated
        cfg.setMacSshUser("alex");
        List<FakeProcess> spawned = new ArrayList<>();
        HiveHost host = HostTestFactory.create(
            cfg,
            tmp.resolve("host.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> {
                if ("kvm_start".equals(method)) {
                    throw new IOException("satellite unreachable");
                }
                return Map.of("ok", true);
            },
            new FileTransferService(tmp.resolve("inbox")),
            null,
            null,
            (cmd, logFile) -> {
                FakeProcess fp = new FakeProcess(true);
                spawned.add(fp);
                return fp;
            },
            () -> "/usr/local/bin/deskflow-core",
            null,
            null,
            false,
            0L,
            0L
        );

        assertThrows(IOException.class, host::startKvmRaw);
        assertEquals(2, spawned.size());
        assertTrue(spawned.get(0).wasDestroyed(), "Deskflow server must be terminated on RPC failure");
        assertTrue(spawned.get(1).wasDestroyed(), "SSH tunnel must be terminated on RPC failure");

        // 3. Dead SSH tunnel cleans up already-started Deskflow server
        List<FakeProcess> tunnelFailProcs = new ArrayList<>();
        AtomicInteger idx = new AtomicInteger(0);
        HiveHost tunnelFailHost = HostTestFactory.create(
            cfg,
            tmp.resolve("host2.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> Map.of("ok", true),
            new FileTransferService(tmp.resolve("inbox")),
            null,
            null,
            (cmd, logFile) -> {
                // First proc (deskflow) alive, second proc (ssh tunnel) immediately dead
                FakeProcess fp = new FakeProcess(idx.getAndIncrement() == 0);
                tunnelFailProcs.add(fp);
                return fp;
            },
            () -> "/usr/local/bin/deskflow-core",
            null,
            null,
            false,
            0L,
            0L
        );
        assertThrows(IllegalStateException.class, tunnelFailHost::startKvmRaw);
        assertEquals(2, tunnelFailProcs.size());
        assertTrue(tunnelFailProcs.get(0).wasDestroyed(), "Deskflow server must be cleaned up when tunnel fails");

        // 4. Legacy deskflow-server.exe fallback must also bind strictly to 127.0.0.1
        List<List<String>> legacyCmds = new ArrayList<>();
        HiveHost legacyHost = HostTestFactory.create(
            cfg,
            tmp.resolve("host3.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> Map.of("ok", true),
            new FileTransferService(tmp.resolve("inbox")),
            null,
            null,
            (cmd, logFile) -> {
                legacyCmds.add(cmd);
                return new FakeProcess(true);
            },
            () -> "C:\\Program Files\\Deskflow\\deskflow-server.exe",
            null,
            null,
            false,
            0L,
            0L
        );
        try {
            legacyHost.startKvmRaw();
            assertEquals(2, legacyCmds.size());
            assertTrue(legacyCmds.get(0).contains("--address"));
            assertTrue(legacyCmds.get(0).contains("127.0.0.1"));
        } catch (IOException e) {
            throw new AssertionError("Legacy loopback KVM startup should succeed with fakes", e);
        } finally {
            legacyHost.stop();
        }
    }

    @Test
    void micbridgeRollsBackLocalProcessWhenSatelliteRpcFails(@TempDir Path tmp) {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);
        cfg.setPeerIp("10.0.0.9");
        cfg.setMicBackend(MicBackend.MICBRIDGE);

        List<FakeProcess> spawned = new ArrayList<>();
        HiveHost host = HostTestFactory.create(
            cfg,
            tmp.resolve("mic.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> {
                if ("mic_start".equals(method)) {
                    throw new IOException("satellite mic_start failed");
                }
                return Map.of("ok", true);
            },
            new FileTransferService(tmp.resolve("inbox")),
            null,
            null,
            (cmd, logFile) -> {
                FakeProcess fp = new FakeProcess(true);
                spawned.add(fp);
                return fp;
            },
            null,
            null,
            null,
            () -> "/usr/local/bin/micbridge",
            false,
            0L,
            0L
        );

        assertThrows(IOException.class, host::connectMic);
        assertEquals(1, spawned.size(), "micbridge subprocess must have been spawned before RPC failure");
        assertTrue(spawned.get(0).wasDestroyed(), "micbridge subprocess must be terminated on RPC failure");
        Map<String, Object> modules = Json.asMap(host.getStatus(false).get("modules"));
        assertEquals(false, modules.get("mic_active"));
        assertEquals(false, modules.get("micbridge_running"));
    }

    @Test
    void togglesDiscoveryBeaconLiveAndClearsOfflinePeerIp(@TempDir Path tmp) throws IOException {
        int freeUdpPort;
        try (DatagramSocket probe = new DatagramSocket(0)) {
            freeUdpPort = probe.getLocalPort();
        }
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);
        cfg.setDiscoveryPort(freeUdpPort);
        cfg.setEnableUdpDiscovery(false);
        cfg.setPeerIp("10.0.0.22");

        try (HiveHost host = HostTestFactory.createLoopback(cfg, tmp.resolve("udp-toggle.json"), tmp.resolve("inbox"))) {
            HostTestFactory.startLoopbackServers(host);
            assertFalse(HostTestFactory.isDiscoveryBeaconRunning(host));
            assertEquals("10.0.0.22", host.getPeerSnapshot().ip());

            host.updateConfig(Map.of("enable_udp_discovery", true));
            assertTrue(HostTestFactory.isDiscoveryBeaconRunning(host));

            host.updateConfig(Map.of("enable_udp_discovery", false));
            assertFalse(HostTestFactory.isDiscoveryBeaconRunning(host));

            // Clearing peer_ip while peer is offline must also clear PeerState.ip
            host.updateConfig(Map.of("peer_ip", ""));
            assertEquals("", host.getConfigSnapshot().getPeerIp());
            assertEquals("", host.getPeerSnapshot().ip());
        }
    }

    @Test
    void clipboardOversizedDedupAndNoRetryFlood(@TempDir Path tmp) {
        String oversized = "A".repeat(Security.MAX_CLIPBOARD_BYTES + 1024);

        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);
        cfg.setPeerIp("10.0.0.9");

        List<String> rpcMethods = new ArrayList<>();
        HiveHost host = HostTestFactory.create(
            cfg,
            tmp.resolve("clip.json"),
            () -> oversized,
            s -> { },
            (method, params, timeout) -> {
                rpcMethods.add(method);
                if ("clipboard_get".equals(method)) {
                    return Map.of("unchanged", true, "sha256", "abc");
                }
                return Map.of("ok", true);
            },
            new FileTransferService(tmp.resolve("inbox")),
            null,
            null,
            null,
            null,
            null,
            null,
            false,
            0L,
            0L
        );

        host.tickClipboardSync();
        host.tickClipboardSync();
        host.tickClipboardSync();
        assertFalse(rpcMethods.contains("clipboard_set"));
        long skipLogs = host.getLogsSnapshot().stream().filter(s -> s.contains("Skipped clipboard auto-sync")).count();
        assertEquals(1L, skipLogs);

        assertThrows(IllegalArgumentException.class, () -> host.pushClipboardToMac(oversized));
    }

    @Test
    void statusCollectionDoesNotBlockHostConfigMutationsOrLogging(@TempDir Path tmp) throws Exception {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);
        cfg.setPeerIp("10.0.0.9");

        CountDownLatch insideSlowProbe = new CountDownLatch(1);
        CountDownLatch releaseSlowProbe = new CountDownLatch(1);
        AtomicInteger probeCalls = new AtomicInteger(0);
        HostStatusService slowStatus = new HostStatusService(
            () -> "/usr/bin/usbip",
            () -> null,
            () -> null,
            () -> {
                if (probeCalls.getAndIncrement() == 0) {
                    insideSlowProbe.countDown();
                    try {
                        releaseSlowProbe.await(5L, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                return Map.of("installed", false, "running", false);
            },
            List::of
        );

        HiveHost host = HostTestFactory.create(
            cfg,
            tmp.resolve("nonblock.json"),
            () -> "",
            s -> { },
            (m, p, t) -> Map.of(),
            new FileTransferService(tmp.resolve("inbox")),
            slowStatus,
            null,
            null,
            null,
            null,
            null,
            false,
            0L,
            0L
        );

        Thread statusThread = Thread.ofVirtual().start(() -> host.getStatus(false));
        assertTrue(insideSlowProbe.await(3L, TimeUnit.SECONDS), "Slow status probe should have started");

        // While status probe is blocked on I/O, log(), handleRpc(), and updateConfig() must proceed immediately
        long t0 = System.nanoTime();
        host.log("Line1\r\nForgedLine");
        host.handleRpc("hello", Map.of("node_name", "MacBook", "rpc_port", 47821L, "bench_port", 47823L), "10.0.0.9");
        host.updateConfig(Map.of("keep_mac_awake", false));
        long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
        assertTrue(elapsedMs < 2000L, "Host operations blocked on status probe (" + elapsedMs + " ms)");

        releaseSlowProbe.countDown();
        statusThread.join(3000L);

        // Verify log forging was sanitized
        List<String> logs = host.getLogsSnapshot();
        assertTrue(logs.stream().noneMatch(l -> l.contains("\n") || l.contains("\r")));
        assertFalse(host.getConfigSnapshot().isKeepMacAwake());
    }

    @Test
    void rejectsInvalidPortsInDiscoveryAndHelloAndProtectsPeerSnapshot(@TempDir Path tmp) throws IOException {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);

        HiveHost host = new HiveHost(cfg, tmp.resolve("ports.json"));

        // Invalid port > 65535 ignored on discovery
        HostTestFactory.triggerDiscovery(
            host,
            Map.of("role", "satellite", "node_name", "MacBook", "rpc_port", 70000L, "bench_port", 47823L),
            "10.0.0.55"
        );
        assertFalse(host.getPeerSnapshot().online());

        // Invalid port > 65535 rejected on hello RPC
        assertThrows(
            IllegalArgumentException.class,
            () -> host.handleRpc(
                "hello",
                Map.of("node_name", "MacBook", "rpc_port", 70000L, "bench_port", 47823L),
                "10.0.0.55"
            )
        );

        // Valid hello populates immutable PeerSnapshot
        host.handleRpc(
            "hello",
            Map.of(
                "node_name", "MacBook",
                "rpc_port", 47821L,
                "bench_port", 47823L,
                "info", Map.of("os", "Darwin")
            ),
            "10.0.0.55"
        );
        PeerState.PeerSnapshot snap = host.getPeerSnapshot();
        assertTrue(snap.online());
        assertThrows(UnsupportedOperationException.class, () -> snap.satelliteInfo().put("hack", "yes"));
    }

    @Test
    void handleRpcAndDiscoveryEnforcePrivateLanSourceIps(@TempDir Path tmp) throws IOException {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);

        HiveHost host = new HiveHost(cfg, tmp.resolve("lan-guard.json"));
        assertThrows(IllegalArgumentException.class, () -> host.handleRpc("status", Map.of(), "8.8.8.8"));
        assertThrows(
            IllegalArgumentException.class,
            () -> host.handleRpc("file_receive", Map.of("filename", "a.txt", "content_b64", "YQ=="), "169.254.169.254")
        );

        // Discovery rejects public / link-local IPs but accepts valid private LAN satellites
        HostTestFactory.triggerDiscovery(
            host,
            Map.of("role", "satellite", "node_name", "MacBook", "rpc_port", 47821L, "bench_port", 47823L),
            "8.8.8.8"
        );
        HostTestFactory.triggerDiscovery(
            host,
            Map.of("role", "satellite", "node_name", "MacBook", "rpc_port", 47821L, "bench_port", 47823L),
            "169.254.169.254"
        );
        assertFalse(host.getPeerSnapshot().online());

        HostTestFactory.triggerDiscovery(
            host,
            Map.of("role", "satellite", "node_name", "MacBook", "rpc_port", 47821L, "bench_port", 47823L),
            "10.0.0.55"
        );
        assertTrue(host.getPeerSnapshot().online());
        assertEquals("10.0.0.55", host.getPeerSnapshot().ip());
    }

    @Test
    void clipboardPauseResumeBlocksSensitiveContentAndNeverLogsContents(@TempDir Path tmp) throws IOException {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);
        cfg.setPeerIp("10.0.0.9");
        cfg.setClipboardAutoSync(true);

        AtomicReference<String> winClip = new AtomicReference<>("");
        AtomicReference<String> writtenToWin = new AtomicReference<>("");
        AtomicReference<String> macClip = new AtomicReference<>("");
        List<String> pushedToMac = new ArrayList<>();
        List<String> rpcCalls = new ArrayList<>();

        HiveHost host = HostTestFactory.create(
            cfg,
            tmp.resolve("clip-privacy.json"),
            winClip::get,
            writtenToWin::set,
            (method, params, timeout) -> {
                rpcCalls.add(method);
                if ("clipboard_set".equals(method)) {
                    pushedToMac.add(Json.asString(params.get("text"), ""));
                    return Map.of("ok", true);
                }
                if ("clipboard_get".equals(method)) {
                    String m = macClip.get();
                    if (m.isEmpty()) {
                        return Map.of("unchanged", true);
                    }
                    return Map.of("text", m);
                }
                return Map.of("ok", true);
            },
            new FileTransferService(tmp.resolve("inbox")),
            null,
            null,
            null,
            null,
            null,
            null,
            false,
            0L,
            0L
        );

        // 1. Pause stops auto-sync immediately and does not retroactively sync text copied while paused
        Map<String, Object> pausedRes = host.pauseClipboardSync();
        assertEquals(true, pausedRes.get("paused"));
        assertTrue(host.isClipboardSyncPaused());
        winClip.set("copied_while_paused_secret_value");
        host.tickClipboardSync();
        assertTrue(rpcCalls.isEmpty());

        host.resumeClipboardSync();
        assertFalse(host.isClipboardSyncPaused());
        host.tickClipboardSync();
        assertTrue(pushedToMac.isEmpty(), "Text copied while paused must NOT sync retroactively on resume");

        // 2. Harmless text, URL, and Windows path sync normally
        for (String safeText : List.of(
            "Meeting at 3pm in room 4B",
            "https://github.com/Nayderxox/hive",
            "C:\\Users\\alice\\notes.txt"
        )) {
            winClip.set(safeText);
            host.tickClipboardSync();
            assertTrue(pushedToMac.contains(safeText), "Harmless text should sync: " + safeText);
        }

        // 3. Sensitive secrets blocked in BOTH Windows->Mac and Mac->Windows directions
        List<String> sensitiveItems = List.of(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc123",
            "ghp_1234567890abcdefghij1234567890",
            "AKIAIOSFODNN7EXAMPLE",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            TEST_TOKEN,
            "API_KEY=super_secret_value_12345",
            "4111 1111 1111 1111",
            "Kx9!mP2#qR7@wL"
        );
        int pushedBefore = pushedToMac.size();
        for (String secret : sensitiveItems) {
            assertFalse(
                ClipboardSyncController.detectSensitiveCategory(secret) == null,
                "Expected sensitive classification for secret"
            );
            winClip.set(secret);
            host.tickClipboardSync();
            assertEquals(pushedBefore, pushedToMac.size(), "Win->Mac must block sensitive clipboard");

            macClip.set(secret);
            host.tickClipboardSync();
            assertEquals("", writtenToWin.get(), "Mac->Win must block sensitive clipboard");
        }
        assertEquals(sensitiveItems.size() * 2L, host.getClipboardStatusSnapshot().skippedSensitiveCount());

        // 4. Explicit manual push/pull never log clipboard contents either
        String manualSecret = "MANUAL_SECRET_NEVER_LOGGED_98765";
        host.pushClipboardToMac(manualSecret);
        macClip.set("MAC_SECRET_NEVER_LOGGED_43210");
        host.pullClipboardFromMac();

        String allLogs = String.join("\n", host.getLogsSnapshot());
        String statusJson = Json.stringify(host.getStatus(true));
        for (String secret : sensitiveItems) {
            assertFalse(allLogs.contains(secret), "Logs leaked sensitive clipboard text");
            assertFalse(statusJson.contains(secret), "Status JSON leaked sensitive clipboard text");
        }
        assertFalse(allLogs.contains(manualSecret));
        assertFalse(allLogs.contains("MAC_SECRET_NEVER_LOGGED_43210"));
        assertFalse(allLogs.contains("copied_while_paused_secret_value"));
        assertFalse(statusJson.contains(manualSecret));
    }
}

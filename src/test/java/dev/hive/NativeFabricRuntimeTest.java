package dev.hive;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.config.HiveConfig;
import dev.hive.config.KvmTransport;
import dev.hive.config.NodeRole;
import dev.hive.config.ScreenEdge;
import dev.hive.config.WorkspaceMode;
import dev.hive.host.PeerState;
import dev.hive.host.WorkspaceController;
import dev.hive.ipc.IpcFrame;
import dev.hive.ipc.IpcMessageType;
import dev.hive.mesh.BidirectionalInputRouter;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import dev.hive.mesh.NativeFabricRuntime;
import dev.hive.protocol.HiveCrypto;
import dev.hive.protocol.RpcServer;
import dev.hive.protocol.SessionKeyExchange;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class NativeFabricRuntimeTest {
    @Test
    void x25519KeyExchangeProducesIdenticalSessionKeysOnInitiatorAndResponder(@TempDir Path tmp) throws Exception {
        String token = Security.randomHex(32);
        HiveCrypto.KeyRing ring = HiveCrypto.KeyRing.forToken(token);

        String hostId = Security.generateNodeId();
        String satId = Security.generateNodeId();
        GlobalSceneGraph hostGraph = new GlobalSceneGraph();
        hostGraph.updateNodeMonitors(hostId, java.util.List.of(
            new MonitorRect(hostId, "display-1", "Host-1", 0, 0, 1920, 1080, 0.0, 0.0, 597.0, 336.0, 1.0, 60, true, false)
        ));
        BidirectionalInputRouter hostRouter = new BidirectionalInputRouter(hostId, hostGraph, true);
        GlobalSceneGraph satGraph = new GlobalSceneGraph();
        satGraph.updateNodeMonitors(satId, java.util.List.of(
            new MonitorRect(satId, "display-1", "Sat-1", 0, 0, 1920, 1080, 0.0, 0.0, 597.0, 336.0, 1.0, 60, true, false)
        ));
        BidirectionalInputRouter satRouter = new BidirectionalInputRouter(satId, satGraph, true);

        AtomicReference<SessionKeyExchange.SessionKeys> responderKeys = new AtomicReference<>();

        try (
            NativeFabricRuntime hostRuntime = new NativeFabricRuntime(
                hostId, "HostPC", token, ring, hostGraph, hostRouter, true, tmp.resolve("host"), msg -> {}
            );
            NativeFabricRuntime satRuntime = new NativeFabricRuntime(
                satId, "MacSat", token, ring, satGraph, satRouter, true, tmp.resolve("sat"), msg -> {}
            )
        ) {
            RpcServer satRpc = new RpcServer("127.0.0.1", 0, token, (method, params, peerIp) -> {
                if ("mesh_key_exchange".equals(method)) {
                    Map<String, Object> res = satRuntime.handleMeshKeyExchange(params, peerIp);
                    assertTrue(res.containsKey("eph_pub_b64"), "Responder must send eph_pub_b64");
                    responderKeys.set(satRuntime.getPeerSession(hostId));
                    return res;
                }
                return Map.of();
            }, 100, 10000, true);
            satRpc.start();
            try {
                SessionKeyExchange.SessionKeys initiatorKeys = hostRuntime.initiateNativeUdpKvm(
                    "127.0.0.1", satRpc.getPort(), satId
                );
                assertNotNull(responderKeys.get());
                assertEquals(initiatorKeys.sessionIdHex(), responderKeys.get().sessionIdHex());
                assertArrayEquals(initiatorKeys.inputKey32(), responderKeys.get().inputKey32());
                assertArrayEquals(initiatorKeys.mediaKey32(), responderKeys.get().mediaKey32());
            } finally {
                satRpc.close();
            }
        }
    }

    @Test
    void workspaceControllerHonoursKvmTransportSelectionAndFallback(@TempDir Path tmp) throws Exception {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPeerIp("10.0.0.25");
        cfg.setMacSshUser("nayder");
        cfg.setKvmTransport(KvmTransport.NATIVE_UDP);

        PeerState.PeerSnapshot snap = new PeerState.PeerSnapshot(
            "MacBook", "10.0.0.25", 47821, 47823, true, 0.5, Map.of("node_id", Security.generateNodeId())
        );

        WorkspaceController controller = new WorkspaceController(
            cfg::copy,
            () -> snap,
            (method, params, timeoutSec) -> Map.of("started", true, "healthy", true),
            () -> {},
            msg -> {},
            tmp,
            (cmd, stdin, timeout) -> new dev.hive.util.ProcessUtil.CommandResult(0, "", ""),
            (cmd, log) -> new FakeProcess(true),
            () -> "deskflow-core",
            names -> Map.of("installed", false, "running", false),
            true,
            0L,
            0L,
            1,
            0L
        );

        // NATIVE_UDP without ready native engine must fail closed
        assertThrows(IllegalStateException.class, controller::startKvmRaw);

        // AUTO without ready native engine falls back to Deskflow + SSH
        cfg.setKvmTransport(KvmTransport.AUTO);
        Map<String, Object> autoRes = controller.startKvmRaw();
        assertEquals("deskflow_ssh", autoRes.get("transport"));
        assertEquals("deskflow_ssh", controller.getActiveKvmTransport());
        assertEquals(WorkspaceMode.KVM, controller.getStatusSnapshot().mode());

        // Stop returns to standalone and resets active transport
        controller.setMode(WorkspaceMode.STANDALONE);
        assertEquals("none", controller.getActiveKvmTransport());
        assertFalse(controller.isKvmRunning());
    }

    @Test
    void hiveConfigFromMapDeserializesNewFieldsWithoutNativeEnginePath(@TempDir Path tmp) throws Exception {
        Map<String, Object> raw = new LinkedHashMap<>();
        raw.put("pair_token", Security.randomHex(32));
        raw.put("kvm_transport", "native_udp");
        raw.put("deskflow_clipboard_sync", false);
        raw.put("deskflow_switch_delay_ms", 125);
        raw.put("tiler_enabled", true);

        Path confPath = tmp.resolve("config.json");
        Files.writeString(confPath, Json.stringifyPretty(raw), StandardCharsets.UTF_8);

        HiveConfig reloaded = HiveConfig.load(confPath, false);
        assertEquals(KvmTransport.NATIVE_UDP, reloaded.getKvmTransport());
        assertFalse(reloaded.isDeskflowClipboardSync());
        assertEquals(125, reloaded.getDeskflowSwitchDelayMs());
        assertTrue(reloaded.isTilerEnabled());
    }

    @Test
    void meshKeyExchangePopulatesBidirectionalSceneGraphMonitors(@TempDir Path tmp) throws Exception {
        String token = Security.randomHex(32);
        HiveCrypto.KeyRing ring = HiveCrypto.KeyRing.forToken(token);

        String hostId = Security.generateNodeId();
        String satId = Security.generateNodeId();
        GlobalSceneGraph hostGraph = new GlobalSceneGraph();
        hostGraph.updateNodeMonitors(hostId, java.util.List.of(
            new MonitorRect(hostId, "display-1", "Host-1", 0, 0, 1920, 1080, 0.0, 0.0, 597.0, 336.0, 1.0, 60, true, false)
        ));
        BidirectionalInputRouter hostRouter = new BidirectionalInputRouter(hostId, hostGraph, true);
        GlobalSceneGraph satGraph = new GlobalSceneGraph();
        satGraph.updateNodeMonitors(satId, java.util.List.of(
            new MonitorRect(satId, "display-1", "Sat-1", 0, 0, 1920, 1080, 0.0, 0.0, 597.0, 336.0, 1.0, 60, true, false)
        ));
        BidirectionalInputRouter satRouter = new BidirectionalInputRouter(satId, satGraph, true);

        try (
            NativeFabricRuntime hostRuntime = new NativeFabricRuntime(
                hostId, "HostPC", token, ring, hostGraph, hostRouter, true, tmp.resolve("host"), msg -> {}
            );
            NativeFabricRuntime satRuntime = new NativeFabricRuntime(
                satId, "MacSat", token, ring, satGraph, satRouter, true, tmp.resolve("sat"), msg -> {}
            )
        ) {
            RpcServer satRpc = new RpcServer("127.0.0.1", 0, token, (method, params, peerIp) -> {
                if ("mesh_key_exchange".equals(method)) {
                    return satRuntime.handleMeshKeyExchange(params, peerIp);
                }
                return Map.of();
            }, 100, 10000, true);
            satRpc.start();
            try {
                hostRuntime.initiateNativeUdpKvm("127.0.0.1", satRpc.getPort(), satId, ScreenEdge.RIGHT);

                Optional<GlobalSceneGraph.EdgeCrossingResult> winToMac = hostGraph.resolveEdgeCrossing(
                    hostId, "display-1", ScreenEdge.RIGHT, 0.5
                );
                assertTrue(winToMac.isPresent(), "Windows -> Mac edge crossing should resolve");
                assertEquals(satId, winToMac.get().targetNodeId());

                Optional<GlobalSceneGraph.EdgeCrossingResult> macToWin = satGraph.resolveEdgeCrossing(
                    satId, "display-1", ScreenEdge.LEFT, 0.5
                );
                assertTrue(macToWin.isPresent(), "Mac -> Windows edge crossing should resolve");
                assertEquals(hostId, macToWin.get().targetNodeId());
            } finally {
                satRpc.close();
            }
        }
    }

    @Test
    void returnEdgeHandbackFromSinkResetsSatelliteAndHostToIdle(@TempDir Path tmp) throws Exception {
        String token = Security.randomHex(32);
        HiveCrypto.KeyRing ring = HiveCrypto.KeyRing.forToken(token);

        String hostId = Security.generateNodeId();
        String satId = Security.generateNodeId();
        GlobalSceneGraph hostGraph = new GlobalSceneGraph();
        hostGraph.updateNodeMonitors(hostId, java.util.List.of(
            new MonitorRect(hostId, "display-1", "Host-1", 0, 0, 1920, 1080, 0.0, 0.0, 597.0, 336.0, 1.0, 60, true, false)
        ));
        BidirectionalInputRouter hostRouter = new BidirectionalInputRouter(hostId, hostGraph, true);
        GlobalSceneGraph satGraph = new GlobalSceneGraph();
        satGraph.updateNodeMonitors(satId, java.util.List.of(
            new MonitorRect(satId, "display-1", "Sat-1", 0, 0, 1920, 1080, 0.0, 0.0, 597.0, 336.0, 1.0, 60, true, false)
        ));
        BidirectionalInputRouter satRouter = new BidirectionalInputRouter(satId, satGraph, true);

        try (
            NativeFabricRuntime hostRuntime = new NativeFabricRuntime(
                hostId, "HostPC", token, ring, hostGraph, hostRouter, true, tmp.resolve("host"), msg -> {}
            );
            NativeFabricRuntime satRuntime = new NativeFabricRuntime(
                satId, "MacSat", token, ring, satGraph, satRouter, true, tmp.resolve("sat"), msg -> {}
            )
        ) {
            RpcServer hostRpc = new RpcServer("127.0.0.1", 0, token, (method, params, peerIp) -> {
                if ("mesh_input_activate".equals(method)) {
                    return hostRuntime.handleInputActivate(params);
                }
                return Map.of();
            }, 100, 10000, true);
            RpcServer satRpc = new RpcServer("127.0.0.1", 0, token, (method, params, peerIp) -> {
                if ("mesh_key_exchange".equals(method)) {
                    return satRuntime.handleMeshKeyExchange(params, peerIp);
                }
                return Map.of();
            }, 100, 10000, true);
            hostRpc.start();
            satRpc.start();
            try {
                hostRuntime.initiateNativeUdpKvm("127.0.0.1", satRpc.getPort(), satId, ScreenEdge.RIGHT);
                satRuntime.registerPeerEndpoint(hostId, "127.0.0.1", hostRpc.getPort());

                // Simulate active KVM: host in capture, satellite in sink
                Optional<GlobalSceneGraph.EdgeCrossingResult> crossing = hostRouter.handleEdgeHit(
                    hostId, "display-1", ScreenEdge.RIGHT, 0.5, null
                );
                assertTrue(crossing.isPresent());
                assertEquals("capture", hostRouter.getStateSnapshot().get("local_mode"));
                satRouter.activateSink(hostId, "display-1", null);
                assertEquals("sink", satRouter.getStateSnapshot().get("local_mode"));

                // Satellite hits left return edge -> both must return to idle
                byte[] edgePayload = "{\"edge\":\"left\",\"normalized_pos\":0.5}".getBytes(StandardCharsets.UTF_8);
                satRuntime.onIpcEvent(new IpcFrame(IpcMessageType.INPUT_EDGE_HIT, 0, edgePayload));

                assertEquals("idle", satRouter.getStateSnapshot().get("local_mode"));
                assertEquals("idle", hostRouter.getStateSnapshot().get("local_mode"));
            } finally {
                satRpc.close();
                hostRpc.close();
            }
        }
    }

    @Test
    void setTilerEnabledSuppliesDefaultHiveConfWhenMissing(@TempDir Path tmp) throws Exception {
        String token = Security.randomHex(32);
        HiveCrypto.KeyRing ring = HiveCrypto.KeyRing.forToken(token);
        String hostId = Security.generateNodeId();
        GlobalSceneGraph graph = new GlobalSceneGraph();
        BidirectionalInputRouter router = new BidirectionalInputRouter(hostId, graph, true);

        try (
            NativeFabricRuntime runtime = new NativeFabricRuntime(
                hostId, "HostPC", token, ring, graph, router, true, tmp.resolve("cfg"), msg -> {}
            )
        ) {
            assertEquals("", runtime.getLayoutConfigText());
            Map<String, Object> res = runtime.setTilerEnabled(true);
            assertEquals(true, res.get("enabled"));
            String conf = runtime.getLayoutConfigText();
            assertFalse(conf.isBlank(), "Default hive.conf must be generated when tiler is enabled");
            assertTrue(conf.contains("general {"), "Default hive.conf should contain general block");
            assertTrue(conf.contains("gaps_in"), "Default hive.conf should contain gaps_in");
        }
    }
}

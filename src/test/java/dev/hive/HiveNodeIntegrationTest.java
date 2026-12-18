package dev.hive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.config.HiveConfig;
import dev.hive.config.NodeRole;
import dev.hive.launcher.AppEntry;
import dev.hive.launcher.MirroredNotification;
import dev.hive.mesh.HiveNode;
import dev.hive.mesh.LeaderElection;
import dev.hive.mesh.MonitorRect;
import dev.hive.mesh.NodeInfo;
import dev.hive.protocol.SessionKeyExchange;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

final class HiveNodeIntegrationTest {
    private static final String TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    void threeLoopbackMeshNodesConnectExchangeKeysElectLeaderAndReplicateTopology() throws Exception {
        AtomicLong clock = new AtomicLong(1_000_000_000L);

        HiveConfig cfgA = new HiveConfig();
        cfgA.setRole(NodeRole.PEER);
        cfgA.setNodeId("0000000000000001");
        cfgA.setNodeName("Node-A");
        cfgA.setPairToken(TOKEN);

        HiveConfig cfgB = new HiveConfig();
        cfgB.setRole(NodeRole.PEER);
        cfgB.setNodeId("0000000000000002");
        cfgB.setNodeName("Node-B");
        cfgB.setPairToken(TOKEN);

        HiveConfig cfgC = new HiveConfig();
        cfgC.setRole(NodeRole.PEER);
        cfgC.setNodeId("0000000000000003");
        cfgC.setNodeName("Node-C");
        cfgC.setPairToken(TOKEN);

        try (
            HiveNode nodeA = new HiveNode(cfgA, true, clock::get, false);
            HiveNode nodeB = new HiveNode(cfgB, true, clock::get, false);
            HiveNode nodeC = new HiveNode(cfgC, true, clock::get, false)
        ) {
            int[] portsA = nodeA.startLoopbackServers();
            int[] portsB = nodeB.startLoopbackServers();
            int[] portsC = nodeC.startLoopbackServers();

            SessionKeyExchange.SessionKeys kAb = nodeA.connectPeer("127.0.0.1", portsB[0]);
            SessionKeyExchange.SessionKeys kAc = nodeA.connectPeer("127.0.0.1", portsC[0]);
            SessionKeyExchange.SessionKeys kBc = nodeB.connectPeer("127.0.0.1", portsC[0]);

            assertTrue(SessionKeyExchange.verifySessionId(
                kAb.sessionIdHex(),
                nodeB.getSessionKeys("0000000000000001").orElseThrow().sessionIdHex()
            ));
            assertTrue(SessionKeyExchange.verifySessionId(
                kAc.sessionIdHex(),
                nodeC.getSessionKeys("0000000000000001").orElseThrow().sessionIdHex()
            ));
            assertTrue(SessionKeyExchange.verifySessionId(
                kBc.sessionIdHex(),
                nodeC.getSessionKeys("0000000000000002").orElseThrow().sessionIdHex()
            ));

            LeaderElection.ElectionSnapshot snapA = nodeA.tickElection();
            assertTrue(snapA.localLeader());
            assertEquals("0000000000000001", snapA.leaderNodeId());

            MonitorRect monA = new MonitorRect(
                "0000000000000001", "disp-1", "Main", 0, 0, 2560, 1440,
                0.0, 0.0, 597.0, 336.0, 1.0, 144, true, false
            );
            nodeA.updateLocalMonitors(List.of(monA));
            long revB = nodeA.pushTopologyToPeer("127.0.0.1", portsB[0]);
            long revC = nodeA.pushTopologyToPeer("127.0.0.1", portsC[0]);

            assertEquals(1L, revB);
            assertEquals(1L, revC);
            assertEquals(1, nodeB.allMonitorsSnapshot().size());
            assertEquals(1, nodeC.allMonitorsSnapshot().size());
        }
    }

    @Test
    void enforcesPeerIpValidationHelloFilteringAndAntiReflection() throws Exception {
        AtomicLong clock = new AtomicLong(1_000_000_000L);
        HiveConfig cfgA = new HiveConfig();
        cfgA.setRole(NodeRole.PEER);
        cfgA.setNodeId("0000000000000001");
        cfgA.setNodeName("Node-A");
        cfgA.setPairToken(TOKEN);

        try (HiveNode nodeA = new HiveNode(cfgA, true, clock::get, false)) {
            int[] portsA = nodeA.startLoopbackServers();

            // Disallowed public IP rejected at top of handleRpc
            assertThrows(IllegalArgumentException.class, () -> nodeA.handleRpc("status", Map.of(), "8.8.8.8"));
            assertThrows(IllegalArgumentException.class, () -> nodeA.handleRpc("status", Map.of(), "169.254.169.254"));

            // handleMeshHello uses validated peerIp as primaryIp and filters disallowed candidate_ips
            nodeA.handleRpc(
                "mesh_hello",
                Map.of(
                    "node_id", "0000000000000002",
                    "node_name", "Peer-2",
                    "primary_ip", "8.8.8.8",
                    "candidate_ips", List.of("8.8.8.8", "10.0.0.5", "127.0.0.1"),
                    "rpc_port", 47821,
                    "bench_port", 47823,
                    "udp_media_port", 0,
                    "udp_input_port", 48001
                ),
                "127.0.0.1"
            );
            NodeInfo peer2 = nodeA.getOnlinePeers().stream()
                .filter(p -> p.nodeId().equals("0000000000000002"))
                .findFirst()
                .orElseThrow();
            assertEquals("127.0.0.1", peer2.primaryIp());
            assertEquals(List.of("10.0.0.5", "127.0.0.1"), peer2.candidateIps());

            // Invalid ports in mesh_hello are rejected
            assertThrows(IllegalArgumentException.class, () -> nodeA.handleRpc(
                "mesh_hello",
                Map.of("node_id", "0000000000000003", "rpc_port", 0, "bench_port", 47823),
                "127.0.0.1"
            ));
            assertThrows(IllegalArgumentException.class, () -> nodeA.handleRpc(
                "mesh_hello",
                Map.of("node_id", "0000000000000003", "rpc_port", 47821, "bench_port", 47823, "udp_media_port", 70000),
                "127.0.0.1"
            ));

            // Anti-reflection: calling our own RpcServer uses rpcServer.getInstanceId() and is rejected
            assertThrows(IOException.class, () -> nodeA.connectPeer("127.0.0.1", portsA[0]));
        }
    }

    @Test
    void twoLoopbackNodesSyncAppCatalogRejectSpoofedNodeIdAndMirrorDismissNotifications() throws Exception {
        HiveConfig cfgA = new HiveConfig();
        cfgA.setRole(NodeRole.PEER);
        cfgA.setNodeId("aaaa1111bbbb2222");
        cfgA.setNodeName("Node-A");
        cfgA.setPairToken(TOKEN);

        HiveConfig cfgB = new HiveConfig();
        cfgB.setRole(NodeRole.PEER);
        cfgB.setNodeId("cccc3333dddd4444");
        cfgB.setNodeName("Node-B");
        cfgB.setPairToken(TOKEN);

        try (HiveNode nodeA = new HiveNode(cfgA, true, System::nanoTime, false);
             HiveNode nodeB = new HiveNode(cfgB, true, System::nanoTime, false)) {
            int[] portsA = nodeA.startLoopbackServers();
            int[] portsB = nodeB.startLoopbackServers();

            nodeA.publishLocalApps(List.of(
                new AppEntry("mac:safari", "aaaa1111bbbb2222", "Darwin", "Safari", "/Applications/Safari.app", "browser", List.of(), true)
            ));
            nodeB.publishLocalApps(List.of(
                new AppEntry("win:notepad", "cccc3333dddd4444", "Windows", "Notepad", "C:\\Windows\\notepad.exe", "editor", List.of(), true)
            ));

            long revA = nodeA.syncAppIndexWithPeer("127.0.0.1", portsB[0]);
            assertTrue(revA >= 1L);
            assertTrue(nodeA.getAppIndex().findById("win:notepad").isPresent());
            assertTrue(nodeB.getAppIndex().findById("mac:safari").isPresent());

            // Spoofed node_id inside mesh_app_index_sync is rejected
            assertThrows(IllegalArgumentException.class, () -> nodeA.handleRpc(
                "mesh_app_index_sync",
                Map.of(
                    "node_id", "cccc3333dddd4444",
                    "apps", List.of(
                        new AppEntry("mac:evil", "aaaa1111bbbb2222", "Darwin", "Evil", "/Applications/Evil.app", "app", List.of(), true).toMap()
                    )
                ),
                "127.0.0.1"
            ));

            // Mirror notification with OTP over HIVE_V5 RPC (dryRun=true) and verify redaction + dismiss
            MirroredNotification notif = new MirroredNotification(
                "rpc-notif-1",
                "aaaa1111bbbb2222",
                "Node-A",
                "Auth",
                "Login",
                "Your OTP code is 918273",
                "normal",
                12345L,
                false,
                false,
                false
            );
            Map<String, Object> pushed = nodeA.pushNotificationToPeer("127.0.0.1", portsB[0], notif, true);
            assertEquals(Boolean.TRUE, pushed.get("redacted"));
            assertEquals(1, nodeB.getNotificationService().listActive(false).size());

            Map<String, Object> dismissed = nodeA.dismissNotificationOnPeer("127.0.0.1", portsB[0], "rpc-notif-1");
            assertEquals(Boolean.TRUE, dismissed.get("dismissed"));
            assertEquals(0, nodeB.getNotificationService().listActive(false).size());

            // Task 6C: End-to-end lazy virtual file drag-and-drop across 2 loopback peers
            java.nio.file.Path dragDir = java.nio.file.Files.createTempDirectory("hive-vfs-it-");
            java.nio.file.Path dragFile = dragDir.resolve("shared_model.bin");
            byte[] dragBytes = new byte[96 * 1024];
            for (int i = 0; i < dragBytes.length; i++) {
                dragBytes[i] = (byte) ((i * 13 + 3) & 0xFF);
            }
            java.nio.file.Files.write(dragFile, dragBytes);

            dev.hive.ipc.VirtualFileStubSpec stubSpec = nodeA.exportFileForDrag(dragFile, 32_768);
            Map<String, Object> offered = nodeA.offerVirtualFileToPeer("127.0.0.1", portsB[0], stubSpec);
            assertEquals("stub_ready", offered.get("state"));

            byte[] midRead = nodeB.fetchVirtualFileRangeFromPeer(
                "127.0.0.1",
                portsA[0],
                stubSpec.stubId(),
                35_000L,
                8_000
            );
            org.junit.jupiter.api.Assertions.assertArrayEquals(
                java.util.Arrays.copyOfRange(dragBytes, 35_000, 43_000),
                midRead
            );

            // Task 6C hardening: remote mesh_vfs_revoke must NOT revoke local exports on A
            Map<String, Object> remoteRevoke = nodeA.handleRpc(
                "mesh_vfs_revoke",
                Map.of("stub_id", stubSpec.stubId()),
                "127.0.0.1"
            );
            assertEquals(Boolean.FALSE, remoteRevoke.get("removed"));
            // Local export on A is still intact and readable
            assertEquals(8192, nodeA.getLazyFileBroker().readExportedChunk(stubSpec.stubId(), 0L, 8192).data().length);

            // Task 6C hardening: chunk sha256_hex mismatch must be rejected
            try (dev.hive.protocol.RpcServer badChunkServer = new dev.hive.protocol.RpcServer(
                "127.0.0.1",
                0,
                TOKEN,
                (method, params, peerIp) -> {
                    byte[] zeros = new byte[4096];
                    Map<String, Object> res = new java.util.LinkedHashMap<>();
                    res.put("stub_id", "bad-sha-stub");
                    res.put("offset", 0L);
                    res.put("data_b64", java.util.Base64.getEncoder().encodeToString(zeros));
                    res.put("sha256_hex", "0".repeat(64));
                    res.put("eof", true);
                    return res;
                }
            )) {
                badChunkServer.start();
                nodeB.getLazyFileBroker().dropRemoteStub(new dev.hive.ipc.VirtualFileStubSpec(
                    "bad-sha-stub",
                    "0000000000000001",
                    "corrupt.bin",
                    4096L,
                    4096,
                    "",
                    "application/octet-stream",
                    true
                ));
                assertThrows(java.io.IOException.class, () -> nodeB.fetchVirtualFileRangeFromPeer(
                    "127.0.0.1",
                    badChunkServer.getPort(),
                    "bad-sha-stub",
                    0L,
                    4096
                ));
            }

            // Revoke export on A and verify subsequent remote range read fails
            assertTrue(nodeA.getLazyFileBroker().revokeExport(stubSpec.stubId()));
            assertThrows(java.io.IOException.class, () -> nodeB.fetchVirtualFileRangeFromPeer(
                "127.0.0.1",
                portsA[0],
                stubSpec.stubId(),
                0L,
                1024
            ));
        }
    }
}

package dev.hive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.config.HiveConfig;
import dev.hive.config.NodeRole;
import dev.hive.config.ScreenEdge;
import dev.hive.dashboard.BootstrapTokenStore;
import dev.hive.dashboard.DashboardServer;
import dev.hive.host.HiveHost;
import dev.hive.host.HostTestFactory;
import dev.hive.mesh.BidirectionalInputRouter;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import dev.hive.transfer.FileTransferService;
import dev.hive.util.Json;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class BidirectionalInputRouterAndTopologyTest {
    private static final String TEST_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    void bidirectionalRouterTracksCaptureAndSinkTransitions() throws Exception {
        GlobalSceneGraph graph = new GlobalSceneGraph();
        String nodeA = "0000000000000001";
        String nodeB = "0000000000000002";
        graph.updateNodeMonitors(nodeA, List.of(new MonitorRect(
            nodeA, "win-1", "Windows", 0, 0, 2560, 1440, 0.0, 0.0, 597.0, 336.0, 1.0, 144, true, false
        )));
        graph.updateNodeMonitors(nodeB, List.of(new MonitorRect(
            nodeB, "mac-1", "MacBook", 2560, 0, 3024, 1964, 597.0, 0.0, 345.0, 223.0, 2.0, 120, true, false
        )));

        BidirectionalInputRouter router = new BidirectionalInputRouter(nodeA, graph, true);

        Optional<GlobalSceneGraph.EdgeCrossingResult> toMac = router.handleEdgeHit(
            nodeA, "win-1", ScreenEdge.RIGHT, 0.5
        );
        assertTrue(toMac.isPresent());
        assertEquals(nodeB, toMac.get().targetNodeId());
        assertEquals("capture", router.getStateSnapshot().get("local_mode"));

        Optional<GlobalSceneGraph.EdgeCrossingResult> backToWin = router.handleEdgeHit(
            nodeB, "mac-1", ScreenEdge.LEFT, 0.5
        );
        assertTrue(backToWin.isPresent());
        assertEquals(nodeA, backToWin.get().targetNodeId());
        assertEquals("idle", router.getStateSnapshot().get("local_mode"));
        assertEquals(2L, router.getStateSnapshot().get("transition_count"));
    }

    @Test
    void dashboardTopologyEndpointsUpdateAndResolveEdges(@TempDir Path tmp) throws Exception {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setNodeName("WinHost");
        cfg.setPairToken(TEST_TOKEN);
        cfg.setPeerIp("10.0.0.22");

        HiveHost host = HostTestFactory.create(
            cfg,
            tmp.resolve("host.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> Map.of("ok", true),
            new FileTransferService(tmp.resolve("inbox")),
            null,
            null,
            null,
            null,
            null,
            null,
            false,
            10L,
            10L
        );

        try (DashboardServer server = new DashboardServer(host, 0, new BootstrapTokenStore())) {
            int port = server.start();
            HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(2))
                .build();
            String cookie = DashboardServer.SESSION_COOKIE_NAME + "=" + server.getSessionToken();

            HttpResponse<String> getTopo = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/topology"))
                    .header("Cookie", cookie)
                    .header(DashboardServer.CSRF_HEADER_NAME, server.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, getTopo.statusCode());
            Map<String, Object> topoMap = Json.parseObject(getTopo.body());
            assertTrue(topoMap.containsKey("scene_graph"));
            assertTrue(topoMap.containsKey("input_router"));

            String peerId = "0000000000000002";
            String updateBody = Json.stringify(Map.of(
                "node_id", peerId,
                "monitors", List.of(new MonitorRect(
                    peerId,
                    "mac-main",
                    "MacBook Pro",
                    1920,
                    0,
                    3024,
                    1964,
                    597.0,
                    0.0,
                    345.0,
                    223.0,
                    2.0,
                    120,
                    true,
                    false
                ).toMap())
            ));

            HttpResponse<String> postMonitors = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/topology/monitors"))
                    .header("Cookie", cookie)
                    .header(DashboardServer.CSRF_HEADER_NAME, server.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .header("Origin", "http://127.0.0.1:" + port)
                    .POST(HttpRequest.BodyPublishers.ofString(updateBody))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, postMonitors.statusCode());

            Map<String, Object> updatedGraph = Json.asMap(Json.parseObject(postMonitors.body()).get("scene_graph"));
            Map<String, Object> nodes = Json.asMap(updatedGraph.get("nodes"));
            assertTrue(nodes.containsKey(peerId));

            String localId = cfg.getNodeId();
            Map<String, Object> routerSnap = Json.asMap(topoMap.get("input_router"));
            assertEquals(localId, routerSnap.get("local_node_id"));
            assertEquals("display-1", routerSnap.get("active_display_id"));

            String edgeTestBody = Json.stringify(Map.of(
                "src_node_id", localId,
                "src_display_id", "display-1",
                "edge", "right",
                "norm_pos", 0.5
            ));
            HttpResponse<String> postEdge = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/topology/edge-test"))
                    .header("Cookie", cookie)
                    .header(DashboardServer.CSRF_HEADER_NAME, server.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .header("Origin", "http://127.0.0.1:" + port)
                    .POST(HttpRequest.BodyPublishers.ofString(edgeTestBody))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, postEdge.statusCode());
            Map<String, Object> edgeResp = Json.parseObject(postEdge.body());
            assertEquals(Boolean.TRUE, edgeResp.get("matched"));
            assertEquals(peerId, edgeResp.get("target_node_id"));

            // Mismatched MonitorRect.node_id must return 400
            String mismatchedBody = Json.stringify(Map.of(
                "node_id", peerId,
                "monitors", List.of(new MonitorRect(
                    localId,
                    "wrong-node",
                    "Spoofed",
                    0,
                    0,
                    1920,
                    1080,
                    0.0,
                    0.0,
                    500.0,
                    300.0,
                    1.0,
                    60,
                    true,
                    false
                ).toMap())
            ));
            HttpResponse<String> badMonitors = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/topology/monitors"))
                    .header("Cookie", cookie)
                    .header(DashboardServer.CSRF_HEADER_NAME, server.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .header("Origin", "http://127.0.0.1:" + port)
                    .POST(HttpRequest.BodyPublishers.ofString(mismatchedBody))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(400, badMonitors.statusCode());

            // Toggle sink mode -> sink -> idle, and 400 on invalid mode
            String sinkBody = Json.stringify(Map.of(
                "mode", "sink",
                "peer_node_id", peerId,
                "display_id", "display-1"
            ));
            HttpResponse<String> sinkResp = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/topology/sink-toggle"))
                    .header("Cookie", cookie)
                    .header(DashboardServer.CSRF_HEADER_NAME, server.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .header("Origin", "http://127.0.0.1:" + port)
                    .POST(HttpRequest.BodyPublishers.ofString(sinkBody))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, sinkResp.statusCode());
            Map<String, Object> sinkRouter = Json.asMap(Json.parseObject(sinkResp.body()).get("input_router"));
            assertEquals("sink", sinkRouter.get("local_mode"));

            String idleBody = Json.stringify(Map.of("mode", "idle"));
            HttpResponse<String> idleResp = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/topology/sink-toggle"))
                    .header("Cookie", cookie)
                    .header(DashboardServer.CSRF_HEADER_NAME, server.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .header("Origin", "http://127.0.0.1:" + port)
                    .POST(HttpRequest.BodyPublishers.ofString(idleBody))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, idleResp.statusCode());
            Map<String, Object> idleRouter = Json.asMap(Json.parseObject(idleResp.body()).get("input_router"));
            assertEquals("idle", idleRouter.get("local_mode"));

            String badModeBody = Json.stringify(Map.of("mode", "invalid_mode"));
            HttpResponse<String> badModeResp = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/topology/sink-toggle"))
                    .header("Cookie", cookie)
                    .header(DashboardServer.CSRF_HEADER_NAME, server.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .header("Origin", "http://127.0.0.1:" + port)
                    .POST(HttpRequest.BodyPublishers.ofString(badModeBody))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(400, badModeResp.statusCode());
        }
    }

    @Test
    void mergeRemoteSnapshotDropsNodeExceedingMaxMonitorsPerNode() {
        GlobalSceneGraph graph = new GlobalSceneGraph();
        String nodeId = "0000000000000002";
        List<Map<String, Object>> oversized = new java.util.ArrayList<>();
        for (int i = 0; i < GlobalSceneGraph.MAX_MONITORS_PER_NODE + 1; i++) {
            oversized.add(new MonitorRect(
                nodeId,
                "disp-" + i,
                "Display " + i,
                i * 1920,
                0,
                1920,
                1080,
                i * 500.0,
                0.0,
                500.0,
                300.0,
                1.0,
                60,
                i == 0,
                false
            ).toMap());
        }
        graph.mergeRemoteSnapshot(Map.of(
            "revision", 10L,
            "nodes", Map.of(nodeId, oversized)
        ));
        assertTrue(graph.allMonitorsSnapshot().isEmpty());
    }
}

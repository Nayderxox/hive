package dev.hive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.ipc.LayoutWindowSpec;
import dev.hive.ipc.NativeEngineLocator;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.layout.HiveConfLoader;
import dev.hive.layout.LayoutCoordinator;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import dev.hive.mesh.WindowTeleportCoordinator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LayoutCoordinatorTest {
    private static final String MAC_NODE = "aaaa1111bbbb2222";
    private static final String WIN_NODE = "cccc3333dddd4444";

    @TempDir
    Path tempDir;

    @Test
    void hiveConfLoaderCreatesDefaultsAndRejectsOversizedAndSymlinks() throws Exception {
        Path confPath = tempDir.resolve(".hive").resolve("hive.conf");
        String created = HiveConfLoader.load(confPath, true);
        assertTrue(created.contains("layout = dwindle"));
        assertTrue(Files.isRegularFile(confPath));

        String reloaded = HiveConfLoader.load(confPath, false);
        assertEquals(created, reloaded);

        Path bigFile = tempDir.resolve("huge.conf");
        Files.writeString(bigFile, "#".repeat(HiveConfLoader.MAX_CONF_BYTES + 1));
        assertThrows(java.io.IOException.class, () -> HiveConfLoader.load(bigFile, false));

        Path linkPath = tempDir.resolve("link.conf");
        try {
            Files.createSymbolicLink(linkPath, confPath);
        } catch (UnsupportedOperationException | java.io.IOException ignored) {
            return;
        }
        assertThrows(SecurityException.class, () -> HiveConfLoader.load(linkPath, false));
    }

    @Test
    void layoutWindowSpecValidatesBounds() {
        LayoutWindowSpec valid = new LayoutWindowSpec("w1", MAC_NODE, "mac-main", 1, false, false, false, 42L, true);
        assertEquals("w1", valid.windowId());
        assertEquals(1, valid.workspaceId());
        assertEquals(42L, valid.nativeHandle());

        assertThrows(IllegalArgumentException.class, () ->
            new LayoutWindowSpec("", MAC_NODE, "mac-main", 1, false, false, false, 0L, true));
        assertThrows(IllegalArgumentException.class, () ->
            new LayoutWindowSpec("w1", MAC_NODE, "mac-main", 0, false, false, false, 0L, true));
        assertThrows(IllegalArgumentException.class, () ->
            new LayoutWindowSpec("w1", MAC_NODE, "mac-main", 100, false, false, false, 0L, true));
        assertThrows(IllegalArgumentException.class, () ->
            new LayoutWindowSpec("w1", MAC_NODE, "mac-main", 1, false, false, false, -1L, true));
    }

    @Test
    void liveLayoutIpcAndCrossMonitorEdgeEscape() throws Exception {
        Optional<Path> engineOpt = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(engineOpt.isPresent(), "hive-engine binary required");

        Path sockDir = tempDir.resolve("sock");
        try (NativeEngineSupervisor sup = new NativeEngineSupervisor(engineOpt.get(), sockDir, new long[]{50L})) {
            sup.start();

            GlobalSceneGraph graph = new GlobalSceneGraph();
            graph.updateNodeMonitors(MAC_NODE, List.of(
                new MonitorRect(MAC_NODE, "mac-retina", "Mac", 0, 0, 1920, 1080, 0.0, 0.0, 345.0, 223.0, 2.0, 120, true, false)
            ));
            graph.updateNodeMonitors(WIN_NODE, List.of(
                new MonitorRect(WIN_NODE, "win-1440p", "Win", 1920, 0, 2560, 1440, 345.0, 0.0, 597.0, 336.0, 1.0, 144, true, false)
            ));

            WindowTeleportCoordinator teleport = new WindowTeleportCoordinator(graph, sup, true);
            LayoutCoordinator coordinator = new LayoutCoordinator(graph, sup, teleport, true);

            // 1. Load hive.conf from disk
            Path confPath = tempDir.resolve("hive.conf");
            Map<String, Object> confAck = coordinator.loadConfigFile(confPath, true);
            assertEquals(Boolean.TRUE, confAck.get("ok"));
            assertEquals("dwindle", confAck.get("layout"));

            // 2. Evaluate linear & overshot bezier curves over IPC
            Map<String, Object> lin = coordinator.evalBezier("linear", 0.5);
            assertEquals(0.5, ((Number) lin.get("y")).doubleValue(), 0.01);
            Map<String, Object> ov = coordinator.evalBezier("overshot", 0.7);
            assertTrue(((Number) ov.get("y")).doubleValue() > 1.0);

            // 3. Sync 2 monitors from GlobalSceneGraph
            List<Map<String, Object>> monAcks = coordinator.syncMonitorsFromSceneGraph();
            assertEquals(2, monAcks.size());

            // 4. Tile mixed native + proxy windows in Dwindle on macOS monitor
            String macLayoutMon = MAC_NODE + ":mac-retina";
            Map<String, Object> w1Ack = coordinator.registerWindow(
                new LayoutWindowSpec("win-1", MAC_NODE, macLayoutMon, 1, false, false, false, 101L, true)
            );
            assertEquals("win-1", w1Ack.get("focused_window_id"));

            Map<String, Object> w2Ack = coordinator.registerWindow(
                new LayoutWindowSpec("win-2", WIN_NODE, macLayoutMon, 1, true, false, false, 0L, true)
            );
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> placements = (List<Map<String, Object>>) w2Ack.get("placements");
            assertEquals(2, placements.size());
            assertEquals(2, ((Number) w2Ack.get("applied_count")).intValue());

            // 5. togglesplit + instant workspace 2 switch + mode master + swapwithmaster
            Map<String, Object> splitAck = coordinator.dispatch("togglesplit", "");
            assertEquals(Boolean.TRUE, splitAck.get("ok"));

            Map<String, Object> ws2Ack = coordinator.dispatch("workspace", "2");
            assertEquals(2, ((Number) ws2Ack.get("active_workspace")).intValue());
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> ws2Placements = (List<Map<String, Object>>) ws2Ack.get("placements");
            for (Map<String, Object> p : ws2Placements) {
                assertEquals(Boolean.FALSE, p.get("visible"));
            }

            coordinator.dispatch("workspace", "1");
            Map<String, Object> masterAck = coordinator.dispatch("layoutmsg", "mode master");
            assertEquals("master", masterAck.get("layout"));
            Map<String, Object> swapAck = coordinator.dispatch("layoutmsg", "swapwithmaster");
            assertEquals(Boolean.TRUE, swapAck.get("ok"));

            // 6. movewindow r edge-escape from right-most window triggers WindowTeleportCoordinator cross-monitor teleport
            coordinator.dispatch("focuswindow", "id:win-1");
            Map<String, Object> escaped = coordinator.dispatchWithCrossDeviceEscape("movewindow", "r");
            assertEquals("right", escaped.get("edge_escape_dir"));
            assertNotNull(escaped.get("cross_device_teleport"));

            Map<String, Object> snap = coordinator.snapshot();
            assertEquals("master", snap.get("layout"));
            assertEquals(2, ((Number) snap.get("tracked_window_count")).intValue());
            assertEquals(2, ((Number) snap.get("synced_monitor_count")).intValue());
            assertFalse(snap.isEmpty());

            // 7. Virtual display is skipped by syncMonitorsFromSceneGraph, and out-of-range workspace is rejected
            graph.updateNodeMonitors(MAC_NODE, List.of(
                new MonitorRect(MAC_NODE, "mac-retina", "MacBook Retina", 0, 0, 2560, 1600, 0.0, 0.0, 345.0, 215.0, 2.0, 60, true, false),
                new MonitorRect(MAC_NODE, "vdisp-1", "Virtual Display", 0, 0, 1920, 1080, 0.0, 0.0, 500.0, 280.0, 1.0, 60, false, true)
            ));
            List<Map<String, Object>> syncedAcks = coordinator.syncMonitorsFromSceneGraph();
            assertEquals(2, syncedAcks.size());
            assertEquals(2, ((Number) coordinator.snapshot().get("synced_monitor_count")).intValue());

            assertThrows(java.io.IOException.class, () -> sup.upsertLayoutMonitor(
                "bad-ws-mon", MAC_NODE, 0, 0, 1920, 1080, 1000, 60, 0
            ));
            assertThrows(java.io.IOException.class, () -> sup.upsertLayoutMonitor(
                "bad-ws-mon", MAC_NODE, 0, 0, 1920, 1080, 1000, 60, 100
            ));
        }
    }
}

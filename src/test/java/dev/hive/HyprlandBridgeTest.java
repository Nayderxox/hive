package dev.hive;

import dev.hive.config.ScreenEdge;
import dev.hive.ipc.LayoutWindowSpec;
import dev.hive.ipc.NativeEngineLocator;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.HyprlandBridge;
import dev.hive.mesh.MonitorRect;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HyprlandBridgeTest {
    private static final String LINUX_NODE = "1111222233334444";
    private static final String MAC_NODE = "aaaa5555bbbb6666";

    @Test
    void parsesMonitorsAndSyncsToGlobalSceneGraph() {
        String monitorsJson = """
            [
              {
                "id": 0,
                "name": "DP-1",
                "width": 2560,
                "height": 1440,
                "refreshRate": 144.0,
                "x": 0,
                "y": 0,
                "scale": 1.0,
                "focused": true,
                "disabled": false,
                "physicalWidth": 597,
                "physicalHeight": 336
              },
              {
                "id": 1,
                "name": "HEADLESS-2",
                "width": 1920,
                "height": 1200,
                "refreshRate": 60.0,
                "x": 2560,
                "y": 0,
                "scale": 2.0,
                "focused": false,
                "disabled": false
              },
              {
                "id": 2,
                "name": "HDMI-A-1",
                "width": 1920,
                "height": 1080,
                "refreshRate": 60.0,
                "x": 0,
                "y": 1440,
                "scale": 1.0,
                "focused": false,
                "disabled": true
              }
            ]
            """;

        List<MonitorRect> parsed = HyprlandBridge.parseMonitorsJson(LINUX_NODE, monitorsJson);
        assertEquals(2, parsed.size());

        MonitorRect dp1 = parsed.get(0);
        assertEquals("DP-1", dp1.displayId());
        assertTrue(dp1.primary());
        assertFalse(dp1.virtualDisplay());
        assertEquals(597.0, dp1.physicalWidthMm(), 0.01);
        assertEquals(336.0, dp1.physicalHeightMm(), 0.01);
        assertEquals(144, dp1.refreshHz());

        MonitorRect headless = parsed.get(1);
        assertEquals("HEADLESS-2", headless.displayId());
        assertFalse(headless.primary());
        assertTrue(headless.virtualDisplay());
        assertEquals(2.0, headless.dpiScale(), 0.001);
        assertEquals((1920.0 / 2.0) * 25.4 / 96.0, headless.physicalWidthMm(), 0.01);

        GlobalSceneGraph graph = new GlobalSceneGraph();
        long rev = HyprlandBridge.syncMonitorsToSceneGraph(LINUX_NODE, monitorsJson, graph);
        assertTrue(rev >= 1L);

        MonitorRect macDisplay = new MonitorRect(
            MAC_NODE,
            "mac-built-in",
            "Liquid Retina XDR",
            0,
            0,
            3024,
            1964,
            headless.originXMm() + headless.physicalWidthMm(),
            0.0,
            344.0,
            223.0,
            2.0,
            120,
            true,
            false
        );
        graph.updateNodeMonitors(MAC_NODE, List.of(macDisplay));

        Optional<GlobalSceneGraph.EdgeCrossingResult> crossing = graph.resolveEdgeCrossing(
            LINUX_NODE,
            "HEADLESS-2",
            ScreenEdge.RIGHT,
            0.5
        );
        assertTrue(crossing.isPresent());
        assertEquals(MAC_NODE, crossing.get().targetNodeId());
    }

    @Test
    void parsesClientsAndValidatesBuilders() {
        String clientsJson = """
            [
              {
                "address": "0x55aabbcc",
                "mapped": true,
                "title": "kitty",
                "pid": 12345,
                "workspace": { "id": 3, "name": "3" },
                "floating": true,
                "fullscreen": 1,
                "monitor": "DP-1"
              },
              {
                "address": "0x99999999",
                "mapped": false,
                "title": "hidden",
                "pid": 999999999999,
                "workspace": { "id": 1, "name": "1" },
                "floating": false,
                "fullscreen": 0,
                "monitor": "DP-1"
              },
              {
                "address": "0xdeadbeef",
                "mapped": true,
                "title": "overflow-pid",
                "pid": 999999999999,
                "workspace": { "id": 2, "name": "2" },
                "floating": false,
                "fullscreen": false,
                "monitor": "HEADLESS-2"
              },
              {
                "address": "0x11110000",
                "mapped": true,
                "title": "int-monitor-zero",
                "pid": 42,
                "workspace": { "id": 1, "name": "1" },
                "floating": false,
                "fullscreen": 0,
                "monitor": 0
              },
              {
                "address": "0x22220000",
                "mapped": true,
                "title": "int-monitor-one",
                "pid": 43,
                "workspace": { "id": 1, "name": "1" },
                "floating": false,
                "fullscreen": 0,
                "monitor": 1
              }
            ]
            """;

        List<LayoutWindowSpec> clients = HyprlandBridge.parseClientsJson(LINUX_NODE, clientsJson);
        assertEquals(4, clients.size());

        LayoutWindowSpec first = clients.get(0);
        assertEquals("0x55aabbcc", first.windowId());
        assertEquals("DP-1", first.monitorId());
        assertEquals(3, first.workspaceId());
        assertTrue(first.floating());
        assertTrue(first.fullscreen());
        assertEquals(12345L, first.nativeHandle());

        LayoutWindowSpec second = clients.get(1);
        assertEquals(0xFFFF_FFFFL, second.nativeHandle());
        assertFalse(second.fullscreen());

        assertEquals("0", clients.get(2).monitorId());
        assertEquals("1", clients.get(3).monitorId());

        assertTrue(HyprlandBridge.shouldDelegateTilingToHyprland(Map.of("hyprland_active", true)));
        assertFalse(HyprlandBridge.shouldDelegateTilingToHyprland(Map.of("hyprland_active", false)));

        assertEquals("output create headless HIVE-VD-1", HyprlandBridge.buildHeadlessCreateCommand("HIVE-VD-1"));
        assertEquals("output remove HIVE-VD-1", HyprlandBridge.buildHeadlessRemoveCommand("HIVE-VD-1"));
        assertEquals(
            "keyword monitor HIVE-VD-1,2560x1440@120,auto,2.00",
            HyprlandBridge.buildMonitorRuleCommand("HIVE-VD-1", 2560, 1440, 120, 2.0)
        );
        assertThrows(IllegalArgumentException.class, () -> HyprlandBridge.buildHeadlessCreateCommand("bad;name"));
        assertThrows(IllegalArgumentException.class, () -> HyprlandBridge.buildHeadlessRemoveCommand("../evil"));
    }

    @Test
    void nativeEngineHyprlandIpcRoundTrip(@TempDir Path tempDir) throws Exception {
        Optional<Path> engineBin = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(engineBin.isPresent(), "hive-engine binary not built");

        try (NativeEngineSupervisor sup = new NativeEngineSupervisor(engineBin.get(), tempDir, new long[]{25L, 50L})) {
            sup.start();

            Map<String, Object> probe = sup.probeLinuxHyprland(2000L);
            assertNotNull(probe.get("platform"));
            assertNotNull(probe.get("capture_backend"));
            assertNotNull(probe.get("encoder_backend"));

            Map<String, Object> ack = sup.dispatchHyprlandCommand("dispatch workspace 2", true);
            assertEquals(Boolean.FALSE, ack.get("dispatched"));
            assertEquals(Boolean.TRUE, ack.get("dry_run"));
            assertEquals("dry-run-ok", ack.get("response"));

            assertThrows(IOException.class, () -> sup.dispatchHyprlandCommand("dispatch exec id;whoami", true));
            assertThrows(IOException.class, () -> sup.dispatchHyprlandCommand("dispatch exec whoami", true));

            Map<String, Object> monitors = sup.queryHyprlandMonitors(2000L);
            assertNotNull(monitors.get("hyprland_active"));
            assertNotNull(monitors.get("raw_monitors_json"));
        }
    }
}

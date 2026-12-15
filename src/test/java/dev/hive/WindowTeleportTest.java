package dev.hive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.ipc.NativeEngineLocator;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import dev.hive.mesh.WindowTeleportCoordinator;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class WindowTeleportTest {
    private static final String MAC_NODE = "aaaa1111bbbb2222";
    private static final String WIN_NODE = "cccc3333dddd4444";

    @Test
    void dpiMatchedVirtualDisplayReuseHomeUnproxyAndDisconnectRecovery(@TempDir Path tempDir) throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

        GlobalSceneGraph graph = new GlobalSceneGraph();
        graph.updateNodeMonitors(
            MAC_NODE,
            List.of(new MonitorRect(
                MAC_NODE,
                "mac-retina",
                "M1 Built-in Retina",
                0,
                0,
                2560,
                1600,
                0.0,
                0.0,
                304.0,
                190.0,
                2.0,
                60,
                true,
                false
            ))
        );
        graph.updateNodeMonitors(
            WIN_NODE,
            List.of(new MonitorRect(
                WIN_NODE,
                "win-1440p",
                "Windows 1440p",
                2560,
                0,
                2560,
                1440,
                304.0,
                0.0,
                597.0,
                336.0,
                1.0,
                144,
                true,
                false
            ))
        );

        try (NativeEngineSupervisor sup = new NativeEngineSupervisor(enginePath.get(), tempDir, new long[]{50L})) {
            sup.start();
            WindowTeleportCoordinator coordinator = new WindowTeleportCoordinator(graph, sup, true);

            // Teleport win-1 from Windows to M1 Retina (2.0x HiDPI)
            Map<String, Object> dragAck = coordinator.beginEdgeDrag("win-1", WIN_NODE, 1001L, 100, 120, 1280, 800, 1000);
            assertEquals("dragging_edge", dragAck.get("state"));

            Map<String, Object> tp1 = coordinator.teleportWindowToMonitor(
                "win-1",
                WIN_NODE,
                MAC_NODE,
                "mac-retina",
                1001L,
                200,
                100,
                1280,
                800
            );
            assertEquals("active_remote_proxy", tp1.get("state"));
            assertEquals(Boolean.FALSE, tp1.get("zero_ms_native"));
            assertEquals(2000, ((Number) tp1.get("dpi_scale_milli")).intValue());

            // Teleport win-2 to the same M1 Retina monitor -> reuses the same virtual display
            Map<String, Object> tp2 = coordinator.teleportWindowToMonitor(
                "win-2",
                WIN_NODE,
                MAC_NODE,
                "mac-retina",
                1002L,
                -150,
                80,
                1024,
                768
            );
            assertEquals("active_remote_proxy", tp2.get("state"));
            assertEquals(tp1.get("vdisplay_key"), tp2.get("vdisplay_key"));

            Map<String, Object> snapBoth = coordinator.snapshot();
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> vdsBoth = (List<Map<String, Object>>) snapBoth.get("virtual_displays");
            assertEquals(1, vdsBoth.size());
            assertEquals(2, ((Number) vdsBoth.get(0).get("ref_count")).intValue());

            // Verify engine list shows 1 virtual display with 2560x1600 @ 2.0x Retina
            Map<String, Object> engineList = sup.listVirtualDisplays(1000L);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> engineDisplays = (List<Map<String, Object>>) engineList.get("displays");
            assertEquals(1, engineDisplays.size());
            assertEquals(2560, ((Number) engineDisplays.get(0).get("pixel_width")).intValue());
            assertEquals(1600, ((Number) engineDisplays.get(0).get("pixel_height")).intValue());
            assertEquals(1280, ((Number) engineDisplays.get(0).get("logical_width")).intValue());
            assertEquals(800, ((Number) engineDisplays.get(0).get("logical_height")).intValue());
            assertEquals(Boolean.TRUE, engineDisplays.get(0).get("hidpi"));

            // Return win-1 home -> refcount drops to 1, virtual display still active for win-2
            Map<String, Object> ret1 = coordinator.returnWindowHome("win-1", WIN_NODE);
            assertEquals("local_native", ret1.get("state"));
            assertEquals(Boolean.TRUE, ret1.get("zero_ms_native"));
            assertEquals("", ret1.get("vdisplay_key"));

            Map<String, Object> snapOne = coordinator.snapshot();
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> vdsOne = (List<Map<String, Object>>) snapOne.get("virtual_displays");
            assertEquals(1, vdsOne.size());
            assertEquals(1, ((Number) vdsOne.get(0).get("ref_count")).intValue());

            // Peer disconnect on MAC_NODE auto-returns win-2 and reclaims the virtual display
            List<String> returned = coordinator.onPeerDisconnected(MAC_NODE);
            assertEquals(List.of("win-2"), returned);

            Map<String, Object> snapAfterDisconnect = coordinator.snapshot();
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> vdsAfter = (List<Map<String, Object>>) snapAfterDisconnect.get("virtual_displays");
            assertTrue(vdsAfter.isEmpty());

            Map<String, Object> engineAfter = sup.listVirtualDisplays(1000L);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> engineDisplaysAfter = (List<Map<String, Object>>) engineAfter.get("displays");
            assertTrue(engineDisplaysAfter.isEmpty());

            // Teleport win-3 to 1440p Windows monitor from MAC_NODE and then return home -> reclaims virtual display
            Map<String, Object> tpWin = coordinator.teleportWindowToMonitor(
                "win-3",
                MAC_NODE,
                WIN_NODE,
                "win-1440p",
                2001L,
                50,
                50,
                1280,
                720
            );
            assertEquals("active_remote_proxy", tpWin.get("state"));
            assertEquals(1000, ((Number) tpWin.get("dpi_scale_milli")).intValue());
            assertFalse(((String) tpWin.get("vdisplay_key")).isEmpty());

            coordinator.returnWindowHome("win-3", MAC_NODE);
            Map<String, Object> engineFinal = sup.listVirtualDisplays(1000L);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> finalDisplays = (List<Map<String, Object>>) engineFinal.get("displays");
            assertTrue(finalDisplays.isEmpty());
        }
    }
}

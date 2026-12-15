package dev.hive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.config.ScreenEdge;
import dev.hive.ipc.NativeEngineLocator;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.ipc.PopupWindowSpec;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import dev.hive.mesh.WindowTeleportCoordinator;
import java.io.IOException;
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

    @Test
    void edgeDragHotkeyTeleportHomeUnproxyAndVdisplayRefcountGuard(@TempDir Path tempDir) throws Exception {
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

            // 1. Live edge-drag teleport from Windows 1440p LEFT onto Mac M1 Retina (2.0x HiDPI)
            Optional<Map<String, Object>> dragRes = coordinator.teleportWindowByEdgeDrag(
                "win-edge-1",
                WIN_NODE,
                WIN_NODE,
                "win-1440p",
                ScreenEdge.LEFT,
                0.5,
                "VS Code - Hive",
                3001L,
                1280,
                800
            );
            assertTrue(dragRes.isPresent());
            Map<String, Object> dragTp = dragRes.get();
            assertEquals("active_remote_proxy", dragTp.get("state"));
            assertEquals(2559, ((Number) dragTp.get("x")).intValue());
            assertEquals(1415, ((Number) dragTp.get("y")).intValue());
            assertEquals(2000, ((Number) dragTp.get("dpi_scale_milli")).intValue());
            String activeVdKey = (String) dragTp.get("vdisplay_key");
            assertFalse(activeVdKey.isEmpty());

            // Engine-side rejection of destroyVirtualDisplay while window references it
            IOException vdErr = assertThrows(IOException.class, () -> sup.destroyVirtualDisplay(activeVdKey));
            assertTrue(vdErr.getMessage().contains("referenced"));

            Map<String, Object> pwList = sup.listProxyWindows(1000L);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> enginePws = (List<Map<String, Object>>) pwList.get("windows");
            assertEquals(1, enginePws.size());
            assertEquals("win-edge-1", enginePws.get(0).get("window_id"));
            assertEquals(2559, ((Number) enginePws.get(0).get("x")).intValue());
            assertEquals(1415, ((Number) enginePws.get(0).get("y")).intValue());
            assertEquals(2000, ((Number) enginePws.get(0).get("dpi_scale_milli")).intValue());

            // 2. Instant home un-proxy on edge-drag back to Windows
            Optional<Map<String, Object>> unproxyRes = coordinator.teleportWindowByEdgeDrag(
                "win-edge-1",
                WIN_NODE,
                MAC_NODE,
                "mac-retina",
                ScreenEdge.RIGHT,
                0.5,
                "VS Code - Hive",
                3001L,
                1280,
                800
            );
            assertTrue(unproxyRes.isPresent());
            assertEquals("local_native", unproxyRes.get().get("state"));
            assertEquals(Boolean.TRUE, unproxyRes.get().get("zero_ms_native"));

            @SuppressWarnings("unchecked")
            List<Map<String, Object>> pwsAfterUnproxy =
                (List<Map<String, Object>>) sup.listProxyWindows(1000L).get("windows");
            assertTrue(pwsAfterUnproxy.isEmpty());
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> vdsAfterUnproxy =
                (List<Map<String, Object>>) sup.listVirtualDisplays(1000L).get("displays");
            assertTrue(vdsAfterUnproxy.isEmpty());

            // 3. Super+Shift+Arrow hotkey teleport across screens + frame presentation update + back home
            Optional<Map<String, Object>> hkRes = coordinator.teleportWindowByHotkey(
                "win-hk-1",
                WIN_NODE,
                WIN_NODE,
                "win-1440p",
                ScreenEdge.LEFT,
                "Terminal",
                3002L,
                1024,
                768
            );
            assertTrue(hkRes.isPresent());
            assertEquals("active_remote_proxy", hkRes.get().get("state"));

            Map<String, Object> upd1 = coordinator.updateProxyWindowGeometry(
                "win-hk-1", 100, 120, 1200, 800, true, true, true, 16667L
            );
            assertEquals(1L, ((Number) upd1.get("frames_presented")).longValue());
            Map<String, Object> upd2 = coordinator.updateProxyWindowGeometry(
                "win-hk-1", 120, 140, 1200, 800, true, true, true, 33334L
            );
            assertEquals(2L, ((Number) upd2.get("frames_presented")).longValue());
            assertEquals(33334L, ((Number) upd2.get("last_pts_us")).longValue());

            // Hotkey back home
            Optional<Map<String, Object>> hkHome = coordinator.teleportWindowByHotkey(
                "win-hk-1",
                WIN_NODE,
                MAC_NODE,
                "mac-retina",
                ScreenEdge.RIGHT,
                "Terminal",
                3002L,
                1200,
                800
            );
            assertTrue(hkHome.isPresent());
            assertEquals("local_native", hkHome.get().get("state"));

            // 4. Peer disconnect proxy cleanup
            Optional<Map<String, Object>> dcTp = coordinator.teleportWindowByHotkey(
                "win-dc-1",
                WIN_NODE,
                WIN_NODE,
                "win-1440p",
                ScreenEdge.LEFT,
                "Browser",
                3003L,
                1280,
                720
            );
            assertTrue(dcTp.isPresent());
            List<String> returned = coordinator.onPeerDisconnected(MAC_NODE);
            assertEquals(List.of("win-dc-1"), returned);

            @SuppressWarnings("unchecked")
            List<Map<String, Object>> pwsFinal =
                (List<Map<String, Object>>) sup.listProxyWindows(1000L).get("windows");
            assertTrue(pwsFinal.isEmpty());
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> snapPwsFinal =
                (List<Map<String, Object>>) coordinator.snapshot().get("proxy_windows");
            assertTrue(snapPwsFinal.isEmpty());
        }
    }

    @Test
    void task5bHardeningAndTransientPopupTreeAndDrmGuardE2e(@TempDir Path tempDir) throws Exception {
        Optional<Path> enginePath = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(enginePath.isPresent(), "hive-engine binary not built");

        GlobalSceneGraph graph = new GlobalSceneGraph();
        graph.updateNodeMonitors(
            MAC_NODE,
            List.of(new MonitorRect(
                MAC_NODE,
                "mac-retina",
                "Mac Retina",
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

            // 1. Task 5B hardening: beginEdgeDrag on an already-remote window preserves vdisplay_key
            Optional<Map<String, Object>> tp = coordinator.teleportWindowByEdgeDrag(
                "win-hard-1",
                WIN_NODE,
                WIN_NODE,
                "win-1440p",
                ScreenEdge.LEFT,
                0.5,
                "IntelliJ IDEA",
                4100L,
                1280,
                800
            );
            assertTrue(tp.isPresent());
            String vdKey = (String) tp.get().get("vdisplay_key");
            assertFalse(vdKey.isEmpty());

            coordinator.beginEdgeDrag("win-hard-1", WIN_NODE, 4100L, 100, 100, 1280, 800, 2000);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> snapWindows =
                (List<Map<String, Object>>) coordinator.snapshot().get("windows");
            assertEquals(1, snapWindows.size());
            assertEquals("dragging_edge", snapWindows.get(0).get("state"));
            assertEquals(vdKey, snapWindows.get(0).get("vdisplay_key"));
            assertEquals(Boolean.FALSE, snapWindows.get(0).get("zero_ms_native"));

            coordinator.returnWindowHome("win-hard-1", WIN_NODE);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> vdsAfterReturn =
                (List<Map<String, Object>>) sup.listVirtualDisplays(1000L).get("displays");
            assertTrue(vdsAfterReturn.isEmpty());

            // 2. Transient popup tree E2E: teleport -> attach context_menu & tooltip -> move parent -> un-proxy home
            Optional<Map<String, Object>> tp2 = coordinator.teleportWindowByEdgeDrag(
                "win-pop-1",
                WIN_NODE,
                WIN_NODE,
                "win-1440p",
                ScreenEdge.LEFT,
                0.5,
                "Code",
                4101L,
                1280,
                800
            );
            assertTrue(tp2.isPresent());

            coordinator.syncTransientPopup(new PopupWindowSpec(
                "pop-ctx-1",
                "win-pop-1",
                WIN_NODE,
                "context_menu",
                30,
                40,
                220,
                180,
                2,
                true,
                true,
                true
            ));
            coordinator.syncTransientPopup(new PopupWindowSpec(
                "pop-tip-1",
                "win-pop-1",
                WIN_NODE,
                "tooltip",
                -10,
                15,
                180,
                48,
                1,
                false,
                true,
                true
            ));

            coordinator.updateProxyWindowGeometry("win-pop-1", 600, 320, 1280, 800, true, true, false, 0L);

            @SuppressWarnings("unchecked")
            List<Map<String, Object>> enginePopups =
                (List<Map<String, Object>>) sup.listPopupWindows("win-pop-1", 1000L).get("popups");
            assertEquals(2, enginePopups.size());
            assertEquals(630, ((Number) enginePopups.get(0).get("screen_x")).intValue());
            assertEquals(360, ((Number) enginePopups.get(0).get("screen_y")).intValue());
            assertEquals(590, ((Number) enginePopups.get(1).get("screen_x")).intValue());
            assertEquals(335, ((Number) enginePopups.get(1).get("screen_y")).intValue());

            // Repositioning an already-existing proxy window via teleportWindowByEdgeDrag cascades to cached popups
            Optional<Map<String, Object>> reDragged = coordinator.teleportWindowByEdgeDrag(
                "win-pop-1",
                WIN_NODE,
                WIN_NODE,
                "win-1440p",
                ScreenEdge.LEFT,
                0.25,
                "Menu Host",
                4100L,
                800,
                600
            );
            assertTrue(reDragged.isPresent());
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> snapPopupsMoved =
                (List<Map<String, Object>>) coordinator.snapshot().get("popups");
            assertEquals(2, snapPopupsMoved.size());
            assertTrue(440 != ((Number) snapPopupsMoved.get(0).get("screen_y")).intValue());

            coordinator.returnWindowHome("win-pop-1", WIN_NODE);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> enginePopupsAfter =
                (List<Map<String, Object>>) sup.listPopupWindows("", 1000L).get("popups");
            assertTrue(enginePopupsAfter.isEmpty());
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> snapPopupsAfter =
                (List<Map<String, Object>>) coordinator.snapshot().get("popups");
            assertTrue(snapPopupsAfter.isEmpty());

            // 3. HDCP/DRM guard E2E: protected Netflix window blocked; normal IDE window allowed
            Optional<Map<String, Object>> drmBlocked = coordinator.teleportWindowByEdgeDragWithDrmGuard(
                "win-drm-1",
                WIN_NODE,
                WIN_NODE,
                "win-1440p",
                ScreenEdge.LEFT,
                0.5,
                "Safari",
                "Netflix - Watch Movies",
                4200L,
                1280,
                800,
                true,
                false,
                0
            );
            assertTrue(drmBlocked.isPresent());
            assertEquals(Boolean.TRUE, drmBlocked.get().get("blocked_by_drm"));
            assertEquals("local_native", drmBlocked.get().get("state"));
            assertFalse(((String) drmBlocked.get().get("toast_message")).isEmpty());

            @SuppressWarnings("unchecked")
            List<Map<String, Object>> vdsAfterBlock =
                (List<Map<String, Object>>) sup.listVirtualDisplays(1000L).get("displays");
            assertTrue(vdsAfterBlock.isEmpty());
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> pwsAfterBlock =
                (List<Map<String, Object>>) sup.listProxyWindows(1000L).get("windows");
            assertTrue(pwsAfterBlock.isEmpty());

            Optional<Map<String, Object>> ideAllowed = coordinator.teleportWindowByEdgeDragWithDrmGuard(
                "win-ide-ok",
                WIN_NODE,
                WIN_NODE,
                "win-1440p",
                ScreenEdge.LEFT,
                0.5,
                "Code",
                "Hive - Visual Studio Code",
                4201L,
                1280,
                800,
                false,
                false,
                0
            );
            assertTrue(ideAllowed.isPresent());
            assertEquals("active_remote_proxy", ideAllowed.get().get("state"));
        }
    }
}

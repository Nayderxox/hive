package dev.hive;

import dev.hive.config.ScreenEdge;
import dev.hive.ipc.NativeEngineLocator;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import dev.hive.mobile.AndroidAppLaunchSpec;
import dev.hive.mobile.AndroidDeviceInfo;
import dev.hive.mobile.AndroidNodeBridge;
import dev.hive.mobile.AndroidSafeAreaViewport;
import dev.hive.util.ProcessUtil;
import java.nio.file.Path;
import java.util.ArrayList;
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

class AndroidNodeBridgeTest {
    private static final String DESKTOP_NODE = "1111222233334444";
    private static final String ANDROID_NODE = "aaaa5555bbbb6666";

    @Test
    void parsesMultiDeviceAdbOutput() {
        String adbOut = """
            * daemon not running; starting now at tcp:5037
            * daemon started successfully
            List of devices attached
            R5CT12345AB            device usb:1-1.2 product:b0qxx model:SM_S908B transport_id:1
            192.168.1.50:5555      device product:husky model:Pixel_8_Pro transport_id:2
            R5CT99999ZZ            unauthorized transport_id:3
            192.168.1.60:5555      offline transport_id:4
            """;

        List<AndroidDeviceInfo> devices = AndroidNodeBridge.parseAdbDevicesOutput(adbOut);
        assertEquals(4, devices.size());

        AndroidDeviceInfo s22 = devices.get(0);
        assertEquals("R5CT12345AB", s22.serial());
        assertEquals("device", s22.state());
        assertEquals("SM_S908B", s22.model());
        assertEquals("b0qxx", s22.product());
        assertEquals("1", s22.transportId());
        assertTrue(s22.usbConnected());

        AndroidDeviceInfo pixelTcp = devices.get(1);
        assertEquals("192.168.1.50:5555", pixelTcp.serial());
        assertEquals("Pixel_8_Pro", pixelTcp.model());
        assertFalse(pixelTcp.usbConnected());

        assertEquals("unauthorized", devices.get(2).state());
        assertEquals("offline", devices.get(3).state());
    }

    @Test
    void buildsScrcpyVirtualDisplayCommandAndRejectsMaliciousPackage() {
        AndroidAppLaunchSpec spec = new AndroidAppLaunchSpec(
            "R5CT12345AB",
            "com.spotify.music",
            1080,
            1920,
            420,
            60,
            12,
            true,
            false,
            true
        );

        List<String> cmd = AndroidNodeBridge.buildScrcpyVirtualDisplayCommand("/opt/homebrew/bin/scrcpy", spec);
        assertEquals(
            List.of(
                "/opt/homebrew/bin/scrcpy",
                "-s",
                "R5CT12345AB",
                "--new-display=1080x1920/420",
                "--flex-display",
                "--start-app=com.spotify.music",
                "--max-fps=60",
                "--video-bit-rate=12M",
                "--window-title=Hive Android - com.spotify.music",
                "--no-vd-destroy-content"
            ),
            cmd
        );

        assertThrows(
            IllegalArgumentException.class,
            () -> new AndroidAppLaunchSpec(
                "R5CT12345AB",
                "com.foo;rm -rf /",
                1080,
                1920,
                420,
                60,
                12,
                true,
                false,
                true
            )
        );
    }

    @Test
    void setsUpAdbReverseTunnelWithMockedProcessRunner() throws Exception {
        List<List<String>> captured = new ArrayList<>();
        ProcessUtil.ProcessRunner mockRunner = (cmd, stdinText, timeout) -> {
            captured.add(cmd);
            return new ProcessUtil.CommandResult(0, "", "");
        };

        AndroidNodeBridge bridge = new AndroidNodeBridge(
            mockRunner,
            null,
            () -> "/opt/homebrew/bin/adb",
            () -> "/opt/homebrew/bin/scrcpy"
        );

        Map<String, Object> dry = bridge.setupAdbReverseTunnel("R5CT12345AB", 49152, 49152, true);
        assertEquals(Boolean.FALSE, dry.get("active"));
        assertEquals(Boolean.TRUE, dry.get("dry_run"));
        assertTrue(captured.isEmpty());

        Map<String, Object> live = bridge.setupAdbReverseTunnel("R5CT12345AB", 49152, 49152, false);
        assertEquals(Boolean.TRUE, live.get("active"));
        assertEquals(1, captured.size());
        assertEquals(
            List.of("/opt/homebrew/bin/adb", "-s", "R5CT12345AB", "reverse", "tcp:49152", "tcp:49152"),
            captured.get(0)
        );
        assertEquals(1, ((List<?>) bridge.snapshot().get("active_tunnels")).size());

        bridge.removeSinkViewport("R5CT12345AB", null);
        assertEquals(0, ((List<?>) bridge.snapshot().get("active_tunnels")).size());
    }

    @Test
    void s22UltraSafeAreaCropSyncsToGlobalSceneGraphAndResolvesEdgeCrossing() throws Exception {
        AndroidSafeAreaViewport s22 = new AndroidSafeAreaViewport(
            "R5CT12345AB",
            ANDROID_NODE,
            1440,
            3088,
            500,
            120,
            0,
            0,
            0,
            1440,
            1600,
            true
        );

        assertEquals(1440, s22.streamWidthPx());
        assertEquals(1600, s22.streamHeightPx());
        assertEquals(1440.0 * 25.4 / 500.0, s22.physicalWidthMm(), 0.001);
        assertEquals(1600.0 * 25.4 / 500.0, s22.physicalHeightMm(), 0.001);

        GlobalSceneGraph graph = new GlobalSceneGraph();
        MonitorRect desktop = new MonitorRect(
            DESKTOP_NODE,
            "DP-1",
            "Desktop Primary",
            0,
            0,
            2560,
            1440,
            0.0,
            0.0,
            597.0,
            336.0,
            1.0,
            144,
            true,
            false
        );
        graph.updateNodeMonitors(DESKTOP_NODE, List.of(desktop));

        AndroidNodeBridge bridge = new AndroidNodeBridge(
            (cmd, stdin, timeout) -> new ProcessUtil.CommandResult(0, "", ""),
            null,
            () -> "",
            () -> ""
        );
        Map<String, Object> reg = bridge.registerSinkViewport(
            s22,
            "S22 Ultra Top Strip",
            597.0,
            0.0,
            graph
        );
        assertEquals(1440, reg.get("stream_width_px"));
        assertEquals(1600, reg.get("stream_height_px"));

        Optional<GlobalSceneGraph.EdgeCrossingResult> crossing = graph.resolveEdgeCrossing(
            DESKTOP_NODE,
            "DP-1",
            ScreenEdge.RIGHT,
            0.15
        );
        assertTrue(crossing.isPresent());
        assertEquals(ANDROID_NODE, crossing.get().targetNodeId());
        assertEquals("android-R5CT12345AB", crossing.get().targetDisplayId());
    }

    @Test
    void nativeEngineAndroidViewportIpcRoundTrip(@TempDir Path tempDir) throws Exception {
        Optional<Path> engineBin = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(engineBin.isPresent(), "hive-engine binary not built");

        try (NativeEngineSupervisor sup = new NativeEngineSupervisor(engineBin.get(), tempDir, new long[]{25L, 50L})) {
            sup.start();

            AndroidSafeAreaViewport s22 = new AndroidSafeAreaViewport(
                "R5CT12345AB",
                ANDROID_NODE,
                1440,
                3088,
                500,
                120,
                0,
                0,
                0,
                1440,
                1600,
                true
            );

            Map<String, Object> ack = sup.upsertAndroidViewport(s22.toMap());
            assertEquals("R5CT12345AB", ack.get("device_serial"));
            assertEquals(1440, ((Number) ack.get("stream_width_px")).intValue());
            assertEquals(1600, ((Number) ack.get("stream_height_px")).intValue());

            Map<String, Object> listResp = sup.listAndroidViewports(2000L);
            assertNotNull(listResp.get("viewports"));
            List<?> listed = (List<?>) listResp.get("viewports");
            assertEquals(1, listed.size());

            Map<String, Object> rmResp = sup.removeAndroidViewport("R5CT12345AB");
            assertEquals(Boolean.TRUE, rmResp.get("removed"));
        }
    }
}

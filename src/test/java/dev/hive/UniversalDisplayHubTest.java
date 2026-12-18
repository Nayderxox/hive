package dev.hive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.config.ScreenEdge;
import dev.hive.ipc.NativeEngineLocator;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import dev.hive.mobile.AndroidSafeAreaViewport;
import dev.hive.mobile.AppleDeviceSpec;
import dev.hive.mobile.UniversalDisplayHub;
import dev.hive.mobile.WebCodecsDisplaySpec;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class UniversalDisplayHubTest {
    private static final String MAC_NODE = "1111222233334444";
    private static final String IPAD_NODE = "aaaa1111bbbb2222";
    private static final String WEB_NODE = "cccc3333dddd4444";

    @Test
    void ipadProRegistersBesideMacBookAndResolvesPhysicalEdgeCrossing() throws Exception {
        GlobalSceneGraph graph = new GlobalSceneGraph();
        MonitorRect macbook = new MonitorRect(
            MAC_NODE,
            "Built-in Retina",
            "MacBook Pro 14",
            0,
            0,
            3024,
            1964,
            0.0,
            0.0,
            302.0,
            196.0,
            2.0,
            120,
            true,
            false
        );
        graph.updateNodeMonitors(MAC_NODE, List.of(macbook));

        AppleDeviceSpec ipad = new AppleDeviceSpec(
            "00008110-00123456789A001E",
            IPAD_NODE,
            "iPad Pro 12.9",
            2732,
            2048,
            264,
            120,
            47821,
            "hevc",
            true
        );

        UniversalDisplayHub hub = new UniversalDisplayHub(null);
        Map<String, Object> reg = hub.registerAppleDevice(ipad, 302.0, 0.0, graph);
        assertEquals(2732, reg.get("stream_width_px"));
        assertEquals(2048, reg.get("stream_height_px"));
        assertEquals((2732.0 * 25.4) / 264.0, ((Number) reg.get("physical_width_mm")).doubleValue(), 0.001);

        Optional<GlobalSceneGraph.EdgeCrossingResult> crossing = graph.resolveEdgeCrossing(
            MAC_NODE,
            "Built-in Retina",
            ScreenEdge.RIGHT,
            0.5
        );
        assertTrue(crossing.isPresent());
        assertEquals(IPAD_NODE, crossing.get().targetNodeId());
        assertEquals("apple-00008110-00123456789A001E", crossing.get().targetDisplayId());
    }

    @Test
    void webCodecsCodecSelectionPriorityAndValidation() {
        assertEquals(
            "hvc1.1.6.L120.90",
            UniversalDisplayHub.selectBestWebCodecsProfile(List.of("vp09.00.10.08", "avc1.640028", "hvc1.1.6.L120.90"))
        );
        assertEquals(
            "avc1.640028",
            UniversalDisplayHub.selectBestWebCodecsProfile(List.of("vp09.00.10.08", "avc1.640028"))
        );
        assertEquals(
            "av01.0.08M.08",
            UniversalDisplayHub.selectBestWebCodecsProfile(List.of("vp09.00.10.08", "av01.0.08M.08"))
        );
        assertEquals(
            "vp09.00.10.08",
            UniversalDisplayHub.selectBestWebCodecsProfile(List.of("vp09.00.10.08"))
        );
        assertEquals(
            "canvas-2d-fallback",
            UniversalDisplayHub.selectBestWebCodecsProfile(List.of())
        );

        assertThrows(
            IllegalArgumentException.class,
            () -> new WebCodecsDisplaySpec(
                "web-1",
                WEB_NODE,
                "Browser",
                1920,
                1080,
                1000,
                60,
                "evil;codec",
                false,
                true
            )
        );
    }

    @Test
    void singleUseJoinTokenLifecycleWithDeterministicClock() {
        AtomicLong clock = new AtomicLong(1_000_000_000L);
        UniversalDisplayHub hub = new UniversalDisplayHub(null, clock::get);

        String token1 = hub.issueJoinToken();
        assertEquals(64, token1.length());
        assertTrue(hub.consumeJoinToken(token1));
        assertFalse(hub.consumeJoinToken(token1), "replay must be rejected");

        String token2 = hub.issueJoinToken();
        clock.addAndGet(UniversalDisplayHub.JOIN_TOKEN_TTL_NANOS + 1L);
        assertFalse(hub.consumeJoinToken(token2), "expired token must be rejected");
    }

    @Test
    void nativeEngineUniversalDisplayIpcRoundTripAndRotationOverflowGuard(@TempDir Path tempDir) throws Exception {
        Optional<Path> engineBin = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(engineBin.isPresent(), "hive-engine binary not built");

        try (NativeEngineSupervisor sup = new NativeEngineSupervisor(engineBin.get(), tempDir, new long[]{25L, 50L})) {
            sup.start();

            Map<String, Object> probe = sup.probeAppleUsbmux(2000L);
            assertEquals(Boolean.TRUE, probe.get("sip_safe"));
            assertNotNull(probe.get("endpoint"));

            AppleDeviceSpec ipad = new AppleDeviceSpec(
                "00008110-00123456789A001E",
                IPAD_NODE,
                "iPad Pro 12.9",
                2732,
                2048,
                264,
                120,
                47821,
                "hevc",
                true
            );
            Map<String, Object> appleAck = sup.registerAppleDeviceSession(ipad.toMap());
            assertEquals("apple", appleAck.get("kind"));
            assertEquals(2732, ((Number) appleAck.get("stream_width_px")).intValue());

            WebCodecsDisplaySpec web = new WebCodecsDisplaySpec(
                "web-tab-1",
                WEB_NODE,
                "Browser Display",
                1920,
                1080,
                2000,
                60,
                "avc1.640028",
                true,
                true
            );
            Map<String, Object> webAck = sup.registerWebCodecsClient(web.toMap());
            assertEquals("web", webAck.get("kind"));
            assertEquals(1920, ((Number) webAck.get("stream_width_px")).intValue());

            Map<String, Object> listed = sup.listUniversalClients(2000L);
            assertEquals(1, ((List<?>) listed.get("apple_devices")).size());
            assertEquals(1, ((List<?>) listed.get("web_clients")).size());

            // Verify Task 7B rotation_deg > 360 overflow guard in native engine
            AndroidSafeAreaViewport valid = new AndroidSafeAreaViewport(
                "R5CT12345AB",
                IPAD_NODE,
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
            Map<String, Object> badPayload = new java.util.LinkedHashMap<>(valid.toMap());
            badPayload.put("rotation_deg", 65536);
            assertThrows(IOException.class, () -> sup.upsertAndroidViewport(badPayload));
        }
    }
}

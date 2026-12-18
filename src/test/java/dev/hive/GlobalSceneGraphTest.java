package dev.hive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.config.ScreenEdge;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

final class GlobalSceneGraphTest {
    private static final String WIN_ID = "1111111111111111";
    private static final String MAC_ID = "2222222222222222";

    @Test
    void physicalMillimeterEdgeCrossingAcrossMismatchedMonitorsAndRevisionMerge() {
        GlobalSceneGraph graph = new GlobalSceneGraph();

        // 34" ultrawide 3440x1440 (797x334 mm) at (0, 0) mm
        MonitorRect ultrawide = new MonitorRect(
            WIN_ID,
            "win-primary",
            "Ultrawide-34",
            0,
            0,
            3440,
            1440,
            0.0,
            0.0,
            797.0,
            334.0,
            1.0,
            144,
            true,
            false
        );
        // 13.3" MacBook 2560x1600 (286x179 mm) centered vertically beside ultrawide at x=797 mm, y=77.5 mm
        MonitorRect macbook = new MonitorRect(
            MAC_ID,
            "mac-builtin",
            "MacBook-13",
            3440,
            0,
            2560,
            1600,
            797.0,
            77.5,
            286.0,
            179.0,
            2.0,
            60,
            true,
            false
        );

        long rev1 = graph.updateNodeMonitors(WIN_ID, List.of(ultrawide));
        long rev2 = graph.updateNodeMonitors(MAC_ID, List.of(macbook));
        assertEquals(1L, rev1);
        assertEquals(2L, rev2);

        // Midpoint of 34" (y = 167.0 mm) is exact midpoint of 13.3" (77.5 + 89.5 = 167.0 mm) -> yPx = 800
        Optional<GlobalSceneGraph.EdgeCrossingResult> rightCross = graph.resolveEdgeCrossing(
            WIN_ID,
            "win-primary",
            ScreenEdge.RIGHT,
            0.5
        );
        assertTrue(rightCross.isPresent());
        assertEquals(MAC_ID, rightCross.get().targetNodeId());
        assertEquals(0, rightCross.get().targetXPx());
        assertEquals(800, rightCross.get().targetYPx());
        assertEquals(167.0, rightCross.get().targetPhysicalMm(), 0.01);

        // Cross back LEFT from MacBook midpoint (167.0 mm) -> Ultrawide rightmost pixel (3439), midpoint yPx = 720
        Optional<GlobalSceneGraph.EdgeCrossingResult> leftCross = graph.resolveEdgeCrossing(
            MAC_ID,
            "mac-builtin",
            ScreenEdge.LEFT,
            0.5
        );
        assertTrue(leftCross.isPresent());
        assertEquals(WIN_ID, leftCross.get().targetNodeId());
        assertEquals(3439, leftCross.get().targetXPx());
        assertEquals(720, leftCross.get().targetYPx());
        assertEquals(167.0, leftCross.get().targetPhysicalMm(), 0.01);

        // Revision monotonicity: older snapshot must not overwrite newer snapshot
        Map<String, Object> staleSnapshot = Map.of("revision", 1L, "nodes", Map.of());
        graph.mergeRemoteSnapshot(staleSnapshot);
        assertEquals(2L, graph.getRevision());
        assertEquals(2, graph.allMonitorsSnapshot().size());

        // Newer remote snapshot updates graph
        GlobalSceneGraph remote = new GlobalSceneGraph();
        remote.mergeRemoteSnapshot(graph.toMap());
        assertEquals(2L, remote.getRevision());
        assertEquals(2, remote.allMonitorsSnapshot().size());

        // Snapshot with mismatched MonitorRect.nodeId vs map key must skip the mismatched rect
        Map<String, Object> spoofed = Map.of(
            "revision", 10L,
            "nodes", Map.of(
                WIN_ID, List.of(macbook.toMap(), ultrawide.toMap())
            )
        );
        remote.mergeRemoteSnapshot(spoofed);
        assertEquals(10L, remote.getRevision());
        assertEquals(1, remote.allMonitorsSnapshot().size());
        assertEquals(WIN_ID, remote.allMonitorsSnapshot().get(0).nodeId());
    }
}

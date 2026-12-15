package dev.hive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.mesh.LeaderElection;
import dev.hive.mesh.NodeInfo;
import dev.hive.mesh.PeerRegistry;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

final class PeerRegistryAndLeaderElectionTest {
    private static final String ID_A = "000000000000000a";
    private static final String ID_B = "000000000000000b";
    private static final String ID_C = "000000000000000c";

    @Test
    void deterministicThreeNodeElectionAndSub500MsFailover() {
        AtomicLong clockNanos = new AtomicLong(1_000_000_000L);
        LeaderElection nodeA = new LeaderElection(ID_A, clockNanos::get);
        LeaderElection nodeB = new LeaderElection(ID_B, clockNanos::get);
        LeaderElection nodeC = new LeaderElection(ID_C, clockNanos::get);

        LeaderElection.ElectionSnapshot snapA = nodeA.tick(List.of(ID_B, ID_C));
        assertTrue(snapA.localLeader());
        assertEquals(ID_A, snapA.leaderNodeId());
        assertEquals(1L, snapA.term());

        assertTrue(nodeB.onLeaseClaim(ID_A, snapA.term(), 450L));
        assertTrue(nodeC.onLeaseClaim(ID_A, snapA.term(), 450L));
        assertFalse(nodeB.tick(List.of(ID_A, ID_C)).localLeader());

        // Simulate Node A crashing: advance clock past 450 ms lease duration
        clockNanos.addAndGet(460_000_000L);
        LeaderElection.ElectionSnapshot snapB = nodeB.tick(List.of(ID_C));
        assertTrue(snapB.localLeader());
        assertEquals(ID_B, snapB.leaderNodeId());
        assertEquals(2L, snapB.term());

        // Higher term supersedes lower term
        assertFalse(nodeB.onLeaseClaim(ID_C, 0L, 450L));
        assertTrue(nodeB.onLeaseClaim(ID_C, 5L, 450L));
        assertEquals(ID_C, nodeB.snapshot().leaderNodeId());
        assertEquals(5L, nodeB.snapshot().term());
    }

    @Test
    void peerRegistryMarksStalePeersOfflineAfter12SecondsAndPrunes() {
        AtomicLong clockNanos = new AtomicLong(10_000_000_000L);
        PeerRegistry registry = new PeerRegistry(clockNanos::get);

        registry.upsertPeer(
            ID_A,
            "Win-Desktop",
            "Windows",
            "192.168.1.10",
            List.of("192.168.1.10", "10.47.1.1"),
            47821,
            47823,
            48000,
            48001,
            1L,
            "peer"
        );
        assertEquals(1, registry.getOnlinePeers().size());
        assertTrue(registry.getPeer(ID_A).orElseThrow().online());

        // Advance 12.1 seconds -> offline
        clockNanos.addAndGet(PeerRegistry.ONLINE_TTL_NANOS + 100_000_000L);
        assertEquals(0, registry.getOnlinePeers().size());
        NodeInfo stale = registry.getPeer(ID_A).orElseThrow();
        assertFalse(stale.online());
        assertEquals(1, registry.getAllPeersSnapshot().size());

        int pruned = registry.pruneStale(PeerRegistry.ONLINE_TTL_NANOS);
        assertEquals(1, pruned);
        assertTrue(registry.getPeer(ID_A).isEmpty());

        // Port validation in upsertPeer
        assertThrows(IllegalArgumentException.class, () -> registry.upsertPeer(
            ID_B, "Bad-Rpc", "Linux", "10.0.0.2", List.of(), 0, 47823, 0, 0, 0L, "peer"
        ));
        assertThrows(IllegalArgumentException.class, () -> registry.upsertPeer(
            ID_B, "Bad-Udp", "Linux", "10.0.0.2", List.of(), 47821, 47823, 70000, 0, 0L, "peer"
        ));

        // Negative elapsed time (clock regression) marks peer offline
        clockNanos.set(10_000_000_000L);
        registry.upsertPeer(ID_C, "Clock-Test", "macOS", "10.0.0.3", List.of(), 47821, 47823, 0, 0, 0L, "peer");
        assertTrue(registry.getPeer(ID_C).orElseThrow().online());
        clockNanos.set(9_000_000_000L);
        assertFalse(registry.getPeer(ID_C).orElseThrow().online());
    }
}

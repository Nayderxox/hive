package dev.hive;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.transport.LinkCandidate;
import dev.hive.transport.LinkProber;
import dev.hive.transport.LinkTier;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

final class LinkProberTest {
    @Test
    void rejectsLinkLocalAndPublicIps() {
        assertThrows(IllegalArgumentException.class, () -> LinkProber.classifyIp("169.254.1.1", 1500, "en0"));
        assertThrows(IllegalArgumentException.class, () -> LinkProber.classifyIp("fe80::1", 1500, "en0"));
        assertThrows(IllegalArgumentException.class, () -> LinkProber.classifyIp("8.8.8.8", 1500, "eth0"));

        assertEquals(LinkTier.USB4_P2P, LinkProber.classifyIp("10.47.12.2", 9000, "thunderbolt0"));
        assertEquals(LinkTier.WIFI_LAN, LinkProber.classifyIp("192.168.1.50", 1500, "en0"));
        assertEquals(LinkTier.WIRED_LAN, LinkProber.classifyIp("192.168.1.51", 1500, "eth0"));
        assertEquals(LinkTier.TAILSCALE, LinkProber.classifyIp("100.64.10.5", 1280, "tailscale0"));
    }

    @Test
    void prefersUsb4OverWifiAndFailsOverWhenUsb4Unreachable() {
        LinkProber prober = new LinkProber();
        LinkCandidate usb4 = new LinkCandidate("10.47.12.2", LinkTier.USB4_P2P, 9000, 0.9, true, 100L);
        LinkCandidate wifi = new LinkCandidate("192.168.1.50", LinkTier.WIFI_LAN, 1500, 5.2, true, 100L);

        Optional<LinkCandidate> best = prober.selectBestLink(List.of(wifi, usb4), null);
        assertTrue(best.isPresent());
        assertEquals("10.47.12.2", best.get().ip());
        assertEquals(LinkTier.USB4_P2P, best.get().tier());

        LinkCandidate usb4Down = new LinkCandidate("10.47.12.2", LinkTier.USB4_P2P, 9000, -1.0, false, 200L);
        Optional<LinkCandidate> failover = prober.selectBestLink(List.of(usb4Down, wifi), usb4);
        assertTrue(failover.isPresent());
        assertEquals("192.168.1.50", failover.get().ip());
        assertEquals(LinkTier.WIFI_LAN, failover.get().tier());
    }

    @Test
    void enforces25PercentRttHysteresisOnSameTier() {
        LinkProber prober = new LinkProber();
        LinkCandidate current = new LinkCandidate("192.168.1.10", LinkTier.WIRED_LAN, 1500, 4.0, true, 100L);
        LinkCandidate slightlyFaster = new LinkCandidate("192.168.1.11", LinkTier.WIRED_LAN, 1500, 3.5, true, 100L);

        // 3.5 ms is not < 4.0 * 0.75 (3.0 ms), so keep current
        Optional<LinkCandidate> kept = prober.selectBestLink(List.of(current, slightlyFaster), current);
        assertEquals("192.168.1.10", kept.orElseThrow().ip());

        // 2.5 ms is < 3.0 ms, so switch
        LinkCandidate muchFaster = new LinkCandidate("192.168.1.11", LinkTier.WIRED_LAN, 1500, 2.5, true, 200L);
        Optional<LinkCandidate> switched = prober.selectBestLink(List.of(current, muchFaster), current);
        assertEquals("192.168.1.11", switched.orElseThrow().ip());
    }

    @Test
    void suggestUsb4StaticPairIsDeterministicAndSymmetric() {
        String idA = "aaaaaaaaaaaaaaaa";
        String idB = "bbbbbbbbbbbbbbbb";
        String[] ab = LinkProber.suggestUsb4StaticPair(idA, idB);
        String[] ba = LinkProber.suggestUsb4StaticPair(idB, idA);
        assertEquals(2, ab.length);
        assertArrayEquals(ab, ba);
        assertTrue(ab[0].startsWith("10.47."));
        assertTrue(ab[1].startsWith("10.47."));
    }
}

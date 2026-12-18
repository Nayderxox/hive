package dev.hive.transport;

import dev.hive.security.Security;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.function.LongSupplier;

/**
 * Probes, classifies, and selects the best private-LAN / USB4 P2P / Tailscale path to a peer
 * with 25% RTT hysteresis to prevent route flapping.
 */
public final class LinkProber {
    @FunctionalInterface
    public interface RttProbe {
        double probeRttMs(String ip, int port, int timeoutMs) throws IOException;
    }

    private static final double HYSTERESIS_FACTOR = 0.75;

    private final boolean allowLoopback;
    private final RttProbe probe;
    private final LongSupplier nanoClock;

    public LinkProber() {
        this(false, LinkProber::defaultTcpProbe, System::nanoTime);
    }

    public LinkProber(boolean allowLoopback, RttProbe probe, LongSupplier nanoClock) {
        this.allowLoopback = allowLoopback;
        this.probe = Objects.requireNonNull(probe, "probe");
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
    }

    public static LinkTier classifyIp(String ip, int mtu, String interfaceName) {
        return classifyIp(ip, mtu, interfaceName, false);
    }

    public static LinkTier classifyIp(String ip, int mtu, String interfaceName, boolean allowLoopback) {
        if (!Security.isAllowedPeerAddress(ip, allowLoopback)) {
            throw new IllegalArgumentException("Disallowed peer IP address: " + ip);
        }
        String normIp = ip.trim();
        String iface = interfaceName == null ? "" : interfaceName.trim().toLowerCase(Locale.ROOT);
        boolean isRfc1918 = isRfc1918Ipv4(normIp);

        if (normIp.startsWith("10.47.")
            || (isRfc1918 && mtu >= 4000)
            || (isRfc1918 && (iface.contains("thunderbolt") || iface.contains("usb4")))) {
            return LinkTier.USB4_P2P;
        }
        if (isTailscaleCgnat(normIp)) {
            return LinkTier.TAILSCALE;
        }
        if (iface.contains("wi-fi") || iface.contains("wifi") || iface.contains("wlan") || "en0".equals(iface)) {
            return LinkTier.WIFI_LAN;
        }
        return LinkTier.WIRED_LAN;
    }

    public List<LinkCandidate> probeCandidates(List<String> ips, int port, int timeoutMs) {
        if (ips == null || ips.isEmpty()) {
            return List.of();
        }
        Security.validateTcpPort(port);
        List<LinkCandidate> results = new ArrayList<>(ips.size());
        for (String ip : ips) {
            if (ip == null || !Security.isAllowedPeerAddress(ip, allowLoopback)) {
                continue;
            }
            long now = nanoClock.getAsLong();
            LinkTier tier = classifyIp(ip, 1500, "", allowLoopback);
            try {
                double rtt = probe.probeRttMs(ip, port, timeoutMs);
                boolean ok = Double.isFinite(rtt) && rtt >= 0.0;
                results.add(new LinkCandidate(ip, tier, 1500, ok ? rtt : -1.0, ok, now));
            } catch (IOException e) {
                results.add(new LinkCandidate(ip, tier, 1500, -1.0, false, now));
            }
        }
        return results;
    }

    public Optional<LinkCandidate> selectBestLink(List<LinkCandidate> candidates, LinkCandidate currentActive) {
        if (candidates == null || candidates.isEmpty()) {
            return Optional.empty();
        }
        List<LinkCandidate> valid = new ArrayList<>();
        LinkCandidate currentInList = null;
        for (LinkCandidate c : candidates) {
            if (c == null || !c.reachable() || c.rttMs() < 0.0
                || !Security.isAllowedPeerAddress(c.ip(), allowLoopback)) {
                continue;
            }
            valid.add(c);
            if (currentActive != null && c.ip().equals(currentActive.ip())) {
                currentInList = c;
            }
        }
        if (valid.isEmpty()) {
            return Optional.empty();
        }

        valid.sort(
            Comparator.comparingInt((LinkCandidate c) -> c.tier().priority())
                .thenComparingDouble(LinkCandidate::rttMs)
        );
        LinkCandidate best = valid.get(0);

        if (currentInList != null) {
            if (best.tier().priority() < currentInList.tier().priority()) {
                return Optional.of(best);
            }
            if (best.tier() == currentInList.tier()
                && best.rttMs() < currentInList.rttMs() * HYSTERESIS_FACTOR) {
                return Optional.of(best);
            }
            return Optional.of(currentInList);
        }
        return Optional.of(best);
    }

    public static String[] suggestUsb4StaticPair(String nodeIdA, String nodeIdB) {
        String a = Security.validateNodeId(nodeIdA);
        String b = Security.validateNodeId(nodeIdB);
        String first = a.compareTo(b) <= 0 ? a : b;
        String second = a.compareTo(b) <= 0 ? b : a;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest((first + ":" + second).getBytes(StandardCharsets.UTF_8));
            int oct3 = 1 + ((hash[0] & 0xFF) % 254);
            int block = 1 + ((hash[1] & 0xFF) % 62);
            int base = block * 4;
            return new String[] {
                "10.47." + oct3 + "." + (base + 1),
                "10.47." + oct3 + "." + (base + 2)
            };
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static double defaultTcpProbe(String ip, int port, int timeoutMs) throws IOException {
        long start = System.nanoTime();
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(ip, port), Math.max(100, timeoutMs));
            long elapsed = System.nanoTime() - start;
            return elapsed / 1_000_000.0;
        }
    }

    private static boolean isRfc1918Ipv4(String ip) {
        try {
            InetAddress addr = InetAddress.getByName(ip);
            if (!(addr instanceof Inet4Address)) {
                return false;
            }
            byte[] b = addr.getAddress();
            int b0 = b[0] & 0xFF;
            int b1 = b[1] & 0xFF;
            return b0 == 10 || (b0 == 172 && b1 >= 16 && b1 <= 31) || (b0 == 192 && b1 == 168);
        } catch (UnknownHostException e) {
            return false;
        }
    }

    private static boolean isTailscaleCgnat(String ip) {
        try {
            InetAddress addr = InetAddress.getByName(ip);
            if (!(addr instanceof Inet4Address)) {
                return false;
            }
            byte[] b = addr.getAddress();
            int b0 = b[0] & 0xFF;
            int b1 = b[1] & 0xFF;
            return b0 == 100 && b1 >= 64 && b1 <= 127;
        } catch (UnknownHostException e) {
            return false;
        }
    }
}

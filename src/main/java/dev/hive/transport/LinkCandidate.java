package dev.hive.transport;

import java.util.Objects;

/** Probed candidate IP path to a peer node along with its tier and measured RTT. */
public record LinkCandidate(
    String ip,
    LinkTier tier,
    int mtu,
    double rttMs,
    boolean reachable,
    long probedAtNanos
) {
    public LinkCandidate {
        Objects.requireNonNull(ip, "ip");
        Objects.requireNonNull(tier, "tier");
        if (mtu < 0) {
            throw new IllegalArgumentException("mtu must be non-negative");
        }
        if (!Double.isFinite(rttMs)) {
            throw new IllegalArgumentException("rttMs must be finite");
        }
    }
}

package dev.hive.mesh;

import dev.hive.security.Security;
import java.util.List;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Deterministic lightweight lease-based leader election designed for sub-500 ms failover.
 */
public final class LeaderElection {
    public static final long HEARTBEAT_INTERVAL_MS = 120L;
    public static final long LEASE_DURATION_NANOS = 450_000_000L;

    public record ElectionSnapshot(String leaderNodeId, long term, boolean localLeader, long leaseExpiresAtNanos) {}

    private final String localNodeId;
    private final LongSupplier nanoClock;
    private String leaderNodeId = "";
    private long currentTerm = 0L;
    private long leaseExpiresAtNanos = 0L;

    public LeaderElection(String localNodeId, LongSupplier nanoClock) {
        this.localNodeId = Security.validateNodeId(localNodeId);
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
    }

    public synchronized ElectionSnapshot snapshot() {
        long now = nanoClock.getAsLong();
        expireIfNeeded(now);
        boolean isLocal = !leaderNodeId.isEmpty() && localNodeId.equals(leaderNodeId);
        return new ElectionSnapshot(leaderNodeId, currentTerm, isLocal, leaseExpiresAtNanos);
    }

    public synchronized ElectionSnapshot tick(List<String> onlinePeerNodeIds) {
        long now = nanoClock.getAsLong();
        expireIfNeeded(now);

        if (!leaderNodeId.isEmpty() && (leaseExpiresAtNanos - now) > 0L) {
            if (localNodeId.equals(leaderNodeId)) {
                leaseExpiresAtNanos = now + LEASE_DURATION_NANOS;
            }
            return new ElectionSnapshot(leaderNodeId, currentTerm, localNodeId.equals(leaderNodeId), leaseExpiresAtNanos);
        }

        String candidate = localNodeId;
        if (onlinePeerNodeIds != null) {
            for (String peerId : onlinePeerNodeIds) {
                if (peerId != null && !peerId.isBlank()) {
                    String valid = Security.validateNodeId(peerId);
                    if (valid.compareTo(candidate) < 0) {
                        candidate = valid;
                    }
                }
            }
        }

        if (localNodeId.equals(candidate)) {
            currentTerm++;
            leaderNodeId = localNodeId;
            leaseExpiresAtNanos = now + LEASE_DURATION_NANOS;
        }
        boolean isLocal = !leaderNodeId.isEmpty() && localNodeId.equals(leaderNodeId);
        return new ElectionSnapshot(leaderNodeId, currentTerm, isLocal, leaseExpiresAtNanos);
    }

    public synchronized boolean onLeaseClaim(String candidateNodeId, long candidateTerm, long leaseDurationMs) {
        String validCandidate = Security.validateNodeId(candidateNodeId);
        long now = nanoClock.getAsLong();
        expireIfNeeded(now);

        if (candidateTerm < currentTerm) {
            return false;
        }
        if (candidateTerm == currentTerm
            && !leaderNodeId.isEmpty()
            && validCandidate.compareTo(leaderNodeId) > 0) {
            return false;
        }

        long clampedMs = Math.max(100L, Math.min(2000L, leaseDurationMs));
        currentTerm = candidateTerm;
        leaderNodeId = validCandidate;
        leaseExpiresAtNanos = now + clampedMs * 1_000_000L;
        return true;
    }

    public synchronized void stepDown() {
        if (localNodeId.equals(leaderNodeId)) {
            leaderNodeId = "";
            leaseExpiresAtNanos = 0L;
        }
    }

    private void expireIfNeeded(long now) {
        if (!leaderNodeId.isEmpty() && (leaseExpiresAtNanos - now) <= 0L) {
            leaderNodeId = "";
            leaseExpiresAtNanos = 0L;
        }
    }
}

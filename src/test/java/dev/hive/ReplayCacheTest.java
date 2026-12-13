package dev.hive;

import dev.hive.protocol.ProtocolAuthException;
import dev.hive.protocol.ReplayCache;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Tests for monotonic-clock expiry and fail-closed saturation in {@link ReplayCache}. */
class ReplayCacheTest {
    @Test
    void rejectsDuplicatesAndStaleOrFutureTimestamps() {
        AtomicLong nano = new AtomicLong(1_000_000_000L);
        AtomicLong epoch = new AtomicLong(1_700_000_000_000L);
        ReplayCache cache = new ReplayCache(90_000L, 16, nano::get, epoch::get);

        byte[] n1 = new byte[] { 1, 2, 3, 4 };
        cache.checkAndRecord(n1, epoch.get());
        assertThrows(ProtocolAuthException.class, () -> cache.checkAndRecord(n1, epoch.get()));

        byte[] n2 = new byte[] { 5, 6, 7, 8 };
        assertThrows(ProtocolAuthException.class, () -> cache.checkAndRecord(n2, epoch.get() - 31_000L));
        assertThrows(ProtocolAuthException.class, () -> cache.checkAndRecord(n2, epoch.get() + 31_000L));
        assertThrows(ProtocolAuthException.class, () -> cache.checkAndRecord(n2, Long.MIN_VALUE));
        assertThrows(ProtocolAuthException.class, () -> cache.checkAndRecord(n2, Long.MAX_VALUE));
    }

    @Test
    void failClosedSaturationNeverEvictsActiveNoncesAndUsesMonotonicExpiry() {
        AtomicLong nano = new AtomicLong(10_000_000_000L);
        AtomicLong epoch = new AtomicLong(1_700_000_000_000L);
        ReplayCache cache = new ReplayCache(5_000L, 3, nano::get, epoch::get);

        byte[] a = new byte[] { 1 };
        byte[] b = new byte[] { 2 };
        byte[] c = new byte[] { 3 };
        byte[] d = new byte[] { 4 };

        cache.checkAndRecord(a, epoch.get());
        cache.checkAndRecord(b, epoch.get());
        cache.checkAndRecord(c, epoch.get());
        assertEquals(3, cache.activeSize());

        // Cache saturated: 4th distinct nonce must FAIL CLOSED
        assertThrows(ProtocolAuthException.class, () -> cache.checkAndRecord(d, epoch.get()));

        // Active nonce 'a' must NOT have been evicted
        assertThrows(ProtocolAuthException.class, () -> cache.checkAndRecord(a, epoch.get()));

        // NTP wall-clock jump backwards/forwards must NOT evict active entries prematurely
        epoch.addAndGet(20_000L);
        assertEquals(3, cache.activeSize());
        assertThrows(ProtocolAuthException.class, () -> cache.checkAndRecord(d, epoch.get()));

        // Advancing monotonic clock past 5s TTL purges expired entries cleanly
        nano.addAndGet(5_000_000_001L);
        assertEquals(0, cache.activeSize());
        cache.checkAndRecord(d, epoch.get());
        assertEquals(1, cache.activeSize());
    }
}

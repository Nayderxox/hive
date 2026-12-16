package dev.hive;

import dev.hive.ipc.NativeEngineLocator;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.ipc.VirtualFileStubSpec;
import dev.hive.transfer.LazyFileBroker;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LazyFileBrokerTest {
    private static final String OWNER_NODE = "aaaa1111bbbb2222";
    private static final String RECEIVER_NODE = "cccc3333dddd4444";

    @Test
    void rejectsSymlinksAndTraversalFilenames(@TempDir Path tmp) throws Exception {
        LazyFileBroker broker = new LazyFileBroker(OWNER_NODE, tmp.resolve("cache"), null, true);

        assertThrows(IllegalArgumentException.class, () -> new VirtualFileStubSpec(
            "stub-bad-1", OWNER_NODE, "../secret.txt", 1024L, 4096, "", "text/plain", true
        ));
        assertThrows(IllegalArgumentException.class, () -> new VirtualFileStubSpec(
            "stub-bad-2", OWNER_NODE, "CON", 1024L, 4096, "", "text/plain", true
        ));
        assertThrows(IllegalArgumentException.class, () -> new VirtualFileStubSpec(
            "stub-bad-3", OWNER_NODE, "dir/file.txt", 1024L, 4096, "", "text/plain", true
        ));

        Path realFile = tmp.resolve("real.bin");
        Files.write(realFile, new byte[]{1, 2, 3, 4});
        Path symlink = tmp.resolve("link.bin");
        try {
            Files.createSymbolicLink(symlink, realFile);
        } catch (UnsupportedOperationException | java.io.IOException e) {
            Assumptions.assumeTrue(false, "Symlink creation not permitted in this environment");
        }
        assertThrows(SecurityException.class, () -> broker.exportLocalFile(symlink, 4096));
    }

    @Test
    void sparseOnDemandHydrationFetchesOnlyNeededChunksAndCachesHits(@TempDir Path tmp) throws Exception {
        byte[] sourceBytes = new byte[160 * 1024];
        for (int i = 0; i < sourceBytes.length; i++) {
            sourceBytes[i] = (byte) ((i * 31 + 7) & 0xFF);
        }
        Path sourceFile = tmp.resolve("dataset_160k.bin");
        Files.write(sourceFile, sourceBytes);

        LazyFileBroker exporter = new LazyFileBroker(OWNER_NODE, tmp.resolve("exp-cache"), null, true);
        LazyFileBroker importer = new LazyFileBroker(RECEIVER_NODE, tmp.resolve("imp-cache"), null, true);

        VirtualFileStubSpec spec = exporter.exportLocalFile(sourceFile, 32_768);
        assertEquals(sourceBytes.length, spec.fileSizeBytes());
        assertEquals(32_768, spec.chunkSizeBytes());

        AtomicInteger fetchCount = new AtomicInteger(0);
        LazyFileBroker.RemoteChunkFetcher fetcher = (ownerId, stubId, offset, length) -> {
            fetchCount.incrementAndGet();
            return exporter.readExportedChunk(stubId, offset, length).data();
        };

        Map<String, Object> dropped = importer.dropRemoteStub(spec);
        assertEquals("stub_ready", dropped.get("state"));
        assertEquals(0, fetchCount.get());

        // Read [40000..75000): touches chunks 1 ([32768..65536)) and 2 ([65536..98304)) -> ONLY 2 fetches
        byte[] midSlice = importer.readRangeOnDemand(spec.stubId(), 40_000L, 35_000, fetcher);
        assertEquals(2, fetchCount.get());
        assertArrayEquals(Arrays.copyOfRange(sourceBytes, 40_000, 75_000), midSlice);

        // Re-read [45000..60000): completely cached in chunk 1 -> 0 additional fetches
        byte[] cachedSlice = importer.readRangeOnDemand(spec.stubId(), 45_000L, 15_000, fetcher);
        assertEquals(2, fetchCount.get());
        assertArrayEquals(Arrays.copyOfRange(sourceBytes, 45_000, 60_000), cachedSlice);

        // Materialize full file: fetches remaining 3 chunks (0, 3, 4) -> total 5 fetches
        Path materialized = importer.materializeFullFile(spec.stubId(), fetcher);
        assertEquals(5, fetchCount.get());
        assertArrayEquals(sourceBytes, Files.readAllBytes(materialized));

        // Revoked export rejects subsequent reads
        assertTrue(exporter.revokeExport(spec.stubId()));
        assertFalse(exporter.revokeExport(spec.stubId()));
        assertThrows(IllegalArgumentException.class, () -> exporter.readExportedChunk(spec.stubId(), 0L, 1024));
    }

    @Test
    void tamperedBytesFailSha256AndRemoveCorruptCacheFile(@TempDir Path tmp) throws Exception {
        byte[] sourceBytes = new byte[16_384];
        Arrays.fill(sourceBytes, (byte) 0x42);
        Path sourceFile = tmp.resolve("clean.bin");
        Files.write(sourceFile, sourceBytes);

        LazyFileBroker exporter = new LazyFileBroker(OWNER_NODE, tmp.resolve("exp-cache"), null, true);
        LazyFileBroker importer = new LazyFileBroker(RECEIVER_NODE, tmp.resolve("imp-cache"), null, true);

        VirtualFileStubSpec spec = exporter.exportLocalFile(sourceFile, 4096);
        Map<String, Object> dropped = importer.dropRemoteStub(spec);
        Path expectedCachePath = Path.of(String.valueOf(dropped.get("cache_path")));

        LazyFileBroker.RemoteChunkFetcher tamperedFetcher = (ownerId, stubId, offset, length) -> {
            byte[] bad = new byte[length];
            Arrays.fill(bad, (byte) 0x7F);
            return bad;
        };

        assertThrows(SecurityException.class, () -> importer.materializeFullFile(spec.stubId(), tamperedFetcher));
        assertFalse(Files.exists(expectedCachePath));
    }

    @Test
    void liveNativeEngineVfsIpcRoundTrip(@TempDir Path tmp) throws Exception {
        Optional<Path> engineOpt = NativeEngineLocator.findDefault();
        Assumptions.assumeTrue(engineOpt.isPresent(), "hive-engine binary not built");

        try (NativeEngineSupervisor sup = new NativeEngineSupervisor(
            engineOpt.get(),
            tmp.resolve("run"),
            new long[]{25L, 50L}
        )) {
            sup.start();
            VirtualFileStubSpec spec = new VirtualFileStubSpec(
                "ipc-stub-01",
                OWNER_NODE,
                "archive.tar.zst",
                16_384L,
                4096,
                "",
                "application/zstd",
                true
            );

            Map<String, Object> created = sup.createVirtualFileStub(spec);
            assertEquals("ipc-stub-01", created.get("stub_id"));
            assertEquals("stub_ready", created.get("state"));

            Map<String, Object> hydrated = sup.recordVirtualFileHydrated("ipc-stub-01", 0L, 4096L);
            assertEquals("hydrating", hydrated.get("state"));
            assertEquals(4096L, ((Number) hydrated.get("bytes_hydrated")).longValue());

            Map<String, Object> missingResp = sup.queryMissingVirtualFileRanges("ipc-stub-01", 0L, 8192L);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> missing = (List<Map<String, Object>>) missingResp.get("missing");
            assertNotNull(missing);
            assertEquals(1, missing.size());
            assertEquals(4096L, ((Number) missing.get(0).get("offset")).longValue());
            assertEquals(4096L, ((Number) missing.get(0).get("length")).longValue());

            Map<String, Object> listed = sup.listVirtualFileStubs(2000L);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> stubs = (List<Map<String, Object>>) listed.get("stubs");
            assertEquals(1, stubs.size());

            Map<String, Object> removed = sup.removeVirtualFileStub("ipc-stub-01", true);
            assertEquals(Boolean.TRUE, removed.get("removed"));
        }
    }

    @Test
    void rejectsColonInStubIdAndEnforcesMaxVirtualFilesCap(@TempDir Path tempDir) throws Exception {
        assertThrows(IllegalArgumentException.class, () -> new VirtualFileStubSpec(
            "stub-01:bad",
            OWNER_NODE,
            "file.bin",
            4096L,
            4096,
            "",
            "application/octet-stream",
            true
        ));

        LazyFileBroker broker = new LazyFileBroker(RECEIVER_NODE, tempDir.resolve("cap-cache"), null, true);
        for (int i = 0; i < LazyFileBroker.MAX_VIRTUAL_FILES; i++) {
            broker.dropRemoteStub(new VirtualFileStubSpec(
                "cap-stub-" + i,
                OWNER_NODE,
                "file-" + i + ".bin",
                4096L,
                4096,
                "",
                "application/octet-stream",
                true
            ));
        }
        assertThrows(IllegalStateException.class, () -> broker.dropRemoteStub(new VirtualFileStubSpec(
            "cap-stub-overflow",
            OWNER_NODE,
            "overflow.bin",
            4096L,
            4096,
            "",
            "application/octet-stream",
            true
        )));
    }
}

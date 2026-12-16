package dev.hive.transfer;

import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.ipc.VirtualFileStubSpec;
import dev.hive.security.SecureFiles;
import dev.hive.security.Security;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Lazy virtual file broker supporting allowlisted chunk export and on-demand sparse hydration.
 */
public final class LazyFileBroker {
    public static final int MAX_RPC_CHUNK_BYTES = 1024 * 1024;
    public static final int DEFAULT_CHUNK_BYTES = 262_144;
    public static final int MAX_VIRTUAL_FILES = 256;

    @FunctionalInterface
    public interface RemoteChunkFetcher {
        byte[] fetchChunk(String ownerNodeId, String stubId, long offset, int length) throws IOException;
    }

    public record ChunkPayload(
        String stubId,
        long offset,
        byte[] data,
        String sha256Hex,
        boolean eof
    ) {
        public ChunkPayload {
            if (stubId == null || stubId.isBlank()) {
                throw new IllegalArgumentException("stubId cannot be blank");
            }
            if (offset < 0L) {
                throw new IllegalArgumentException("offset cannot be negative");
            }
            data = data == null ? new byte[0] : data.clone();
            sha256Hex = sha256Hex == null ? "" : sha256Hex;
        }

        @Override
        public byte[] data() {
            return data.clone();
        }
    }

    public record ExportedFileInfo(VirtualFileStubSpec spec, Path sourcePath) {
        public ExportedFileInfo {
            Objects.requireNonNull(spec, "spec");
            Objects.requireNonNull(sourcePath, "sourcePath");
        }
    }

    private static final class DroppedStubState {
        final VirtualFileStubSpec spec;
        final Path cachePath;
        final List<long[]> hydratedRanges = new ArrayList<>();
        long bytesHydrated = 0L;
        String state = "stub_ready";

        DroppedStubState(VirtualFileStubSpec spec, Path cachePath) {
            this.spec = spec;
            this.cachePath = cachePath;
            if (spec.fileSizeBytes() == 0L) {
                this.state = "hydrated";
            }
        }

        Map<String, Object> toMap() {
            Map<String, Object> out = new LinkedHashMap<>(spec.toMap());
            out.put("state", state);
            out.put("bytes_hydrated", bytesHydrated);
            out.put("hydrated_range_count", hydratedRanges.size());
            out.put("cache_path", cachePath.toString());
            return Map.copyOf(out);
        }
    }

    private interface SupervisorBridge {
        void createStub(VirtualFileStubSpec spec) throws IOException;
        void recordHydrated(String stubId, long offset, long length) throws IOException;
        void removeStub(String stubId, boolean dryRun) throws IOException;
    }

    private final String localNodeId;
    private final Path cacheDir;
    private final SupervisorBridge supervisor;
    private final boolean dryRun;
    private final Map<String, ExportedFileInfo> exports = new LinkedHashMap<>();
    private final Map<String, DroppedStubState> droppedStubs = new LinkedHashMap<>();

    public LazyFileBroker(
        String localNodeId,
        Path cacheDir,
        NativeEngineSupervisor supervisor,
        boolean dryRun
    ) {
        this.localNodeId = Security.validateNodeId(localNodeId);
        this.cacheDir = Objects.requireNonNull(cacheDir, "cacheDir").toAbsolutePath().normalize();
        this.supervisor = bridgeFor(supervisor);
        this.dryRun = dryRun;
    }

    private static SupervisorBridge bridgeFor(NativeEngineSupervisor sup) {
        if (sup == null) {
            return null;
        }
        return new SupervisorBridge() {
            @Override
            public void createStub(VirtualFileStubSpec spec) throws IOException {
                sup.createVirtualFileStub(spec);
            }

            @Override
            public void recordHydrated(String stubId, long offset, long length) throws IOException {
                sup.recordVirtualFileHydrated(stubId, offset, length);
            }

            @Override
            public void removeStub(String stubId, boolean dryRun) throws IOException {
                sup.removeVirtualFileStub(stubId, dryRun);
            }
        };
    }

    public synchronized VirtualFileStubSpec exportLocalFile(Path filePath, int chunkSizeBytes) throws IOException {
        Objects.requireNonNull(filePath, "filePath");
        Path absPath = filePath.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(filePath) || Files.isSymbolicLink(absPath)) {
            throw new SecurityException("Refusing to export symbolic link: " + filePath);
        }
        if (!Files.isRegularFile(absPath, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("Export target must be a regular file: " + absPath);
        }
        long fileSize = Files.size(absPath);
        if (fileSize > VirtualFileStubSpec.MAX_VIRTUAL_FILE_BYTES) {
            throw new IllegalArgumentException("File exceeds 64 GiB virtual stub limit");
        }
        int effectiveChunk = chunkSizeBytes <= 0 ? DEFAULT_CHUNK_BYTES : chunkSizeBytes;
        String sha256Hex = computeFileSha256(absPath);
        String stubId = "vfs-" + localNodeId.substring(0, 8) + "-" + UUID.randomUUID().toString().substring(0, 12);
        if (!exports.containsKey(stubId) && exports.size() >= MAX_VIRTUAL_FILES) {
            throw new IllegalStateException("Maximum exported virtual files reached (" + MAX_VIRTUAL_FILES + ")");
        }
        Path fileNamePath = absPath.getFileName();
        String displayName = fileNamePath != null ? fileNamePath.toString() : "file.bin";
        String mimeType = probeMimeType(absPath);

        VirtualFileStubSpec spec = new VirtualFileStubSpec(
            stubId,
            localNodeId,
            displayName,
            fileSize,
            effectiveChunk,
            sha256Hex,
            mimeType,
            dryRun
        );
        exports.put(stubId, new ExportedFileInfo(spec, absPath));
        return spec;
    }

    public synchronized ChunkPayload readExportedChunk(String stubId, long offset, int length) throws IOException {
        if (stubId == null || stubId.isBlank()) {
            throw new IllegalArgumentException("stubId cannot be blank");
        }
        ExportedFileInfo info = exports.get(stubId.trim());
        if (info == null) {
            throw new IllegalArgumentException("Unknown or revoked export stub_id: " + stubId);
        }
        if (offset < 0L) {
            throw new IllegalArgumentException("offset cannot be negative");
        }
        if (length < 1 || length > MAX_RPC_CHUNK_BYTES) {
            throw new IllegalArgumentException("length must be between 1 and " + MAX_RPC_CHUNK_BYTES);
        }
        long fileSize = info.spec().fileSizeBytes();
        if (offset > fileSize || (fileSize > 0L && offset == fileSize)) {
            throw new IllegalArgumentException("offset out of file bounds");
        }
        if (Files.isSymbolicLink(info.sourcePath())) {
            throw new SecurityException("Refusing to read symbolic link export: " + info.sourcePath());
        }

        int toRead = (int) Math.min(length, fileSize - offset);
        byte[] data = new byte[toRead];
        if (toRead > 0) {
            try (FileChannel ch = FileChannel.open(info.sourcePath(), StandardOpenOption.READ)) {
                ByteBuffer buf = ByteBuffer.wrap(data);
                long pos = offset;
                while (buf.hasRemaining()) {
                    int n = ch.read(buf, pos);
                    if (n < 0) {
                        break;
                    }
                    pos += n;
                }
                if (buf.hasRemaining()) {
                    throw new IOException("Unexpected EOF reading exported chunk");
                }
            }
        }
        boolean eof = (offset + toRead) >= fileSize;
        String chunkSha = computeBytesSha256(data);
        return new ChunkPayload(info.spec().stubId(), offset, data, chunkSha, eof);
    }

    public synchronized boolean revokeExport(String stubId) {
        if (stubId == null || stubId.isBlank()) {
            return false;
        }
        return exports.remove(stubId.trim()) != null;
    }

    public synchronized Map<String, Object> dropRemoteStub(VirtualFileStubSpec spec) throws IOException {
        Objects.requireNonNull(spec, "spec");
        if (!droppedStubs.containsKey(spec.stubId()) && droppedStubs.size() >= MAX_VIRTUAL_FILES) {
            throw new IllegalStateException("Maximum dropped virtual file stubs reached (" + MAX_VIRTUAL_FILES + ")");
        }
        Path safeDir = SecureFiles.ensureOwnerOnlyDirectory(cacheDir);
        Path cachePath = safeDir.resolve(spec.stubId() + "-" + spec.displayName()).normalize();
        if (!cachePath.startsWith(safeDir)) {
            throw new SecurityException("Resolved cache path escapes cacheDir");
        }
        DroppedStubState prev = droppedStubs.get(spec.stubId());
        if (prev != null && !prev.cachePath.equals(cachePath)) {
            Files.deleteIfExists(prev.cachePath);
        }
        DroppedStubState state = new DroppedStubState(spec, cachePath);
        droppedStubs.put(spec.stubId(), state);
        if (supervisor != null) {
            supervisor.createStub(spec);
        }
        return state.toMap();
    }

    public synchronized byte[] readRangeOnDemand(
        String stubId,
        long offset,
        int length,
        RemoteChunkFetcher fetcher
    ) throws IOException {
        Objects.requireNonNull(fetcher, "fetcher");
        DroppedStubState state = requireDroppedStub(stubId);
        if (offset < 0L || length < 0) {
            throw new IllegalArgumentException("offset and length must be non-negative");
        }
        long fileSize = state.spec.fileSizeBytes();
        if (offset > fileSize || (long) length > fileSize - offset) {
            throw new IllegalArgumentException("Requested range out of bounds");
        }
        if (length == 0) {
            return new byte[0];
        }

        ensureRangeHydrated(state, offset, length, fetcher);

        byte[] out = new byte[length];
        try (FileChannel ch = FileChannel.open(state.cachePath, StandardOpenOption.READ)) {
            ByteBuffer buf = ByteBuffer.wrap(out);
            long pos = offset;
            while (buf.hasRemaining()) {
                int n = ch.read(buf, pos);
                if (n < 0) {
                    throw new IOException("Unexpected EOF reading hydrated cache range");
                }
                pos += n;
            }
        }
        return out;
    }

    public synchronized Path materializeFullFile(
        String stubId,
        RemoteChunkFetcher fetcher
    ) throws IOException {
        Objects.requireNonNull(fetcher, "fetcher");
        DroppedStubState state = requireDroppedStub(stubId);
        long fileSize = state.spec.fileSizeBytes();
        if (fileSize == 0L) {
            if (!Files.exists(state.cachePath, LinkOption.NOFOLLOW_LINKS)) {
                SecureFiles.writeOwnerOnlyAtomic(state.cachePath, new byte[0]);
            }
        } else {
            ensureRangeHydrated(state, 0L, fileSize, fetcher);
        }

        String expectedSha = state.spec.sha256Hex();
        if (!expectedSha.isEmpty()) {
            String actualSha = computeFileSha256(state.cachePath);
            if (!expectedSha.equals(actualSha)) {
                Files.deleteIfExists(state.cachePath);
                droppedStubs.remove(state.spec.stubId());
                if (supervisor != null) {
                    supervisor.removeStub(state.spec.stubId(), dryRun);
                }
                throw new SecurityException(
                    "Full-file SHA-256 verification failed for stub " + state.spec.stubId()
                );
            }
        }
        return state.cachePath;
    }

    public synchronized boolean removeStub(String stubId) throws IOException {
        if (stubId == null || stubId.isBlank()) {
            return false;
        }
        String key = stubId.trim();
        DroppedStubState removed = droppedStubs.remove(key);
        if (removed == null) {
            return false;
        }
        Files.deleteIfExists(removed.cachePath);
        if (supervisor != null) {
            supervisor.removeStub(key, dryRun);
        }
        return true;
    }

    public synchronized Map<String, Object> snapshot() {
        List<Map<String, Object>> exportList = new ArrayList<>(exports.size());
        for (ExportedFileInfo info : exports.values()) {
            Map<String, Object> m = new LinkedHashMap<>(info.spec().toMap());
            m.put("source_path", info.sourcePath().toString());
            exportList.add(Map.copyOf(m));
        }
        List<Map<String, Object>> stubList = new ArrayList<>(droppedStubs.size());
        for (DroppedStubState state : droppedStubs.values()) {
            stubList.add(state.toMap());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("local_node_id", localNodeId);
        out.put("dry_run", dryRun);
        out.put("exports", List.copyOf(exportList));
        out.put("stubs", List.copyOf(stubList));
        return Map.copyOf(out);
    }

    private void ensureRangeHydrated(
        DroppedStubState state,
        long offset,
        long length,
        RemoteChunkFetcher fetcher
    ) throws IOException {
        long fileSize = state.spec.fileSizeBytes();
        long chunkSize = Math.min(state.spec.chunkSizeBytes(), MAX_RPC_CHUNK_BYTES);
        List<long[]> missing = computeMissing(state.hydratedRanges, offset, length);
        if (missing.isEmpty()) {
            return;
        }

        if (Files.isSymbolicLink(state.cachePath)) {
            throw new SecurityException("Refusing to write through symbolic link cache path: " + state.cachePath);
        }
        if (!Files.exists(state.cachePath, LinkOption.NOFOLLOW_LINKS)) {
            SecureFiles.ensureOwnerOnlyDirectory(cacheDir);
            try {
                Files.createFile(state.cachePath, SecureFiles.ownerOnlyFileAttributes(cacheDir));
            } catch (UnsupportedOperationException ignored) {
                Files.createFile(state.cachePath);
                SecureFiles.setOwnerOnlyPermissions(state.cachePath, false);
            }
        }

        for (long[] gap : missing) {
            long gapStart = gap[0];
            long gapEnd = gapStart + gap[1];
            long firstChunkIdx = gapStart / chunkSize;
            long lastChunkIdx = (gapEnd - 1L) / chunkSize;

            for (long idx = firstChunkIdx; idx <= lastChunkIdx; idx++) {
                long chunkStart = idx * chunkSize;
                long chunkEnd = Math.min(fileSize, chunkStart + chunkSize);
                long chunkLen = chunkEnd - chunkStart;
                List<long[]> chunkMissing = computeMissing(state.hydratedRanges, chunkStart, chunkLen);
                if (chunkMissing.isEmpty()) {
                    continue;
                }

                byte[] fetched = fetcher.fetchChunk(
                    state.spec.ownerNodeId(),
                    state.spec.stubId(),
                    chunkStart,
                    (int) chunkLen
                );
                if (fetched == null || fetched.length != (int) chunkLen) {
                    throw new IOException(
                        "Remote chunk size mismatch for stub " + state.spec.stubId()
                            + " at offset " + chunkStart
                    );
                }

                try (FileChannel ch = FileChannel.open(
                    state.cachePath,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.READ
                )) {
                    ByteBuffer buf = ByteBuffer.wrap(fetched);
                    long pos = chunkStart;
                    while (buf.hasRemaining()) {
                        pos += ch.write(buf, pos);
                    }
                }

                recordHydrated(state, chunkStart, chunkLen);
                if (supervisor != null) {
                    supervisor.recordHydrated(state.spec.stubId(), chunkStart, chunkLen);
                }
            }
        }
    }

    private DroppedStubState requireDroppedStub(String stubId) {
        if (stubId == null || stubId.isBlank()) {
            throw new IllegalArgumentException("stubId cannot be blank");
        }
        DroppedStubState state = droppedStubs.get(stubId.trim());
        if (state == null) {
            throw new IllegalArgumentException("Unknown virtual stub_id: " + stubId);
        }
        return state;
    }

    private static List<long[]> computeMissing(List<long[]> hydrated, long offset, long length) {
        List<long[]> missing = new ArrayList<>();
        if (length == 0L) {
            return missing;
        }
        long cursor = offset;
        long end = offset + length;
        for (long[] r : hydrated) {
            long rStart = r[0];
            long rEnd = rStart + r[1];
            if (rEnd <= cursor) {
                continue;
            }
            if (rStart >= end) {
                break;
            }
            if (rStart > cursor) {
                missing.add(new long[]{cursor, rStart - cursor});
            }
            long clampedEnd = Math.min(rEnd, end);
            if (clampedEnd > cursor) {
                cursor = clampedEnd;
            }
            if (cursor >= end) {
                break;
            }
        }
        if (cursor < end) {
            missing.add(new long[]{cursor, end - cursor});
        }
        return missing;
    }

    private static void recordHydrated(DroppedStubState state, long offset, long length) {
        if (length <= 0L) {
            return;
        }
        state.hydratedRanges.add(new long[]{offset, length});
        state.hydratedRanges.sort(Comparator.comparingLong(a -> a[0]));

        List<long[]> merged = new ArrayList<>(state.hydratedRanges.size());
        merged.add(state.hydratedRanges.get(0));
        for (int i = 1; i < state.hydratedRanges.size(); i++) {
            long[] back = merged.get(merged.size() - 1);
            long[] cur = state.hydratedRanges.get(i);
            long backEnd = back[0] + back[1];
            if (cur[0] <= backEnd) {
                long curEnd = cur[0] + cur[1];
                if (curEnd > backEnd) {
                    back[1] = curEnd - back[0];
                }
            } else {
                merged.add(cur);
            }
        }
        state.hydratedRanges.clear();
        state.hydratedRanges.addAll(merged);

        long total = 0L;
        for (long[] r : state.hydratedRanges) {
            total += r[1];
        }
        state.bytesHydrated = total;
        if (total == state.spec.fileSizeBytes()) {
            state.state = "hydrated";
        } else if (total > 0L) {
            state.state = "hydrating";
        } else {
            state.state = "stub_ready";
        }
    }

    private static String computeFileSha256(Path path) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[65536];
            try (InputStream in = Files.newInputStream(path)) {
                int n;
                while ((n = in.read(buf)) >= 0) {
                    if (n > 0) {
                        md.update(buf, 0, n);
                    }
                }
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String computeBytesSha256(byte[] bytes) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String probeMimeType(Path path) {
        try {
            String probed = Files.probeContentType(path);
            if (probed != null && !probed.isBlank()) {
                return probed;
            }
        } catch (IOException | SecurityException ignored) {
            // Fall back to octet-stream
        }
        return "application/octet-stream";
    }
}

package dev.hive.ipc;

import dev.hive.security.FileInbox;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Immutable specification for a lazy-hydrated virtual file stub.
 */
public record VirtualFileStubSpec(
    String stubId,
    String ownerNodeId,
    String displayName,
    long fileSizeBytes,
    int chunkSizeBytes,
    String sha256Hex,
    String mimeType,
    boolean dryRun
) {
    public static final long MAX_VIRTUAL_FILE_BYTES = 64L * 1024L * 1024L * 1024L;
    public static final int MIN_CHUNK_BYTES = 4096;
    public static final int DEFAULT_CHUNK_BYTES = 262_144;
    public static final int MAX_CHUNK_BYTES = 4 * 1024 * 1024;

    private static final Pattern STUB_ID_RE = Pattern.compile("^[A-Za-z0-9._:-]{1,96}$");
    private static final Pattern SHA256_HEX_RE = Pattern.compile("^[0-9a-f]{64}$");
    private static final int MAX_MIME_LEN = 128;

    public VirtualFileStubSpec {
        if (stubId == null || !STUB_ID_RE.matcher(stubId.trim()).matches()) {
            throw new IllegalArgumentException("stubId must match [A-Za-z0-9._:-]{1,96}");
        }
        stubId = stubId.trim();
        ownerNodeId = Security.validateNodeId(ownerNodeId);
        displayName = validateAndSanitizeDisplayName(displayName);
        if (fileSizeBytes < 0L || fileSizeBytes > MAX_VIRTUAL_FILE_BYTES) {
            throw new IllegalArgumentException("fileSizeBytes out of bounds (0..64 GiB)");
        }
        if (chunkSizeBytes < MIN_CHUNK_BYTES || chunkSizeBytes > MAX_CHUNK_BYTES) {
            throw new IllegalArgumentException("chunkSizeBytes out of bounds (4 KiB..4 MiB)");
        }
        String normalizedSha = sha256Hex == null ? "" : sha256Hex.trim().toLowerCase(Locale.ROOT);
        if (!normalizedSha.isEmpty() && !SHA256_HEX_RE.matcher(normalizedSha).matches()) {
            throw new IllegalArgumentException("sha256Hex must be empty or 64 lowercase hex chars");
        }
        sha256Hex = normalizedSha;
        mimeType = sanitizeMimeType(mimeType);
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("stub_id", stubId);
        map.put("owner_node_id", ownerNodeId);
        map.put("display_name", displayName);
        map.put("file_size_bytes", fileSizeBytes);
        map.put("chunk_size_bytes", chunkSizeBytes);
        map.put("sha256_hex", sha256Hex);
        map.put("mime_type", mimeType);
        map.put("dry_run", dryRun);
        return map;
    }

    public static VirtualFileStubSpec fromMap(Map<String, Object> raw) {
        Objects.requireNonNull(raw, "raw");
        return new VirtualFileStubSpec(
            Json.asString(raw.get("stub_id"), ""),
            Json.asString(raw.get("owner_node_id"), ""),
            Json.asString(raw.get("display_name"), ""),
            Json.asLong(raw.get("file_size_bytes"), -1L),
            Json.asInt(raw.get("chunk_size_bytes"), DEFAULT_CHUNK_BYTES),
            Json.asString(raw.get("sha256_hex"), ""),
            Json.asString(raw.get("mime_type"), "application/octet-stream"),
            Json.asBoolean(raw.get("dry_run"), true)
        );
    }

    private static String validateAndSanitizeDisplayName(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("displayName cannot be blank");
        }
        if (raw.indexOf('/') >= 0 || raw.indexOf('\\') >= 0 || raw.contains("..")) {
            throw new IllegalArgumentException("Path separators and traversal sequences are not allowed in displayName");
        }
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                throw new IllegalArgumentException("Control characters are not allowed in displayName");
            }
        }
        return FileInbox.sanitizeFilename(raw);
    }

    private static String sanitizeMimeType(String raw) {
        if (raw == null || raw.isBlank()) {
            return "application/octet-stream";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (ch >= 0x20 && ch != 0x7F) {
                sb.append(ch);
            }
        }
        String cleaned = sb.toString().trim();
        if (cleaned.isEmpty()) {
            return "application/octet-stream";
        }
        if (cleaned.length() > MAX_MIME_LEN) {
            return cleaned.substring(0, MAX_MIME_LEN);
        }
        return cleaned;
    }
}

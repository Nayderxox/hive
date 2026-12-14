package dev.hive.transfer;

import dev.hive.security.FileInbox;
import dev.hive.security.Security;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** Shared Base64 size-capped file decode and atomic {@link FileInbox} persistence service. */
public final class FileTransferService {
    public record ReceivedFile(Path savedTo, int bytes) {
        public Map<String, Object> toMap() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("saved_to", savedTo.toString());
            out.put("bytes", bytes);
            return out;
        }
    }

    private final Path inboxDir;

    public FileTransferService() {
        this(defaultInboxDir());
    }

    public FileTransferService(Path inboxDir) {
        this.inboxDir = Objects.requireNonNull(inboxDir, "inboxDir");
    }

    public static Path defaultInboxDir() {
        return Path.of(System.getProperty("user.home"), "Downloads", "Hive-Inbox");
    }

    public Path getInboxDir() {
        return inboxDir;
    }

    /** Validates length before Base64 decoding and enforces the 15 MiB decoded file cap. */
    public static byte[] decodeAndValidateBase64(String contentB64) {
        if (contentB64 == null || contentB64.length() > Security.MAX_FILE_B64_CHARS) {
            throw new IllegalArgumentException(
                "File exceeds " + (Security.MAX_FILE_BYTES / (1024 * 1024)) + " MiB limit"
            );
        }
        byte[] raw;
        try {
            raw = Base64.getDecoder().decode(contentB64);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Base64 file payload", e);
        }
        if (raw.length > Security.MAX_FILE_BYTES) {
            throw new IllegalArgumentException(
                "File exceeds " + (Security.MAX_FILE_BYTES / (1024 * 1024)) + " MiB limit"
            );
        }
        return raw;
    }

    /** Decodes a Base64 payload and atomically writes it to a unique file in the inbox. */
    public ReceivedFile receiveFile(String rawFilename, String contentB64) throws IOException {
        byte[] raw = decodeAndValidateBase64(contentB64);
        Path saved = FileInbox.writeUnique(inboxDir, rawFilename, raw);
        return new ReceivedFile(saved, raw.length);
    }
}

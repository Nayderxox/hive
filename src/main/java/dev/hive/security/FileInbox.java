package dev.hive.security;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Atomic, traversal-proof, symlink-safe file inbox writer.
 * Blocks path traversal, Windows reserved device names, trailing dots/spaces,
 * and TOCTOU overwrite races by using {@link StandardOpenOption#CREATE_NEW}.
 */
public final class FileInbox {
    private static final int MAX_FILENAME_LEN = 180;
    private static final int MAX_DUPLICATES = 1000;
    private static final Pattern SAFE_FILENAME_CHARS_RE = Pattern.compile("[^A-Za-z0-9._ -]");
    private static final Set<String> WINDOWS_RESERVED_NAMES = Set.of(
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    );

    private FileInbox() {}

    /** Sanitizes and validates a raw untrusted filename for cross-platform inbox storage. */
    public static String sanitizeFilename(String rawFilename) {
        String raw = rawFilename == null ? "" : rawFilename;
        int sepIdx = Math.max(raw.lastIndexOf('/'), raw.lastIndexOf('\\'));
        String baseName = (sepIdx >= 0 ? raw.substring(sepIdx + 1) : raw).trim();
        baseName = SAFE_FILENAME_CHARS_RE.matcher(baseName).replaceAll("_");

        while (!baseName.isEmpty() && (baseName.charAt(0) == '.' || baseName.charAt(0) == ' ')) {
            baseName = baseName.substring(1);
        }
        baseName = stripTrailingDotsAndSpaces(baseName);
        if (baseName.length() > MAX_FILENAME_LEN) {
            baseName = stripTrailingDotsAndSpaces(baseName.substring(0, MAX_FILENAME_LEN));
        }
        if (baseName.isEmpty() || ".".equals(baseName) || "..".equals(baseName)) {
            throw new IllegalArgumentException("Invalid filename");
        }

        int firstDot = baseName.indexOf('.');
        String deviceStem = (firstDot >= 0 ? baseName.substring(0, firstDot) : baseName).trim().toUpperCase(Locale.ROOT);
        if (deviceStem.isEmpty() || WINDOWS_RESERVED_NAMES.contains(deviceStem)) {
            throw new IllegalArgumentException("Reserved or invalid filename: " + baseName);
        }
        return baseName;
    }

    /**
     * Atomically writes {@code content} to a unique, non-existent file inside {@code inboxDir}
     * using {@link StandardOpenOption#CREATE_NEW} and owner-only permissions.
     */
    public static Path writeUnique(Path inboxDir, String rawFilename, byte[] content) throws IOException {
        if (inboxDir == null) {
            throw new IllegalArgumentException("Inbox directory cannot be null");
        }
        if (content == null) {
            throw new IllegalArgumentException("Content cannot be null");
        }
        String baseName = sanitizeFilename(rawFilename);
        Path safeDir = SecureFiles.ensureOwnerOnlyDirectory(inboxDir);
        Path resolvedInbox = safeDir.toRealPath();

        int dotIdx = baseName.lastIndexOf('.');
        String stem = dotIdx > 0 ? baseName.substring(0, dotIdx) : baseName;
        String suffix = dotIdx > 0 ? baseName.substring(dotIdx) : "";
        stem = stripTrailingDotsAndSpaces(stem);
        if (stem.isEmpty()) {
            stem = "file";
        }

        Set<StandardOpenOption> openOpts = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        FileAttribute<?>[] attrs = SecureFiles.ownerOnlyFileAttributes(resolvedInbox);

        for (int counter = 0; counter <= MAX_DUPLICATES; counter++) {
            String candidateName = counter == 0 ? baseName : (stem + "_" + counter + suffix);
            Path candidate = resolvedInbox.resolve(candidateName).toAbsolutePath().normalize();
            if (!resolvedInbox.equals(candidate.getParent())) {
                throw new SecurityException("Path traversal blocked");
            }
            try (SeekableByteChannel channel = openExclusive(candidate, openOpts, attrs)) {
                ByteBuffer buf = ByteBuffer.wrap(content);
                while (buf.hasRemaining()) {
                    channel.write(buf);
                }
                SecureFiles.setOwnerOnlyPermissions(candidate, false);
                return candidate;
            } catch (FileAlreadyExistsException ignored) {
                // Retry with incremented suffix
            } catch (IOException | RuntimeException e) {
                try {
                    Files.deleteIfExists(candidate);
                } catch (IOException ignored) {
                    // Best-effort cleanup of partially written file
                }
                throw e;
            }
        }
        throw new IllegalStateException("Too many duplicate filenames in inbox");
    }

    private static SeekableByteChannel openExclusive(
        Path candidate,
        Set<StandardOpenOption> opts,
        FileAttribute<?>[] attrs
    ) throws IOException {
        try {
            return Files.newByteChannel(candidate, opts, attrs);
        } catch (UnsupportedOperationException e) {
            return Files.newByteChannel(candidate, opts);
        }
    }

    private static String stripTrailingDotsAndSpaces(String s) {
        int end = s.length();
        while (end > 0) {
            char ch = s.charAt(end - 1);
            if (ch == '.' || ch == ' ') {
                end--;
            } else {
                break;
            }
        }
        return s.substring(0, end);
    }
}

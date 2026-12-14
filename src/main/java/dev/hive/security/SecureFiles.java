package dev.hive.security;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.nio.file.attribute.UserPrincipalLookupService;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Atomic, owner-only file and directory I/O utilities for both POSIX (0600/0700)
 * and Windows (owner-only NTFS ACLs via {@link AclFileAttributeView}).
 */
public final class SecureFiles {
    private static final Set<PosixFilePermission> OWNER_FILE_PERMS =
        PosixFilePermissions.fromString("rw-------");
    private static final Set<PosixFilePermission> OWNER_DIR_PERMS =
        PosixFilePermissions.fromString("rwx------");
    private static final Pattern SAFE_LOG_NAME_RE = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    private SecureFiles() {}

    /** Returns a guaranteed non-null normalized parent directory for any relative or absolute path. */
    public static Path resolveParentDir(Path path) {
        if (path == null) {
            throw new IllegalArgumentException("Path cannot be null");
        }
        Path normalized = path.toAbsolutePath().normalize();
        Path parent = normalized.getParent();
        return parent != null ? parent : normalized;
    }

    /** Ensures {@code dir} exists, is not a symbolic link, and has owner-only permissions. */
    public static Path ensureOwnerOnlyDirectory(Path dir) throws IOException {
        Path normalized = dir.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(normalized)) {
            throw new SecurityException("Refusing to use symbolic link directory: " + normalized);
        }
        if (!Files.exists(normalized, LinkOption.NOFOLLOW_LINKS)) {
            if (supportsPosix(normalized)) {
                Files.createDirectories(normalized, PosixFilePermissions.asFileAttribute(OWNER_DIR_PERMS));
            } else {
                Files.createDirectories(normalized);
            }
        }
        if (!Files.isDirectory(normalized, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Expected directory but found non-directory: " + normalized);
        }
        setOwnerOnlyPermissions(normalized, true);
        return normalized;
    }

    /** Atomically writes UTF-8 text to {@code target} with owner-only permissions from file creation. */
    public static Path writeOwnerOnlyAtomic(Path target, String content) throws IOException {
        if (content == null) {
            throw new IllegalArgumentException("Content cannot be null");
        }
        return writeOwnerOnlyAtomic(target, content.getBytes(StandardCharsets.UTF_8));
    }

    /** Atomically writes bytes to {@code target} with owner-only permissions from file creation. */
    public static Path writeOwnerOnlyAtomic(Path target, byte[] bytes) throws IOException {
        if (target == null) {
            throw new IllegalArgumentException("Target path cannot be null");
        }
        if (bytes == null) {
            throw new IllegalArgumentException("Bytes cannot be null");
        }
        Path absTarget = target.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(absTarget)) {
            throw new SecurityException("Refusing to write through symbolic link: " + absTarget);
        }
        Path rawParent = resolveParentDir(absTarget);
        Path parent;
        if (!Files.exists(rawParent, LinkOption.NOFOLLOW_LINKS) || isHiveManagedDir(rawParent)) {
            parent = ensureOwnerOnlyDirectory(rawParent);
        } else {
            if (!Files.isDirectory(rawParent)) {
                throw new IOException("Expected directory but found non-directory: " + rawParent);
            }
            parent = rawParent.toRealPath();
        }
        Path fileName = absTarget.getFileName();
        Path resolvedTarget = fileName != null ? parent.resolve(fileName) : absTarget;
        if (Files.isSymbolicLink(resolvedTarget)) {
            throw new SecurityException("Refusing to write through symbolic link: " + resolvedTarget);
        }

        Path tmp = createOwnerOnlyTempFile(parent);
        try {
            try (FileChannel ch = FileChannel.open(tmp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer buf = ByteBuffer.wrap(bytes);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
                ch.force(true);
            }
            setOwnerOnlyPermissions(tmp, false);
            try {
                Files.move(tmp, resolvedTarget, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, resolvedTarget, StandardCopyOption.REPLACE_EXISTING);
            }
            setOwnerOnlyPermissions(resolvedTarget, false);
            return absTarget;
        } catch (IOException | RuntimeException e) {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
                // Best-effort temp cleanup on failure
            }
            throw e;
        }
    }

    private static boolean isHiveManagedDir(Path dir) {
        Path name = dir.getFileName();
        return name != null && ".hive".equals(name.toString());
    }

    /** Creates or rotates a bounded owner-only log file without a world-readable TOCTOU window. */
    public static Path prepareBoundedLog(Path logDir, String name, long maxBytes) throws IOException {
        if (name == null || !SAFE_LOG_NAME_RE.matcher(name).matches()) {
            throw new IllegalArgumentException("Invalid log name");
        }
        if (maxBytes <= 0L) {
            throw new IllegalArgumentException("maxBytes must be positive");
        }
        Path safeDir = ensureOwnerOnlyDirectory(logDir);
        Path path = safeDir.resolve(name + ".log");
        if (Files.isSymbolicLink(path)) {
            throw new SecurityException("Refusing to write to symbolic link log file: " + path);
        }
        if (Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && Files.size(path) > maxBytes) {
            Path backup = safeDir.resolve(name + ".log.old");
            if (!Files.isSymbolicLink(backup)) {
                try {
                    Files.move(path, backup, StandardCopyOption.REPLACE_EXISTING);
                } catch (IOException ignored) {
                    // Best-effort log rotation if another handle briefly holds the log on Windows
                }
            }
        }
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            try {
                FileAttribute<?>[] attrs = ownerOnlyFileAttributes(safeDir);
                Files.createFile(path, attrs);
            } catch (FileAlreadyExistsException ignored) {
                // Created concurrently by another thread
            } catch (UnsupportedOperationException e) {
                try {
                    Files.createFile(path);
                } catch (FileAlreadyExistsException ignored) {
                    // Created concurrently
                }
            }
        }
        if (Files.isSymbolicLink(path)) {
            throw new SecurityException("Refusing to use symbolic link log file: " + path);
        }
        setOwnerOnlyPermissions(path, false);
        return path;
    }

    /** Applies owner-only permissions on POSIX (0600/0700) and owner-only NTFS ACLs on Windows. */
    public static void setOwnerOnlyPermissions(Path path, boolean isDir) {
        if (Security.isWindows()) {
            setWindowsOwnerOnlyAcl(path, isDir);
            return;
        }
        try {
            Files.setPosixFilePermissions(path, isDir ? OWNER_DIR_PERMS : OWNER_FILE_PERMS);
        } catch (IOException | UnsupportedOperationException ignored) {
            // Non-POSIX filesystem
        }
    }

    /** Returns creation-time file attributes enforcing owner-only access on POSIX or NTFS. */
    public static FileAttribute<?>[] ownerOnlyFileAttributes(Path parentDir) {
        if (supportsPosix(parentDir)) {
            return new FileAttribute<?>[] { PosixFilePermissions.asFileAttribute(OWNER_FILE_PERMS) };
        }
        if (Security.isWindows()) {
            try {
                UserPrincipal owner = resolveWindowsOwnerPrincipal(parentDir, Files.getOwner(parentDir));
                if (owner != null) {
                    List<AclEntry> acl = List.of(buildOwnerAclEntry(owner, false));
                    return new FileAttribute<?>[] {
                        new FileAttribute<List<AclEntry>>() {
                            @Override
                            public String name() {
                                return "acl:acl";
                            }

                            @Override
                            public List<AclEntry> value() {
                                return acl;
                            }
                        }
                    };
                }
            } catch (IOException | UnsupportedOperationException ignored) {
                // Fall back to post-creation ACL hardening
            }
        }
        return new FileAttribute<?>[0];
    }

    private static Path createOwnerOnlyTempFile(Path parent) throws IOException {
        FileAttribute<?>[] attrs = ownerOnlyFileAttributes(parent);
        try {
            return Files.createTempFile(parent, ".hive-tmp-", ".tmp", attrs);
        } catch (UnsupportedOperationException e) {
            Path tmp = Files.createTempFile(parent, ".hive-tmp-", ".tmp");
            setOwnerOnlyPermissions(tmp, false);
            return tmp;
        }
    }

    private static boolean supportsPosix(Path path) {
        if (Security.isWindows()) {
            return false;
        }
        try {
            return path.getFileSystem().supportedFileAttributeViews().contains("posix");
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static void setWindowsOwnerOnlyAcl(Path path, boolean isDir) {
        try {
            AclFileAttributeView view = Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (view == null) {
                return;
            }
            UserPrincipal currentOwner = view.getOwner();
            UserPrincipal targetOwner = resolveWindowsOwnerPrincipal(path, currentOwner);
            if (targetOwner == null) {
                return;
            }
            if (!targetOwner.equals(currentOwner)) {
                try {
                    view.setOwner(targetOwner);
                } catch (IOException | UnsupportedOperationException ignored) {
                    // Proceed to apply owner-only ACL even if process cannot reassign owner
                }
            }
            view.setAcl(List.of(buildOwnerAclEntry(targetOwner, isDir)));
        } catch (IOException | UnsupportedOperationException ignored) {
            // Non-NTFS Windows filesystem (e.g. FAT32/exFAT)
        }
    }

    /**
     * Resolves a concrete user principal rather than {@code BUILTIN\Administrators} when running elevated on Windows,
     * so subsequent non-elevated runs as the same user do not lose access to {@code ~/.hive}.
     */
    static UserPrincipal resolveWindowsOwnerPrincipal(Path path, UserPrincipal currentOwner) {
        if (currentOwner != null && !(currentOwner instanceof GroupPrincipal)) {
            return currentOwner;
        }
        String userName = System.getProperty("user.name");
        if (userName == null || userName.isBlank()) {
            return currentOwner;
        }
        UserPrincipalLookupService lookup = path.getFileSystem().getUserPrincipalLookupService();
        String domain = System.getenv("USERDOMAIN");
        if (domain != null && !domain.isBlank()) {
            UserPrincipal domainUser = lookupNonGroupPrincipal(lookup, domain.trim() + "\\" + userName.trim());
            if (domainUser != null) {
                return domainUser;
            }
        }
        UserPrincipal bareUser = lookupNonGroupPrincipal(lookup, userName.trim());
        return bareUser != null ? bareUser : currentOwner;
    }

    private static UserPrincipal lookupNonGroupPrincipal(UserPrincipalLookupService lookup, String name) {
        try {
            UserPrincipal principal = lookup.lookupPrincipalByName(name);
            if (principal != null && !(principal instanceof GroupPrincipal)) {
                return principal;
            }
        } catch (IOException | UnsupportedOperationException ignored) {
            // Principal lookup unavailable or did not match a user account
        }
        return null;
    }

    private static AclEntry buildOwnerAclEntry(UserPrincipal owner, boolean isDir) {
        AclEntry.Builder builder = AclEntry.newBuilder()
            .setType(AclEntryType.ALLOW)
            .setPrincipal(owner)
            .setPermissions(EnumSet.allOf(AclEntryPermission.class));
        if (isDir) {
            builder.setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT);
        }
        return builder.build();
    }
}

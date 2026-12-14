package dev.hive;

import dev.hive.config.HiveConfig;
import dev.hive.security.FileInbox;
import dev.hive.security.SecureFiles;
import dev.hive.security.Security;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Tests for IP allowlists, {@link FileInbox}, {@link SecureFiles}, config validation, and log sanitization. */
class SecurityTest {
    @Test
    void enforcesStrictLanIpAllowlistAndLoopbackSplit() {
        // Allowed private LAN / Tailscale / IPv6 ULA
        assertEquals("10.0.0.5", Security.validateLanPeerIp("10.0.0.5", false));
        assertEquals("172.16.4.9", Security.validateLanPeerIp("172.16.4.9", false));
        assertEquals("192.168.1.42", Security.validateLanPeerIp("192.168.1.42", false));
        assertEquals("100.100.1.2", Security.validateLanPeerIp("100.100.1.2", false));
        assertEquals("fd12:3456:0:0:0:0:0:1", Security.validateLanPeerIp("fd12:3456::1", false));

        // Rejected: public, hostnames, link-local (IMDS), multicast, broadcast, unspecified, leading-zero
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("8.8.8.8", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("example.com", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("169.254.169.254", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("fe80::1", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("::ffff:169.254.169.254", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("0.0.0.0", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("0.1.2.3", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("224.0.0.1", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("255.255.255.255", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("010.0.0.1", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("[::1]", false));

        // Loopback split: rejected for LAN peer, allowed only when explicitly opted in
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("127.0.0.1", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("::1", false));
        assertEquals("127.0.0.1", Security.validateIpAddress("127.0.0.1", false, true, true));
        assertEquals("0:0:0:0:0:0:0:1", Security.validateIpAddress("::1", false, true, true));
        // Link-local still rejected even when allowLoopback=true
        assertThrows(IllegalArgumentException.class, () -> Security.validateIpAddress("169.254.169.254", false, true, true));
    }

    @Test
    void validatesSshUsersRepoDirsLabelsAndSanitizesLogs() {
        assertThrows(IllegalArgumentException.class, () -> Security.validatePairToken("short"));
        assertThrows(IllegalArgumentException.class, () -> Security.validateNodeName("host\n[core]\nfoo=bar"));
        assertThrows(IllegalArgumentException.class, () -> Security.validateSshUser("-oProxyCommand=calc", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateBusId("--evil"));
        assertThrows(IllegalArgumentException.class, () -> Security.validateCliLabel("-badflag", "app_name", false));

        // Strict mac_repo_dir allowlist
        assertEquals("/Users/alex/work/hive", Security.validateMacRepoDir("/Users/alex/work/hive", false));
        assertEquals("~/work/hive", Security.validateMacRepoDir("~/work/hive", false));
        assertEquals("~", Security.validateMacRepoDir("~", false));
        assertEquals("", Security.validateMacRepoDir("", true));
        assertThrows(IllegalArgumentException.class, () -> Security.validateMacRepoDir("/tmp/dir\\", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateMacRepoDir("/tmp/$(id)", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateMacRepoDir("/tmp/(sub)", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateMacRepoDir("/tmp/a>b", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateMacRepoDir("/tmp/../etc", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateMacRepoDir("relative/path", false));

        // Log forging sanitization strips CR/LF/control/bidi characters
        String sanitized = Security.sanitizeLogMessage("hello\r\n[FAKE] \u001b[31mred\u202eevil");
        assertFalse(sanitized.contains("\r"));
        assertFalse(sanitized.contains("\n"));
        assertFalse(sanitized.contains("\u001b"));
        assertFalse(sanitized.contains("\u202e"));
        assertTrue(sanitized.contains("hello"));
    }

    @Test
    void fileInboxBlocksTraversalReservedNamesSymlinksAndDeduplicatesAtomically(@TempDir Path tmp) throws Exception {
        Path inbox = tmp.resolve("inbox");

        // Traversal blocked
        Path p1 = FileInbox.writeUnique(inbox, "../../etc/passwd", "a".getBytes(StandardCharsets.UTF_8));
        assertEquals(inbox.toRealPath(), p1.getParent());
        assertEquals("passwd", p1.getFileName().toString());

        Path winTrav = FileInbox.writeUnique(inbox, "..\\..\\evil.txt", "b".getBytes(StandardCharsets.UTF_8));
        assertEquals("evil.txt", winTrav.getFileName().toString());
        assertEquals(inbox.toRealPath(), winTrav.getParent());

        // Windows reserved device names & trailing dots/spaces
        for (String bad : List.of("CON", "PRN", "AUX", "NUL", "COM1", "COM9", "LPT1", "LPT9", "con.txt", "NUL.tar.gz", "  ...  ")) {
            assertThrows(
                IllegalArgumentException.class,
                () -> FileInbox.writeUnique(inbox, bad, new byte[] { 1 }),
                "Expected rejection for: " + bad
            );
        }
        Path trimmed = FileInbox.writeUnique(inbox, "report.txt. . ", "ok".getBytes(StandardCharsets.UTF_8));
        assertEquals("report.txt", trimmed.getFileName().toString());
        assertEquals("hello.txt", FileInbox.sanitizeFilename(".   hello.txt"));
        assertEquals("report.pdf", FileInbox.sanitizeFilename("..  .  report.pdf"));

        // Concurrent atomic CREATE_NEW dedup produces distinct files with zero overwrites
        int threads = 12;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Callable<Path>> tasks = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                final byte[] data = ("payload-" + i).getBytes(StandardCharsets.UTF_8);
                tasks.add(() -> FileInbox.writeUnique(inbox, "race.txt", data));
            }
            List<Future<Path>> futures = pool.invokeAll(tasks);
            Set<Path> uniquePaths = new HashSet<>();
            for (Future<Path> f : futures) {
                uniquePaths.add(f.get());
            }
            assertEquals(threads, uniquePaths.size());
        } finally {
            pool.shutdownNow();
        }

        // Symlinked inbox directory blocked on POSIX
        if (!Security.isWindows()) {
            Path targetDir = tmp.resolve("real-dir");
            Files.createDirectories(targetDir);
            Path linkInbox = tmp.resolve("symlink-inbox");
            Files.createSymbolicLink(linkInbox, targetDir);
            assertThrows(
                SecurityException.class,
                () -> FileInbox.writeUnique(linkInbox, "safe.txt", new byte[] { 1 })
            );
        }
    }

    @Test
    void secureFilesEnforcesAtomicOwnerOnlyPermissionsAndRelativePaths(@TempDir Path tmp) throws IOException {
        assertNotNull(SecureFiles.resolveParentDir(Path.of("config.json")));

        Path secret = tmp.resolve("sub").resolve("secret.json");
        SecureFiles.writeOwnerOnlyAtomic(secret, "{\"secret\":true}");
        assertEquals("{\"secret\":true}", Files.readString(secret, StandardCharsets.UTF_8));

        if (Security.isWindows()) {
            AclFileAttributeView view = Files.getFileAttributeView(secret, AclFileAttributeView.class);
            if (view != null) {
                assertFalse(
                    view.getOwner() instanceof GroupPrincipal,
                    "Expected user principal rather than group owner, got: " + view.getOwner()
                );
                List<AclEntry> acl = view.getAcl();
                assertEquals(1, acl.size(), "Expected single owner-only NTFS ACE, got: " + acl);
                assertEquals(view.getOwner(), acl.get(0).principal());
                assertEquals(AclEntryType.ALLOW, acl.get(0).type());
            }
            AclFileAttributeView dirView = Files.getFileAttributeView(secret.getParent(), AclFileAttributeView.class);
            if (dirView != null) {
                assertFalse(
                    dirView.getOwner() instanceof GroupPrincipal,
                    "Expected user principal rather than group owner on dir, got: " + dirView.getOwner()
                );
                List<AclEntry> dirAcl = dirView.getAcl();
                assertEquals(1, dirAcl.size(), "Expected single owner-only NTFS ACE on dir, got: " + dirAcl);
                assertEquals(dirView.getOwner(), dirAcl.get(0).principal());
                assertEquals(AclEntryType.ALLOW, dirAcl.get(0).type());
            }
        } else {
            assertEquals(
                "rw-------",
                PosixFilePermissions.toString(Files.getPosixFilePermissions(secret))
            );
            assertEquals(
                "rwx------",
                PosixFilePermissions.toString(Files.getPosixFilePermissions(secret.getParent()))
            );

            // Writing inside a pre-existing non-Hive directory must NOT clobber the parent dir's permissions
            Path existingDir = tmp.resolve("shared-dir");
            Files.createDirectories(existingDir);
            Files.setPosixFilePermissions(existingDir, PosixFilePermissions.fromString("rwxr-xr-x"));
            Path customCfg = existingDir.resolve("custom.json");
            SecureFiles.writeOwnerOnlyAtomic(customCfg, "{\"ok\":true}");
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(customCfg)));
            assertEquals("rwxr-xr-x", PosixFilePermissions.toString(Files.getPosixFilePermissions(existingDir)));

            // Writing inside an existing .hive directory tightens .hive to 0700
            Path dotHive = tmp.resolve(".hive");
            Files.createDirectories(dotHive);
            Files.setPosixFilePermissions(dotHive, PosixFilePermissions.fromString("rwxr-xr-x"));
            SecureFiles.writeOwnerOnlyAtomic(dotHive.resolve("config.json"), "{\"ok\":true}");
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(dotHive)));

            Path link = tmp.resolve("sub").resolve("link.json");
            Files.createSymbolicLink(link, secret);
            assertThrows(SecurityException.class, () -> SecureFiles.writeOwnerOnlyAtomic(link, "nope"));
        }

        // Bounded log rotation
        Path logDir = tmp.resolve("logs");
        Path log1 = SecureFiles.prepareBoundedLog(logDir, "test", 16L);
        Files.writeString(log1, "01234567890123456789", StandardCharsets.UTF_8);
        Path log2 = SecureFiles.prepareBoundedLog(logDir, "test", 16L);
        assertEquals(log1, log2);
        assertTrue(Files.exists(logDir.resolve("test.log.old")));
        assertEquals(0L, Files.size(log2));
    }

    @Test
    void hiveConfigValidatesAllFieldsOnLoad(@TempDir Path tmp) throws IOException {
        Path badPort = tmp.resolve("bad-port.json");
        Files.writeString(
            badPort,
            "{\"pair_token\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"rpc_port\":70000}",
            StandardCharsets.UTF_8
        );
        assertThrows(IllegalArgumentException.class, () -> HiveConfig.load(badPort, false));

        Path badIp = tmp.resolve("bad-ip.json");
        Files.writeString(
            badIp,
            "{\"pair_token\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"peer_ip\":\"169.254.169.254\"}",
            StandardCharsets.UTF_8
        );
        assertThrows(IllegalArgumentException.class, () -> HiveConfig.load(badIp, false));

        Path badBackend = tmp.resolve("bad-backend.json");
        Files.writeString(
            badBackend,
            "{\"pair_token\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"mic_backend\":\"evil\"}",
            StandardCharsets.UTF_8
        );
        assertThrows(IllegalArgumentException.class, () -> HiveConfig.load(badBackend, false));

        Path validPath = tmp.resolve("good.json");
        HiveConfig cfg = HiveConfig.load(validPath, true);
        assertNotEquals("", cfg.getPairToken());
        assertTrue(Files.exists(validPath));
    }
}

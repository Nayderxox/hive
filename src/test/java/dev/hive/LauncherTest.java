package dev.hive;

import dev.hive.launcher.Launcher;
import dev.hive.security.Security;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Tests for {@link Launcher} runtime state, relative paths, argv osascript, and SSH remote boot escaping. */
class LauncherTest {
    @Test
    void runtimeStateLifecycleAndRelativeConfigPathNoNpe(@TempDir Path tmp) throws IOException {
        // Relative path must NOT throw NullPointerException
        Path relRuntime = Launcher.runtimeStatePath(Path.of("config.json"));
        assertNotNull(relRuntime);
        assertEquals("runtime.json", relRuntime.getFileName().toString());

        Path cfgFile = tmp.resolve("host.json");
        try (ServerSocket livePort = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = livePort.getLocalPort();
            Path written = Launcher.writeRuntimeState(cfgFile, "host", port, "sess1234", "csrf5678");
            if (!Security.isWindows()) {
                assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(written)));
            }

            Map<String, Object> rt = Launcher.readLiveHostRuntime(cfgFile);
            assertNotNull(rt);
            assertEquals((long) port, rt.get("port"));
            assertEquals("sess1234", rt.get("session_token"));

            Launcher.clearRuntimeState(cfgFile);
            assertNull(Launcher.readLiveHostRuntime(cfgFile));
        }
    }

    @Test
    void nullInputRedirectIsReadable() throws Exception {
        ProcessBuilder.Redirect redirect = Launcher.nullInputRedirect();
        assertEquals(ProcessBuilder.Redirect.Type.READ, redirect.type());
        String javaBin = Path.of(
            System.getProperty("java.home"),
            "bin",
            Security.isWindows() ? "java.exe" : "java"
        ).toString();
        Process proc = new ProcessBuilder(javaBin, "-version")
            .redirectInput(redirect)
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start();
        assertEquals(0, proc.waitFor());
    }

    @Test
    void macNotifyUsesArgvAndOptionTerminatorWithoutAppleScriptInterpolation() {
        String evilTitle = "-e";
        String evilMsg = "do shell script \"id\"\r\n\"quoted\"\\backslash";
        List<String> cmd = Launcher.buildMacNotifyCommand(evilTitle, evilMsg);

        assertEquals("osascript", cmd.get(0));
        // AppleScript source lines must be static argv handlers, followed by '--' option terminator
        assertEquals("on run argv", cmd.get(2));
        assertEquals("display notification (item 2 of argv) with title (item 1 of argv)", cmd.get(4));
        assertEquals("end run", cmd.get(6));
        assertEquals("--", cmd.get(7));
        assertEquals("-e", cmd.get(8));
        assertFalse(cmd.get(9).contains("\r"));
        assertFalse(cmd.get(9).contains("\n"));
    }

    @Test
    void remoteBootValidatesAllowlistsAndSingleQuotesMacRepoDir() throws IOException {
        // Malicious mac_repo_dir payloads rejected by allowlist
        assertThrows(IllegalArgumentException.class, () -> Launcher.buildRemoteMacBootCommand("/tmp/evil\\"));
        assertThrows(IllegalArgumentException.class, () -> Launcher.buildRemoteMacBootCommand("/tmp/$(id)"));
        assertThrows(IllegalArgumentException.class, () -> Launcher.buildRemoteMacBootCommand("/tmp/(sub)"));
        assertThrows(IllegalArgumentException.class, () -> Launcher.buildRemoteMacBootCommand("/tmp/a>out"));
        assertThrows(IllegalArgumentException.class, () -> Launcher.buildRemoteMacBootCommand("/tmp/../etc"));

        // Safe absolute and ~/ paths are properly single-quoted
        String absCmd = Launcher.buildRemoteMacBootCommand("/Users/alex/my hive");
        assertTrue(absCmd.contains("'/Users/alex/my hive/target/hive.jar'"));

        String tildeCmd = Launcher.buildRemoteMacBootCommand("~/work/hive");
        assertTrue(tildeCmd.contains("\"$HOME/\"'work/hive/target/hive.jar'"));

        // Rejects loopback, link-local, public IPs, and option-injecting SSH users
        assertThrows(
            IllegalArgumentException.class,
            () -> Launcher.remoteBootMacSatellite("127.0.0.1", "alex", "", (c, in, t) -> new ProcessUtil.CommandResult(0, "", ""))
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> Launcher.remoteBootMacSatellite("169.254.169.254", "alex", "", (c, in, t) -> new ProcessUtil.CommandResult(0, "", ""))
        );
        assertThrows(
            IllegalArgumentException.class,
            () -> Launcher.remoteBootMacSatellite("10.0.0.5", "-oProxyCommand=calc", "", (c, in, t) -> new ProcessUtil.CommandResult(0, "", ""))
        );

        // Windows remote boot invokes aligned Hive-Windows-Host scheduled task with strict SSH options
        AtomicReference<List<String>> captured = new AtomicReference<>();
        Map<String, Object> res = Launcher.remoteBootWindowsHost(
            "10.0.0.20",
            "winuser",
            (cmd, stdin, timeout) -> {
                captured.set(cmd);
                return new ProcessUtil.CommandResult(0, "OK", "");
            }
        );
        assertEquals(true, res.get("booted"));
        assertTrue(captured.get().contains("StrictHostKeyChecking=yes"));
        assertTrue(captured.get().contains("schtasks /Run /TN Hive-Windows-Host"));
    }

    @Test
    void validatesLoopbackAuthUrlsStrictly() {
        String valid = "http://127.0.0.1:47822/?auth=" + "a".repeat(64);
        assertEquals(valid, Launcher.validateLoopbackAuthUrl(valid));
        assertThrows(IllegalArgumentException.class, () -> Launcher.validateLoopbackAuthUrl("http://evil.example/"));
        assertThrows(IllegalArgumentException.class, () -> Launcher.validateLoopbackAuthUrl(valid + "&calc.exe"));
        assertThrows(IllegalArgumentException.class, () -> Launcher.validateLoopbackAuthUrl("file:///etc/passwd"));
        assertThrows(IllegalArgumentException.class, () -> Launcher.validateLoopbackAuthUrl("http://127.0.0.1:0/"));
        assertThrows(IllegalArgumentException.class, () -> Launcher.validateLoopbackAuthUrl("http://127.0.0.1:99999/"));
    }
}

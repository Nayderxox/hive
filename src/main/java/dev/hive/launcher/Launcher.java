package dev.hive.launcher;

import dev.hive.config.HiveConfig;
import dev.hive.drivers.Drivers;
import dev.hive.security.SecureFiles;
import dev.hive.security.Security;
import dev.hive.util.Json;
import dev.hive.util.ProcessUtil;
import java.awt.Desktop;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Standalone desktop app launcher, atomic owner-only single-instance runtime state,
 * allowlisted SSH remote boot, safe argv macOS notifications, and shell-free browser launch.
 */
public final class Launcher {
    private static final Pattern LOOPBACK_AUTH_URL_RE =
        Pattern.compile("^http://127\\.0\\.0\\.1:\\d{1,5}/(?:\\?auth=[0-9a-fA-F]{32,128})?$");

    private Launcher() {}

    public static Path runtimeStatePath(Path configPath) {
        Path cfg = configPath != null ? configPath : HiveConfig.defaultConfigPath();
        return SecureFiles.resolveParentDir(cfg).resolve("runtime.json");
    }

    public static Path writeRuntimeState(
        Path configPath,
        String role,
        int port,
        String sessionToken,
        String csrfToken
    ) throws IOException {
        Path path = runtimeStatePath(configPath);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("pid", ProcessHandle.current().pid());
        payload.put("role", role);
        payload.put("port", port);
        payload.put("session_token", sessionToken);
        payload.put("csrf_token", csrfToken);
        payload.put("updated_at_ms", System.currentTimeMillis());

        return SecureFiles.writeOwnerOnlyAtomic(path, Json.stringifyPretty(payload));
    }

    public static void clearRuntimeState(Path configPath) {
        Path path = runtimeStatePath(configPath);
        try {
            if (Files.exists(path)) {
                Map<String, Object> data = Json.parseObject(Files.readString(path, StandardCharsets.UTF_8));
                long pid = Json.asLong(data.get("pid"), -1L);
                if (pid == ProcessHandle.current().pid()) {
                    Files.deleteIfExists(path);
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // Best-effort runtime cleanup
        }
    }

    public static Map<String, Object> readLiveHostRuntime(Path configPath) {
        Path path = runtimeStatePath(configPath);
        if (!Files.exists(path)) {
            return null;
        }
        try {
            Map<String, Object> data = Json.parseObject(Files.readString(path, StandardCharsets.UTF_8));
            int port = Json.asInt(data.get("port"), 0);
            String role = Json.asString(data.get("role"), "");
            if (port < 1 || port > 65535 || !"host".equals(role)) {
                return null;
            }
            try (Socket sock = new Socket()) {
                sock.connect(new InetSocketAddress("127.0.0.1", port), 600);
                return data;
            }
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    public static String findAppModeBrowser() {
        if (Security.isWindows()) {
            return Drivers.findExecutable(
                List.of("msedge", "chrome"),
                List.of(
                    "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
                    "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
                    "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                    "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe"
                )
            );
        }
        if (Security.isMac()) {
            return Drivers.findExecutable(
                List.of(),
                List.of(
                    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"
                )
            );
        }
        return Drivers.findExecutable(List.of("chromium", "google-chrome"), List.of());
    }

    public static String validateLoopbackAuthUrl(String authUrl) {
        if (authUrl == null || !LOOPBACK_AUTH_URL_RE.matcher(authUrl).matches()) {
            throw new IllegalArgumentException("Refusing invalid or non-loopback dashboard URL");
        }
        try {
            Security.validateTcpPort(URI.create(authUrl).getPort());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Refusing invalid or non-loopback dashboard URL", e);
        }
        return authUrl;
    }

    public static String openDesktopAppWindow(String authUrl) {
        String safeUrl = validateLoopbackAuthUrl(authUrl);
        String browser = findAppModeBrowser();
        if (browser != null) {
            Path profileDir;
            if (Security.isWindows()) {
                String localAppData = System.getenv("LOCALAPPDATA");
                Path base = (localAppData != null && !localAppData.isEmpty())
                    ? Path.of(localAppData)
                    : Path.of(System.getProperty("user.home"));
                profileDir = base.resolve("Hive").resolve("app-profile");
            } else {
                profileDir = Path.of(System.getProperty("user.home"), ".hive", "app-profile");
            }
            try {
                SecureFiles.ensureOwnerOnlyDirectory(profileDir);
                List<String> cmd = List.of(
                    browser,
                    "--app=" + safeUrl,
                    "--user-data-dir=" + profileDir,
                    "--window-size=1120,780",
                    "--no-first-run",
                    "--no-default-browser-check"
                );
                new ProcessBuilder(cmd)
                    .redirectInput(ProcessUtil.nullInputRedirect())
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
                return "standalone-app";
            } catch (IOException ignored) {
                // Fall back to OS default browser
            }
        }
        openFallbackBrowser(safeUrl);
        return "browser-fallback";
    }

    private static void openFallbackBrowser(String safeUrl) {
        try {
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(URI.create(safeUrl));
                return;
            }
        } catch (IOException | UnsupportedOperationException ignored) {
            // Fall back to direct OS binary invocation (never cmd.exe)
        }
        try {
            if (Security.isMac()) {
                new ProcessBuilder("open", safeUrl).start();
            } else if (Security.isWindows()) {
                // Invoke Win32 URL handler directly without cmd.exe shell parsing
                new ProcessBuilder("rundll32.exe", "url.dll,FileProtocolHandler", safeUrl).start();
            } else {
                new ProcessBuilder("xdg-open", safeUrl).start();
            }
        } catch (IOException ignored) {
            // Browser launch is best-effort
        }
    }

    public static ProcessBuilder.Redirect nullInputRedirect() {
        return ProcessUtil.nullInputRedirect();
    }

    public static void spawnDetachedHostDaemon(Path configPath) throws IOException {
        Path repoRoot = Drivers.resolveRepoRoot();
        String javaBin = resolveJavaExe(Security.isWindows());
        List<String> args = new ArrayList<>();
        args.add(javaBin);
        if (!Security.isWindows()) {
            args.add("-Djava.awt.headless=true");
        }

        Path codePath = currentCodeLocation();
        Path fileName = codePath != null ? codePath.getFileName() : null;
        if (codePath != null && Files.isRegularFile(codePath) && fileName != null && fileName.toString().endsWith(".jar")) {
            args.add("-jar");
            args.add(codePath.toString());
        } else {
            args.add("-cp");
            args.add(System.getProperty("java.class.path"));
            args.add("dev.hive.HiveMain");
        }

        args.add("host");
        args.add("--no-browser");
        if (configPath != null) {
            args.add("--config");
            args.add(configPath.toString());
        }

        Path resolvedCfg = configPath != null ? configPath : HiveConfig.defaultConfigPath();
        Path logDir = SecureFiles.resolveParentDir(resolvedCfg).resolve("logs");
        Path logPath = SecureFiles.prepareBoundedLog(logDir, "host-daemon", Security.MAX_LOG_BYTES);

        new ProcessBuilder(args)
            .directory(repoRoot.toFile())
            .redirectInput(ProcessUtil.nullInputRedirect())
            .redirectOutput(ProcessBuilder.Redirect.appendTo(logPath.toFile()))
            .redirectErrorStream(true)
            .start();
    }

    private static String resolveJavaExe(boolean preferJavaw) {
        String javaHome = System.getProperty("java.home");
        if (javaHome != null && !javaHome.isEmpty()) {
            if (preferJavaw) {
                Path javaw = Path.of(javaHome, "bin", "javaw.exe");
                if (Files.isRegularFile(javaw)) {
                    return javaw.toString();
                }
            }
            Path java = Path.of(javaHome, "bin", Security.isWindows() ? "java.exe" : "java");
            if (Files.isRegularFile(java)) {
                return java.toString();
            }
        }
        return ProcessHandle.current().info().command().orElse(preferJavaw ? "javaw.exe" : "java");
    }

    private static Path currentCodeLocation() {
        try {
            CodeSource cs = Launcher.class.getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) {
                return Path.of(cs.getLocation().toURI()).toAbsolutePath();
            }
        } catch (URISyntaxException | IllegalArgumentException ignored) {
            // Fall back to classpath
        }
        return null;
    }

    /** Wraps a string in POSIX single quotes so the remote shell performs zero interpolation. */
    public static String shellSingleQuote(String value) {
        return "'" + value.replace("'", "'\"'\"'") + "'";
    }

    /** Builds the validated, single-quoted remote POSIX command used to wake the macOS satellite. */
    public static String buildRemoteMacBootCommand(String macRepoDir) {
        String safeDir = Security.validateMacRepoDir(macRepoDir, true);
        String startFallback;
        if (!safeDir.isEmpty()) {
            String quotedJar;
            if ("~".equals(safeDir)) {
                quotedJar = "\"$HOME\"'/target/hive.jar'";
            } else if (safeDir.startsWith("~/")) {
                quotedJar = "\"$HOME/\"" + shellSingleQuote(safeDir.substring(2) + "/target/hive.jar");
            } else {
                quotedJar = shellSingleQuote(safeDir + "/target/hive.jar");
            }
            startFallback = "nohup java -Djava.awt.headless=true -jar " + quotedJar
                + " satellite >/dev/null 2>&1 </dev/null &";
        } else {
            startFallback = "if [ -f \"$HOME/work/hive/target/hive.jar\" ]; then "
                + "nohup java -Djava.awt.headless=true -jar \"$HOME/work/hive/target/hive.jar\" satellite >/dev/null 2>&1 </dev/null & "
                + "elif command -v hive >/dev/null 2>&1; then "
                + "nohup hive satellite >/dev/null 2>&1 </dev/null & fi";
        }

        return "export PATH=\"/opt/homebrew/opt/openjdk@21/bin:/opt/homebrew/bin:/usr/local/bin:$PATH\"; "
            + "UID_NUM=\"$(id -u)\"; "
            + "PLIST=\"$HOME/Library/LaunchAgents/com.hive.satellite.plist\"; "
            + "if [ -f \"$PLIST\" ]; then "
            + "  launchctl bootstrap \"gui/$UID_NUM\" \"$PLIST\" 2>/dev/null || true; "
            + "  launchctl kickstart \"gui/$UID_NUM/com.hive.satellite\" 2>/dev/null || true; "
            + "elif ! pgrep -f \"hive.*satellite\" >/dev/null 2>&1; then "
            + "  " + startFallback + "; "
            + "fi; "
            + "if [ -d /Applications/Longcable.app ]; then open -g /Applications/Longcable.app 2>/dev/null || true; fi; "
            + "echo REMOTE_BOOT_OK";
    }

    public static Map<String, Object> remoteBootMacSatellite(String peerIp, String sshUser, String macRepoDir)
        throws IOException {
        return remoteBootMacSatellite(peerIp, sshUser, macRepoDir, ProcessUtil::runCommandCapture);
    }

    public static Map<String, Object> remoteBootMacSatellite(
        String peerIp,
        String sshUser,
        String macRepoDir,
        ProcessUtil.ProcessRunner runner
    ) throws IOException {
        String safeIp = Security.validateLanPeerIp(peerIp, false);
        String safeUser = Security.validateSshUser(sshUser, false);
        String remoteCmd = buildRemoteMacBootCommand(macRepoDir);

        try {
            ProcessUtil.CommandResult proc = runner.run(
                List.of(
                    "ssh",
                    "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=yes",
                    "-o", "IdentitiesOnly=yes",
                    "-o", "ConnectTimeout=3",
                    "--",
                    safeUser + "@" + safeIp,
                    remoteCmd
                ),
                null,
                8
            );
            if (proc.exitCode() != 0) {
                String err = !proc.stderr().isBlank() ? proc.stderr().trim() : proc.stdout().trim();
                throw new IllegalStateException("SSH remote boot failed: " + (!err.isEmpty() ? err : "host unreachable"));
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("booted", true);
            out.put("remote", "macos-satellite");
            return out;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("SSH remote boot interrupted", e);
        }
    }

    public static Map<String, Object> remoteBootWindowsHost(String peerIp, String winSshUser) throws IOException {
        return remoteBootWindowsHost(peerIp, winSshUser, ProcessUtil::runCommandCapture);
    }

    public static Map<String, Object> remoteBootWindowsHost(
        String peerIp,
        String winSshUser,
        ProcessUtil.ProcessRunner runner
    ) throws IOException {
        String safeIp = Security.validateLanPeerIp(peerIp, false);
        String safeUser = Security.validateSshUser(winSshUser, false);
        try {
            ProcessUtil.CommandResult proc = runner.run(
                List.of(
                    "ssh",
                    "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=yes",
                    "-o", "IdentitiesOnly=yes",
                    "-o", "ConnectTimeout=3",
                    "--",
                    safeUser + "@" + safeIp,
                    "schtasks /Run /TN Hive-Windows-Host"
                ),
                null,
                8
            );
            if (proc.exitCode() != 0) {
                String err = !proc.stderr().isBlank() ? proc.stderr().trim() : proc.stdout().trim();
                throw new IllegalStateException(!err.isEmpty() ? err : "Windows SSH wake failed");
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("booted", true);
            out.put("remote", "windows-host");
            return out;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Windows SSH wake interrupted", e);
        }
    }

    public static Map<String, Object> triggerLocalHostApi(
        Map<String, Object> runtime,
        String route,
        Map<String, Object> body
    ) throws IOException {
        int port = Security.validateTcpPort(Json.asInt(runtime.get("port"), 0));
        String sessionToken = Json.asString(runtime.get("session_token"), "");
        String csrfToken = Json.asString(runtime.get("csrf_token"), "");
        String jsonBody = Json.stringify(body != null ? body : Map.of());

        HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(8))
            .build();
        HttpRequest req = HttpRequest.newBuilder()
            .uri(URI.create("http://127.0.0.1:" + port + route))
            .timeout(Duration.ofSeconds(8))
            .header("Content-Type", "application/json")
            .header("Authorization", "Bearer " + sessionToken)
            .header("X-Hive-CSRF", csrfToken)
            .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8))
            .build();
        try {
            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                throw new IOException("Local API HTTP " + resp.statusCode());
            }
            return Json.parseObject(resp.body());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Local API call interrupted", e);
        }
    }

    /** Exchanges daemon runtime credentials for a single-use 30s dashboard bootstrap URL. */
    public static String requestBootstrapUrl(Map<String, Object> runtime) throws IOException {
        Map<String, Object> resp = triggerLocalHostApi(runtime, "/api/auth/bootstrap", Map.of());
        String authUrl = Json.asString(resp.get("auth_url"), "");
        return validateLoopbackAuthUrl(authUrl);
    }

    /** Constructs a zero-interpolation {@code osascript} argv invocation immune to AppleScript injection. */
    public static List<String> buildMacNotifyCommand(String title, String message) {
        String safeTitle = Security.sanitizeLogMessage(title);
        if (safeTitle.length() > 80) {
            safeTitle = safeTitle.substring(0, 80);
        }
        String safeMsg = Security.sanitizeLogMessage(message);
        if (safeMsg.length() > 180) {
            safeMsg = safeMsg.substring(0, 180);
        }
        return List.of(
            "osascript",
            "-e", "on run argv",
            "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
            "-e", "end run",
            "--",
            safeTitle,
            safeMsg
        );
    }

    public static void macNotify(String title, String message) {
        if (!Security.isMac()) {
            return;
        }
        try {
            ProcessUtil.runCommandCapture(buildMacNotifyCommand(title, message), null, 3);
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
        }
    }
}

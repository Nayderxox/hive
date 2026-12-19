package dev.hive.drivers;

import dev.hive.config.ScreenEdge;
import dev.hive.security.Security;
import dev.hive.util.ProcessUtil;
import java.io.File;
import java.io.IOException;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Cached tool discovery, USB/IP parsers, and SSH-only loopback Deskflow INI generators
 * for underlying open-source drivers.
 */
public final class Drivers {
    private static final long TOOL_CACHE_TTL_NANOS = 15_000_000_000L;
    private static final int DESKFLOW_WALK_MAX_DEPTH = 4;

    private static final Pattern ENV_VAR_RE = Pattern.compile("%([A-Za-z0-9_]+)%");
    private static final Pattern BUSID_LINE_RE = Pattern.compile("^\\s*([0-9]+-[0-9]+(?:\\.[0-9]+)*)\\s*:\\s*(.+)$");
    private static final Pattern CONT_LINE_RE = Pattern.compile("^\\s+:\\s*(.+)$");
    private static final Pattern VIDPID_RE = Pattern.compile("\\(([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\\)");
    private static final Pattern PORT_RE = Pattern.compile("Port\\s+(\\d+)\\s*:", Pattern.CASE_INSENSITIVE);
    private static final Pattern PORT_BUSID_RE = Pattern.compile("->\\s*usbip://[^/]+/([0-9]+-[0-9]+(?:\\.[0-9]+)*)");
    private static final Pattern ALT_BUSID_RE = Pattern.compile("busid\\s+([0-9]+-[0-9]+(?:\\.[0-9]+)*)", Pattern.CASE_INSENSITIVE);

    private record CachedTool(Optional<String> path, long expiresAtNanos) {}

    private static final ConcurrentHashMap<String, CachedTool> TOOL_CACHE = new ConcurrentHashMap<>();

    private Drivers() {}

    public static void clearToolCache() {
        TOOL_CACHE.clear();
    }

    private static String cachedLookup(String key, Supplier<String> probe) {
        long now = System.nanoTime();
        CachedTool existing = TOOL_CACHE.get(key);
        if (existing != null && (existing.expiresAtNanos() - now) > 0L) {
            return existing.path().orElse(null);
        }
        String found = probe.get();
        TOOL_CACHE.put(key, new CachedTool(Optional.ofNullable(found), now + TOOL_CACHE_TTL_NANOS));
        return found;
    }

    public static Path resolveRepoRoot() {
        try {
            CodeSource cs = Drivers.class.getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) {
                URL url = cs.getLocation();
                Path loc = Path.of(url.toURI()).toAbsolutePath();
                Path fileName = loc.getFileName();
                if (Files.isRegularFile(loc) && fileName != null && fileName.toString().endsWith(".jar")) {
                    Path parent = loc.getParent();
                    if (parent != null) {
                        Path parentName = parent.getFileName();
                        Path grandParent = parent.getParent();
                        if (parentName != null && "target".equals(parentName.toString()) && grandParent != null) {
                            return grandParent;
                        }
                        return parent;
                    }
                } else if (Files.isDirectory(loc)) {
                    Path p = loc;
                    Path pName = p.getFileName();
                    if (pName != null && ("classes".equals(pName.toString()) || "test-classes".equals(pName.toString()))) {
                        p = p.getParent();
                    }
                    if (p != null) {
                        Path dirName = p.getFileName();
                        Path grandParent = p.getParent();
                        if (dirName != null && "target".equals(dirName.toString()) && grandParent != null) {
                            return grandParent;
                        }
                    }
                }
            }
        } catch (URISyntaxException | IllegalArgumentException ignored) {
            // Fall back to user.dir
        }
        return Path.of(System.getProperty("user.dir", ".")).toAbsolutePath();
    }

    public static String expandVarsAndTilde(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String text = raw;
        if (text.startsWith("~/") || text.startsWith("~\\") || "~".equals(text)) {
            text = System.getProperty("user.home", "") + text.substring(1);
        }
        Matcher m = ENV_VAR_RE.matcher(text);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String key = m.group(1);
            String val = System.getenv(key);
            if (val == null) {
                val = m.group(0);
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(val));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    public static String findExecutable(List<String> candidates, List<String> extraPaths) {
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null && !pathEnv.isEmpty()) {
            String[] dirs = pathEnv.split(Pattern.quote(File.pathSeparator));
            boolean win = Security.isWindows();
            for (String candidate : candidates) {
                for (String dir : dirs) {
                    if (dir == null || dir.isEmpty()) {
                        continue;
                    }
                    Path direct = Path.of(dir, candidate);
                    if (isExecutableFile(direct, win)) {
                        return direct.toString();
                    }
                    if (win && !candidate.toLowerCase(Locale.ROOT).endsWith(".exe")) {
                        Path withExe = Path.of(dir, candidate + ".exe");
                        if (isExecutableFile(withExe, true)) {
                            return withExe.toString();
                        }
                    }
                }
            }
        }
        if (extraPaths != null) {
            for (String raw : extraPaths) {
                Path p = Path.of(expandVarsAndTilde(raw));
                if (Files.isRegularFile(p)) {
                    return p.toString();
                }
            }
        }
        return null;
    }

    private static boolean isExecutableFile(Path path, boolean win) {
        if (!Files.isRegularFile(path)) {
            return false;
        }
        return win || Files.isExecutable(path);
    }

    public static String findUsbipExe() {
        return cachedLookup("usbip", () -> findExecutable(
            List.of("usbip", "usbip.exe"),
            List.of(
                "C:\\Program Files\\USBip\\usbip.exe",
                "C:\\Program Files\\usbip-win2\\usbip.exe",
                "C:\\Program Files (x86)\\USBip\\usbip.exe"
            )
        ));
    }

    public static String findMicbridgeExe() {
        return cachedLookup("micbridge", () -> {
            if (Security.isMac()) {
                return findExecutable(
                    List.of("micbridge"),
                    List.of(
                        "/Applications/MicBridge.app/Contents/MacOS/micbridge",
                        "~/Applications/MicBridge.app/Contents/MacOS/micbridge",
                        "/usr/local/bin/micbridge",
                        "/opt/homebrew/bin/micbridge"
                    )
                );
            }
            return findExecutable(
                List.of("micbridge", "micbridge.exe"),
                List.of(
                    "%LOCALAPPDATA%\\Programs\\micbridge\\micbridge.exe",
                    "%LOCALAPPDATA%\\micbridge\\micbridge.exe",
                    "C:\\Program Files\\micbridge\\micbridge.exe"
                )
            );
        });
    }

    public static String findDeskflowCore() {
        return cachedLookup("deskflow", () -> {
            if (Security.isMac()) {
                return findExecutable(
                    List.of("deskflow-core", "deskflow-client"),
                    List.of(
                        "/Applications/Deskflow.app/Contents/MacOS/deskflow-core",
                        "/Applications/Deskflow.app/Contents/MacOS/deskflow-client"
                    )
                );
            }
            List<String> extra = new ArrayList<>();
            Path deskflowBinDir = resolveRepoRoot().resolve("bin").resolve("deskflow");
            if (Files.isDirectory(deskflowBinDir)) {
                try (Stream<Path> walk = Files.walk(deskflowBinDir, DESKFLOW_WALK_MAX_DEPTH)) {
                    walk.filter(p -> {
                        Path fn = p.getFileName();
                        return Files.isRegularFile(p) && fn != null
                            && "deskflow-core.exe".equalsIgnoreCase(fn.toString());
                    })
                        .map(Path::toString)
                        .sorted()
                        .forEach(extra::add);
                } catch (IOException ignored) {
                    // Directory unreadable
                }
            }
            extra.add("C:\\Program Files\\Deskflow\\deskflow-core.exe");
            extra.add("C:\\Program Files\\Deskflow\\deskflow-server.exe");
            return findExecutable(List.of("deskflow-core", "deskflow-core.exe", "deskflow-server.exe"), extra);
        });
    }

    public static String findMoonlightMac() {
        return cachedLookup("moonlight", () -> findExecutable(
            List.of("moonlight", "Moonlight"),
            List.of(
                "/Applications/Moonlight.app/Contents/MacOS/Moonlight",
                "~/Applications/Moonlight.app/Contents/MacOS/Moonlight"
            )
        ));
    }

    public static String findAdbExe() {
        return cachedLookup("adb", () -> findExecutable(
            List.of("adb", "adb.exe"),
            List.of(
                "/opt/homebrew/bin/adb",
                "/usr/local/bin/adb",
                "/usr/bin/adb",
                "~/Library/Android/sdk/platform-tools/adb",
                "%LOCALAPPDATA%\\Android\\Sdk\\platform-tools\\adb.exe"
            )
        ));
    }

    public static String findScrcpyExe() {
        return cachedLookup("scrcpy", () -> findExecutable(
            List.of("scrcpy", "scrcpy.exe"),
            List.of(
                "/opt/homebrew/bin/scrcpy",
                "/usr/local/bin/scrcpy",
                "/usr/bin/scrcpy",
                "%LOCALAPPDATA%\\Programs\\scrcpy\\scrcpy.exe"
            )
        ));
    }

    public static String findLongcableMac() {
        return cachedLookup("longcable", () -> findExecutable(
            List.of("longcable-server", "longcable"),
            List.of(
                "/Library/Application Support/Longcable/longcable-server",
                "/Applications/Longcable.app/Contents/MacOS/Longcable",
                "/usr/local/bin/longcable-server",
                "/opt/homebrew/bin/longcable-server",
                "~/.local/bin/longcable-server"
            )
        ));
    }

    /** Returns the macOS Longcable.app bundle directory if installed in /Applications or ~/Applications. */
    public static Path findLongcableAppBundle() {
        if (!Security.isMac()) {
            return null;
        }
        Path systemBundle = Path.of(File.separator, "Applications", "Longcable.app");
        if (Files.isDirectory(systemBundle)) {
            return systemBundle;
        }
        Path userBundle = Path.of(System.getProperty("user.home", ""), "Applications", "Longcable.app");
        if (Files.isDirectory(userBundle)) {
            return userBundle;
        }
        return null;
    }

    public static List<UsbIpDevice> parseUsbipList(String output) {
        List<UsbIpDevice> devices = new ArrayList<>();
        if (output == null || output.isEmpty()) {
            return devices;
        }
        int currentIdx = -1;
        String[] lines = output.split("\\R");
        for (String line : lines) {
            Matcher m = BUSID_LINE_RE.matcher(line);
            if (m.matches()) {
                String busid = m.group(1).trim();
                String rest = m.group(2).trim();
                int sysIdx = rest.indexOf(" : /sys/");
                if (sysIdx >= 0) {
                    rest = rest.substring(0, sysIdx).trim();
                }
                Matcher vp = VIDPID_RE.matcher(rest);
                String vidPid = vp.find() ? vp.group(1).toLowerCase(Locale.ROOT) : "";
                String desc = rest.length() > 256 ? rest.substring(0, 256) : rest;
                devices.add(new UsbIpDevice(busid, desc, vidPid, null));
                currentIdx = devices.size() - 1;
                continue;
            }
            Matcher cm = CONT_LINE_RE.matcher(line);
            if (cm.matches() && currentIdx >= 0) {
                String detail = cm.group(1).trim();
                if (!detail.isEmpty() && !detail.startsWith("(Defined at") && !detail.startsWith("/sys/")) {
                    UsbIpDevice cur = devices.get(currentIdx);
                    if (!cur.description().contains(detail) && cur.description().length() < 384) {
                        devices.set(currentIdx, cur.withDescription(cur.description() + " | " + detail));
                    }
                }
            }
        }
        return devices;
    }

    public static Map<String, Integer> parseUsbipPorts(String output) {
        Map<String, Integer> attached = new HashMap<>();
        if (output == null || output.isEmpty()) {
            return attached;
        }
        Integer currentPort = null;
        String[] lines = output.split("\\R");
        for (String line : lines) {
            Matcher pm = PORT_RE.matcher(line);
            if (pm.find()) {
                currentPort = Integer.parseInt(pm.group(1));
                continue;
            }
            if (currentPort == null) {
                continue;
            }
            Matcher bm = PORT_BUSID_RE.matcher(line);
            if (bm.find()) {
                attached.put(bm.group(1), currentPort);
                continue;
            }
            Matcher abm = ALT_BUSID_RE.matcher(line);
            if (abm.find()) {
                attached.put(abm.group(1), currentPort);
            }
        }
        return attached;
    }

    public static UsbIpDevice pickMicDevice(List<UsbIpDevice> devices, List<String> keywords) {
        if (devices == null || keywords == null) {
            return null;
        }
        for (String rawKw : keywords) {
            String kw = rawKw.toLowerCase(Locale.ROOT);
            for (UsbIpDevice dev : devices) {
                if (dev.description().toLowerCase(Locale.ROOT).contains(kw)) {
                    return dev;
                }
            }
        }
        return null;
    }

    public static String generateDeskflowConf(String hostName, String macName, ScreenEdge macEdge) {
        return generateDeskflowConf(hostName, macName, macEdge, false, 80);
    }

    public static String generateDeskflowConf(
        String hostName,
        String macName,
        ScreenEdge macEdge,
        boolean clipboardSharing,
        int switchDelayMs
    ) {
        String safeHost = Security.validateNodeName(hostName);
        String safeMac = Security.validateNodeName(macName);
        ScreenEdge edge = macEdge != null ? macEdge : ScreenEdge.LEFT;
        ScreenEdge back = edge.opposite();
        int clampedDelay = Math.max(0, Math.min(2000, switchDelayMs));
        return "section: links\n"
            + "\t" + safeHost + ":\n"
            + "\t\t" + edge.wireValue() + " = " + safeMac + "\n"
            + "\t" + safeMac + ":\n"
            + "\t\t" + back.wireValue() + " = " + safeHost + "\n"
            + "end\n\n"
            + "section: options\n"
            + "\trelativeMouseMoves = false\n"
            + "\tclipboardSharing = " + clipboardSharing + "\n"
            + "\tswitchDelay = " + clampedDelay + "\n"
            + "end\n";
    }

    public static String generateDeskflowConf(String hostName, String macName, String macEdge) {
        return generateDeskflowConf(hostName, macName, ScreenEdge.fromWire(macEdge));
    }

    /**
     * Generates SSH-only loopback Deskflow server settings strictly bound to {@code 127.0.0.1}.
     * Unverified LAN TLS fallback ({@code checkPeerFingerprints=false}) is intentionally removed in HIVE_V4.
     */
    public static String generateDeskflowServerSettings(
        String hostName,
        String macName,
        String layoutConfPath,
        int port
    ) {
        return generateDeskflowServerSettings(hostName, macName, layoutConfPath, port, false);
    }

    public static String generateDeskflowServerSettings(
        String hostName,
        String macName,
        String layoutConfPath,
        int port,
        boolean enableClipboard
    ) {
        String safeHost = Security.validateNodeName(hostName);
        String safeMac = Security.validateNodeName(macName);
        int safePort = Security.validateTcpPort(port);
        String safePath = layoutConfPath == null ? "" : layoutConfPath.replace('\\', '/');
        if (safePath.indexOf('\r') >= 0 || safePath.indexOf('\n') >= 0) {
            throw new IllegalArgumentException("Invalid layout path");
        }
        return "[core]\n"
            + "computerName=" + safeHost + "\n"
            + "port=" + safePort + "\n"
            + "interface=127.0.0.1\n"
            + "preventSleep=false\n\n"
            + "[security]\n"
            + "tlsEnabled=false\n"
            + "checkPeerFingerprints=true\n\n"
            + "[server]\n"
            + "externalConfig=true\n"
            + "externalConfigFile=" + safePath + "\n"
            + "enableClipboard=" + enableClipboard + "\n\n"
            + "[computer_" + safeHost + "]\n"
            + "name=" + safeHost + "\n\n"
            + "[computer_" + safeMac + "]\n"
            + "name=" + safeMac + "\n";
    }

    /**
     * Generates SSH-only loopback Deskflow client settings strictly connecting to {@code 127.0.0.1}.
     */
    public static String generateDeskflowClientSettings(String macName, int port) {
        String safeMac = Security.validateNodeName(macName);
        int safePort = Security.validateTcpPort(port);
        return "[core]\n"
            + "computerName=" + safeMac + "\n"
            + "screenName=" + safeMac + "\n"
            + "port=" + safePort + "\n"
            + "preventSleep=false\n\n"
            + "[security]\n"
            + "tlsEnabled=false\n"
            + "checkPeerFingerprints=true\n\n"
            + "[client]\n"
            + "remoteHost=127.0.0.1\n"
            + "languageSync=false\n";
    }

    public static Map<String, Object> checkWindowsService(List<String> names) {
        return checkWindowsService(names, ProcessUtil::runCommandCapture);
    }

    public static Map<String, Object> checkWindowsService(List<String> names, ProcessUtil.ProcessRunner runner) {
        Map<String, Object> res = new LinkedHashMap<>();
        if (!Security.isWindows()) {
            res.put("installed", false);
            res.put("running", false);
            res.put("service_name", null);
            return res;
        }
        for (String svc : names) {
            try {
                ProcessUtil.CommandResult proc = runner.run(List.of("sc", "query", svc), null, 3);
                if (proc.exitCode() == 0) {
                    boolean running = resolveWindowsServiceRunning(svc, proc.stdout(), runner);
                    res.put("installed", true);
                    res.put("running", running);
                    res.put("service_name", svc);
                    return res;
                }
            } catch (IOException | InterruptedException ignored) {
                if (Thread.currentThread().isInterrupted()) {
                    break;
                }
            }
        }
        res.put("installed", false);
        res.put("running", false);
        res.put("service_name", null);
        return res;
    }

    /**
     * Determines whether a Windows service is running from {@code sc query} output, falling back
     * to PowerShell {@code Get-Service} when {@code sc.exe} produces blank or unparseable output
     * (e.g. missing {@code sc.exe.mui} resources on Windows).
     */
    private static boolean resolveWindowsServiceRunning(
        String svc,
        String scStdout,
        ProcessUtil.ProcessRunner runner
    ) throws IOException, InterruptedException {
        String upper = scStdout == null ? "" : scStdout.toUpperCase(Locale.ROOT);
        if (upper.contains("RUNNING")) {
            return true;
        }
        if (upper.contains("STOPPED") || upper.contains("PAUSED") || upper.contains("PENDING")) {
            return false;
        }
        if (svc == null || svc.isEmpty() || svc.indexOf('\r') >= 0 || svc.indexOf('\n') >= 0) {
            return false;
        }
        String escaped = svc.replace("'", "''");
        ProcessUtil.CommandResult ps = runner.run(
            List.of(
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-Service -Name '" + escaped + "' -ErrorAction SilentlyContinue).Status"
            ),
            null,
            5
        );
        return ps.exitCode() == 0 && "RUNNING".equalsIgnoreCase(ps.stdout().trim());
    }

    public static List<String> listWindowsAudioDevices() {
        if (!Security.isWindows()) {
            return List.of();
        }
        try {
            ProcessUtil.CommandResult proc = ProcessUtil.runCommandCapture(
                List.of(
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-CimInstance Win32_SoundDevice | Select-Object -ExpandProperty Name"
                ),
                null,
                5
            );
            if (proc.exitCode() != 0) {
                return List.of();
            }
            List<String> out = new ArrayList<>();
            for (String line : proc.stdout().split("\\R")) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty()) {
                    out.add(trimmed);
                }
            }
            return out;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return List.of();
        }
    }
}

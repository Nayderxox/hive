package dev.hive.drivers;

import dev.hive.security.Security;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/** Tool discovery, parsers, and sanitized config generators for underlying open-source drivers. */
public final class Drivers {
    private static final Pattern ENV_VAR_RE = Pattern.compile("%([A-Za-z0-9_]+)%");
    private static final Pattern BUSID_LINE_RE = Pattern.compile("^\\s*([0-9]+-[0-9]+(?:\\.[0-9]+)*)\\s*:\\s*(.+)$");
    private static final Pattern CONT_LINE_RE = Pattern.compile("^\\s+:\\s*(.+)$");
    private static final Pattern VIDPID_RE = Pattern.compile("\\(([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\\)");
    private static final Pattern PORT_RE = Pattern.compile("Port\\s+(\\d+)\\s*:", Pattern.CASE_INSENSITIVE);
    private static final Pattern PORT_BUSID_RE = Pattern.compile("->\\s*usbip://[^/]+/([0-9]+-[0-9]+(?:\\.[0-9]+)*)");
    private static final Pattern ALT_BUSID_RE = Pattern.compile("busid\\s+([0-9]+-[0-9]+(?:\\.[0-9]+)*)", Pattern.CASE_INSENSITIVE);

    public record CommandResult(int exitCode, String stdout, String stderr) {}

    private Drivers() {}

    public static Path resolveRepoRoot() {
        try {
            CodeSource cs = Drivers.class.getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) {
                URL url = cs.getLocation();
                Path loc = Path.of(url.toURI()).toAbsolutePath();
                if (Files.isRegularFile(loc) && loc.getFileName().toString().endsWith(".jar")) {
                    Path parent = loc.getParent();
                    if (parent != null && "target".equals(parent.getFileName().toString()) && parent.getParent() != null) {
                        return parent.getParent();
                    }
                    if (parent != null) {
                        return parent;
                    }
                } else if (Files.isDirectory(loc)) {
                    Path p = loc;
                    if (p.getFileName() != null && ("classes".equals(p.getFileName().toString()) || "test-classes".equals(p.getFileName().toString()))) {
                        p = p.getParent();
                    }
                    if (p != null && p.getFileName() != null && "target".equals(p.getFileName().toString()) && p.getParent() != null) {
                        return p.getParent();
                    }
                }
            }
        } catch (URISyntaxException | IllegalArgumentException ignored) {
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
        return findExecutable(
            List.of("usbip", "usbip.exe"),
            List.of(
                "C:\\Program Files\\USBip\\usbip.exe",
                "C:\\Program Files\\usbip-win2\\usbip.exe",
                "C:\\Program Files (x86)\\USBip\\usbip.exe"
            )
        );
    }

    public static String findMicbridgeExe() {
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
    }

    public static String findDeskflowCore() {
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
            try (Stream<Path> walk = Files.walk(deskflowBinDir)) {
                walk.filter(p -> Files.isRegularFile(p) && "deskflow-core.exe".equalsIgnoreCase(p.getFileName().toString()))
                    .map(Path::toString)
                    .sorted()
                    .forEach(extra::add);
            } catch (IOException ignored) {
            }
        }
        extra.add("C:\\Program Files\\Deskflow\\deskflow-core.exe");
        extra.add("C:\\Program Files\\Deskflow\\deskflow-server.exe");
        return findExecutable(List.of("deskflow-core", "deskflow-core.exe", "deskflow-server.exe"), extra);
    }

    public static String findMoonlightMac() {
        return findExecutable(
            List.of("moonlight", "Moonlight"),
            List.of(
                "/Applications/Moonlight.app/Contents/MacOS/Moonlight",
                "~/Applications/Moonlight.app/Contents/MacOS/Moonlight"
            )
        );
    }

    public static String findLongcableMac() {
        return findExecutable(
            List.of("longcable-server", "longcable"),
            List.of(
                "/Library/Application Support/Longcable/longcable-server",
                "/Applications/Longcable.app/Contents/MacOS/Longcable",
                "/usr/local/bin/longcable-server",
                "/opt/homebrew/bin/longcable-server",
                "~/.local/bin/longcable-server"
            )
        );
    }

    public static List<UsbIpDevice> parseUsbipList(String output) {
        List<UsbIpDevice> devices = new ArrayList<>();
        if (output == null || output.isEmpty()) {
            return devices;
        }
        UsbIpDevice current = null;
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
                current = new UsbIpDevice(busid, desc, vidPid, null);
                devices.add(current);
                continue;
            }
            Matcher cm = CONT_LINE_RE.matcher(line);
            if (cm.matches() && current != null) {
                String detail = cm.group(1).trim();
                if (!detail.isEmpty() && !detail.startsWith("(Defined at") && !detail.startsWith("/sys/")) {
                    if (!current.description.contains(detail) && current.description.length() < 384) {
                        current.description = current.description + " | " + detail;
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
                if (dev.description.toLowerCase(Locale.ROOT).contains(kw)) {
                    return dev;
                }
            }
        }
        return null;
    }

    public static String generateDeskflowConf(String hostName, String macName, String macEdge) {
        String safeHost = Security.validateNodeName(hostName);
        String safeMac = Security.validateNodeName(macName);
        String edge = macEdge == null ? "left" : macEdge.toLowerCase(Locale.ROOT).trim();
        if ("top".equals(edge)) {
            edge = "up";
        } else if ("bottom".equals(edge)) {
            edge = "down";
        }
        String back = switch (edge) {
            case "left" -> "right";
            case "right" -> "left";
            case "up" -> "down";
            case "down" -> "up";
            default -> {
                edge = "left";
                yield "right";
            }
        };
        return "section: links\n"
            + "\t" + safeHost + ":\n"
            + "\t\t" + edge + " = " + safeMac + "\n"
            + "\t" + safeMac + ":\n"
            + "\t\t" + back + " = " + safeHost + "\n"
            + "end\n\n"
            + "section: options\n"
            + "\trelativeMouseMoves = false\n"
            + "\tclipboardSharing = true\n"
            + "end\n";
    }

    public static String generateDeskflowServerSettings(
        String hostName,
        String macName,
        String layoutConfPath,
        int port,
        boolean tlsEnabled,
        String bindInterface
    ) {
        String safeHost = Security.validateNodeName(hostName);
        String safeMac = Security.validateNodeName(macName);
        int safePort = Security.validateTcpPort(port);
        String safeIface = Security.validateIpAddress(bindInterface, false, false);
        String safePath = layoutConfPath == null ? "" : layoutConfPath.replace('\\', '/');
        if (safePath.indexOf('\r') >= 0 || safePath.indexOf('\n') >= 0) {
            throw new IllegalArgumentException("Invalid layout path");
        }
        String tls = tlsEnabled ? "true" : "false";
        return "[core]\n"
            + "computerName=" + safeHost + "\n"
            + "port=" + safePort + "\n"
            + "interface=" + safeIface + "\n"
            + "preventSleep=false\n\n"
            + "[security]\n"
            + "tlsEnabled=" + tls + "\n"
            + "checkPeerFingerprints=false\n\n"
            + "[server]\n"
            + "externalConfig=true\n"
            + "externalConfigFile=" + safePath + "\n"
            + "enableClipboard=true\n\n"
            + "[computer_" + safeHost + "]\n"
            + "name=" + safeHost + "\n\n"
            + "[computer_" + safeMac + "]\n"
            + "name=" + safeMac + "\n";
    }

    public static String generateDeskflowClientSettings(
        String macName,
        String serverIp,
        int port,
        boolean tlsEnabled
    ) {
        String safeMac = Security.validateNodeName(macName);
        String safeIp = Security.validateIpAddress(serverIp, false, false);
        int safePort = Security.validateTcpPort(port);
        String tls = tlsEnabled ? "true" : "false";
        return "[core]\n"
            + "computerName=" + safeMac + "\n"
            + "screenName=" + safeMac + "\n"
            + "port=" + safePort + "\n"
            + "preventSleep=false\n\n"
            + "[security]\n"
            + "tlsEnabled=" + tls + "\n"
            + "checkPeerFingerprints=false\n\n"
            + "[client]\n"
            + "remoteHost=" + safeIp + "\n"
            + "languageSync=false\n";
    }

    public static Map<String, Object> checkWindowsService(List<String> names) {
        Map<String, Object> res = new LinkedHashMap<>();
        if (!Security.isWindows()) {
            res.put("installed", false);
            res.put("running", false);
            res.put("service_name", null);
            return res;
        }
        for (String svc : names) {
            try {
                CommandResult proc = runCommandCapture(List.of("sc", "query", svc), null, 3);
                if (proc.exitCode() == 0) {
                    boolean running = proc.stdout().toUpperCase(Locale.ROOT).contains("RUNNING");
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

    public static List<String> listWindowsAudioDevices() {
        if (!Security.isWindows()) {
            return List.of();
        }
        try {
            CommandResult proc = runCommandCapture(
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
            return List.of();
        }
    }

    public static CommandResult runCommandCapture(List<String> cmd, String stdinText, long timeoutSeconds)
        throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        Process proc = pb.start();
        if (stdinText != null) {
            try (OutputStream os = proc.getOutputStream()) {
                os.write(stdinText.getBytes(StandardCharsets.UTF_8));
                os.flush();
            }
        } else {
            proc.getOutputStream().close();
        }

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        Thread tOut = Thread.ofVirtual().start(() -> drainStream(proc.getInputStream(), outBuf));
        Thread tErr = Thread.ofVirtual().start(() -> drainStream(proc.getErrorStream(), errBuf));

        boolean finished = proc.waitFor(timeoutSeconds, TimeUnit.SECONDS);
        if (!finished) {
            proc.destroyForcibly();
            proc.waitFor(2, TimeUnit.SECONDS);
        }
        tOut.join(1000);
        tErr.join(1000);
        int code = finished ? proc.exitValue() : -1;
        return new CommandResult(
            code,
            outBuf.toString(StandardCharsets.UTF_8),
            errBuf.toString(StandardCharsets.UTF_8)
        );
    }

    private static void drainStream(InputStream in, ByteArrayOutputStream dst) {
        byte[] buf = new byte[4096];
        try {
            int n;
            while ((n = in.read(buf)) >= 0) {
                dst.write(buf, 0, n);
            }
        } catch (IOException ignored) {
        }
    }
}

package dev.hive.satellite;

import dev.hive.config.HiveConfig;
import dev.hive.drivers.Drivers;
import dev.hive.protocol.BenchServer;
import dev.hive.protocol.DiscoveryBeacon;
import dev.hive.protocol.Protocol;
import dev.hive.protocol.RpcServer;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** macOS satellite daemon for Hive (hardened & SSRF-locked). */
public final class HiveSatellite {
    private static final double AUDIO_CACHE_TTL_SEC = 30.0;
    private static final Pattern BATT_PCT_RE = Pattern.compile("(\\d+)%");
    private static final Object AUDIO_CACHE_LOCK = new Object();
    private static double audioCacheTs = 0.0;
    private static List<String> audioCacheVal = List.of();

    public final HiveConfig config;
    private final ReentrantLock lock = new ReentrantLock();
    private final CountDownLatch stopLatch = new CountDownLatch(1);
    private volatile boolean stopped = false;

    public String hostIp;
    public String hostName = "";
    public int hostRpcPort;

    private Process micbridgeProc;
    private Process moonlightProc;
    private Process deskflowProc;
    private Process caffeinateProc;
    private String lastHelloErr = "";

    private DiscoveryBeacon beacon;
    private RpcServer rpcServer;
    private BenchServer benchServer;

    private Supplier<String> clipboardReader = HiveSatellite::readMacosClipboard;
    private Consumer<String> clipboardWriter = HiveSatellite::writeMacosClipboard;

    public HiveSatellite(HiveConfig config) {
        this.config = config;
        this.config.role = "satellite";
        this.hostIp = config.peerIp != null ? config.peerIp : "";
        this.hostRpcPort = config.rpcPort;
    }

    public void setClipboardTestHooks(Supplier<String> reader, Consumer<String> writer) {
        if (reader != null) {
            this.clipboardReader = reader;
        }
        if (writer != null) {
            this.clipboardWriter = writer;
        }
    }

    public void setTestServers(BenchServer bench, RpcServer rpc) {
        this.benchServer = bench;
        this.rpcServer = rpc;
    }

    public void setHostEndpoint(String ip, int rpcPort) {
        lock.lock();
        try {
            this.hostIp = ip;
            this.hostRpcPort = rpcPort;
        } finally {
            lock.unlock();
        }
    }

    public void start() throws IOException {
        stopped = false;
        benchServer = new BenchServer("0.0.0.0", config.benchPort, config.pairToken);
        benchServer.start();

        rpcServer = new RpcServer("0.0.0.0", config.rpcPort, config.pairToken, this::handleRpc);
        rpcServer.start();

        if (config.enableUdpDiscovery) {
            beacon = new DiscoveryBeacon(
                config.discoveryPort,
                "satellite",
                config.nodeName,
                config.pairToken,
                config.rpcPort,
                config.benchPort,
                this::onHostDiscovered
            );
            beacon.start();
        }

        Thread.ofPlatform().daemon(true).name("hive-sat-hb").start(this::heartbeatLoop);
        System.out.println(
            "[Hive Satellite] Online on " + Protocol.getPrimaryLanIp()
                + " (HIVE_V3 ChaCha20-Poly1305 RPC:" + config.rpcPort
                + ", Auth Bench:" + config.benchPort + ")"
        );
    }

    public void stop() {
        stopped = true;
        stopLatch.countDown();
        killProcess(micbridgeProc);
        micbridgeProc = null;
        killProcess(moonlightProc);
        moonlightProc = null;
        killProcess(deskflowProc);
        deskflowProc = null;
        killProcess(caffeinateProc);
        caffeinateProc = null;
        if (beacon != null) {
            beacon.stop();
        }
        if (rpcServer != null) {
            rpcServer.stop();
        }
        if (benchServer != null) {
            benchServer.stop();
        }
    }

    private static void killProcess(Process proc) {
        if (proc != null && proc.isAlive()) {
            proc.destroy();
            try {
                if (!proc.waitFor(3, TimeUnit.SECONDS)) {
                    proc.destroyForcibly();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                proc.destroyForcibly();
            }
        }
    }

    private Path prepareChildLog(String name) throws IOException {
        Path logDir = Path.of(System.getProperty("user.home"), ".hive", "logs");
        return Security.prepareBoundedLog(logDir, name, Security.MAX_LOG_BYTES);
    }

    private Map<String, Object> setAwake(boolean enabled) throws IOException {
        if (!enabled) {
            killProcess(caffeinateProc);
            caffeinateProc = null;
            return Map.of("awake_guard", false);
        }
        if (!Security.isMac()) {
            return Map.of("awake_guard", false, "note", "caffeinate is macOS-only");
        }
        if (caffeinateProc != null && caffeinateProc.isAlive()) {
            return Map.of("awake_guard", true);
        }
        caffeinateProc = new ProcessBuilder("caffeinate", "-di")
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start();
        return Map.of("awake_guard", true);
    }

    private void onHostDiscovered(Map<String, Object> msg, String sourceIp) {
        if (!"host".equals(msg.get("role"))) {
            return;
        }
        String safeIp;
        try {
            safeIp = Security.validateIpAddress(sourceIp, false, true);
        } catch (IllegalArgumentException e) {
            return;
        }
        boolean changed;
        lock.lock();
        try {
            changed = !safeIp.equals(hostIp);
            hostIp = safeIp;
            hostName = Security.sanitizeNodeName(Json.asString(msg.get("node_name"), "Windows-Host"), "Windows-Host");
            int port = Json.asInt(msg.get("rpc_port"), config.rpcPort);
            hostRpcPort = port > 0 ? port : config.rpcPort;
        } finally {
            lock.unlock();
        }
        if (changed) {
            System.out.println("[Hive Satellite] Authenticated Windows host '" + hostName + "' connected");
            sendHello();
        }
    }

    public void sendHello() {
        String target = (hostIp != null && !hostIp.isEmpty()) ? hostIp : config.peerIp;
        if (target == null || target.isEmpty()) {
            return;
        }
        try {
            String safeTarget = Security.validateIpAddress(target, false, true);
            byte[] senderId = rpcServer != null ? rpcServer.getInstanceId() : null;
            Map<String, Object> params = new LinkedHashMap<>();
            params.put("node_name", config.nodeName);
            params.put("rpc_port", config.rpcPort);
            params.put("bench_port", config.benchPort);
            params.put("info", getStatus());
            Protocol.rpcCall(safeTarget, hostRpcPort, config.pairToken, "hello", params, 3.0, senderId);
            lastHelloErr = "";
        } catch (IOException | RuntimeException e) {
            String err = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            if (!err.equals(lastHelloErr)) {
                lastHelloErr = err;
                System.out.println("[Hive Satellite] Hello to host failed: " + err);
            }
        }
    }

    private void heartbeatLoop() {
        while (!stopped) {
            String target = (hostIp != null && !hostIp.isEmpty()) ? hostIp : config.peerIp;
            if (target != null && !target.isEmpty()) {
                sendHello();
            }
            try {
                if (stopLatch.await(4000, TimeUnit.MILLISECONDS)) {
                    break;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    public Map<String, Object> getStatus() {
        Map<String, Object> tools = new LinkedHashMap<>();
        tools.put("longcable", Drivers.findLongcableMac() != null);
        tools.put("micbridge", Drivers.findMicbridgeExe() != null);
        tools.put("moonlight", Drivers.findMoonlightMac() != null);
        tools.put("deskflow", Drivers.findDeskflowCore() != null);

        Map<String, Object> running = new LinkedHashMap<>();
        running.put("micbridge", micbridgeProc != null && micbridgeProc.isAlive());
        running.put("moonlight", moonlightProc != null && moonlightProc.isAlive());
        running.put("deskflow", deskflowProc != null && deskflowProc.isAlive());
        running.put("awake_guard", caffeinateProc != null && caffeinateProc.isAlive());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("node_name", config.nodeName);
        out.put("os", Security.osDisplayName());
        out.put("battery", readMacosBattery());
        out.put("tools", tools);
        out.put("audio_inputs", listMacosAudioInputs(false));
        out.put("running", running);
        return out;
    }

    public Map<String, Object> handleRpc(String method, Map<String, Object> params, String peerIp) throws IOException {
        String safePeerIp = Security.validateIpAddress(peerIp, false, true);

        if ("status".equals(method)) {
            return getStatus();
        }
        if ("awake_set".equals(method)) {
            return setAwake(Json.asBoolean(params.get("enabled"), false));
        }
        if ("clipboard_get".equals(method)) {
            String text = clipboardReader.get();
            if (text == null) {
                text = "";
            }
            byte[] raw = text.getBytes(StandardCharsets.UTF_8);
            String digest = Security.sha256Hex(raw);
            if (raw.length > Security.MAX_CLIPBOARD_BYTES) {
                Map<String, Object> skipped = new LinkedHashMap<>();
                skipped.put("text", "");
                skipped.put("skipped", true);
                skipped.put("sha256", digest);
                skipped.put("reason", "Clipboard payload exceeds " + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit");
                return skipped;
            }
            String knownSha = Json.asString(params.get("known_sha256"), "");
            if (!knownSha.isEmpty() && knownSha.equals(digest)) {
                Map<String, Object> unchanged = new LinkedHashMap<>();
                unchanged.put("unchanged", true);
                unchanged.put("sha256", digest);
                return unchanged;
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("text", text);
            out.put("sha256", digest);
            return out;
        }
        if ("clipboard_set".equals(method)) {
            String text = Json.asString(params.get("text"), "");
            byte[] raw = text.getBytes(StandardCharsets.UTF_8);
            if (raw.length > Security.MAX_CLIPBOARD_BYTES) {
                if (Json.asBoolean(params.get("strict"), false)) {
                    throw new IllegalArgumentException(
                        "Clipboard payload exceeds " + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit"
                    );
                }
                Map<String, Object> skipped = new LinkedHashMap<>();
                skipped.put("ok", false);
                skipped.put("skipped", true);
                skipped.put("chars", 0);
                skipped.put("reason", "Clipboard payload exceeds " + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit");
                return skipped;
            }
            clipboardWriter.accept(text);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("ok", true);
            out.put("chars", text.length());
            out.put("sha256", Security.sha256Hex(raw));
            return out;
        }
        if ("file_receive".equals(method)) {
            String b64 = Json.asString(params.get("content_b64"), "");
            if (b64.length() > Security.MAX_FILE_B64_CHARS) {
                throw new IllegalArgumentException(
                    "File exceeds " + (Security.MAX_FILE_BYTES / (1024 * 1024)) + " MiB limit"
                );
            }
            byte[] raw = Base64.getDecoder().decode(b64);
            if (raw.length > Security.MAX_FILE_BYTES) {
                throw new IllegalArgumentException(
                    "File exceeds " + (Security.MAX_FILE_BYTES / (1024 * 1024)) + " MiB limit"
                );
            }
            Path inbox = Path.of(System.getProperty("user.home"), "Downloads", "Hive-Inbox");
            Path dst = Security.safeInboxPath(inbox, Json.asString(params.get("filename"), ""));
            Files.write(dst, raw);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("saved_to", dst.toString());
            out.put("bytes", raw.length);
            return out;
        }
        if ("mic_start".equals(method)) {
            String backend = Json.asString(params.get("backend"), "longcable");
            if ("longcable".equals(backend)) {
                if (Security.isMac()) {
                    Path appPath = Path.of("/Applications/Longcable.app");
                    if (Files.exists(appPath)) {
                        new ProcessBuilder("open", "-g", appPath.toString()).start();
                    }
                }
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("backend", "longcable");
                out.put("longcable_installed", Drivers.findLongcableMac() != null);
                out.put("note", "Ensure 'Share the Mac's microphone' is toggled on in Longcable menu bar.");
                return out;
            }
            if ("micbridge".equals(backend)) {
                String exe = Drivers.findMicbridgeExe();
                if (exe == null) {
                    throw new IllegalStateException("micbridge binary not found on macOS.");
                }
                killProcess(micbridgeProc);
                List<String> cmd = new ArrayList<>(List.of(exe, "send", "--host", safePeerIp));
                String dev = Security.validateCliLabel(Json.asString(params.get("device"), ""), "device", true);
                if (!dev.isEmpty()) {
                    cmd.add("--device");
                    cmd.add(dev);
                }
                Path logPath = prepareChildLog("micbridge-sat");
                micbridgeProc = new ProcessBuilder(cmd)
                    .redirectOutput(ProcessBuilder.Redirect.appendTo(logPath.toFile()))
                    .redirectErrorStream(true)
                    .start();
                return Map.of("backend", "micbridge", "started", true);
            }
            throw new IllegalArgumentException("Unsupported mic backend: " + backend);
        }
        if ("mic_stop".equals(method)) {
            killProcess(micbridgeProc);
            micbridgeProc = null;
            return Map.of("stopped", true);
        }
        if ("screen_start".equals(method)) {
            String exe = Drivers.findMoonlightMac();
            if (exe == null) {
                throw new IllegalStateException("Moonlight.app not installed on macOS (brew install --cask moonlight).");
            }
            killProcess(moonlightProc);
            String appName = Security.validateCliLabel(Json.asString(params.get("app_name"), "Desktop"), "app_name", false);
            int fps = Math.max(15, Math.min(Json.asInt(params.get("fps"), 60), 240));
            int bitrate = Math.max(1000, Math.min(Json.asInt(params.get("bitrate_kbps"), 25000), 150000));
            String mode = Json.asString(params.get("display_mode"), "fullscreen").trim().toLowerCase(Locale.ROOT);
            if (!Set.of("fullscreen", "windowed", "borderless").contains(mode)) {
                throw new IllegalArgumentException("Invalid display_mode");
            }
            boolean audioOnMac = Json.asBoolean(params.get("audio_on_mac"), false);
            List<String> cmd = new ArrayList<>(List.of(
                exe,
                "stream",
                "--fps", Integer.toString(fps),
                "--bitrate", Integer.toString(bitrate),
                "--display-mode", mode
            ));
            if (!audioOnMac) {
                cmd.add("--no-mute-host");
            }
            cmd.add(safePeerIp);
            cmd.add(appName);
            Path logPath = prepareChildLog("moonlight");
            moonlightProc = new ProcessBuilder(cmd)
                .redirectOutput(ProcessBuilder.Redirect.appendTo(logPath.toFile()))
                .redirectErrorStream(true)
                .start();
            return Map.of("started", true, "app", appName);
        }
        if ("screen_stop".equals(method)) {
            killProcess(moonlightProc);
            moonlightProc = null;
            return Map.of("stopped", true);
        }
        if ("kvm_start".equals(method)) {
            String exe = Drivers.findDeskflowCore();
            if (exe == null) {
                throw new IllegalStateException("Deskflow.app not installed on macOS.");
            }
            killProcess(deskflowProc);
            boolean useLoopback = Json.asBoolean(params.get("use_loopback"), true);
            String targetServer = useLoopback ? "127.0.0.1" : safePeerIp;
            boolean crypto = Json.asBoolean(params.get("crypto"), !useLoopback);
            if (!useLoopback && !crypto) {
                throw new IllegalArgumentException("Fail-closed: refusing plaintext KVM outside loopback SSH tunnel");
            }
            String macName = Security.sanitizeNodeName(
                Json.asString(params.get("mac_name"), config.nodeName),
                "MacBook"
            );
            Path settingsPath = Path.of(System.getProperty("user.home"), ".hive", "deskflow-client.conf");
            Files.createDirectories(settingsPath.getParent());
            Files.writeString(
                settingsPath,
                Drivers.generateDeskflowClientSettings(macName, targetServer, 24800, crypto),
                StandardCharsets.UTF_8
            );
            String exeName = Path.of(exe).getFileName().toString().toLowerCase(Locale.ROOT);
            boolean isCore = exeName.equals("deskflow-core") || exeName.equals("deskflow-core.exe");
            List<String> cmd = isCore
                ? List.of(exe, "client", "--new-instance", "-s", settingsPath.toString())
                : List.of(exe, "-f", "--name", macName, targetServer);
            Path logPath = prepareChildLog("deskflow-client");
            deskflowProc = new ProcessBuilder(cmd)
                .redirectOutput(ProcessBuilder.Redirect.appendTo(logPath.toFile()))
                .redirectErrorStream(true)
                .start();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("started", true);
            out.put("transport", useLoopback ? "loopback-ssh" : "tls-lan");
            out.put("name", macName);
            return out;
        }
        if ("kvm_stop".equals(method)) {
            killProcess(deskflowProc);
            deskflowProc = null;
            return Map.of("stopped", true);
        }

        throw new IllegalArgumentException("Unknown satellite RPC method: " + method);
    }

    public static List<String> listMacosAudioInputs(boolean force) {
        if (!Security.isMac()) {
            return List.of();
        }
        double now = System.nanoTime() / 1_000_000_000.0;
        synchronized (AUDIO_CACHE_LOCK) {
            if (!force && audioCacheTs > 0.0 && (now - audioCacheTs) < AUDIO_CACHE_TTL_SEC) {
                return new ArrayList<>(audioCacheVal);
            }
        }
        try {
            Drivers.CommandResult proc = Drivers.runCommandCapture(
                List.of("system_profiler", "SPAudioDataType"),
                null,
                3
            );
            synchronized (AUDIO_CACHE_LOCK) {
                audioCacheTs = now;
                if (proc.exitCode() != 0) {
                    return new ArrayList<>(audioCacheVal);
                }
                List<String> devices = new ArrayList<>();
                String currentName = null;
                for (String line : proc.stdout().split("\\R")) {
                    String stripped = line.trim();
                    if (stripped.endsWith(":") && !stripped.startsWith("Audio:") && !stripped.startsWith("Devices:")) {
                        currentName = stripped.substring(0, stripped.length() - 1);
                    } else if (currentName != null && stripped.startsWith("Input Channels:")) {
                        devices.add(currentName);
                        currentName = null;
                    }
                }
                audioCacheVal = devices;
                return new ArrayList<>(devices);
            }
        } catch (IOException | InterruptedException e) {
            synchronized (AUDIO_CACHE_LOCK) {
                audioCacheTs = now;
                return new ArrayList<>(audioCacheVal);
            }
        }
    }

    public static Map<String, Object> readMacosBattery() {
        if (!Security.isMac()) {
            return Map.of();
        }
        try {
            Drivers.CommandResult proc = Drivers.runCommandCapture(List.of("pmset", "-g", "batt"), null, 3);
            if (proc.exitCode() != 0) {
                return Map.of();
            }
            String out = proc.stdout();
            Matcher m = BATT_PCT_RE.matcher(out);
            Integer pct = m.find() ? Integer.parseInt(m.group(1)) : null;
            boolean charging = out.contains("AC Power") || out.contains("charging;");
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("percent", pct);
            map.put("ac_power", charging);
            return map;
        } catch (IOException | InterruptedException e) {
            return Map.of();
        }
    }

    public static String readMacosClipboard() {
        if (!Security.isMac()) {
            return "";
        }
        try {
            Drivers.CommandResult proc = Drivers.runCommandCapture(List.of("pbpaste"), null, 3);
            return proc.exitCode() == 0 ? proc.stdout() : "";
        } catch (IOException | InterruptedException e) {
            return "";
        }
    }

    public static void writeMacosClipboard(String text) {
        if (!Security.isMac()) {
            return;
        }
        try {
            Drivers.runCommandCapture(List.of("pbcopy"), text != null ? text : "", 3);
        } catch (IOException | InterruptedException ignored) {
        }
    }
}

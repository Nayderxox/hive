package dev.hive.satellite;

import dev.hive.config.DisplayMode;
import dev.hive.config.HiveConfig;
import dev.hive.config.MicBackend;
import dev.hive.drivers.Drivers;
import dev.hive.security.SecureFiles;
import dev.hive.security.Security;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Synchronized child-process manager for macOS satellite workloads
 * (MicBridge, Moonlight, SSH-only Deskflow client, and {@code caffeinate}).
 */
public final class SatelliteMediaController {
    private static final int DESKFLOW_PORT = 24800;

    @FunctionalInterface
    public interface ProcessStarter {
        Process start(List<String> cmd, Path logFile) throws IOException;
    }

    private final ReentrantLock lock = new ReentrantLock();
    private final Path stateDir;
    private final ProcessStarter processStarter;
    private final Supplier<String> longcableFinder;
    private final Supplier<String> micbridgeFinder;
    private final Supplier<String> moonlightFinder;
    private final Supplier<String> deskflowFinder;

    private Process micbridgeProc;
    private Process moonlightProc;
    private Process deskflowProc;
    private Process caffeinateProc;

    public SatelliteMediaController() {
        this(
            Path.of(System.getProperty("user.home"), ".hive"),
            SatelliteMediaController::startProcess,
            Drivers::findLongcableMac,
            Drivers::findMicbridgeExe,
            Drivers::findMoonlightMac,
            Drivers::findDeskflowCore
        );
    }

    public SatelliteMediaController(
        Path stateDir,
        ProcessStarter processStarter,
        Supplier<String> longcableFinder,
        Supplier<String> micbridgeFinder,
        Supplier<String> moonlightFinder,
        Supplier<String> deskflowFinder
    ) {
        this.stateDir = Objects.requireNonNull(stateDir, "stateDir");
        this.processStarter = Objects.requireNonNull(processStarter, "processStarter");
        this.longcableFinder = Objects.requireNonNull(longcableFinder, "longcableFinder");
        this.micbridgeFinder = Objects.requireNonNull(micbridgeFinder, "micbridgeFinder");
        this.moonlightFinder = Objects.requireNonNull(moonlightFinder, "moonlightFinder");
        this.deskflowFinder = Objects.requireNonNull(deskflowFinder, "deskflowFinder");
    }

    public Map<String, Object> toolsStatus() {
        Map<String, Object> tools = new LinkedHashMap<>();
        tools.put("longcable", longcableFinder.get() != null);
        tools.put("micbridge", micbridgeFinder.get() != null);
        tools.put("moonlight", moonlightFinder.get() != null);
        tools.put("deskflow", deskflowFinder.get() != null);
        return tools;
    }

    public Map<String, Object> runningStatus() {
        lock.lock();
        try {
            Map<String, Object> running = new LinkedHashMap<>();
            running.put("micbridge", micbridgeProc != null && micbridgeProc.isAlive());
            running.put("moonlight", moonlightProc != null && moonlightProc.isAlive());
            running.put("deskflow", deskflowProc != null && deskflowProc.isAlive());
            running.put("awake_guard", caffeinateProc != null && caffeinateProc.isAlive());
            return running;
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> setAwake(boolean enabled) throws IOException {
        lock.lock();
        try {
            if (!enabled) {
                ProcessUtil.terminateProcess(caffeinateProc);
                caffeinateProc = null;
                return Map.of("awake_guard", false);
            }
            if (!Security.isMac()) {
                return Map.of("awake_guard", false, "note", "caffeinate is macOS-only");
            }
            if (caffeinateProc != null && caffeinateProc.isAlive()) {
                return Map.of("awake_guard", true);
            }
            caffeinateProc = processStarter.start(List.of("caffeinate", "-di"), null);
            return Map.of("awake_guard", true);
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> startMic(MicBackend backend, String safePeerIp, String device) throws IOException {
        lock.lock();
        try {
            if (backend == MicBackend.LONGCABLE) {
                if (Security.isMac()) {
                    Path appPath = Path.of("/Applications/Longcable.app");
                    if (Files.exists(appPath)) {
                        processStarter.start(List.of("open", "-g", appPath.toString()), null);
                    }
                }
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("backend", MicBackend.LONGCABLE.wireValue());
                out.put("longcable_installed", longcableFinder.get() != null);
                out.put("note", "Ensure 'Share the Mac's microphone' is toggled on in Longcable menu bar.");
                return out;
            }

            String exe = micbridgeFinder.get();
            if (exe == null) {
                throw new IllegalStateException("micbridge binary not found on macOS.");
            }
            ProcessUtil.terminateProcess(micbridgeProc);
            micbridgeProc = null;

            List<String> cmd = new ArrayList<>(List.of(exe, "send", "--host", safePeerIp));
            String safeDev = Security.validateCliLabel(device, "device", true);
            if (!safeDev.isEmpty()) {
                cmd.add("--device");
                cmd.add(safeDev);
            }
            Path logPath = prepareChildLog("micbridge-sat");
            micbridgeProc = processStarter.start(cmd, logPath);
            return Map.of("backend", MicBackend.MICBRIDGE.wireValue(), "started", true);
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> stopMic() {
        lock.lock();
        try {
            ProcessUtil.terminateProcess(micbridgeProc);
            micbridgeProc = null;
            return Map.of("stopped", true);
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> startScreen(
        String safePeerIp,
        String appName,
        int fps,
        int bitrateKbps,
        DisplayMode mode,
        boolean audioOnMac
    ) throws IOException {
        lock.lock();
        try {
            String exe = moonlightFinder.get();
            if (exe == null) {
                throw new IllegalStateException(
                    "Moonlight.app not installed on macOS (brew install --cask moonlight)."
                );
            }
            ProcessUtil.terminateProcess(moonlightProc);
            moonlightProc = null;

            String safeApp = Security.validateCliLabel(appName, "app_name", false);
            int safeFps = Math.max(HiveConfig.MIN_MOONLIGHT_FPS, Math.min(fps, HiveConfig.MAX_MOONLIGHT_FPS));
            int safeBitrate = Math.max(
                HiveConfig.MIN_MOONLIGHT_BITRATE_KBPS,
                Math.min(bitrateKbps, HiveConfig.MAX_MOONLIGHT_BITRATE_KBPS)
            );
            List<String> cmd = new ArrayList<>(List.of(
                exe,
                "stream",
                "--fps", Integer.toString(safeFps),
                "--bitrate", Integer.toString(safeBitrate),
                "--display-mode", mode.wireValue()
            ));
            if (!audioOnMac) {
                cmd.add("--no-mute-host");
            }
            cmd.add(safePeerIp);
            cmd.add(safeApp);
            Path logPath = prepareChildLog("moonlight");
            moonlightProc = processStarter.start(cmd, logPath);
            return Map.of("started", true, "app", safeApp);
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> stopScreen() {
        lock.lock();
        try {
            ProcessUtil.terminateProcess(moonlightProc);
            moonlightProc = null;
            return Map.of("stopped", true);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Starts Deskflow client strictly in SSH-tunneled loopback mode ({@code 127.0.0.1:24800}).
     * Refuses any non-loopback LAN fallback (fail-closed).
     */
    public Map<String, Object> startKvm(boolean useLoopback, String macName) throws IOException {
        if (!useLoopback) {
            throw new IllegalArgumentException(
                "Fail-closed: HIVE_V4 KVM requires loopback SSH tunnel (LAN fallback removed)"
            );
        }
        lock.lock();
        try {
            String exe = deskflowFinder.get();
            if (exe == null) {
                throw new IllegalStateException("Deskflow.app not installed on macOS.");
            }
            ProcessUtil.terminateProcess(deskflowProc);
            deskflowProc = null;

            String safeMac = Security.sanitizeNodeName(macName, "MacBook");
            Path settingsPath = stateDir.resolve("deskflow-client.conf");
            SecureFiles.writeOwnerOnlyAtomic(
                settingsPath,
                Drivers.generateDeskflowClientSettings(safeMac, DESKFLOW_PORT)
            );

            Path exeFileName = Path.of(exe).getFileName();
            String exeName = exeFileName != null ? exeFileName.toString().toLowerCase(Locale.ROOT) : "";
            boolean isCore = "deskflow-core".equals(exeName) || "deskflow-core.exe".equals(exeName);
            List<String> cmd = isCore
                ? List.of(exe, "client", "--new-instance", "-s", settingsPath.toString())
                : List.of(exe, "-f", "--name", safeMac, "127.0.0.1");
            Path logPath = prepareChildLog("deskflow-client");
            deskflowProc = processStarter.start(cmd, logPath);

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("started", true);
            out.put("transport", "loopback-ssh");
            out.put("name", safeMac);
            return out;
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> stopKvm() {
        lock.lock();
        try {
            ProcessUtil.terminateProcess(deskflowProc);
            deskflowProc = null;
            return Map.of("stopped", true);
        } finally {
            lock.unlock();
        }
    }

    public void stopAll() {
        lock.lock();
        try {
            ProcessUtil.terminateProcess(micbridgeProc);
            micbridgeProc = null;
            ProcessUtil.terminateProcess(moonlightProc);
            moonlightProc = null;
            ProcessUtil.terminateProcess(deskflowProc);
            deskflowProc = null;
            ProcessUtil.terminateProcess(caffeinateProc);
            caffeinateProc = null;
        } finally {
            lock.unlock();
        }
    }

    private Path prepareChildLog(String name) throws IOException {
        return SecureFiles.prepareBoundedLog(stateDir.resolve("logs"), name, Security.MAX_LOG_BYTES);
    }

    private static Process startProcess(List<String> cmd, Path logPath) throws IOException {
        ProcessBuilder pb = new ProcessBuilder(cmd)
            .redirectInput(ProcessUtil.nullInputRedirect());
        if (logPath != null) {
            pb.redirectOutput(ProcessBuilder.Redirect.appendTo(logPath.toFile()))
                .redirectErrorStream(true);
        } else {
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD);
        }
        return pb.start();
    }
}

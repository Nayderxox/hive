package dev.hive.host;

import dev.hive.config.HiveConfig;
import dev.hive.config.WorkspaceMode;
import dev.hive.drivers.Drivers;
import dev.hive.security.SecureFiles;
import dev.hive.security.Security;
import dev.hive.util.Json;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Synchronized workspace mode state machine (Standalone / Extend / SSH-only fail-closed KVM).
 * Always binds Deskflow strictly to {@code 127.0.0.1:24800} behind OpenSSH reverse forwarding
 * and tears down all partially started subprocesses on any startup or RPC failure.
 */
public final class WorkspaceController {
    private static final int DESKFLOW_PORT = 24800;

    private final ReentrantLock lock = new ReentrantLock();
    private final Supplier<HiveConfig> configSupplier;
    private final Supplier<PeerState.PeerSnapshot> peerSupplier;
    private final HiveHost.RpcCaller satelliteCaller;
    private final Runnable awakeSync;
    private final Consumer<String> logger;
    private final Path configDir;
    private final ProcessUtil.ProcessRunner processRunner;
    private final MicUsbController.ProcessStarter processStarter;
    private final Supplier<String> deskflowFinder;
    private final Function<List<String>, Map<String, Object>> serviceChecker;
    private final boolean allowLoopbackPeers;
    private final long deskflowStartDelayMs;
    private final long tunnelStartDelayMs;

    private volatile WorkspaceMode currentMode = WorkspaceMode.STANDALONE;
    private volatile Process deskflowProc;
    private volatile Process kvmTunnelProc;

    public WorkspaceController(
        Supplier<HiveConfig> configSupplier,
        Supplier<PeerState.PeerSnapshot> peerSupplier,
        HiveHost.RpcCaller satelliteCaller,
        Runnable awakeSync,
        Consumer<String> logger,
        Path configDir,
        ProcessUtil.ProcessRunner processRunner,
        MicUsbController.ProcessStarter processStarter,
        Supplier<String> deskflowFinder,
        Function<List<String>, Map<String, Object>> serviceChecker,
        boolean allowLoopbackPeers,
        long deskflowStartDelayMs,
        long tunnelStartDelayMs
    ) {
        this.configSupplier = Objects.requireNonNull(configSupplier, "configSupplier");
        this.peerSupplier = Objects.requireNonNull(peerSupplier, "peerSupplier");
        this.satelliteCaller = Objects.requireNonNull(satelliteCaller, "satelliteCaller");
        this.awakeSync = Objects.requireNonNull(awakeSync, "awakeSync");
        this.logger = Objects.requireNonNull(logger, "logger");
        this.configDir = Objects.requireNonNull(configDir, "configDir");
        this.processRunner = Objects.requireNonNull(processRunner, "processRunner");
        this.processStarter = Objects.requireNonNull(processStarter, "processStarter");
        this.deskflowFinder = Objects.requireNonNull(deskflowFinder, "deskflowFinder");
        this.serviceChecker = Objects.requireNonNull(serviceChecker, "serviceChecker");
        this.allowLoopbackPeers = allowLoopbackPeers;
        this.deskflowStartDelayMs = Math.max(0L, deskflowStartDelayMs);
        this.tunnelStartDelayMs = Math.max(0L, tunnelStartDelayMs);
    }

    public WorkspaceMode getMode() {
        return currentMode;
    }

    public boolean isKvmRunning() {
        Process p = deskflowProc;
        return p != null && p.isAlive();
    }

    public boolean isKvmTunnelRunning() {
        Process p = kvmTunnelProc;
        return p != null && p.isAlive();
    }

    public Map<String, Object> setMode(WorkspaceMode mode) throws IOException {
        Objects.requireNonNull(mode, "mode");
        lock.lock();
        try {
            if (mode == WorkspaceMode.STANDALONE) {
                stopExtendedScreenLocked();
                stopKvmLocked();
                currentMode = WorkspaceMode.STANDALONE;
                awakeSync.run();
                logger.accept("Workspace mode -> Standalone");
                return Map.of("mode", WorkspaceMode.STANDALONE.wireValue());
            }

            if (mode == WorkspaceMode.EXTEND) {
                stopKvmLocked();
                Map<String, Object> res = startExtendedScreenLocked();
                currentMode = WorkspaceMode.EXTEND;
                awakeSync.run();
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("mode", WorkspaceMode.EXTEND.wireValue());
                out.putAll(res);
                return out;
            }

            stopExtendedScreenLocked();
            Map<String, Object> res = startKvmLocked();
            currentMode = WorkspaceMode.KVM;
            awakeSync.run();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("mode", WorkspaceMode.KVM.wireValue());
            out.putAll(res);
            return out;
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> startKvmRaw() throws IOException {
        lock.lock();
        try {
            return startKvmLocked();
        } finally {
            lock.unlock();
        }
    }

    private Map<String, Object> startExtendedScreenLocked() throws IOException {
        HiveConfig cfg = configSupplier.get();
        Map<String, Object> apollo = serviceChecker.apply(List.of("Apollo", "ApolloService", "SunshineService"));
        if (!Json.asBoolean(apollo.get("installed"), false)) {
            throw new IllegalStateException(
                "Apollo service not installed on Windows. Run scripts/setup_windows.ps1 -Full."
            );
        }
        String svcName = Json.asString(apollo.get("service_name"), "");
        if (!Json.asBoolean(apollo.get("running"), false) && !svcName.isEmpty()) {
            try {
                processRunner.run(List.of("sc", "start", svcName), null, 5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        String appName = Security.validateCliLabel(cfg.getMoonlightAppName(), "moonlight_app_name", false);
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("app_name", appName);
        params.put("fps", cfg.getMoonlightFps());
        params.put("bitrate_kbps", cfg.getMoonlightBitrateKbps());
        params.put("display_mode", cfg.getMoonlightDisplayMode().wireValue());
        params.put("audio_on_mac", cfg.isMoonlightAudioOnMac());

        Map<String, Object> res = satelliteCaller.call("screen_start", params, 8.0);
        logger.accept(
            "Workspace mode -> Extended Display (audio on " + (cfg.isMoonlightAudioOnMac() ? "Mac" : "Windows") + ")"
        );
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("apollo", apollo);
        out.put("satellite", res);
        return out;
    }

    private void stopExtendedScreenLocked() {
        String anyIp = resolveOptionalPeerIp();
        if (!anyIp.isEmpty()) {
            try {
                satelliteCaller.call("screen_stop", Map.of(), 3.0);
            } catch (IOException | RuntimeException ignored) {
                // Best-effort remote stop
            }
        }
    }

    private Map<String, Object> startKvmLocked() throws IOException {
        HiveConfig cfg = configSupplier.get();
        if (cfg.getMacSshUser() == null || cfg.getMacSshUser().isBlank()) {
            throw new IllegalStateException(
                "Fail-closed: set your macOS SSH username before starting SSH-tunneled KVM "
                    + "(HIVE_V4 requires loopback OpenSSH tunneling)."
            );
        }
        String sshUser = Security.validateSshUser(cfg.getMacSshUser(), false);
        String targetIp = requirePeerIp();

        String exe = deskflowFinder.get();
        if (exe == null) {
            throw new IllegalStateException("Deskflow not found on Windows. Run scripts/setup_windows.ps1 -Full.");
        }

        stopKvmLocked();

        PeerState.PeerSnapshot snap = peerSupplier.get();
        String rawMacName = !snap.nodeName().isEmpty()
            ? snap.nodeName()
            : Json.asString(snap.satelliteInfo().get("node_name"), "MacBook");
        String macName = Security.sanitizeNodeName(rawMacName, "MacBook");
        String hostName = Security.sanitizeNodeName(cfg.getNodeName(), "Windows-PC");

        SecureFiles.ensureOwnerOnlyDirectory(configDir);
        Path layoutPath = configDir.resolve("deskflow-layout.conf");
        Path settingsPath = configDir.resolve("deskflow-host-settings.conf");
        SecureFiles.writeOwnerOnlyAtomic(
            layoutPath,
            Drivers.generateDeskflowConf(hostName, macName, cfg.getMacScreenEdge())
        );
        SecureFiles.writeOwnerOnlyAtomic(
            settingsPath,
            Drivers.generateDeskflowServerSettings(hostName, macName, layoutPath.toString(), DESKFLOW_PORT)
        );

        Path exeFileName = Path.of(exe).getFileName();
        String exeName = exeFileName != null ? exeFileName.toString().toLowerCase(Locale.ROOT) : "";
        boolean isCore = "deskflow-core".equals(exeName) || "deskflow-core.exe".equals(exeName);
        List<String> cmd = isCore
            ? List.of(exe, "server", "--new-instance", "-s", settingsPath.toString())
            : List.of(exe, "-f", "--address", "127.0.0.1", "-c", layoutPath.toString());

        Path logDir = configDir.resolve("logs");
        Path serverLog = SecureFiles.prepareBoundedLog(logDir, "deskflow-server", Security.MAX_LOG_BYTES);
        Process startedDeskflow = processStarter.start(cmd, serverLog);
        deskflowProc = startedDeskflow;

        try {
            sleepQuietly(deskflowStartDelayMs);
            if (!startedDeskflow.isAlive()) {
                throw new IllegalStateException(
                    "Deskflow server exited prematurely (check deskflow-server.log)."
                );
            }

            Path tunnelLog = SecureFiles.prepareBoundedLog(logDir, "deskflow-tunnel", Security.MAX_LOG_BYTES);
            Process startedTunnel = processStarter.start(
                List.of(
                    "ssh",
                    "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=yes",
                    "-o", "IdentitiesOnly=yes",
                    "-o", "ServerAliveInterval=15",
                    "-o", "ExitOnForwardFailure=yes",
                    "-N",
                    "-R", "127.0.0.1:" + DESKFLOW_PORT + ":127.0.0.1:" + DESKFLOW_PORT,
                    "--",
                    sshUser + "@" + targetIp
                ),
                tunnelLog
            );
            kvmTunnelProc = startedTunnel;

            sleepQuietly(tunnelStartDelayMs);
            if (!startedTunnel.isAlive()) {
                throw new IllegalStateException(
                    "SSH tunnel for KVM failed to start (check mac_ssh_user, SSH key auth, and known_hosts)."
                );
            }

            Map<String, Object> satRes = satelliteCaller.call(
                "kvm_start",
                Map.of("use_loopback", true, "mac_name", macName),
                8.0
            );
            logger.accept(
                "Workspace mode -> Mouse & Keyboard KVM ('" + macName + "' on "
                    + cfg.getMacScreenEdge().wireValue() + ", SSH tunnel 127.0.0.1)"
            );
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("transport", "ssh-tunnel");
            out.put("bind_interface", "127.0.0.1");
            out.put("sat_target", "127.0.0.1");
            out.put("satellite", satRes);
            return out;
        } catch (IOException | RuntimeException e) {
            cleanupLocalKvmProcessesLocked();
            throw e;
        }
    }

    private void stopKvmLocked() {
        cleanupLocalKvmProcessesLocked();
        String anyIp = resolveOptionalPeerIp();
        if (!anyIp.isEmpty()) {
            try {
                satelliteCaller.call("kvm_stop", Map.of(), 3.0);
            } catch (IOException | RuntimeException ignored) {
                // Best-effort remote stop
            }
        }
    }

    private void cleanupLocalKvmProcessesLocked() {
        ProcessUtil.terminateProcess(kvmTunnelProc);
        kvmTunnelProc = null;
        ProcessUtil.terminateProcess(deskflowProc);
        deskflowProc = null;
    }

    private String resolveOptionalPeerIp() {
        PeerState.PeerSnapshot snap = peerSupplier.get();
        if (snap.ip() != null && !snap.ip().isEmpty()) {
            return snap.ip();
        }
        String configured = configSupplier.get().getPeerIp();
        return configured != null ? configured : "";
    }

    private String requirePeerIp() {
        String raw = resolveOptionalPeerIp();
        if (raw.isEmpty()) {
            throw new IllegalStateException(
                "macOS satellite not discovered yet. Start satellite on macOS or set Peer IP."
            );
        }
        return Security.validateIpAddress(raw, false, true, allowLoopbackPeers);
    }

    private static void sleepQuietly(long millis) {
        if (millis <= 0L) {
            return;
        }
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

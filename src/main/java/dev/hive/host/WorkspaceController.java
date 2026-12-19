package dev.hive.host;

import dev.hive.config.HiveConfig;
import dev.hive.config.KvmTransport;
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
 * Tracks explicit transition states, verifies Apollo and Moonlight/Deskflow startup health,
 * tears down all local and remote subprocesses on failure, and keeps failed states recoverable.
 */
public final class WorkspaceController {
    private static final int DESKFLOW_PORT = 24800;
    private static final int WIN_ERROR_ACCESS_DENIED = 5;
    private static final int WIN_ERROR_SERVICE_ALREADY_RUNNING = 1056;
    private static final int DEFAULT_APOLLO_VERIFY_ATTEMPTS = 5;
    private static final long DEFAULT_APOLLO_VERIFY_DELAY_MS = 400L;

    /** Immutable snapshot of workspace mode and transition health. */
    public record WorkspaceStatusSnapshot(
        WorkspaceMode mode,
        WorkspaceTransitionState transitionState,
        WorkspaceMode targetMode,
        String lastError
    ) {
        public WorkspaceStatusSnapshot {
            mode = mode != null ? mode : WorkspaceMode.STANDALONE;
            transitionState = transitionState != null ? transitionState : WorkspaceTransitionState.IDLE;
            lastError = lastError != null ? lastError : "";
        }

        public static WorkspaceStatusSnapshot idle() {
            return new WorkspaceStatusSnapshot(WorkspaceMode.STANDALONE, WorkspaceTransitionState.IDLE, null, "");
        }

        public boolean isOperational() {
            return mode != WorkspaceMode.STANDALONE && transitionState == WorkspaceTransitionState.OPERATIONAL;
        }
    }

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
    private final int apolloVerifyAttempts;
    private final long apolloVerifyDelayMs;

    private volatile WorkspaceStatusSnapshot statusSnapshot = WorkspaceStatusSnapshot.idle();
    /** Bridge to native encrypted UDP KVM lifecycle without exposing mutable runtime state. */
    public interface NativeKvmBridge {
        boolean isReady();

        Map<String, Object> startUdpKvm(String peerIp, int peerRpcPort, String peerNodeId) throws IOException;

        void disengageUdpKvm();
    }

    private volatile Process deskflowProc;
    private volatile Process kvmTunnelProc;
    private volatile NativeKvmBridge nativeKvmBridge;
    private volatile String activeKvmTransport = "none";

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
        this(
            configSupplier,
            peerSupplier,
            satelliteCaller,
            awakeSync,
            logger,
            configDir,
            processRunner,
            processStarter,
            deskflowFinder,
            serviceChecker,
            allowLoopbackPeers,
            deskflowStartDelayMs,
            tunnelStartDelayMs,
            DEFAULT_APOLLO_VERIFY_ATTEMPTS,
            (deskflowStartDelayMs == 0L && tunnelStartDelayMs == 0L) ? 0L : DEFAULT_APOLLO_VERIFY_DELAY_MS
        );
    }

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
        long tunnelStartDelayMs,
        int apolloVerifyAttempts,
        long apolloVerifyDelayMs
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
        this.apolloVerifyAttempts = Math.max(1, apolloVerifyAttempts);
        this.apolloVerifyDelayMs = Math.max(0L, apolloVerifyDelayMs);
    }

    public WorkspaceStatusSnapshot getStatusSnapshot() {
        WorkspaceStatusSnapshot snap = statusSnapshot;
        if (snap.mode() == WorkspaceMode.KVM
            && snap.transitionState() == WorkspaceTransitionState.OPERATIONAL
            && (!isKvmRunning() || !isKvmTunnelRunning())) {
            return new WorkspaceStatusSnapshot(
                WorkspaceMode.STANDALONE,
                WorkspaceTransitionState.FAILED,
                WorkspaceMode.KVM,
                "KVM process or SSH tunnel stopped unexpectedly"
            );
        }
        return snap;
    }

    public WorkspaceMode getMode() {
        return getStatusSnapshot().mode();
    }

    public WorkspaceTransitionState getTransitionState() {
        return getStatusSnapshot().transitionState();
    }

    public void setNativeKvmBridge(NativeKvmBridge bridge) {
        this.nativeKvmBridge = bridge;
    }

    public String getActiveKvmTransport() {
        return activeKvmTransport;
    }

    public boolean isKvmRunning() {
        if ("native_udp".equals(activeKvmTransport)) {
            NativeKvmBridge bridge = this.nativeKvmBridge;
            return bridge != null && bridge.isReady();
        }
        Process p = deskflowProc;
        return p != null && p.isAlive();
    }

    public boolean isKvmTunnelRunning() {
        if ("native_udp".equals(activeKvmTransport)) {
            return true;
        }
        Process p = kvmTunnelProc;
        return p != null && p.isAlive();
    }

    public Map<String, Object> recover() throws IOException {
        return setMode(WorkspaceMode.STANDALONE);
    }

    public Map<String, Object> setMode(WorkspaceMode mode) throws IOException {
        Objects.requireNonNull(mode, "mode");
        lock.lock();
        try {
            WorkspaceStatusSnapshot prev = statusSnapshot;
            if (mode == WorkspaceMode.STANDALONE) {
                WorkspaceTransitionState stepState = prev.transitionState() == WorkspaceTransitionState.FAILED
                    ? WorkspaceTransitionState.RECOVERING
                    : WorkspaceTransitionState.TRANSITIONING;
                statusSnapshot = new WorkspaceStatusSnapshot(
                    WorkspaceMode.STANDALONE,
                    stepState,
                    WorkspaceMode.STANDALONE,
                    ""
                );
                stopExtendedScreenLocked();
                stopKvmLocked();
                statusSnapshot = WorkspaceStatusSnapshot.idle();
                awakeSync.run();
                logger.accept("Workspace mode -> Standalone");
                return Map.of(
                    "mode", WorkspaceMode.STANDALONE.wireValue(),
                    "transition_state", WorkspaceTransitionState.IDLE.wireValue()
                );
            }

            if (mode == WorkspaceMode.EXTEND) {
                statusSnapshot = new WorkspaceStatusSnapshot(
                    WorkspaceMode.STANDALONE,
                    WorkspaceTransitionState.TRANSITIONING,
                    WorkspaceMode.EXTEND,
                    ""
                );
                if (prev.mode() == WorkspaceMode.EXTEND || prev.transitionState() == WorkspaceTransitionState.FAILED) {
                    stopExtendedScreenLocked();
                }
                stopKvmLocked();
                try {
                    Map<String, Object> res = startExtendedScreenLocked();
                    statusSnapshot = new WorkspaceStatusSnapshot(
                        WorkspaceMode.EXTEND,
                        WorkspaceTransitionState.OPERATIONAL,
                        null,
                        ""
                    );
                    awakeSync.run();
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("mode", WorkspaceMode.EXTEND.wireValue());
                    out.put("transition_state", WorkspaceTransitionState.OPERATIONAL.wireValue());
                    out.putAll(res);
                    return out;
                } catch (IOException | RuntimeException e) {
                    String err = safeErr(e);
                    statusSnapshot = new WorkspaceStatusSnapshot(
                        WorkspaceMode.STANDALONE,
                        WorkspaceTransitionState.RECOVERING,
                        WorkspaceMode.EXTEND,
                        err
                    );
                    stopExtendedScreenLocked();
                    stopKvmLocked();
                    statusSnapshot = new WorkspaceStatusSnapshot(
                        WorkspaceMode.STANDALONE,
                        WorkspaceTransitionState.FAILED,
                        WorkspaceMode.EXTEND,
                        err
                    );
                    awakeSync.run();
                    logger.accept("Workspace transition -> Extended Display failed: " + err);
                    throw e;
                }
            }

            statusSnapshot = new WorkspaceStatusSnapshot(
                WorkspaceMode.STANDALONE,
                WorkspaceTransitionState.TRANSITIONING,
                WorkspaceMode.KVM,
                ""
            );
            stopExtendedScreenLocked();
            if (prev.mode() == WorkspaceMode.KVM || prev.transitionState() == WorkspaceTransitionState.FAILED) {
                stopKvmLocked();
            }
            try {
                Map<String, Object> res = startKvmLocked();
                statusSnapshot = new WorkspaceStatusSnapshot(
                    WorkspaceMode.KVM,
                    WorkspaceTransitionState.OPERATIONAL,
                    null,
                    ""
                );
                awakeSync.run();
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("mode", WorkspaceMode.KVM.wireValue());
                out.put("transition_state", WorkspaceTransitionState.OPERATIONAL.wireValue());
                out.putAll(res);
                return out;
            } catch (IOException | RuntimeException e) {
                String err = safeErr(e);
                statusSnapshot = new WorkspaceStatusSnapshot(
                    WorkspaceMode.STANDALONE,
                    WorkspaceTransitionState.RECOVERING,
                    WorkspaceMode.KVM,
                    err
                );
                stopKvmLocked();
                stopExtendedScreenLocked();
                statusSnapshot = new WorkspaceStatusSnapshot(
                    WorkspaceMode.STANDALONE,
                    WorkspaceTransitionState.FAILED,
                    WorkspaceMode.KVM,
                    err
                );
                awakeSync.run();
                logger.accept("Workspace transition -> KVM failed: " + err);
                throw e;
            }
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> startKvmRaw() throws IOException {
        lock.lock();
        try {
            statusSnapshot = new WorkspaceStatusSnapshot(
                WorkspaceMode.STANDALONE,
                WorkspaceTransitionState.TRANSITIONING,
                WorkspaceMode.KVM,
                ""
            );
            try {
                Map<String, Object> res = startKvmLocked();
                statusSnapshot = new WorkspaceStatusSnapshot(
                    WorkspaceMode.KVM,
                    WorkspaceTransitionState.OPERATIONAL,
                    null,
                    ""
                );
                awakeSync.run();
                return res;
            } catch (IOException | RuntimeException e) {
                String err = safeErr(e);
                statusSnapshot = new WorkspaceStatusSnapshot(
                    WorkspaceMode.STANDALONE,
                    WorkspaceTransitionState.RECOVERING,
                    WorkspaceMode.KVM,
                    err
                );
                stopKvmLocked();
                statusSnapshot = new WorkspaceStatusSnapshot(
                    WorkspaceMode.STANDALONE,
                    WorkspaceTransitionState.FAILED,
                    WorkspaceMode.KVM,
                    err
                );
                awakeSync.run();
                throw e;
            }
        } finally {
            lock.unlock();
        }
    }

    private Map<String, Object> startExtendedScreenLocked() throws IOException {
        HiveConfig cfg = configSupplier.get();
        List<String> apolloServices = List.of("Apollo", "ApolloService", "SunshineService");
        Map<String, Object> apollo = serviceChecker.apply(apolloServices);
        if (!Json.asBoolean(apollo.get("installed"), false)) {
            throw new IllegalStateException(
                "Apollo service not installed on Windows. Run scripts/setup_windows.ps1 -Full."
            );
        }
        String svcName = Json.asString(apollo.get("service_name"), "");
        if (!Json.asBoolean(apollo.get("running"), false)) {
            if (svcName.isEmpty()) {
                throw new IllegalStateException("Apollo service name unavailable; cannot start Apollo.");
            }
            ProcessUtil.CommandResult startRes;
            try {
                startRes = processRunner.run(List.of("sc", "start", svcName), null, 5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Apollo service startup interrupted", e);
            }
            if (startRes.exitCode() != 0 && startRes.exitCode() != WIN_ERROR_SERVICE_ALREADY_RUNNING) {
                String err = !startRes.stderr().isBlank() ? startRes.stderr().trim() : startRes.stdout().trim();
                if (err.isEmpty() && startRes.exitCode() == WIN_ERROR_ACCESS_DENIED) {
                    err = "Access denied (Apollo service is stopped and the background Hive daemon is not elevated)";
                }
                throw new IllegalStateException(
                    "Failed to start Apollo service '" + svcName + "' (exit " + startRes.exitCode() + "): " + err
                );
            }

            boolean running = false;
            for (int attempt = 0; attempt < apolloVerifyAttempts; attempt++) {
                apollo = serviceChecker.apply(apolloServices);
                if (Json.asBoolean(apollo.get("running"), false)) {
                    running = true;
                    break;
                }
                if (attempt + 1 < apolloVerifyAttempts) {
                    sleepQuietly(apolloVerifyDelayMs);
                }
            }
            if (!running) {
                throw new IllegalStateException(
                    "Apollo service '" + svcName + "' did not reach RUNNING state after startup."
                );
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
        if (!Json.asBoolean(res.get("started"), false)) {
            throw new IllegalStateException("Moonlight failed to start on macOS satellite");
        }
        if (res.containsKey("healthy") && !Json.asBoolean(res.get("healthy"), false)) {
            throw new IllegalStateException("Moonlight process exited or failed health check after launch");
        }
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
        String targetIp = requirePeerIp();
        PeerState.PeerSnapshot snap = peerSupplier.get();
        KvmTransport mode = cfg.getKvmTransport();

        if (mode == KvmTransport.NATIVE_UDP || mode == KvmTransport.AUTO) {
            NativeKvmBridge bridge = this.nativeKvmBridge;
            if (bridge != null && bridge.isReady()) {
                String peerNodeId = Json.asString(snap.satelliteInfo().get("node_id"), "");
                if (peerNodeId.isEmpty()) {
                    peerNodeId = !snap.nodeName().isEmpty() ? snap.nodeName() : "satellite-1";
                }
                int peerRpcPort = snap.rpcPort() > 0 ? snap.rpcPort() : cfg.getRpcPort();
                try {
                    cleanupLocalKvmProcessesLocked();
                    Map<String, Object> out = new LinkedHashMap<>(bridge.startUdpKvm(targetIp, peerRpcPort, peerNodeId));
                    activeKvmTransport = "native_udp";
                    logger.accept(
                        "Workspace mode -> Native Encrypted UDP KVM ('" + peerNodeId + "' on " + targetIp + ":47824)"
                    );
                    return out;
                } catch (IOException | RuntimeException e) {
                    if (mode == KvmTransport.NATIVE_UDP) {
                        throw new IllegalStateException("Native UDP KVM failed: " + e.getMessage(), e);
                    }
                    logger.accept("Native UDP KVM unavailable in AUTO mode, falling back to Deskflow+SSH: "
                        + e.getMessage());
                }
            } else if (mode == KvmTransport.NATIVE_UDP) {
                throw new IllegalStateException("Fail-closed: native_udp selected but hive-engine is not ready");
            }
        }

        if (cfg.getMacSshUser() == null || cfg.getMacSshUser().isBlank()) {
            throw new IllegalStateException(
                "Fail-closed: set your macOS SSH username before starting SSH-tunneled KVM "
                    + "(HIVE_V4 requires loopback OpenSSH tunneling)."
            );
        }
        String sshUser = Security.validateSshUser(cfg.getMacSshUser(), false);

        String exe = deskflowFinder.get();
        if (exe == null) {
            throw new IllegalStateException("Deskflow not found on Windows. Run scripts/setup_windows.ps1 -Full.");
        }

        cleanupLocalKvmProcessesLocked();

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
            Drivers.generateDeskflowConf(
                hostName,
                macName,
                cfg.getMacScreenEdge(),
                cfg.isDeskflowClipboardSync(),
                cfg.getDeskflowSwitchDelayMs()
            )
        );
        SecureFiles.writeOwnerOnlyAtomic(
            settingsPath,
            Drivers.generateDeskflowServerSettings(
                hostName,
                macName,
                layoutPath.toString(),
                DESKFLOW_PORT,
                cfg.isDeskflowClipboardSync()
            )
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
                    "-o", "IPQoS=lowdelay",
                    "-o", "Compression=no",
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
            if (satRes.containsKey("started") && !Json.asBoolean(satRes.get("started"), false)) {
                throw new IllegalStateException("Satellite Deskflow client failed to start");
            }
            if (satRes.containsKey("healthy") && !Json.asBoolean(satRes.get("healthy"), false)) {
                throw new IllegalStateException("Satellite Deskflow client failed health check after launch");
            }
            if (!startedDeskflow.isAlive()) {
                throw new IllegalStateException("Deskflow server exited during satellite KVM startup");
            }
            if (!startedTunnel.isAlive()) {
                throw new IllegalStateException("SSH tunnel exited during satellite KVM startup");
            }
            logger.accept(
                "Workspace mode -> Mouse & Keyboard KVM ('" + macName + "' on "
                    + cfg.getMacScreenEdge().wireValue() + ", SSH tunnel 127.0.0.1)"
            );
            activeKvmTransport = "deskflow_ssh";
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("transport", "deskflow_ssh");
            out.put("bind_interface", "127.0.0.1");
            out.put("sat_target", "127.0.0.1");
            out.put("satellite", satRes);
            return out;
        } catch (IOException | RuntimeException e) {
            stopKvmLocked();
            throw e;
        }
    }

    private void stopKvmLocked() {
        NativeKvmBridge bridge = this.nativeKvmBridge;
        if (bridge != null) {
            bridge.disengageUdpKvm();
        }
        activeKvmTransport = "none";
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

    private static String safeErr(Throwable t) {
        String msg = t.getMessage();
        return (msg != null && !msg.isBlank()) ? Security.sanitizeLogMessage(msg) : t.getClass().getSimpleName();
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

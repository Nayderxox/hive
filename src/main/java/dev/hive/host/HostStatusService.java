package dev.hive.host;

import dev.hive.config.HiveConfig;
import dev.hive.config.MicBackend;
import dev.hive.config.WorkspaceMode;
import dev.hive.drivers.Drivers;
import dev.hive.drivers.UsbIpDevice;
import dev.hive.protocol.Protocol;
import dev.hive.util.Json;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.IntSupplier;
import java.util.function.Supplier;

/**
 * Lock-free status assembly service with cached local tool/service probes.
 * Ensures slow subprocess probes (usbip.exe, sc query) never block {@link HiveHost} state locks
 * while reporting honest microphone, workspace transition, and clipboard privacy state.
 */
public final class HostStatusService {
    @FunctionalInterface
    public interface UsbDeviceLister {
        List<UsbIpDevice> list() throws IOException;
    }

    private static final long SERVICE_CACHE_TTL_NANOS = 15_000_000_000L;

    private final Supplier<String> usbipFinder;
    private final Supplier<String> micbridgeFinder;
    private final Supplier<String> deskflowFinder;
    private final Supplier<Map<String, Object>> apolloProbe;
    private final UsbDeviceLister usbLister;

    private final Object probeLock = new Object();
    private long apolloExpiresAtNanos;
    private Map<String, Object> cachedApollo = Map.of("installed", false, "running", false, "service_name", "");
    private volatile Supplier<Map<String, Object>> nativeEngineStatusSupplier =
        () -> Map.of("native_engine_state", "STOPPED");
    private volatile Supplier<Map<String, Object>> nativeInputStatsSupplier = Map::of;
    private volatile IntSupplier tilerTrackedWindowsSupplier = () -> 0;
    private volatile Supplier<String> activeKvmTransportSupplier = () -> "none";

    public HostStatusService(UsbDeviceLister usbLister) {
        this(
            Drivers::findUsbipExe,
            Drivers::findMicbridgeExe,
            Drivers::findDeskflowCore,
            () -> Drivers.checkWindowsService(List.of("Apollo", "ApolloService", "SunshineService")),
            usbLister
        );
    }

    public HostStatusService(
        Supplier<String> usbipFinder,
        Supplier<String> micbridgeFinder,
        Supplier<String> deskflowFinder,
        Supplier<Map<String, Object>> apolloProbe,
        UsbDeviceLister usbLister
    ) {
        this.usbipFinder = Objects.requireNonNull(usbipFinder, "usbipFinder");
        this.micbridgeFinder = Objects.requireNonNull(micbridgeFinder, "micbridgeFinder");
        this.deskflowFinder = Objects.requireNonNull(deskflowFinder, "deskflowFinder");
        this.apolloProbe = Objects.requireNonNull(apolloProbe, "apolloProbe");
        this.usbLister = Objects.requireNonNull(usbLister, "usbLister");
    }

    public void setNativeTelemetrySuppliers(
        Supplier<Map<String, Object>> engineStatusSupplier,
        Supplier<Map<String, Object>> inputStatsSupplier,
        IntSupplier trackedWindowsSupplier
    ) {
        this.nativeEngineStatusSupplier = engineStatusSupplier != null
            ? engineStatusSupplier
            : () -> Map.of("native_engine_state", "STOPPED");
        this.nativeInputStatsSupplier = inputStatsSupplier != null ? inputStatsSupplier : Map::of;
        this.tilerTrackedWindowsSupplier = trackedWindowsSupplier != null ? trackedWindowsSupplier : () -> 0;
    }

    public void setActiveKvmTransportSupplier(Supplier<String> supplier) {
        this.activeKvmTransportSupplier = supplier != null ? supplier : () -> "none";
    }

    /** Backwards-compatible status snapshot builder using default lifecycle wrappers. */
    public Map<String, Object> buildStatus(
        HiveConfig cfg,
        PeerState.PeerSnapshot peer,
        WorkspaceMode workspaceMode,
        boolean micActive,
        boolean micbridgeRunning,
        boolean kvmRunning,
        boolean kvmTunnelRunning,
        Map<String, Object> lastBenchmark,
        List<String> recentLogs,
        boolean revealSensitive
    ) {
        MicUsbController.MicStatusSnapshot micSnap = new MicUsbController.MicStatusSnapshot(
            micActive ? MicState.ACTIVE : MicState.DISCONNECTED,
            micActive,
            false,
            micActive,
            micActive,
            micActive,
            "",
            null,
            ""
        );
        WorkspaceTransitionState transState = workspaceMode == WorkspaceMode.STANDALONE
            ? WorkspaceTransitionState.IDLE
            : WorkspaceTransitionState.OPERATIONAL;
        WorkspaceController.WorkspaceStatusSnapshot wsSnap = new WorkspaceController.WorkspaceStatusSnapshot(
            workspaceMode,
            transState,
            null,
            ""
        );
        ClipboardSyncController.ClipboardStatusSnapshot clipSnap =
            ClipboardSyncController.ClipboardStatusSnapshot.initial();
        return buildStatus(
            cfg,
            peer,
            wsSnap,
            micSnap,
            clipSnap,
            micbridgeRunning,
            kvmRunning,
            kvmTunnelRunning,
            lastBenchmark,
            recentLogs,
            revealSensitive
        );
    }

    /** Assembles the complete `/api/status` snapshot completely off any {@link HiveHost} state lock. */
    public Map<String, Object> buildStatus(
        HiveConfig cfg,
        PeerState.PeerSnapshot peer,
        WorkspaceController.WorkspaceStatusSnapshot workspaceStatus,
        MicUsbController.MicStatusSnapshot micStatus,
        ClipboardSyncController.ClipboardStatusSnapshot clipboardStatus,
        boolean micbridgeRunning,
        boolean kvmRunning,
        boolean kvmTunnelRunning,
        Map<String, Object> lastBenchmark,
        List<String> recentLogs,
        boolean revealSensitive
    ) {
        boolean hasUsbip = usbipFinder.get() != null;
        List<UsbIpDevice> liveUsbList = List.of();
        boolean usbProbeSucceeded = false;
        if (peer.online() && hasUsbip) {
            try {
                liveUsbList = usbLister.list();
                usbProbeSucceeded = true;
            } catch (IOException | RuntimeException ignored) {
                // USB/IP probe failures are non-fatal for status reporting
            }
        }
        List<Map<String, Object>> usbDevices = new ArrayList<>(liveUsbList.size());
        for (UsbIpDevice dev : liveUsbList) {
            usbDevices.add(dev.toMap());
        }

        String hostIp = revealSensitive ? Protocol.getPrimaryLanIp() : "[hidden]";
        String peerIpRaw = !peer.ip().isEmpty() ? peer.ip() : cfg.getPeerIp();
        String peerIp = revealSensitive ? peerIpRaw : (!peerIpRaw.isEmpty() ? "[hidden]" : "");
        String cfgPeerIp = revealSensitive ? cfg.getPeerIp() : "";
        String cfgBind = cfg.getBindAddress();
        String visibleBind = (revealSensitive || cfgBind.isEmpty() || "0.0.0.0".equals(cfgBind))
            ? cfgBind
            : "[hidden]";
        String effectiveBind = (revealSensitive || "0.0.0.0".equals(cfg.effectiveBindAddress()))
            ? cfg.effectiveBindAddress()
            : "[hidden]";
        String cfgSshUser = revealSensitive ? cfg.getMacSshUser() : "";
        String tokenHint = revealSensitive ? maskToken(cfg.getPairToken()) : "[hidden]";

        Map<String, Object> bench = lastBenchmark != null ? new LinkedHashMap<>(lastBenchmark) : null;
        if (bench != null && !revealSensitive) {
            bench.put("target_ip", "[hidden]");
        }

        Map<String, Object> tools = new LinkedHashMap<>();
        tools.put("usbip", hasUsbip);
        tools.put("micbridge", micbridgeFinder.get() != null);
        tools.put("deskflow", deskflowFinder.get() != null);
        tools.put("apollo", getCachedApolloService());

        Map<String, Object> hostObj = new LinkedHashMap<>();
        hostObj.put("node_name", cfg.getNodeName());
        hostObj.put("ip", hostIp);
        hostObj.put("pair_token_hint", tokenHint);
        hostObj.put("tools", tools);

        Map<String, Object> peerObj = new LinkedHashMap<>();
        peerObj.put("online", peer.online());
        peerObj.put("node_name", !peer.nodeName().isEmpty() ? peer.nodeName() : "(waiting for macOS...)");
        peerObj.put("ip", peerIp);
        peerObj.put("last_seen_ago_s", peer.lastSeenAgoSeconds());
        peerObj.put("satellite_info", peer.satelliteInfo());

        Map<String, Object> satTools = peer.satelliteInfo().get("tools") instanceof Map<?, ?>
            ? Json.asMap(peer.satelliteInfo().get("tools"))
            : Map.of();

        boolean longcableInstalled = peer.online() && satTools.containsKey("longcable")
            ? Json.asBoolean(satTools.get("longcable"), false)
            : micStatus.longcableInstalled();
        Boolean satSharing = peer.online() && satTools.get("mic_sharing_enabled") instanceof Boolean b
            ? b
            : null;

        MicState effectiveMicState = micStatus.state();
        boolean effectiveMicActive = micStatus.active();
        boolean micSharingEnabled = micStatus.micSharingEnabled();
        boolean usbAvailable = micStatus.usbDeviceAvailable();
        boolean usbAttached = micStatus.usbDeviceAttached();
        String attachedBusid = micStatus.attachedBusid();
        Integer attachedPort = micStatus.attachedPort();

        if (cfg.getMicBackend() == MicBackend.LONGCABLE) {
            if (usbProbeSucceeded) {
                UsbIpDevice liveMic = Drivers.pickMicDevice(liveUsbList, cfg.getMicMatchKeywords());
                usbAvailable = liveMic != null;
                usbAttached = liveMic != null && liveMic.attachedPort() != null;
                attachedBusid = liveMic != null ? liveMic.busid() : "";
                attachedPort = liveMic != null ? liveMic.attachedPort() : null;
                if (Boolean.TRUE.equals(satSharing) || usbAvailable) {
                    micSharingEnabled = true;
                } else if (Boolean.FALSE.equals(satSharing)) {
                    micSharingEnabled = false;
                } else if (!liveUsbList.isEmpty()) {
                    micSharingEnabled = true;
                }
                if (effectiveMicActive && !usbAttached) {
                    effectiveMicActive = false;
                    effectiveMicState = usbAvailable
                        ? MicState.ATTACHING
                        : (micSharingEnabled ? MicState.WAITING_FOR_DEVICE : MicState.WAITING_FOR_SHARING);
                }
            } else if (peer.online() && satTools.containsKey("longcable") && !longcableInstalled) {
                effectiveMicActive = false;
                micSharingEnabled = false;
                usbAvailable = false;
                usbAttached = false;
            }
        } else {
            effectiveMicActive = micStatus.active() && micbridgeRunning;
            if (micStatus.active() && !micbridgeRunning) {
                effectiveMicState = MicState.FAILED;
            }
        }

        Map<String, Object> micStatusMap = new LinkedHashMap<>();
        micStatusMap.put("state", effectiveMicState.wireValue());
        micStatusMap.put("active", effectiveMicActive);
        micStatusMap.put("longcable_installed", longcableInstalled);
        micStatusMap.put("mic_sharing_enabled", micSharingEnabled);
        micStatusMap.put("usb_device_available", usbAvailable);
        micStatusMap.put("usb_device_attached", usbAttached);
        micStatusMap.put("attached_busid", attachedBusid);
        micStatusMap.put("attached_port", attachedPort);
        micStatusMap.put("last_error", micStatus.lastError());

        boolean screenActive = workspaceStatus.mode() == WorkspaceMode.EXTEND
            && workspaceStatus.transitionState() == WorkspaceTransitionState.OPERATIONAL;
        boolean kvmActive = workspaceStatus.mode() == WorkspaceMode.KVM
            && workspaceStatus.transitionState() == WorkspaceTransitionState.OPERATIONAL
            && kvmRunning
            && kvmTunnelRunning;

        String clipState = clipboardStatus.paused()
            ? "paused"
            : (cfg.isClipboardAutoSync() ? (peer.online() ? "active" : "waiting_for_peer") : "off");
        String clipSyncState = !cfg.isClipboardAutoSync()
            ? (clipboardStatus.paused() ? "paused" : "disabled")
            : clipState;

        Map<String, Object> modules = new LinkedHashMap<>();
        modules.put("workspace_mode", workspaceStatus.mode().wireValue());
        modules.put("workspace_transition_state", workspaceStatus.transitionState().wireValue());
        modules.put(
            "workspace_target_mode",
            workspaceStatus.targetMode() != null ? workspaceStatus.targetMode().wireValue() : null
        );
        modules.put("workspace_error", workspaceStatus.lastError());
        modules.put("mic_active", effectiveMicActive);
        modules.put("mic_state", effectiveMicState.wireValue());
        modules.put("mic_error", micStatus.lastError());
        modules.put("mic_status", micStatusMap);
        modules.put("mic_backend", cfg.getMicBackend().wireValue());
        modules.put("micbridge_running", micbridgeRunning);
        modules.put("screen_active", screenActive);
        modules.put("kvm_active", kvmActive);
        modules.put("kvm_running", kvmRunning);
        modules.put("kvm_ssh_tunnel_running", kvmTunnelRunning);
        modules.put("kvm_transport", activeKvmTransportSupplier.get());
        modules.put("native_engine", nativeEngineStatusSupplier.get());
        modules.put("native_input_stats", nativeInputStatsSupplier.get());
        modules.put("tiler_tracked_windows", tilerTrackedWindowsSupplier.getAsInt());
        modules.put("tiler_enabled", cfg.isTilerEnabled());
        modules.put("usb_devices", usbDevices);
        modules.put("clipboard_auto_sync", cfg.isClipboardAutoSync());
        modules.put("clipboard_paused", clipboardStatus.paused());
        modules.put("clipboard_state", clipState);
        modules.put("clipboard_sync_state", clipSyncState);
        modules.put("clipboard_sensitive_filter", clipboardStatus.sensitiveFilterEnabled());
        modules.put("clipboard_last_skip_reason", clipboardStatus.lastSkippedReason());
        modules.put("clipboard_last_skipped_reason", clipboardStatus.lastSkippedReason());
        modules.put("clipboard_skipped_sensitive_count", clipboardStatus.skippedSensitiveCount());

        Map<String, Object> cfgObj = new LinkedHashMap<>();
        cfgObj.put("peer_ip", cfgPeerIp);
        cfgObj.put("peer_ip_configured", !cfg.getPeerIp().isEmpty());
        cfgObj.put("bind_address", visibleBind);
        cfgObj.put("bind_address_effective", effectiveBind);
        cfgObj.put("mac_ssh_user", cfgSshUser);
        cfgObj.put("mac_ssh_user_configured", !cfg.getMacSshUser().isEmpty());
        cfgObj.put("mic_backend", cfg.getMicBackend().wireValue());
        cfgObj.put("auto_attach_mic", cfg.isAutoAttachMic());
        cfgObj.put("keep_mac_awake", cfg.isKeepMacAwake());
        cfgObj.put("micbridge_win_device", cfg.getMicbridgeWinDevice());
        cfgObj.put("mac_screen_edge", cfg.getMacScreenEdge().wireValue());
        cfgObj.put("moonlight_app_name", cfg.getMoonlightAppName());
        cfgObj.put("moonlight_fps", cfg.getMoonlightFps());
        cfgObj.put("moonlight_audio_on_mac", cfg.isMoonlightAudioOnMac());
        cfgObj.put("deskflow_ssh_tunnel", true);
        cfgObj.put("enable_udp_discovery", cfg.isEnableUdpDiscovery());
        cfgObj.put("clipboard_auto_sync", cfg.isClipboardAutoSync());
        cfgObj.put("trusted_auto_boot", cfg.isTrustedAutoBoot());
        cfgObj.put("trusted_auto_connect_mic", cfg.isTrustedAutoConnectMic());
        cfgObj.put("trusted_auto_connect_kvm", cfg.isTrustedAutoConnectKvm());
        cfgObj.put("kvm_transport", cfg.getKvmTransport().wireValue());
        cfgObj.put("deskflow_clipboard_sync", cfg.isDeskflowClipboardSync());
        cfgObj.put("deskflow_switch_delay_ms", cfg.getDeskflowSwitchDelayMs());
        cfgObj.put("tiler_enabled", cfg.isTilerEnabled());

        int logFrom = Math.max(0, recentLogs.size() - 30);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("privacy_masked", !revealSensitive);
        out.put("host", hostObj);
        out.put("peer", peerObj);
        out.put("modules", modules);
        out.put("config", cfgObj);
        out.put("benchmark", bench);
        out.put("logs", new ArrayList<>(recentLogs.subList(logFrom, recentLogs.size())));
        return out;
    }

    private Map<String, Object> getCachedApolloService() {
        long now = System.nanoTime();
        synchronized (probeLock) {
            if (apolloExpiresAtNanos != 0L && (apolloExpiresAtNanos - now) > 0L) {
                return new LinkedHashMap<>(cachedApollo);
            }
        }
        Map<String, Object> probed = apolloProbe.get();
        Map<String, Object> immutable = probed != null
            ? Collections.unmodifiableMap(new LinkedHashMap<>(probed))
            : Map.of("installed", false, "running", false);
        synchronized (probeLock) {
            cachedApollo = immutable;
            apolloExpiresAtNanos = System.nanoTime() + SERVICE_CACHE_TTL_NANOS;
            return new LinkedHashMap<>(cachedApollo);
        }
    }

    private static String maskToken(String token) {
        if (token == null || token.length() <= 8) {
            return "****";
        }
        return token.substring(0, 4) + "..." + token.substring(token.length() - 4);
    }
}

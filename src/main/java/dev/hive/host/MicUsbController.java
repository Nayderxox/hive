package dev.hive.host;

import dev.hive.config.HiveConfig;
import dev.hive.config.MicBackend;
import dev.hive.drivers.Drivers;
import dev.hive.drivers.UsbIpDevice;
import dev.hive.security.SecureFiles;
import dev.hive.security.Security;
import dev.hive.util.Json;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Synchronized controller for macOS microphone and USB/IP peripherals (Longcable + usbip-win2 & MicBridge).
 * Tracks explicit microphone lifecycle states, distinguishes installation/sharing/device/attachment,
 * propagates satellite RPC failures, and cleans up partial connections on failure, reconnect, or disconnect.
 */
public final class MicUsbController {
    private static final long DEFAULT_LONGCABLE_START_DELAY_MS = 500L;
    private static final long DEFAULT_RECONNECT_DELAY_MS = 600L;
    private static final long DEFAULT_MICBRIDGE_START_DELAY_MS = 200L;

    @FunctionalInterface
    public interface ProcessStarter {
        Process start(List<String> cmd, Path logFile) throws IOException;
    }

    /** Immutable snapshot of microphone lifecycle state and prerequisite readiness. */
    public record MicStatusSnapshot(
        MicState state,
        boolean active,
        boolean longcableInstalled,
        boolean micSharingEnabled,
        boolean usbDeviceAvailable,
        boolean usbDeviceAttached,
        String attachedBusid,
        Integer attachedPort,
        String lastError
    ) {
        public MicStatusSnapshot {
            state = state != null ? state : MicState.DISCONNECTED;
            attachedBusid = attachedBusid != null ? attachedBusid : "";
            lastError = lastError != null ? lastError : "";
        }

        public static MicStatusSnapshot initial() {
            return new MicStatusSnapshot(MicState.DISCONNECTED, false, false, false, false, false, "", null, "");
        }

        public Map<String, Object> toMap() {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("state", state.wireValue());
            out.put("active", active);
            out.put("longcable_installed", longcableInstalled);
            out.put("mic_sharing_enabled", micSharingEnabled);
            out.put("usb_device_available", usbDeviceAvailable);
            out.put("usb_device_attached", usbDeviceAttached);
            out.put("attached_busid", attachedBusid);
            out.put("attached_port", attachedPort);
            out.put("last_error", lastError);
            return out;
        }
    }

    private record UsbProbeResult(List<UsbIpDevice> devices, boolean listSucceeded, String error) {}

    private final ReentrantLock lock = new ReentrantLock();
    private final Supplier<HiveConfig> configSupplier;
    private final Supplier<PeerState.PeerSnapshot> peerSupplier;
    private final HiveHost.RpcCaller satelliteCaller;
    private final Runnable awakeSync;
    private final Consumer<String> logger;
    private final Path configDir;
    private final ProcessUtil.ProcessRunner processRunner;
    private final ProcessStarter processStarter;
    private final Supplier<String> usbipFinder;
    private final Supplier<String> micbridgeFinder;
    private final boolean allowLoopbackPeers;
    private final long longcableStartDelayMs;
    private final long reconnectDelayMs;
    private final long micbridgeStartDelayMs;

    private volatile MicStatusSnapshot statusSnapshot = MicStatusSnapshot.initial();
    private volatile MicBackend activeBackend;
    private volatile boolean micRequested;
    private volatile Process micbridgeProc;

    public MicUsbController(
        Supplier<HiveConfig> configSupplier,
        Supplier<PeerState.PeerSnapshot> peerSupplier,
        HiveHost.RpcCaller satelliteCaller,
        Runnable awakeSync,
        Consumer<String> logger,
        Path configDir,
        ProcessUtil.ProcessRunner processRunner,
        ProcessStarter processStarter,
        Supplier<String> usbipFinder,
        Supplier<String> micbridgeFinder,
        boolean allowLoopbackPeers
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
            usbipFinder,
            micbridgeFinder,
            allowLoopbackPeers,
            DEFAULT_LONGCABLE_START_DELAY_MS,
            DEFAULT_RECONNECT_DELAY_MS,
            DEFAULT_MICBRIDGE_START_DELAY_MS
        );
    }

    public MicUsbController(
        Supplier<HiveConfig> configSupplier,
        Supplier<PeerState.PeerSnapshot> peerSupplier,
        HiveHost.RpcCaller satelliteCaller,
        Runnable awakeSync,
        Consumer<String> logger,
        Path configDir,
        ProcessUtil.ProcessRunner processRunner,
        ProcessStarter processStarter,
        Supplier<String> usbipFinder,
        Supplier<String> micbridgeFinder,
        boolean allowLoopbackPeers,
        long longcableStartDelayMs,
        long reconnectDelayMs,
        long micbridgeStartDelayMs
    ) {
        this.configSupplier = Objects.requireNonNull(configSupplier, "configSupplier");
        this.peerSupplier = Objects.requireNonNull(peerSupplier, "peerSupplier");
        this.satelliteCaller = Objects.requireNonNull(satelliteCaller, "satelliteCaller");
        this.awakeSync = Objects.requireNonNull(awakeSync, "awakeSync");
        this.logger = Objects.requireNonNull(logger, "logger");
        this.configDir = Objects.requireNonNull(configDir, "configDir");
        this.processRunner = Objects.requireNonNull(processRunner, "processRunner");
        this.processStarter = Objects.requireNonNull(processStarter, "processStarter");
        this.usbipFinder = Objects.requireNonNull(usbipFinder, "usbipFinder");
        this.micbridgeFinder = Objects.requireNonNull(micbridgeFinder, "micbridgeFinder");
        this.allowLoopbackPeers = allowLoopbackPeers;
        this.longcableStartDelayMs = Math.max(0L, longcableStartDelayMs);
        this.reconnectDelayMs = Math.max(0L, reconnectDelayMs);
        this.micbridgeStartDelayMs = Math.max(0L, micbridgeStartDelayMs);
    }

    public MicState getState() {
        return getStatusSnapshot().state();
    }

    public MicStatusSnapshot getStatusSnapshot() {
        MicStatusSnapshot snap = statusSnapshot;
        if (snap.active() && activeBackend == MicBackend.MICBRIDGE && !isMicbridgeRunning()) {
            return new MicStatusSnapshot(
                MicState.FAILED,
                false,
                snap.longcableInstalled(),
                false,
                false,
                false,
                "",
                null,
                "MicBridge process is no longer running"
            );
        }
        return snap;
    }

    public boolean isMicActive() {
        return getStatusSnapshot().active();
    }

    public boolean shouldAutoAttachLongcable() {
        MicState st = getState();
        return micRequested
            && (st == MicState.WAITING_FOR_SHARING || st == MicState.WAITING_FOR_DEVICE || st == MicState.ACTIVE);
    }

    public boolean isMicbridgeRunning() {
        Process p = micbridgeProc;
        return p != null && p.isAlive();
    }

    /** Lists exported remote USB/IP devices without holding the host state lock. */
    public List<UsbIpDevice> listRemoteUsbDevices() throws IOException {
        String usbip = usbipFinder.get();
        String rawIp = resolveOptionalPeerIp();
        if (usbip == null || rawIp.isEmpty()) {
            return List.of();
        }
        String targetIp = Security.validateIpAddress(rawIp, false, true, allowLoopbackPeers);
        try {
            return probeRemoteUsbDevices(usbip, targetIp).devices();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return List.of();
        }
    }

    private UsbProbeResult probeRemoteUsbDevices(String usbip, String targetIp)
        throws IOException, InterruptedException {
        ProcessUtil.CommandResult listProc = processRunner.run(List.of(usbip, "list", "-r", targetIp), null, 5);
        boolean listOk = listProc.exitCode() == 0;
        String combined = listProc.stdout() + "\n" + listProc.stderr();
        List<UsbIpDevice> parsed = listOk ? Drivers.parseUsbipList(combined) : List.of();

        ProcessUtil.CommandResult portProc = processRunner.run(List.of(usbip, "port"), null, 5);
        Map<String, Integer> attached = portProc.exitCode() == 0
            ? Drivers.parseUsbipPorts(portProc.stdout())
            : Map.of();

        List<UsbIpDevice> result = new ArrayList<>(parsed.size());
        for (UsbIpDevice dev : parsed) {
            result.add(dev.withAttachedPort(attached.get(dev.busid())));
        }
        String err = listOk ? "" : (!listProc.stderr().isBlank() ? listProc.stderr().trim() : listProc.stdout().trim());
        return new UsbProbeResult(result, listOk, err);
    }

    public Map<String, Object> attachUsbDevice(String busid) throws IOException {
        String safeBusid = Security.validateBusId(busid);
        String usbip = usbipFinder.get();
        if (usbip == null) {
            throw new IllegalStateException("usbip.exe not found. Run scripts/setup_windows.ps1 -MicOnly first.");
        }
        String targetIp = requirePeerIp();
        try {
            ProcessUtil.CommandResult proc = processRunner.run(
                List.of(usbip, "attach", "-r", targetIp, "-b", safeBusid),
                null,
                8
            );
            if (proc.exitCode() != 0) {
                String err = !proc.stderr().isBlank() ? proc.stderr().trim() : proc.stdout().trim();
                throw new IllegalStateException("usbip attach failed: " + err);
            }
            ProcessUtil.CommandResult portProc = processRunner.run(List.of(usbip, "port"), null, 5);
            if (portProc.exitCode() != 0) {
                String err = !portProc.stderr().isBlank() ? portProc.stderr().trim() : portProc.stdout().trim();
                throw new IllegalStateException(
                    "usbip attach verification failed (usbip port exit " + portProc.exitCode() + "): " + err
                );
            }
            Map<String, Integer> attached = Drivers.parseUsbipPorts(portProc.stdout());
            Integer confirmedPort = attached.get(safeBusid);
            if (confirmedPort == null) {
                throw new IllegalStateException(
                    "usbip attach exited 0 but busid " + safeBusid + " is not attached on any local port"
                );
            }
            logger.accept("Attached remote USB device " + safeBusid + " (port " + confirmedPort + ")");
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("attached", safeBusid);
            out.put("port", confirmedPort);
            out.put("output", proc.stdout().trim());
            return out;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("usbip attach interrupted", e);
        }
    }

    public Map<String, Object> detachUsbPort(int port) throws IOException {
        int safePort = Security.validateUsbPort(port);
        String usbip = usbipFinder.get();
        if (usbip == null) {
            throw new IllegalStateException("usbip.exe not found.");
        }
        try {
            ProcessUtil.CommandResult proc = processRunner.run(
                List.of(usbip, "detach", "-p", Integer.toString(safePort)),
                null,
                5
            );
            if (proc.exitCode() != 0) {
                String err = !proc.stderr().isBlank() ? proc.stderr().trim() : proc.stdout().trim();
                throw new IllegalStateException(!err.isEmpty() ? err : "usbip detach failed");
            }
            logger.accept("Detached USB/IP port " + safePort);
            return Map.of("detached_port", safePort);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("usbip detach interrupted", e);
        }
    }

    public Map<String, Object> ensureLongcableMicAttached() throws IOException {
        lock.lock();
        try {
            MicStatusSnapshot prev = statusSnapshot;
            Boolean knownSharing = prev.micSharingEnabled() ? Boolean.TRUE : null;
            return ensureLongcableMicAttachedLocked(prev.longcableInstalled(), knownSharing);
        } finally {
            lock.unlock();
        }
    }

    private Map<String, Object> ensureLongcableMicAttachedLocked(
        boolean longcableInstalledKnown,
        Boolean sharingFromSat
    ) throws IOException {
        String usbip = usbipFinder.get();
        if (usbip == null) {
            throw new IllegalStateException("usbip.exe not found. Run scripts/setup_windows.ps1 -MicOnly first.");
        }
        String targetIp = requirePeerIp();
        UsbProbeResult probe;
        try {
            probe = probeRemoteUsbDevices(usbip, targetIp);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("usbip list interrupted", e);
        }

        HiveConfig cfg = configSupplier.get();
        UsbIpDevice mic = Drivers.pickMicDevice(probe.devices(), cfg.getMicMatchKeywords());
        if (mic == null) {
            boolean sharingEnabled;
            if (Boolean.TRUE.equals(sharingFromSat)) {
                sharingEnabled = true;
            } else if (Boolean.FALSE.equals(sharingFromSat)) {
                sharingEnabled = false;
            } else {
                sharingEnabled = probe.listSucceeded() && !probe.devices().isEmpty();
            }
            MicState nextState = sharingEnabled ? MicState.WAITING_FOR_DEVICE : MicState.WAITING_FOR_SHARING;
            String waitStatus = sharingEnabled ? "waiting_for_longcable_mic" : "waiting_for_mic_sharing";
            statusSnapshot = new MicStatusSnapshot(
                nextState,
                false,
                longcableInstalledKnown,
                sharingEnabled,
                false,
                false,
                "",
                null,
                ""
            );
            awakeSync.run();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("status", waitStatus);
            out.put("state", nextState.wireValue());
            out.put("mic_active", false);
            out.put("longcable_installed", longcableInstalledKnown);
            out.put("mic_sharing_enabled", sharingEnabled);
            out.put("usb_device_available", false);
            out.put("usb_device_attached", false);
            out.put("devices_found", probe.devices().size());
            return out;
        }

        if (mic.attachedPort() != null) {
            activeBackend = MicBackend.LONGCABLE;
            statusSnapshot = new MicStatusSnapshot(
                MicState.ACTIVE,
                true,
                true,
                true,
                true,
                true,
                mic.busid(),
                mic.attachedPort(),
                ""
            );
            awakeSync.run();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("status", "already_attached");
            out.put("state", MicState.ACTIVE.wireValue());
            out.put("mic_active", true);
            out.put("longcable_installed", true);
            out.put("mic_sharing_enabled", true);
            out.put("usb_device_available", true);
            out.put("usb_device_attached", true);
            out.put("busid", mic.busid());
            out.put("port", mic.attachedPort());
            return out;
        }

        statusSnapshot = new MicStatusSnapshot(
            MicState.ATTACHING,
            false,
            true,
            true,
            true,
            false,
            mic.busid(),
            null,
            ""
        );
        try {
            Map<String, Object> attachRes = attachUsbDevice(mic.busid());
            Integer confirmedPort = (Integer) attachRes.get("port");
            activeBackend = MicBackend.LONGCABLE;
            statusSnapshot = new MicStatusSnapshot(
                MicState.ACTIVE,
                true,
                true,
                true,
                true,
                true,
                mic.busid(),
                confirmedPort,
                ""
            );
            awakeSync.run();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("status", "attached");
            out.put("state", MicState.ACTIVE.wireValue());
            out.put("mic_active", true);
            out.put("longcable_installed", true);
            out.put("mic_sharing_enabled", true);
            out.put("usb_device_available", true);
            out.put("usb_device_attached", true);
            out.putAll(attachRes);
            return out;
        } catch (IOException | RuntimeException e) {
            cleanupPartialLongcableLocked(usbip, mic.busid());
            statusSnapshot = new MicStatusSnapshot(
                MicState.FAILED,
                false,
                true,
                true,
                true,
                false,
                "",
                null,
                safeErr(e)
            );
            micRequested = false;
            awakeSync.run();
            throw e;
        }
    }

    public Map<String, Object> connectMic() throws IOException {
        lock.lock();
        try {
            return connectMicLocked();
        } finally {
            lock.unlock();
        }
    }

    private Map<String, Object> connectMicLocked() throws IOException {
        HiveConfig cfg = configSupplier.get();
        MicBackend backend = cfg.getMicBackend();
        ProcessUtil.terminateProcess(micbridgeProc);
        micbridgeProc = null;

        if (backend == MicBackend.LONGCABLE) {
            micRequested = true;
            statusSnapshot = new MicStatusSnapshot(MicState.CONNECTING, false, false, false, false, false, "", null, "");
            Map<String, Object> satRes;
            try {
                satRes = satelliteCaller.call(
                    "mic_start",
                    Map.of("backend", MicBackend.LONGCABLE.wireValue()),
                    8.0
                );
            } catch (IOException | RuntimeException e) {
                micRequested = false;
                activeBackend = null;
                statusSnapshot = new MicStatusSnapshot(
                    MicState.FAILED,
                    false,
                    false,
                    false,
                    false,
                    false,
                    "",
                    null,
                    safeErr(e)
                );
                awakeSync.run();
                throw e;
            }

            if (satRes.containsKey("longcable_installed") && !Json.asBoolean(satRes.get("longcable_installed"), false)) {
                micRequested = false;
                activeBackend = null;
                String msg = "Longcable is not installed on macOS. Run scripts/setup_macos.sh --mic-only first.";
                statusSnapshot = new MicStatusSnapshot(
                    MicState.FAILED,
                    false,
                    false,
                    false,
                    false,
                    false,
                    "",
                    null,
                    msg
                );
                awakeSync.run();
                throw new IllegalStateException(msg);
            }

            Boolean sharingFromSat = satRes.get("mic_sharing_enabled") instanceof Boolean b ? b : null;
            sleepQuietly(longcableStartDelayMs);
            try {
                Map<String, Object> res = ensureLongcableMicAttachedLocked(true, sharingFromSat);
                String stateLabel = Json.asString(res.get("state"), MicState.DISCONNECTED.wireValue());
                logger.accept("Mic connect (longcable): " + stateLabel);
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("backend", MicBackend.LONGCABLE.wireValue());
                out.put("satellite", satRes);
                out.putAll(res);
                return out;
            } catch (IOException | RuntimeException e) {
                if (statusSnapshot.state() != MicState.FAILED) {
                    stopSatelliteMicBestEffort();
                    micRequested = false;
                    activeBackend = null;
                    statusSnapshot = new MicStatusSnapshot(
                        MicState.FAILED,
                        false,
                        true,
                        Boolean.TRUE.equals(sharingFromSat),
                        false,
                        false,
                        "",
                        null,
                        safeErr(e)
                    );
                    awakeSync.run();
                }
                throw e;
            }
        }

        String exe = micbridgeFinder.get();
        if (exe == null) {
            statusSnapshot = new MicStatusSnapshot(
                MicState.FAILED,
                false,
                false,
                false,
                false,
                false,
                "",
                null,
                "micbridge.exe not found"
            );
            throw new IllegalStateException(
                "micbridge.exe not found. Install dieterpl/micbridge or use longcable."
            );
        }
        String winDev = Security.validateCliLabel(cfg.getMicbridgeWinDevice(), "micbridge_win_device", false);
        String macDev = Security.validateCliLabel(cfg.getMicbridgeMacDevice(), "micbridge_mac_device", true);
        disconnectMicLocked();

        micRequested = true;
        statusSnapshot = new MicStatusSnapshot(MicState.CONNECTING, false, false, false, false, false, "", null, "");
        Path logPath = SecureFiles.prepareBoundedLog(configDir.resolve("logs"), "micbridge-host", Security.MAX_LOG_BYTES);
        Process started = processStarter.start(List.of(exe, "recv", "--device", winDev), logPath);
        micbridgeProc = started;
        try {
            sleepQuietly(micbridgeStartDelayMs);
            if (!started.isAlive()) {
                throw new IllegalStateException("Local micbridge receiver exited prematurely.");
            }
            Map<String, Object> satRes = satelliteCaller.call(
                "mic_start",
                Map.of("backend", MicBackend.MICBRIDGE.wireValue(), "device", macDev),
                8.0
            );
            if (satRes.containsKey("started") && !Json.asBoolean(satRes.get("started"), false)) {
                throw new IllegalStateException("Satellite micbridge sender failed to start.");
            }
            if (satRes.containsKey("healthy") && !Json.asBoolean(satRes.get("healthy"), false)) {
                throw new IllegalStateException("Satellite micbridge sender failed health check.");
            }
            if (!started.isAlive()) {
                throw new IllegalStateException("Local micbridge receiver exited during satellite startup.");
            }
            activeBackend = MicBackend.MICBRIDGE;
            statusSnapshot = new MicStatusSnapshot(
                MicState.ACTIVE,
                true,
                false,
                true,
                true,
                true,
                winDev,
                null,
                ""
            );
            awakeSync.run();
            logger.accept("Mic connect (micbridge -> " + winDev + ")");
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("backend", MicBackend.MICBRIDGE.wireValue());
            out.put("state", MicState.ACTIVE.wireValue());
            out.put("mic_active", true);
            out.put("satellite", satRes);
            return out;
        } catch (IOException | RuntimeException e) {
            ProcessUtil.terminateProcess(started);
            micbridgeProc = null;
            stopSatelliteMicBestEffort();
            micRequested = false;
            activeBackend = null;
            statusSnapshot = new MicStatusSnapshot(
                MicState.FAILED,
                false,
                false,
                false,
                false,
                false,
                "",
                null,
                safeErr(e)
            );
            awakeSync.run();
            throw e;
        }
    }

    public Map<String, Object> reconnectMic() throws IOException {
        lock.lock();
        try {
            logger.accept("Reconnecting macOS mic...");
            disconnectMicLocked();
            sleepQuietly(reconnectDelayMs);
            return connectMicLocked();
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> disconnectMic() throws IOException {
        lock.lock();
        try {
            return disconnectMicLocked();
        } finally {
            lock.unlock();
        }
    }

    private Map<String, Object> disconnectMicLocked() {
        Integer trackedPort = statusSnapshot.attachedPort();
        boolean lcInstalled = statusSnapshot.longcableInstalled();
        micRequested = false;
        statusSnapshot = new MicStatusSnapshot(
            MicState.DISCONNECTING,
            false,
            lcInstalled,
            false,
            false,
            false,
            "",
            null,
            ""
        );

        ProcessUtil.terminateProcess(micbridgeProc);
        micbridgeProc = null;

        detachLocalAndRemoteUsbPortsBestEffort(trackedPort);
        stopSatelliteMicBestEffort();

        activeBackend = null;
        statusSnapshot = new MicStatusSnapshot(
            MicState.DISCONNECTED,
            false,
            lcInstalled,
            false,
            false,
            false,
            "",
            null,
            ""
        );
        awakeSync.run();
        logger.accept("Mic bridge disconnected");
        return Map.of("disconnected", true, "state", MicState.DISCONNECTED.wireValue());
    }

    private void cleanupPartialLongcableLocked(String usbip, String busid) {
        try {
            ProcessUtil.CommandResult portProc = processRunner.run(List.of(usbip, "port"), null, 5);
            if (portProc.exitCode() == 0) {
                Integer port = Drivers.parseUsbipPorts(portProc.stdout()).get(busid);
                if (port != null) {
                    detachUsbPort(port);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (IOException | RuntimeException ignored) {
            // Best-effort partial USB cleanup
        }
        stopSatelliteMicBestEffort();
    }

    private void detachLocalAndRemoteUsbPortsBestEffort(Integer trackedPort) {
        String usbip = usbipFinder.get();
        if (usbip == null) {
            return;
        }
        if (trackedPort != null) {
            try {
                detachUsbPort(trackedPort);
            } catch (IOException | RuntimeException ignored) {
                // Continue cleaning remaining ports
            }
        }
        HiveConfig cfg = configSupplier.get();
        String anyIp = resolveOptionalPeerIp();
        if (!anyIp.isEmpty()) {
            try {
                for (UsbIpDevice dev : listRemoteUsbDevices()) {
                    Integer p = dev.attachedPort();
                    if (p != null && !p.equals(trackedPort)
                        && Drivers.pickMicDevice(List.of(dev), cfg.getMicMatchKeywords()) != null) {
                        try {
                            detachUsbPort(p);
                        } catch (IOException | RuntimeException ignored) {
                            // Continue detaching remaining devices
                        }
                    }
                }
            } catch (IOException | RuntimeException ignored) {
                // Peer offline or USB/IP list failed during cleanup
            }
        }
    }

    private void stopSatelliteMicBestEffort() {
        String anyIp = resolveOptionalPeerIp();
        if (!anyIp.isEmpty()) {
            try {
                satelliteCaller.call("mic_stop", Map.of(), 3.0);
            } catch (IOException | RuntimeException ignored) {
                // Best-effort satellite stop
            }
        }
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

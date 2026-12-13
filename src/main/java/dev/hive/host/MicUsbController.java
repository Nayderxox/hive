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
 * Cleans up partially started local subprocesses if satellite RPC fails.
 */
public final class MicUsbController {
    @FunctionalInterface
    public interface ProcessStarter {
        Process start(List<String> cmd, Path logFile) throws IOException;
    }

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

    private volatile boolean micActive;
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
    }

    public boolean isMicActive() {
        return micActive;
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
            ProcessUtil.CommandResult listProc = processRunner.run(List.of(usbip, "list", "-r", targetIp), null, 5);
            List<UsbIpDevice> parsed = Drivers.parseUsbipList(listProc.stdout() + "\n" + listProc.stderr());
            ProcessUtil.CommandResult portProc = processRunner.run(List.of(usbip, "port"), null, 5);
            Map<String, Integer> attached = Drivers.parseUsbipPorts(portProc.stdout());
            List<UsbIpDevice> result = new ArrayList<>(parsed.size());
            for (UsbIpDevice dev : parsed) {
                result.add(dev.withAttachedPort(attached.get(dev.busid())));
            }
            return result;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return List.of();
        }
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
            logger.accept("Attached remote USB device " + safeBusid);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("attached", safeBusid);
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
        HiveConfig cfg = configSupplier.get();
        List<UsbIpDevice> devices = listRemoteUsbDevices();
        UsbIpDevice mic = Drivers.pickMicDevice(devices, cfg.getMicMatchKeywords());
        if (mic == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("status", "waiting_for_longcable_mic");
            out.put("devices_found", devices.size());
            return out;
        }
        if (mic.attachedPort() != null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("status", "already_attached");
            out.put("busid", mic.busid());
            out.put("port", mic.attachedPort());
            return out;
        }
        return attachUsbDevice(mic.busid());
    }

    public Map<String, Object> connectMic() throws IOException {
        lock.lock();
        try {
            HiveConfig cfg = configSupplier.get();
            MicBackend backend = cfg.getMicBackend();
            if (backend == MicBackend.LONGCABLE) {
                try {
                    satelliteCaller.call("mic_start", Map.of("backend", MicBackend.LONGCABLE.wireValue()), 8.0);
                } catch (IOException | RuntimeException e) {
                    logger.accept("Satellite mic_start notice: " + e.getMessage());
                }
                try {
                    Thread.sleep(500L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                Map<String, Object> res = ensureLongcableMicAttached();
                micActive = true;
                awakeSync.run();
                String state = Json.asString(
                    res.get("status"),
                    Json.asString(res.get("attached"), "connected")
                );
                logger.accept("Mic connect (longcable): " + state);
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("backend", MicBackend.LONGCABLE.wireValue());
                out.putAll(res);
                return out;
            }

            String exe = micbridgeFinder.get();
            if (exe == null) {
                throw new IllegalStateException(
                    "micbridge.exe not found. Install dieterpl/micbridge or use longcable."
                );
            }
            String winDev = Security.validateCliLabel(cfg.getMicbridgeWinDevice(), "micbridge_win_device", false);
            String macDev = Security.validateCliLabel(cfg.getMicbridgeMacDevice(), "micbridge_mac_device", true);
            disconnectMicLocked();

            Path logPath = SecureFiles.prepareBoundedLog(configDir.resolve("logs"), "micbridge-host", Security.MAX_LOG_BYTES);
            Process started = processStarter.start(List.of(exe, "recv", "--device", winDev), logPath);
            micbridgeProc = started;
            try {
                Map<String, Object> satRes = satelliteCaller.call(
                    "mic_start",
                    Map.of("backend", MicBackend.MICBRIDGE.wireValue(), "device", macDev),
                    8.0
                );
                micActive = true;
                awakeSync.run();
                logger.accept("Mic connect (micbridge -> " + winDev + ")");
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("backend", MicBackend.MICBRIDGE.wireValue());
                out.put("satellite", satRes);
                return out;
            } catch (IOException | RuntimeException e) {
                ProcessUtil.terminateProcess(started);
                micbridgeProc = null;
                micActive = false;
                throw e;
            }
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> reconnectMic() throws IOException {
        logger.accept("Reconnecting macOS mic...");
        disconnectMic();
        try {
            Thread.sleep(600L);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return connectMic();
    }

    public Map<String, Object> disconnectMic() throws IOException {
        lock.lock();
        try {
            return disconnectMicLocked();
        } finally {
            lock.unlock();
        }
    }

    private Map<String, Object> disconnectMicLocked() throws IOException {
        micActive = false;
        ProcessUtil.terminateProcess(micbridgeProc);
        micbridgeProc = null;

        HiveConfig cfg = configSupplier.get();
        if (cfg.getMicBackend() == MicBackend.LONGCABLE) {
            for (UsbIpDevice dev : listRemoteUsbDevices()) {
                if (dev.attachedPort() != null && Drivers.pickMicDevice(List.of(dev), cfg.getMicMatchKeywords()) != null) {
                    try {
                        detachUsbPort(dev.attachedPort());
                    } catch (IOException | RuntimeException ignored) {
                        // Continue detaching remaining devices
                    }
                }
            }
        }
        String anyIp = resolveOptionalPeerIp();
        if (!anyIp.isEmpty()) {
            try {
                satelliteCaller.call("mic_stop", Map.of(), 3.0);
            } catch (IOException | RuntimeException ignored) {
                // Best-effort satellite stop
            }
        }
        awakeSync.run();
        logger.accept("Mic bridge disconnected");
        return Map.of("disconnected", true);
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
}

package dev.hive.mobile;

import dev.hive.drivers.Drivers;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.security.Security;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * Bidirectional Android bridge supporting:
 * <ul>
 *   <li>Desktop &lt;- Android app pull via {@code scrcpy --new-display --flex-display --start-app}</li>
 *   <li>Android display sink with custom safe-area viewport cropping (e.g. partially broken screens)</li>
 *   <li>Loopback {@code adb reverse} tunneling without shell interpolation</li>
 * </ul>
 */
public final class AndroidNodeBridge {
    public static final int MAX_VIEWPORTS = 16;

    private final ProcessUtil.ProcessRunner runner;
    private final Supplier<NativeEngineSupervisor> supervisorSupplier;
    private final Supplier<String> adbPathSupplier;
    private final Supplier<String> scrcpyPathSupplier;
    private final ConcurrentHashMap<String, AndroidSafeAreaViewport> viewports = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Map<String, Object>> activeTunnels = new ConcurrentHashMap<>();

    public AndroidNodeBridge(NativeEngineSupervisor supervisor) {
        this(ProcessUtil::runCommandCapture, supervisor, Drivers::findAdbExe, Drivers::findScrcpyExe);
    }

    public AndroidNodeBridge(
        ProcessUtil.ProcessRunner runner,
        NativeEngineSupervisor supervisor,
        Supplier<String> adbPathSupplier,
        Supplier<String> scrcpyPathSupplier
    ) {
        this.runner = Objects.requireNonNull(runner, "runner");
        this.supervisorSupplier = () -> supervisor;
        this.adbPathSupplier = Objects.requireNonNull(adbPathSupplier, "adbPathSupplier");
        this.scrcpyPathSupplier = Objects.requireNonNull(scrcpyPathSupplier, "scrcpyPathSupplier");
    }

    public static List<AndroidDeviceInfo> parseAdbDevicesOutput(String stdout) {
        if (stdout == null || stdout.isBlank()) {
            return List.of();
        }
        List<AndroidDeviceInfo> out = new ArrayList<>();
        String[] lines = stdout.split("\\r?\\n");
        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty()
                || line.startsWith("List of devices")
                || line.startsWith("* daemon")) {
                continue;
            }
            String[] tokens = line.split("\\s+");
            if (tokens.length < 2) {
                continue;
            }
            String serial = tokens[0];
            if (!AndroidSafeAreaViewport.isValidAdbSerial(serial)) {
                continue;
            }
            String state = tokens[1];
            String model = "";
            String product = "";
            String transportId = "";
            boolean usb = !serial.contains(":");
            for (int i = 2; i < tokens.length; i++) {
                String tok = tokens[i];
                if (tok.startsWith("model:")) {
                    model = tok.substring("model:".length());
                } else if (tok.startsWith("product:")) {
                    product = tok.substring("product:".length());
                } else if (tok.startsWith("transport_id:")) {
                    transportId = tok.substring("transport_id:".length());
                } else if (tok.startsWith("usb:")) {
                    usb = true;
                }
            }
            out.add(new AndroidDeviceInfo(serial, state, model, product, transportId, usb));
        }
        return List.copyOf(out);
    }

    public List<AndroidDeviceInfo> listDevices() throws IOException {
        String adb = adbPathSupplier.get();
        if (adb == null || adb.isBlank()) {
            return List.of();
        }
        ProcessUtil.CommandResult res = runChecked(List.of(adb, "devices", "-l"), 5L);
        if (res.exitCode() != 0) {
            return List.of();
        }
        return parseAdbDevicesOutput(res.stdout());
    }

    public Map<String, Object> setupAdbReverseTunnel(
        String serial,
        int remotePort,
        int localPort,
        boolean dryRun
    ) throws IOException {
        if (!AndroidSafeAreaViewport.isValidAdbSerial(serial)) {
            throw new IllegalArgumentException("Invalid ADB device serial");
        }
        int validRemote = Security.validateTcpPort(remotePort);
        int validLocal = Security.validateTcpPort(localPort);

        String adb = adbPathSupplier.get();
        if ((adb == null || adb.isBlank()) && !dryRun) {
            throw new IOException("adb executable not found");
        }
        String adbExe = (adb == null || adb.isBlank()) ? "adb" : adb;
        List<String> cmd = List.of(
            adbExe,
            "-s",
            serial,
            "reverse",
            "tcp:" + validRemote,
            "tcp:" + validLocal
        );

        Map<String, Object> info = new LinkedHashMap<>();
        info.put("serial", serial);
        info.put("remote_port", validRemote);
        info.put("local_port", validLocal);
        info.put("dry_run", dryRun);
        info.put("command", cmd);

        if (dryRun) {
            info.put("active", false);
            return Collections.unmodifiableMap(info);
        }

        ProcessUtil.CommandResult res = runChecked(cmd, 5L);
        if (res.exitCode() != 0) {
            throw new IOException("adb reverse failed: " + res.stderr().trim());
        }
        info.put("active", true);
        Map<String, Object> immutable = Collections.unmodifiableMap(info);
        activeTunnels.put(serial + ":" + validRemote + "->" + validLocal, immutable);
        return immutable;
    }

    public synchronized Map<String, Object> registerSinkViewport(
        AndroidSafeAreaViewport viewport,
        String displayName,
        double originXMm,
        double originYMm,
        GlobalSceneGraph sceneGraph
    ) throws IOException {
        Objects.requireNonNull(viewport, "viewport");
        if (!viewports.containsKey(viewport.deviceSerial()) && viewports.size() >= MAX_VIEWPORTS) {
            throw new IllegalStateException("Maximum Android viewports reached (" + MAX_VIEWPORTS + ")");
        }
        NativeEngineSupervisor supervisor = supervisorSupplier.get();
        if (supervisor != null) {
            supervisor.upsertAndroidViewport(viewport.toMap());
        }
        viewports.put(viewport.deviceSerial(), viewport);
        if (sceneGraph != null) {
            sceneGraph.updateNodeMonitors(
                viewport.nodeId(),
                List.of(viewport.toMonitorRect(displayName, originXMm, originYMm))
            );
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("viewport", viewport.toMap());
        out.put("stream_width_px", viewport.streamWidthPx());
        out.put("stream_height_px", viewport.streamHeightPx());
        out.put("physical_width_mm", viewport.physicalWidthMm());
        out.put("physical_height_mm", viewport.physicalHeightMm());
        out.put("usable_area_ratio", viewport.usableAreaRatio());
        return Collections.unmodifiableMap(out);
    }

    public synchronized Map<String, Object> removeSinkViewport(
        String deviceSerial,
        GlobalSceneGraph sceneGraph
    ) throws IOException {
        if (!AndroidSafeAreaViewport.isValidAdbSerial(deviceSerial)) {
            throw new IllegalArgumentException("Invalid ADB device serial");
        }
        NativeEngineSupervisor supervisor = supervisorSupplier.get();
        if (supervisor != null) {
            supervisor.removeAndroidViewport(deviceSerial);
        }
        AndroidSafeAreaViewport removed = viewports.remove(deviceSerial);
        activeTunnels.keySet().removeIf(k -> k.startsWith(deviceSerial + ":"));
        if (removed != null && sceneGraph != null) {
            sceneGraph.removeNode(removed.nodeId());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("device_serial", deviceSerial);
        out.put("removed", removed != null);
        return Collections.unmodifiableMap(out);
    }

    public static List<String> buildScrcpyVirtualDisplayCommand(
        String scrcpyExe,
        AndroidAppLaunchSpec spec
    ) {
        Objects.requireNonNull(spec, "spec");
        if (scrcpyExe == null || scrcpyExe.isBlank()) {
            throw new IllegalArgumentException("scrcpyExe cannot be blank");
        }
        List<String> cmd = new ArrayList<>();
        cmd.add(scrcpyExe);
        cmd.add("-s");
        cmd.add(spec.deviceSerial());
        cmd.add("--new-display=" + spec.widthPx() + "x" + spec.heightPx() + "/" + spec.dpi());
        cmd.add("--flex-display");
        cmd.add("--start-app=" + spec.packageName());
        cmd.add("--max-fps=" + spec.maxFps());
        cmd.add("--video-bit-rate=" + spec.bitrateMbps() + "M");
        cmd.add("--window-title=Hive Android - " + spec.packageName());
        if (spec.noVdDestroyContent()) {
            cmd.add("--no-vd-destroy-content");
        }
        if (spec.turnScreenOff()) {
            cmd.add("--turn-screen-off");
        }
        return List.copyOf(cmd);
    }

    public Map<String, Object> launchAppOnVirtualDisplay(AndroidAppLaunchSpec spec) throws IOException {
        Objects.requireNonNull(spec, "spec");
        String scrcpy = scrcpyPathSupplier.get();
        if (spec.dryRun()) {
            String resolved = (scrcpy == null || scrcpy.isBlank()) ? "scrcpy" : scrcpy;
            List<String> cmd = buildScrcpyVirtualDisplayCommand(resolved, spec);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("launched", false);
            out.put("dry_run", true);
            out.put("command", cmd);
            return Collections.unmodifiableMap(out);
        }
        if (scrcpy == null || scrcpy.isBlank()) {
            throw new IOException("scrcpy executable not found");
        }
        List<String> cmd = buildScrcpyVirtualDisplayCommand(scrcpy, spec);
        ProcessUtil.CommandResult res = runChecked(cmd, 10L);
        if (res.exitCode() != 0) {
            throw new IOException("scrcpy launch failed: " + res.stderr().trim());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("launched", true);
        out.put("dry_run", false);
        out.put("command", cmd);
        out.put("exit_code", res.exitCode());
        return Collections.unmodifiableMap(out);
    }

    public Map<String, Object> snapshot() {
        String adb = adbPathSupplier.get();
        String scrcpy = scrcpyPathSupplier.get();
        List<Map<String, Object>> viewportList = viewports.values().stream()
            .sorted(Comparator.comparing(AndroidSafeAreaViewport::deviceSerial))
            .map(AndroidSafeAreaViewport::toMap)
            .toList();
        List<Map<String, Object>> tunnelList = new ArrayList<>(activeTunnels.values());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("adb_available", adb != null && !adb.isBlank());
        out.put("scrcpy_available", scrcpy != null && !scrcpy.isBlank());
        out.put("viewports", viewportList);
        out.put("active_tunnels", Collections.unmodifiableList(tunnelList));
        return Collections.unmodifiableMap(out);
    }

    private ProcessUtil.CommandResult runChecked(List<String> cmd, long timeoutSeconds) throws IOException {
        try {
            return runner.run(cmd, "", timeoutSeconds);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while running command: " + cmd.get(0), e);
        }
    }
}

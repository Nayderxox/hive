package dev.hive.layout;

import dev.hive.config.ScreenEdge;
import dev.hive.ipc.LayoutWindowSpec;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import dev.hive.mesh.WindowTeleportCoordinator;
import dev.hive.util.Json;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Thread-safe Java control-plane coordinator for {@code hive-layout} tiling,
 * {@code hive.conf} loading, and cross-OS edge-escape window teleportation.
 */
public final class LayoutCoordinator {
    private static final long DEFAULT_TIMEOUT_MS = 3000L;

    private final GlobalSceneGraph sceneGraph;
    private final NativeEngineSupervisor supervisor;
    private final EdgeEscapeTeleport edgeEscapeTeleport;
    private volatile boolean dryRun;
    private final Map<String, LayoutWindowSpec> windowsById = new LinkedHashMap<>();
    private final Map<String, MonitorRect> monitorsByLayoutId = new LinkedHashMap<>();
    private String lastConfigText = "";

    @FunctionalInterface
    private interface EdgeEscapeTeleport {
        Optional<Map<String, Object>> teleport(
            String windowId,
            String ownerNodeId,
            String srcNodeId,
            String srcDisplayId,
            ScreenEdge direction,
            String title,
            long appPid,
            int width,
            int height
        ) throws IOException;
    }

    public LayoutCoordinator(
        GlobalSceneGraph sceneGraph,
        NativeEngineSupervisor supervisor,
        boolean dryRun
    ) {
        this(sceneGraph, supervisor, null, dryRun);
    }

    public LayoutCoordinator(
        GlobalSceneGraph sceneGraph,
        NativeEngineSupervisor supervisor,
        WindowTeleportCoordinator teleportCoordinator,
        boolean dryRun
    ) {
        this.sceneGraph = Objects.requireNonNull(sceneGraph, "sceneGraph");
        this.supervisor = Objects.requireNonNull(supervisor, "supervisor");
        this.edgeEscapeTeleport = teleportCoordinator == null
            ? null
            : teleportCoordinator::teleportWindowByHotkey;
        this.dryRun = dryRun;
    }

    public synchronized List<Map<String, Object>> syncMonitorsFromSceneGraph() throws IOException {
        List<MonitorRect> all = sceneGraph.allMonitorsSnapshot();
        Map<String, MonitorRect> next = new LinkedHashMap<>();
        List<Map<String, Object>> acks = new ArrayList<>(all.size());
        for (MonitorRect rect : all) {
            if (rect.virtualDisplay()) {
                continue;
            }
            String layoutMonitorId = rect.nodeId() + ":" + rect.displayId();
            int dpiMilli = Math.max(500, Math.min(4000, (int) Math.round(rect.dpiScale() * 1000.0)));
            Map<String, Object> ack = supervisor.upsertLayoutMonitor(
                layoutMonitorId,
                rect.nodeId(),
                rect.xPx(),
                rect.yPx(),
                rect.widthPx(),
                rect.heightPx(),
                dpiMilli,
                rect.refreshHz()
            );
            next.put(layoutMonitorId, rect);
            acks.add(ack);
        }
        for (String oldId : monitorsByLayoutId.keySet()) {
            if (!next.containsKey(oldId)) {
                supervisor.removeLayoutMonitor(oldId);
            }
        }
        monitorsByLayoutId.clear();
        monitorsByLayoutId.putAll(next);
        return List.copyOf(acks);
    }

    public synchronized Map<String, Object> loadConfigText(String confText) throws IOException {
        Objects.requireNonNull(confText, "confText");
        Map<String, Object> ack = supervisor.loadLayoutConfig(confText, dryRun);
        this.lastConfigText = confText;
        return new LinkedHashMap<>(ack);
    }

    public synchronized Map<String, Object> loadConfigFile(Path path, boolean createDefaultIfMissing)
        throws IOException {
        String confText = HiveConfLoader.load(path, createDefaultIfMissing);
        return loadConfigText(confText);
    }

    public synchronized void setDryRun(boolean dryRun) {
        this.dryRun = dryRun;
    }

    public synchronized boolean isDryRun() {
        return dryRun;
    }

    public synchronized String getLastConfigText() {
        return lastConfigText;
    }

    public synchronized Map<String, LayoutWindowSpec> getTrackedWindows() {
        return new LinkedHashMap<>(windowsById);
    }

    public synchronized Map<String, Object> focusWindow(String windowId) throws IOException {
        if (windowId == null || windowId.isBlank()) {
            throw new IllegalArgumentException("windowId cannot be blank");
        }
        return dispatch("focuswindow", windowId);
    }

    public synchronized Map<String, Object> registerWindow(LayoutWindowSpec spec) throws IOException {
        Objects.requireNonNull(spec, "spec");
        String op = windowsById.containsKey(spec.windowId()) ? "update" : "add";
        Map<String, Object> ack = supervisor.syncLayoutWindow(op, spec);
        windowsById.put(spec.windowId(), spec);
        return new LinkedHashMap<>(ack);
    }

    public synchronized Map<String, Object> unregisterWindow(String windowId) throws IOException {
        if (windowId == null || windowId.isBlank()) {
            throw new IllegalArgumentException("windowId cannot be blank");
        }
        LayoutWindowSpec removed = windowsById.remove(windowId);
        LayoutWindowSpec dummy = removed != null
            ? removed
            : new LayoutWindowSpec(windowId, "local", "local", 1, false, false, false, 0L, dryRun);
        Map<String, Object> ack = supervisor.syncLayoutWindow("remove", dummy);
        return new LinkedHashMap<>(ack);
    }

    public synchronized Map<String, Object> dispatch(String dispatcher, String arg) throws IOException {
        if (dispatcher == null || dispatcher.isBlank()) {
            throw new IllegalArgumentException("dispatcher cannot be blank");
        }
        String safeArg = arg == null ? "" : arg;
        return new LinkedHashMap<>(supervisor.dispatchLayout(dispatcher, safeArg, dryRun));
    }

    public synchronized Map<String, Object> dispatchWithCrossDeviceEscape(String dispatcher, String arg)
        throws IOException {
        Map<String, Object> result = dispatch(dispatcher, arg);
        String escapeDir = Json.asString(result.get("edge_escape_dir"), "");
        String focusedId = Json.asString(result.get("focused_window_id"), "");
        String normalizedDisp = dispatcher.trim().toLowerCase(Locale.ROOT);
        if (!escapeDir.isEmpty()
            && edgeEscapeTeleport != null
            && ("movewindow".equals(normalizedDisp) || "swapwindow".equals(normalizedDisp))
            && !focusedId.isEmpty()) {
            LayoutWindowSpec win = windowsById.get(focusedId);
            if (win != null) {
                ScreenEdge edge = parseEdge(escapeDir);
                MonitorRect mon = resolveMonitor(win.monitorId());
                if (edge != null && mon != null) {
                    int w = Math.max(200, Math.min(mon.widthPx() / 2, 1280));
                    int h = Math.max(200, Math.min(mon.heightPx() / 2, 800));
                    long appPid = (win.nativeHandle() > 0L && win.nativeHandle() <= 0xFFFFFFFFL)
                        ? win.nativeHandle()
                        : 1L;
                    Optional<Map<String, Object>> teleported = edgeEscapeTeleport.teleport(
                        win.windowId(),
                        win.ownerNodeId(),
                        mon.nodeId(),
                        mon.displayId(),
                        edge,
                        win.windowId(),
                        appPid,
                        w,
                        h
                    );
                    if (teleported.isPresent()) {
                        result.put("cross_device_teleport", teleported.get());
                    }
                }
            }
        }
        return result;
    }

    public synchronized Map<String, Object> evalBezier(String curveName, double x) throws IOException {
        if (curveName == null || curveName.isBlank()) {
            throw new IllegalArgumentException("curveName cannot be blank");
        }
        return new LinkedHashMap<>(supervisor.evalLayoutBezier(curveName, x, DEFAULT_TIMEOUT_MS));
    }

    public synchronized Map<String, Object> snapshot() throws IOException {
        Map<String, Object> engineState = supervisor.getLayoutState(DEFAULT_TIMEOUT_MS);
        Map<String, Object> out = new LinkedHashMap<>(engineState);
        out.put("dry_run", dryRun);
        out.put("config_loaded", !lastConfigText.isEmpty());
        out.put("tracked_window_count", windowsById.size());
        out.put("synced_monitor_count", monitorsByLayoutId.size());
        return out;
    }

    private MonitorRect resolveMonitor(String monitorId) {
        MonitorRect direct = monitorsByLayoutId.get(monitorId);
        if (direct != null) {
            return direct;
        }
        for (MonitorRect rect : sceneGraph.allMonitorsSnapshot()) {
            if (rect.displayId().equals(monitorId)
                || (rect.nodeId() + ":" + rect.displayId()).equals(monitorId)) {
                return rect;
            }
        }
        return null;
    }

    private static ScreenEdge parseEdge(String dir) {
        return switch (dir.toLowerCase(Locale.ROOT)) {
            case "left", "l" -> ScreenEdge.LEFT;
            case "right", "r" -> ScreenEdge.RIGHT;
            case "up", "u" -> ScreenEdge.UP;
            case "down", "d" -> ScreenEdge.DOWN;
            default -> null;
        };
    }
}

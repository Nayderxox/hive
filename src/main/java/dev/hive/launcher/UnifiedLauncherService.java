package dev.hive.launcher;

import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import dev.hive.mesh.WindowTeleportCoordinator;
import dev.hive.security.Security;
import dev.hive.util.Json;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Cursor-aware unified application launcher that routes allowlisted launches
 * natively on the cursor's node or coordinates cross-OS rootless proxy streaming.
 */
public final class UnifiedLauncherService {
    @FunctionalInterface
    public interface LocalAppExecutor {
        long launchLocal(AppEntry app, boolean dryRun) throws IOException;
    }

    @FunctionalInterface
    public interface RemoteAppLauncher {
        Map<String, Object> launchRemote(
            String targetNodeId,
            String appId,
            String cursorNodeId,
            String cursorDisplayId,
            boolean dryRun
        ) throws IOException;
    }

    @FunctionalInterface
    private interface WindowTeleporter {
        Map<String, Object> teleport(
            String windowId,
            String ownerNodeId,
            String targetNodeId,
            String targetDisplayId,
            long appPid,
            int x,
            int y,
            int width,
            int height
        ) throws IOException;
    }

    private final String localNodeId;
    private final CrossOsAppIndex appIndex;
    private final GlobalSceneGraph sceneGraph;
    private final WindowTeleporter windowTeleporter;
    private final LocalAppExecutor localExecutor;
    private final RemoteAppLauncher remoteLauncher;

    public UnifiedLauncherService(
        String localNodeId,
        CrossOsAppIndex appIndex,
        GlobalSceneGraph sceneGraph,
        WindowTeleportCoordinator teleportCoordinator
    ) {
        this(localNodeId, appIndex, sceneGraph, teleportCoordinator, defaultLocalExecutor(), null);
    }

    public UnifiedLauncherService(
        String localNodeId,
        CrossOsAppIndex appIndex,
        GlobalSceneGraph sceneGraph,
        WindowTeleportCoordinator teleportCoordinator,
        LocalAppExecutor localExecutor,
        RemoteAppLauncher remoteLauncher
    ) {
        this.localNodeId = Security.validateNodeId(localNodeId);
        this.appIndex = Objects.requireNonNull(appIndex, "appIndex");
        this.sceneGraph = Objects.requireNonNull(sceneGraph, "sceneGraph");
        this.windowTeleporter = teleportCoordinator == null
            ? null
            : teleportCoordinator::teleportWindowToMonitor;
        this.localExecutor = Objects.requireNonNull(localExecutor, "localExecutor");
        this.remoteLauncher = remoteLauncher;
    }

    public Map<String, Object> launch(
        String appId,
        String cursorNodeId,
        String cursorDisplayId,
        boolean dryRun
    ) throws IOException {
        if (appId == null || appId.isBlank()) {
            throw new IllegalArgumentException("app_id cannot be blank");
        }
        AppEntry entry = appIndex.findById(appId.trim())
            .orElseThrow(() -> new IllegalArgumentException("Unknown allowlisted app_id: " + appId.trim()));

        String effectiveCursorNode = (cursorNodeId == null || cursorNodeId.isBlank())
            ? localNodeId
            : Security.validateNodeId(cursorNodeId);
        String effectiveCursorDisplay = (cursorDisplayId == null || cursorDisplayId.isBlank())
            ? "display-1"
            : cursorDisplayId.trim();

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", true);
        out.put("app", entry.toMap());
        out.put("cursor_node_id", effectiveCursorNode);
        out.put("cursor_display_id", effectiveCursorDisplay);

        if (entry.nodeId().equals(effectiveCursorNode)) {
            out.put("proxied", false);
            out.put("zero_ms_native", true);
            out.put("launched", true);
            if (entry.nodeId().equals(localNodeId)) {
                long pid = localExecutor.launchLocal(entry, dryRun);
                out.put("route", "native_local");
                out.put("pid", pid);
            } else {
                if (remoteLauncher == null) {
                    throw new IllegalStateException("Remote launcher unavailable for node " + entry.nodeId());
                }
                Map<String, Object> remoteResp = remoteLauncher.launchRemote(
                    entry.nodeId(),
                    entry.appId(),
                    effectiveCursorNode,
                    effectiveCursorDisplay,
                    dryRun
                );
                out.put("route", "native_remote");
                out.put("pid", Json.asLong(remoteResp.get("pid"), 1L));
                out.put("remote_result", remoteResp);
            }
            return out;
        }

        if (!entry.supportsProxyLaunch()) {
            out.put("launched", false);
            out.put("route", "native_home_only");
            out.put("proxied", false);
            out.put("zero_ms_native", true);
            out.put(
                "toast_message",
                entry.displayName() + " cannot be proxy-streamed (DRM/anti-cheat); launch natively on "
                    + entry.osName() + " (" + entry.nodeId() + ")."
            );
            return out;
        }

        long rawPid;
        if (entry.nodeId().equals(localNodeId)) {
            rawPid = localExecutor.launchLocal(entry, dryRun);
        } else {
            if (remoteLauncher == null) {
                throw new IllegalStateException("Remote launcher unavailable for node " + entry.nodeId());
            }
            Map<String, Object> remoteResp = remoteLauncher.launchRemote(
                entry.nodeId(),
                entry.appId(),
                effectiveCursorNode,
                effectiveCursorDisplay,
                dryRun
            );
            rawPid = Json.asLong(remoteResp.get("pid"), 1L);
            out.put("remote_result", remoteResp);
        }

        long safePid = (rawPid > 0L && rawPid <= 0xFFFFFFFFL) ? rawPid : 1L;
        out.put("launched", true);
        out.put("pid", safePid);

        boolean hasTargetMonitor = hasMonitor(effectiveCursorNode, effectiveCursorDisplay);
        if (windowTeleporter != null && hasTargetMonitor) {
            String windowId = "win-" + UUID.randomUUID().toString().substring(0, 8);
            Map<String, Object> teleportResult = windowTeleporter.teleport(
                windowId,
                entry.nodeId(),
                effectiveCursorNode,
                effectiveCursorDisplay,
                safePid,
                80,
                80,
                1280,
                800
            );
            out.put("route", "auto_proxied");
            out.put("proxied", true);
            out.put("zero_ms_native", false);
            out.put("teleport", teleportResult);
        } else {
            out.put("route", "auto_proxied");
            out.put("proxied", true);
            out.put("zero_ms_native", false);
        }
        return out;
    }

    private boolean hasMonitor(String nodeId, String displayId) {
        for (MonitorRect rect : sceneGraph.allMonitorsSnapshot()) {
            if (rect.nodeId().equals(nodeId) && rect.displayId().equals(displayId)) {
                return true;
            }
        }
        return false;
    }

    public static LocalAppExecutor defaultLocalExecutor() {
        return (app, dryRun) -> {
            if (dryRun) {
                return 1000L + Math.abs(app.appId().hashCode() % 50000);
            }
            List<String> cmd = buildDirectLaunchCommand(app);
            Process proc = new ProcessBuilder(cmd)
                .redirectInput(ProcessUtil.nullInputRedirect())
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start();
            return proc.pid();
        };
    }

    public static List<String> buildDirectLaunchCommand(AppEntry app) {
        String osLower = app.osName().toLowerCase(Locale.ROOT);
        String target = app.launchTarget();
        if (osLower.contains("mac") || osLower.contains("darwin")) {
            return List.of("open", "-a", target);
        }
        if (osLower.contains("win")) {
            if (target.toLowerCase(Locale.ROOT).endsWith(".lnk")) {
                return List.of("explorer.exe", target);
            }
            return List.of(target);
        }
        if (target.endsWith(".desktop")) {
            return List.of("gtk-launch", target);
        }
        return List.of(target);
    }
}

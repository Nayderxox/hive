package dev.hive.mesh;

import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.ipc.TeleportCommand;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Coordinates {@link GlobalSceneGraph} monitor topology with {@link NativeEngineSupervisor}
 * to provision DPI-matched offscreen virtual displays and manage rootless window teleportation.
 */
public final class WindowTeleportCoordinator {
    private static final int MIN_WIDTH_PX = 320;
    private static final int MAX_WIDTH_PX = 7680;
    private static final int MIN_HEIGHT_PX = 240;
    private static final int MAX_HEIGHT_PX = 4320;
    private static final int MIN_DPI_MILLI = 500;
    private static final int MAX_DPI_MILLI = 4000;
    private static final int MIN_REFRESH_HZ = 24;
    private static final int MAX_REFRESH_HZ = 240;

    private record VDisplaySpecKey(
        String targetNodeId,
        String targetDisplayId,
        int widthPx,
        int heightPx,
        int dpiScaleMilli,
        int refreshHz
    ) {}

    private static final class ActiveVDisplay {
        final String displayKey;
        final VDisplaySpecKey specKey;
        int refCount = 0;

        ActiveVDisplay(String displayKey, VDisplaySpecKey specKey) {
            this.displayKey = displayKey;
            this.specKey = specKey;
        }
    }

    private static final class TrackedWindow {
        final String windowId;
        final String ownerNodeId;
        String hostNodeId;
        String targetDisplayId;
        String vdisplayKey;
        long appPid;
        int x;
        int y;
        int width;
        int height;
        int dpiScaleMilli;
        String state;
        boolean zeroMsNative;

        TrackedWindow(
            String windowId,
            String ownerNodeId,
            String hostNodeId,
            String targetDisplayId,
            String vdisplayKey,
            long appPid,
            int x,
            int y,
            int width,
            int height,
            int dpiScaleMilli,
            String state,
            boolean zeroMsNative
        ) {
            this.windowId = windowId;
            this.ownerNodeId = ownerNodeId;
            this.hostNodeId = hostNodeId;
            this.targetDisplayId = targetDisplayId;
            this.vdisplayKey = vdisplayKey;
            this.appPid = appPid;
            this.x = x;
            this.y = y;
            this.width = width;
            this.height = height;
            this.dpiScaleMilli = dpiScaleMilli;
            this.state = state;
            this.zeroMsNative = zeroMsNative;
        }

        Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("window_id", windowId);
            map.put("owner_node_id", ownerNodeId);
            map.put("host_node_id", hostNodeId);
            map.put("target_display_id", targetDisplayId);
            map.put("vdisplay_key", vdisplayKey);
            map.put("app_pid", appPid);
            map.put("x", x);
            map.put("y", y);
            map.put("width", width);
            map.put("height", height);
            map.put("dpi_scale_milli", dpiScaleMilli);
            map.put("state", state);
            map.put("zero_ms_native", zeroMsNative);
            return map;
        }
    }

    private final GlobalSceneGraph sceneGraph;
    private final NativeEngineSupervisor supervisor;
    private final boolean dryRun;
    private final Map<String, ActiveVDisplay> vdisplaysByKey = new LinkedHashMap<>();
    private final Map<VDisplaySpecKey, ActiveVDisplay> vdisplaysBySpec = new LinkedHashMap<>();
    private final Map<String, TrackedWindow> windowsById = new LinkedHashMap<>();
    private int vdisplaySeq = 1;

    public WindowTeleportCoordinator(GlobalSceneGraph sceneGraph, NativeEngineSupervisor supervisor) {
        this(sceneGraph, supervisor, true);
    }

    public WindowTeleportCoordinator(
        GlobalSceneGraph sceneGraph,
        NativeEngineSupervisor supervisor,
        boolean dryRun
    ) {
        this.sceneGraph = Objects.requireNonNull(sceneGraph, "sceneGraph");
        this.supervisor = Objects.requireNonNull(supervisor, "supervisor");
        this.dryRun = dryRun;
    }

    public synchronized Map<String, Object> beginEdgeDrag(
        String windowId,
        String ownerNodeId,
        long appPid,
        int x,
        int y,
        int width,
        int height,
        int dpiScaleMilli
    ) throws IOException {
        TeleportCommand cmd = new TeleportCommand(
            "begin_drag",
            windowId,
            ownerNodeId,
            ownerNodeId,
            "",
            "",
            appPid,
            x,
            y,
            width,
            height,
            clamp(dpiScaleMilli, MIN_DPI_MILLI, MAX_DPI_MILLI)
        );
        Map<String, Object> resp = supervisor.sendTeleportCommand(cmd);
        TrackedWindow tracked = new TrackedWindow(
            cmd.windowId(),
            cmd.ownerNodeId(),
            cmd.ownerNodeId(),
            "",
            "",
            cmd.appPid(),
            cmd.x(),
            cmd.y(),
            cmd.width(),
            cmd.height(),
            cmd.dpiScaleMilli(),
            "dragging_edge",
            true
        );
        windowsById.put(cmd.windowId(), tracked);
        return resp;
    }

    public synchronized Map<String, Object> teleportWindowToMonitor(
        String windowId,
        String ownerNodeId,
        String targetNodeId,
        String targetDisplayId,
        long appPid,
        int x,
        int y,
        int width,
        int height
    ) throws IOException {
        String validWinId = TeleportCommand.validateRequiredLabel(windowId, "windowId");
        String validOwner = TeleportCommand.validateRequiredLabel(ownerNodeId, "ownerNodeId");
        String validTargetNode = TeleportCommand.validateRequiredLabel(targetNodeId, "targetNodeId");
        String validTargetDisp = TeleportCommand.validateRequiredLabel(targetDisplayId, "targetDisplayId");

        if (validTargetNode.equals(validOwner)) {
            return returnWindowHome(validWinId, validOwner);
        }

        MonitorRect targetRect = findMonitor(validTargetNode, validTargetDisp);
        if (targetRect == null) {
            throw new IllegalArgumentException(
                "Target monitor not found in GlobalSceneGraph: " + validTargetNode + "/" + validTargetDisp
            );
        }

        int specWidth = clamp(targetRect.widthPx(), MIN_WIDTH_PX, MAX_WIDTH_PX);
        int specHeight = clamp(targetRect.heightPx(), MIN_HEIGHT_PX, MAX_HEIGHT_PX);
        int dpiScaleMilli = clamp((int) Math.round(targetRect.dpiScale() * 1000.0), MIN_DPI_MILLI, MAX_DPI_MILLI);
        int refreshHz = clamp(targetRect.refreshHz(), MIN_REFRESH_HZ, MAX_REFRESH_HZ);
        boolean hidpi = dpiScaleMilli >= 1500;

        VDisplaySpecKey specKey = new VDisplaySpecKey(
            validTargetNode,
            validTargetDisp,
            specWidth,
            specHeight,
            dpiScaleMilli,
            refreshHz
        );

        ActiveVDisplay activeVd = vdisplaysBySpec.get(specKey);
        boolean createdNewVd = false;
        if (activeVd == null) {
            String key = "vd-" + (vdisplaySeq++);
            supervisor.createVirtualDisplay(
                key,
                validTargetNode,
                specWidth,
                specHeight,
                dpiScaleMilli,
                refreshHz,
                hidpi,
                dryRun
            );
            activeVd = new ActiveVDisplay(key, specKey);
            vdisplaysByKey.put(key, activeVd);
            vdisplaysBySpec.put(specKey, activeVd);
            createdNewVd = true;
        }

        try {
            TrackedWindow existing = windowsById.get(validWinId);
            String prevVdisplayKey = (existing != null) ? existing.vdisplayKey : "";
            boolean alreadyActiveRemote = existing != null && "active_remote_proxy".equals(existing.state);

            if (!alreadyActiveRemote) {
                TeleportCommand provisionCmd = new TeleportCommand(
                    "provision",
                    validWinId,
                    validOwner,
                    validTargetNode,
                    validTargetDisp,
                    activeVd.displayKey,
                    appPid,
                    x,
                    y,
                    width,
                    height,
                    dpiScaleMilli
                );
                supervisor.sendTeleportCommand(provisionCmd);
            }

            TeleportCommand commitCmd = new TeleportCommand(
                "commit_remote",
                validWinId,
                validOwner,
                validTargetNode,
                validTargetDisp,
                activeVd.displayKey,
                appPid,
                x,
                y,
                width,
                height,
                dpiScaleMilli
            );
            Map<String, Object> ack = supervisor.sendTeleportCommand(commitCmd);

            if (!activeVd.displayKey.equals(prevVdisplayKey)) {
                decrementAndReclaimIfUnused(prevVdisplayKey);
                activeVd.refCount++;
            }

            windowsById.put(
                validWinId,
                new TrackedWindow(
                    validWinId,
                    validOwner,
                    validTargetNode,
                    validTargetDisp,
                    activeVd.displayKey,
                    appPid,
                    x,
                    y,
                    width,
                    height,
                    dpiScaleMilli,
                    "active_remote_proxy",
                    false
                )
            );
            return ack;
        } catch (IOException | RuntimeException e) {
            if (createdNewVd && activeVd.refCount == 0) {
                vdisplaysByKey.remove(activeVd.displayKey);
                vdisplaysBySpec.remove(activeVd.specKey);
                try {
                    supervisor.destroyVirtualDisplay(activeVd.displayKey);
                } catch (IOException ignored) {
                    /* best-effort rollback */
                }
            }
            throw e;
        }
    }

    public synchronized Map<String, Object> returnWindowHome(String windowId, String ownerNodeId) throws IOException {
        String validWinId = TeleportCommand.validateRequiredLabel(windowId, "windowId");
        String validOwner = TeleportCommand.validateRequiredLabel(ownerNodeId, "ownerNodeId");

        TrackedWindow existing = windowsById.get(validWinId);
        int dpi = (existing != null) ? existing.dpiScaleMilli : 1000;
        int x = (existing != null) ? existing.x : 0;
        int y = (existing != null) ? existing.y : 0;
        int w = (existing != null) ? existing.width : 0;
        int h = (existing != null) ? existing.height : 0;
        long pid = (existing != null) ? existing.appPid : 0L;

        TeleportCommand retCmd = new TeleportCommand(
            "return_home",
            validWinId,
            validOwner,
            validOwner,
            "",
            "",
            pid,
            x,
            y,
            w,
            h,
            dpi
        );
        Map<String, Object> ack = supervisor.sendTeleportCommand(retCmd);

        if (existing != null) {
            String prevVd = existing.vdisplayKey;
            existing.hostNodeId = validOwner;
            existing.targetDisplayId = "";
            existing.vdisplayKey = "";
            existing.state = "local_native";
            existing.zeroMsNative = true;
            decrementAndReclaimIfUnused(prevVd);
        }
        return ack;
    }

    public synchronized List<String> onPeerDisconnected(String peerNodeId) throws IOException {
        String validPeer = TeleportCommand.validateRequiredLabel(peerNodeId, "peerNodeId");
        List<String> returnedWindowIds = new ArrayList<>();
        IOException firstIoError = null;

        for (TrackedWindow win : windowsById.values()) {
            if (!"local_native".equals(win.state) && validPeer.equals(win.hostNodeId)) {
                String prevVd = win.vdisplayKey;
                try {
                    TeleportCommand retCmd = new TeleportCommand(
                        "return_home",
                        win.windowId,
                        win.ownerNodeId,
                        win.ownerNodeId,
                        "",
                        "",
                        win.appPid,
                        win.x,
                        win.y,
                        win.width,
                        win.height,
                        win.dpiScaleMilli
                    );
                    supervisor.sendTeleportCommand(retCmd);
                } catch (IOException e) {
                    if (firstIoError == null) {
                        firstIoError = e;
                    }
                }
                win.hostNodeId = win.ownerNodeId;
                win.targetDisplayId = "";
                win.vdisplayKey = "";
                win.state = "local_native";
                win.zeroMsNative = true;
                returnedWindowIds.add(win.windowId);
                try {
                    decrementAndReclaimIfUnused(prevVd);
                } catch (IOException e) {
                    if (firstIoError == null) {
                        firstIoError = e;
                    }
                }
            }
        }

        // Also clean up any orphaned virtual displays targeting the vanished peer
        List<String> peerDisplayKeys = new ArrayList<>();
        for (ActiveVDisplay vd : vdisplaysByKey.values()) {
            if (validPeer.equals(vd.specKey.targetNodeId()) && vd.refCount <= 0) {
                peerDisplayKeys.add(vd.displayKey);
            }
        }
        for (String key : peerDisplayKeys) {
            ActiveVDisplay removed = vdisplaysByKey.remove(key);
            if (removed != null) {
                vdisplaysBySpec.remove(removed.specKey);
                try {
                    supervisor.destroyVirtualDisplay(key);
                } catch (IOException e) {
                    if (firstIoError == null) {
                        firstIoError = e;
                    }
                }
            }
        }

        if (firstIoError != null) {
            throw firstIoError;
        }
        return returnedWindowIds;
    }

    public synchronized Map<String, Object> snapshot() {
        List<Map<String, Object>> vdisplayList = new ArrayList<>(vdisplaysByKey.size());
        for (ActiveVDisplay vd : vdisplaysByKey.values()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("display_key", vd.displayKey);
            item.put("target_node_id", vd.specKey.targetNodeId());
            item.put("target_display_id", vd.specKey.targetDisplayId());
            item.put("width_px", vd.specKey.widthPx());
            item.put("height_px", vd.specKey.heightPx());
            item.put("dpi_scale_milli", vd.specKey.dpiScaleMilli());
            item.put("refresh_hz", vd.specKey.refreshHz());
            item.put("ref_count", vd.refCount);
            vdisplayList.add(item);
        }

        List<Map<String, Object>> windowList = new ArrayList<>(windowsById.size());
        for (TrackedWindow win : windowsById.values()) {
            windowList.add(win.toMap());
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("virtual_displays", vdisplayList);
        out.put("windows", windowList);
        return out;
    }

    private void decrementAndReclaimIfUnused(String vdisplayKey) throws IOException {
        if (vdisplayKey == null || vdisplayKey.isEmpty()) {
            return;
        }
        ActiveVDisplay vd = vdisplaysByKey.get(vdisplayKey);
        if (vd == null) {
            return;
        }
        if (vd.refCount > 0) {
            vd.refCount--;
        }
        if (vd.refCount == 0) {
            vdisplaysByKey.remove(vdisplayKey);
            vdisplaysBySpec.remove(vd.specKey);
            supervisor.destroyVirtualDisplay(vdisplayKey);
        }
    }

    private MonitorRect findMonitor(String nodeId, String displayId) {
        for (MonitorRect rect : sceneGraph.allMonitorsSnapshot()) {
            if (nodeId.equals(rect.nodeId()) && displayId.equals(rect.displayId())) {
                return rect;
            }
        }
        return null;
    }

    private static int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }
}

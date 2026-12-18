package dev.hive.mesh;

import dev.hive.config.ScreenEdge;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.ipc.PopupWindowSpec;
import dev.hive.ipc.ProxyWindowSpec;
import dev.hive.ipc.TeleportCommand;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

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

    private static final class TrackedProxyWindow {
        final String windowId;
        final String ownerNodeId;
        final String title;
        int x;
        int y;
        int width;
        int height;
        final int dpiScaleMilli;
        boolean visible;
        boolean focused;
        long framesPresented;
        long lastPtsUs;

        TrackedProxyWindow(
            String windowId,
            String ownerNodeId,
            String title,
            int x,
            int y,
            int width,
            int height,
            int dpiScaleMilli,
            boolean visible,
            boolean focused
        ) {
            this.windowId = windowId;
            this.ownerNodeId = ownerNodeId;
            this.title = title;
            this.x = x;
            this.y = y;
            this.width = width;
            this.height = height;
            this.dpiScaleMilli = dpiScaleMilli;
            this.visible = visible;
            this.focused = focused;
        }

        Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("window_id", windowId);
            map.put("owner_node_id", ownerNodeId);
            map.put("title", title);
            map.put("x", x);
            map.put("y", y);
            map.put("width", width);
            map.put("height", height);
            map.put("dpi_scale_milli", dpiScaleMilli);
            map.put("visible", visible);
            map.put("focused", focused);
            map.put("frames_presented", framesPresented);
            map.put("last_pts_us", lastPtsUs);
            return map;
        }
    }

    private static final class TrackedPopupWindow {
        final String popupId;
        final String parentWindowId;
        final String ownerNodeId;
        String kind;
        int offsetX;
        int offsetY;
        int screenX;
        int screenY;
        int width;
        int height;
        int zOrder;
        boolean focusable;
        boolean visible;
        long generation;

        TrackedPopupWindow(
            String popupId,
            String parentWindowId,
            String ownerNodeId,
            String kind,
            int offsetX,
            int offsetY,
            int screenX,
            int screenY,
            int width,
            int height,
            int zOrder,
            boolean focusable,
            boolean visible,
            long generation
        ) {
            this.popupId = popupId;
            this.parentWindowId = parentWindowId;
            this.ownerNodeId = ownerNodeId;
            this.kind = kind;
            this.offsetX = offsetX;
            this.offsetY = offsetY;
            this.screenX = screenX;
            this.screenY = screenY;
            this.width = width;
            this.height = height;
            this.zOrder = zOrder;
            this.focusable = focusable;
            this.visible = visible;
            this.generation = generation;
        }

        Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("popup_id", popupId);
            map.put("parent_window_id", parentWindowId);
            map.put("owner_node_id", ownerNodeId);
            map.put("kind", kind);
            map.put("offset_x", offsetX);
            map.put("offset_y", offsetY);
            map.put("screen_x", screenX);
            map.put("screen_y", screenY);
            map.put("width", width);
            map.put("height", height);
            map.put("z_order", zOrder);
            map.put("focusable", focusable);
            map.put("visible", visible);
            map.put("generation", generation);
            return map;
        }
    }

    private final GlobalSceneGraph sceneGraph;
    private final NativeEngineSupervisor supervisor;
    private final boolean dryRun;
    private final Map<String, ActiveVDisplay> vdisplaysByKey = new LinkedHashMap<>();
    private final Map<VDisplaySpecKey, ActiveVDisplay> vdisplaysBySpec = new LinkedHashMap<>();
    private final Map<String, TrackedWindow> windowsById = new LinkedHashMap<>();
    private final Map<String, TrackedProxyWindow> proxyWindowsById = new LinkedHashMap<>();
    private final Map<String, TrackedPopupWindow> popupsById = new LinkedHashMap<>();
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
        TrackedWindow existing = windowsById.get(cmd.windowId());
        boolean preserveRemote = existing != null
            && ("active_remote_proxy".equals(existing.state)
                || ("dragging_edge".equals(existing.state)
                    && existing.vdisplayKey != null
                    && !existing.vdisplayKey.isEmpty()));
        TrackedWindow tracked = new TrackedWindow(
            cmd.windowId(),
            cmd.ownerNodeId(),
            preserveRemote ? existing.hostNodeId : cmd.ownerNodeId(),
            preserveRemote ? existing.targetDisplayId : "",
            preserveRemote ? existing.vdisplayKey : "",
            cmd.appPid(),
            cmd.x(),
            cmd.y(),
            cmd.width(),
            cmd.height(),
            cmd.dpiScaleMilli(),
            "dragging_edge",
            !preserveRemote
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

        Map<String, Object> ack;
        String prevVdisplayKey;
        boolean switchVdisplay;
        boolean provisioned = false;
        try {
            TrackedWindow existing = windowsById.get(validWinId);
            prevVdisplayKey = (existing != null) ? existing.vdisplayKey : "";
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
                provisioned = true;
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
            ack = supervisor.sendTeleportCommand(commitCmd);

            switchVdisplay = !activeVd.displayKey.equals(prevVdisplayKey);
            if (switchVdisplay) {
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
        } catch (IOException | RuntimeException e) {
            if (provisioned) {
                try {
                    supervisor.sendTeleportCommand(new TeleportCommand(
                        "cancel",
                        validWinId,
                        validOwner,
                        validOwner,
                        "",
                        "",
                        appPid,
                        x,
                        y,
                        width,
                        height,
                        dpiScaleMilli
                    ));
                } catch (IOException ignored) {
                    /* best-effort rollback */
                }
            }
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

        if (switchVdisplay) {
            decrementAndReclaimIfUnused(prevVdisplayKey);
        }
        return ack;
    }

    public synchronized Optional<Map<String, Object>> teleportWindowByEdgeDrag(
        String windowId,
        String ownerNodeId,
        String srcNodeId,
        String srcDisplayId,
        ScreenEdge edge,
        double normalizedPosAlongEdge,
        String title,
        long appPid,
        int width,
        int height
    ) throws IOException {
        String validWinId = TeleportCommand.validateRequiredLabel(windowId, "windowId");
        String validOwner = TeleportCommand.validateRequiredLabel(ownerNodeId, "ownerNodeId");
        String validSrcNode = TeleportCommand.validateRequiredLabel(srcNodeId, "srcNodeId");
        String validSrcDisp = TeleportCommand.validateRequiredLabel(srcDisplayId, "srcDisplayId");
        Objects.requireNonNull(edge, "edge");

        Optional<GlobalSceneGraph.EdgeCrossingResult> crossingOpt = sceneGraph.resolveEdgeCrossing(
            validSrcNode,
            validSrcDisp,
            edge,
            normalizedPosAlongEdge
        );
        if (crossingOpt.isEmpty()) {
            return Optional.empty();
        }

        GlobalSceneGraph.EdgeCrossingResult crossing = crossingOpt.get();
        if (crossing.targetNodeId().equals(validOwner)) {
            Map<String, Object> retAck = returnWindowHome(validWinId, validOwner);
            return Optional.of(retAck);
        }

        Map<String, Object> tpAck = teleportWindowToMonitor(
            validWinId,
            validOwner,
            crossing.targetNodeId(),
            crossing.targetDisplayId(),
            appPid,
            crossing.targetXPx(),
            crossing.targetYPx(),
            width,
            height
        );

        MonitorRect targetRect = findMonitor(crossing.targetNodeId(), crossing.targetDisplayId());
        int dpiScaleMilli = (targetRect != null)
            ? clamp((int) Math.round(targetRect.dpiScale() * 1000.0), MIN_DPI_MILLI, MAX_DPI_MILLI)
            : 1000;
        int proxyW = clamp(width, ProxyWindowSpec.MIN_WIDTH, ProxyWindowSpec.MAX_WIDTH);
        int proxyH = clamp(height, ProxyWindowSpec.MIN_HEIGHT, ProxyWindowSpec.MAX_HEIGHT);

        Map<String, Object> proxyAck;
        if (proxyWindowsById.containsKey(validWinId)) {
            proxyAck = supervisor.updateProxyWindow(
                validWinId,
                crossing.targetXPx(),
                crossing.targetYPx(),
                proxyW,
                proxyH,
                true,
                true,
                false,
                0L
            );
            TrackedProxyWindow existingProxy = proxyWindowsById.get(validWinId);
            existingProxy.x = crossing.targetXPx();
            existingProxy.y = crossing.targetYPx();
            existingProxy.width = proxyW;
            existingProxy.height = proxyH;
            existingProxy.visible = true;
            existingProxy.focused = true;
            for (TrackedPopupWindow pop : popupsById.values()) {
                if (validWinId.equals(pop.parentWindowId)) {
                    pop.screenX = clamp(crossing.targetXPx() + pop.offsetX, ProxyWindowSpec.MIN_COORD, ProxyWindowSpec.MAX_COORD);
                    pop.screenY = clamp(crossing.targetYPx() + pop.offsetY, ProxyWindowSpec.MIN_COORD, ProxyWindowSpec.MAX_COORD);
                    pop.generation++;
                }
            }
        } else {
            ProxyWindowSpec spec = new ProxyWindowSpec(
                validWinId,
                validOwner,
                title,
                crossing.targetXPx(),
                crossing.targetYPx(),
                proxyW,
                proxyH,
                dpiScaleMilli,
                true,
                true,
                true,
                dryRun
            );
            try {
                proxyAck = supervisor.createProxyWindow(spec);
            } catch (IOException | RuntimeException e) {
                try {
                    returnWindowHome(validWinId, validOwner);
                } catch (IOException | RuntimeException ignored) {
                    /* best-effort rollback */
                }
                throw e;
            }
            proxyWindowsById.put(
                validWinId,
                new TrackedProxyWindow(
                    validWinId,
                    validOwner,
                    spec.title(),
                    crossing.targetXPx(),
                    crossing.targetYPx(),
                    proxyW,
                    proxyH,
                    dpiScaleMilli,
                    true,
                    true
                )
            );
        }

        Map<String, Object> out = new LinkedHashMap<>(tpAck);
        out.put("proxy_window", proxyAck);
        return Optional.of(out);
    }

    public synchronized Optional<Map<String, Object>> teleportWindowByHotkey(
        String windowId,
        String ownerNodeId,
        String srcNodeId,
        String srcDisplayId,
        ScreenEdge direction,
        String title,
        long appPid,
        int width,
        int height
    ) throws IOException {
        return teleportWindowByEdgeDrag(
            windowId,
            ownerNodeId,
            srcNodeId,
            srcDisplayId,
            direction,
            0.5,
            title,
            appPid,
            width,
            height
        );
    }

    public synchronized Optional<Map<String, Object>> teleportWindowByEdgeDragWithDrmGuard(
        String windowId,
        String ownerNodeId,
        String srcNodeId,
        String srcDisplayId,
        ScreenEdge edge,
        double normalizedPosAlongEdge,
        String processName,
        String title,
        long appPid,
        int width,
        int height,
        boolean displayAffinityProtected,
        boolean hdcpActive,
        int consecutiveBlackFrames
    ) throws IOException {
        String validWinId = TeleportCommand.validateRequiredLabel(windowId, "windowId");
        String validOwner = TeleportCommand.validateRequiredLabel(ownerNodeId, "ownerNodeId");
        String validSrcNode = TeleportCommand.validateRequiredLabel(srcNodeId, "srcNodeId");
        String validSrcDisp = TeleportCommand.validateRequiredLabel(srcDisplayId, "srcDisplayId");
        Objects.requireNonNull(edge, "edge");

        Optional<GlobalSceneGraph.EdgeCrossingResult> crossingOpt = sceneGraph.resolveEdgeCrossing(
            validSrcNode,
            validSrcDisp,
            edge,
            normalizedPosAlongEdge
        );
        if (crossingOpt.isEmpty()) {
            return Optional.empty();
        }

        GlobalSceneGraph.EdgeCrossingResult crossing = crossingOpt.get();
        if (crossing.targetNodeId().equals(validOwner)) {
            return Optional.of(returnWindowHome(validWinId, validOwner));
        }

        Map<String, Object> drmRes = supervisor.checkDrmGuard(
            validWinId,
            appPid,
            processName,
            title,
            displayAffinityProtected,
            hdcpActive,
            consecutiveBlackFrames,
            dryRun
        );
        if (Boolean.TRUE.equals(drmRes.get("protected_content"))) {
            Map<String, Object> blocked = new LinkedHashMap<>();
            blocked.put("window_id", validWinId);
            blocked.put("blocked_by_drm", true);
            blocked.put("state", "local_native");
            blocked.put("zero_ms_native", true);
            blocked.put("reason", drmRes.getOrDefault("reason", "protected_content_process"));
            blocked.put("toast_message", drmRes.getOrDefault("toast_message", "Protected DRM content"));
            return Optional.of(blocked);
        }

        return teleportWindowByEdgeDrag(
            validWinId,
            validOwner,
            validSrcNode,
            validSrcDisp,
            edge,
            normalizedPosAlongEdge,
            title,
            appPid,
            width,
            height
        );
    }

    public synchronized Map<String, Object> syncTransientPopup(PopupWindowSpec spec) throws IOException {
        Objects.requireNonNull(spec, "spec");
        TrackedProxyWindow parent = proxyWindowsById.get(spec.parentWindowId());
        if (parent == null) {
            throw new IllegalStateException("Parent proxy window not active: " + spec.parentWindowId());
        }
        Map<String, Object> ack = supervisor.upsertPopupWindow(spec);
        int screenX = ack.containsKey("screen_x")
            ? ((Number) ack.get("screen_x")).intValue()
            : clamp(parent.x + spec.offsetX(), ProxyWindowSpec.MIN_COORD, ProxyWindowSpec.MAX_COORD);
        int screenY = ack.containsKey("screen_y")
            ? ((Number) ack.get("screen_y")).intValue()
            : clamp(parent.y + spec.offsetY(), ProxyWindowSpec.MIN_COORD, ProxyWindowSpec.MAX_COORD);
        long generation = ack.containsKey("generation")
            ? ((Number) ack.get("generation")).longValue()
            : 1L;
        popupsById.put(
            spec.popupId(),
            new TrackedPopupWindow(
                spec.popupId(),
                spec.parentWindowId(),
                spec.ownerNodeId(),
                spec.kind(),
                spec.offsetX(),
                spec.offsetY(),
                screenX,
                screenY,
                spec.width(),
                spec.height(),
                spec.zOrder(),
                spec.focusable(),
                spec.visible(),
                generation
            )
        );
        return ack;
    }

    public synchronized Map<String, Object> dismissTransientPopup(String popupId) throws IOException {
        String validPopupId = TeleportCommand.validateRequiredLabel(popupId, "popupId");
        Map<String, Object> ack = supervisor.dismissPopupWindow(validPopupId);
        popupsById.remove(validPopupId);
        return ack;
    }

    public synchronized Map<String, Object> updateProxyWindowGeometry(
        String windowId,
        int x,
        int y,
        int width,
        int height,
        boolean visible,
        boolean focused,
        boolean presentFrame,
        long framePtsUs
    ) throws IOException {
        String validWinId = TeleportCommand.validateRequiredLabel(windowId, "windowId");
        Map<String, Object> proxyAck = supervisor.updateProxyWindow(
            validWinId,
            x,
            y,
            width,
            height,
            visible,
            focused,
            presentFrame,
            framePtsUs
        );

        TrackedProxyWindow trackedProxy = proxyWindowsById.get(validWinId);
        if (trackedProxy != null) {
            trackedProxy.x = x;
            trackedProxy.y = y;
            trackedProxy.width = width;
            trackedProxy.height = height;
            trackedProxy.visible = visible;
            trackedProxy.focused = focused;
            if (presentFrame) {
                trackedProxy.framesPresented++;
                trackedProxy.lastPtsUs = framePtsUs;
            }
        }

        for (TrackedPopupWindow pop : popupsById.values()) {
            if (validWinId.equals(pop.parentWindowId)) {
                pop.screenX = clamp(x + pop.offsetX, ProxyWindowSpec.MIN_COORD, ProxyWindowSpec.MAX_COORD);
                pop.screenY = clamp(y + pop.offsetY, ProxyWindowSpec.MIN_COORD, ProxyWindowSpec.MAX_COORD);
                pop.generation++;
            }
        }

        TrackedWindow trackedWin = windowsById.get(validWinId);
        if (trackedWin != null
            && ("dragging_edge".equals(trackedWin.state) || "active_remote_proxy".equals(trackedWin.state))) {
            TeleportCommand geomCmd = new TeleportCommand(
                "update_geometry",
                validWinId,
                trackedWin.ownerNodeId,
                trackedWin.hostNodeId,
                trackedWin.targetDisplayId,
                trackedWin.vdisplayKey,
                trackedWin.appPid,
                x,
                y,
                width,
                height,
                trackedWin.dpiScaleMilli
            );
            supervisor.sendTeleportCommand(geomCmd);
            trackedWin.x = x;
            trackedWin.y = y;
            trackedWin.width = width;
            trackedWin.height = height;
        }
        return proxyAck;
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

        if (proxyWindowsById.remove(validWinId) != null) {
            supervisor.destroyProxyWindow(validWinId);
        }
        removePopupsForParent(validWinId);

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
                if (proxyWindowsById.remove(win.windowId) != null) {
                    try {
                        supervisor.destroyProxyWindow(win.windowId);
                    } catch (IOException e) {
                        if (firstIoError == null) {
                            firstIoError = e;
                        }
                    }
                }
                removePopupsForParent(win.windowId);
                try {
                    decrementAndReclaimIfUnused(prevVd);
                } catch (IOException e) {
                    if (firstIoError == null) {
                        firstIoError = e;
                    }
                }
            }
        }

        // Destroy any remaining proxy windows owned by the disconnected peer
        List<String> ownedProxyIds = new ArrayList<>();
        for (TrackedProxyWindow pw : proxyWindowsById.values()) {
            if (validPeer.equals(pw.ownerNodeId)) {
                ownedProxyIds.add(pw.windowId);
            }
        }
        for (String pwId : ownedProxyIds) {
            proxyWindowsById.remove(pwId);
            removePopupsForParent(pwId);
            try {
                supervisor.destroyProxyWindow(pwId);
            } catch (IOException e) {
                if (firstIoError == null) {
                    firstIoError = e;
                }
            }
        }
        removePopupsForOwner(validPeer);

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

        List<Map<String, Object>> proxyWindowList = new ArrayList<>(proxyWindowsById.size());
        for (TrackedProxyWindow pw : proxyWindowsById.values()) {
            proxyWindowList.add(pw.toMap());
        }

        List<Map<String, Object>> popupList = new ArrayList<>(popupsById.size());
        for (TrackedPopupWindow pop : popupsById.values()) {
            popupList.add(pop.toMap());
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("virtual_displays", vdisplayList);
        out.put("windows", windowList);
        out.put("proxy_windows", proxyWindowList);
        out.put("popups", popupList);
        return out;
    }

    private void removePopupsForParent(String parentWindowId) {
        popupsById.values().removeIf(p -> parentWindowId.equals(p.parentWindowId));
    }

    private void removePopupsForOwner(String ownerNodeId) {
        popupsById.values().removeIf(p -> ownerNodeId.equals(p.ownerNodeId));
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

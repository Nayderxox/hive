package dev.hive.ipc;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Immutable validated specification payload for {@link IpcMessageType#LAYOUT_WINDOW_SYNC}.
 */
public record LayoutWindowSpec(
    String windowId,
    String ownerNodeId,
    String monitorId,
    int workspaceId,
    boolean isProxy,
    boolean floating,
    boolean fullscreen,
    long nativeHandle,
    boolean dryRun
) {
    public static final int MIN_WORKSPACE_ID = 1;
    public static final int MAX_WORKSPACE_ID = 99;

    public LayoutWindowSpec {
        windowId = TeleportCommand.validateRequiredLabel(windowId, "windowId");
        ownerNodeId = TeleportCommand.validateRequiredLabel(ownerNodeId, "ownerNodeId");
        monitorId = TeleportCommand.validateRequiredLabel(monitorId, "monitorId");
        if (workspaceId < MIN_WORKSPACE_ID || workspaceId > MAX_WORKSPACE_ID) {
            throw new IllegalArgumentException("workspaceId must be in 1..99");
        }
        if (nativeHandle < 0L) {
            throw new IllegalArgumentException("nativeHandle must be >= 0");
        }
    }

    public Map<String, Object> toMap() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("window_id", windowId);
        body.put("owner_node_id", ownerNodeId);
        body.put("monitor_id", monitorId);
        body.put("workspace_id", workspaceId);
        body.put("is_proxy", isProxy);
        body.put("floating", floating);
        body.put("fullscreen", fullscreen);
        body.put("native_handle", nativeHandle);
        body.put("dry_run", dryRun);
        return body;
    }
}

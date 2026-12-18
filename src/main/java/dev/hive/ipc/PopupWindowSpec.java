package dev.hive.ipc;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Immutable validated specification payload for {@link IpcMessageType#POPUP_SYNC}.
 */
public record PopupWindowSpec(
    String popupId,
    String parentWindowId,
    String ownerNodeId,
    String kind,
    int offsetX,
    int offsetY,
    int width,
    int height,
    int zOrder,
    boolean focusable,
    boolean visible,
    boolean dryRun
) {
    public static final int MIN_DIM = 16;
    public static final int MAX_DIM = 4096;
    public static final int MIN_Z_ORDER = 0;
    public static final int MAX_Z_ORDER = 65535;
    private static final Set<String> VALID_KINDS = Set.of("context_menu", "dropdown", "tooltip", "dialog");

    public PopupWindowSpec {
        popupId = TeleportCommand.validateRequiredLabel(popupId, "popupId");
        parentWindowId = TeleportCommand.validateRequiredLabel(parentWindowId, "parentWindowId");
        ownerNodeId = TeleportCommand.validateRequiredLabel(ownerNodeId, "ownerNodeId");
        if (kind == null || !VALID_KINDS.contains(kind)) {
            throw new IllegalArgumentException("Invalid popup kind: " + kind);
        }
        if (offsetX < ProxyWindowSpec.MIN_COORD || offsetX > ProxyWindowSpec.MAX_COORD
            || offsetY < ProxyWindowSpec.MIN_COORD || offsetY > ProxyWindowSpec.MAX_COORD) {
            throw new IllegalArgumentException("Popup offset out of bounds");
        }
        if (width < MIN_DIM || width > MAX_DIM || height < MIN_DIM || height > MAX_DIM) {
            throw new IllegalArgumentException("Popup dimensions must be in 16..4096");
        }
        if (zOrder < MIN_Z_ORDER || zOrder > MAX_Z_ORDER) {
            throw new IllegalArgumentException("zOrder must be in 0..65535");
        }
    }

    public Map<String, Object> toMap() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("op", "upsert");
        body.put("popup_id", popupId);
        body.put("parent_window_id", parentWindowId);
        body.put("owner_node_id", ownerNodeId);
        body.put("kind", kind);
        body.put("offset_x", offsetX);
        body.put("offset_y", offsetY);
        body.put("width", width);
        body.put("height", height);
        body.put("z_order", zOrder);
        body.put("focusable", focusable);
        body.put("visible", visible);
        body.put("dry_run", dryRun);
        return body;
    }
}

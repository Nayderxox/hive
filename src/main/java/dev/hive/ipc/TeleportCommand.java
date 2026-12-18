package dev.hive.ipc;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable validated command payload for {@link IpcMessageType#TELEPORT_COMMAND}.
 */
public record TeleportCommand(
    String action,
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
    int dpiScaleMilli
) {
    private static final Set<String> VALID_ACTIONS = Set.of(
        "begin_drag",
        "provision",
        "commit_remote",
        "update_geometry",
        "return_home",
        "cancel"
    );
    private static final int MAX_LABEL_LEN = 64;
    private static final int MIN_COORD = -65536;
    private static final int MAX_COORD = 65536;
    private static final int MAX_DIM = 16384;
    private static final int MIN_DPI_MILLI = 500;
    private static final int MAX_DPI_MILLI = 4000;

    public TeleportCommand {
        Objects.requireNonNull(action, "action");
        action = action.trim().toLowerCase(Locale.ROOT);
        if (!VALID_ACTIONS.contains(action)) {
            throw new IllegalArgumentException("Unsupported teleport action: " + action);
        }
        windowId = validateRequiredLabel(windowId, "windowId");
        ownerNodeId = validateRequiredLabel(ownerNodeId, "ownerNodeId");
        hostNodeId = validateOptionalLabel(hostNodeId, "hostNodeId");
        targetDisplayId = validateOptionalLabel(targetDisplayId, "targetDisplayId");
        vdisplayKey = validateOptionalLabel(vdisplayKey, "vdisplayKey");
        if (appPid < 0L || appPid > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("appPid must fit in uint32");
        }
        if (x < MIN_COORD || x > MAX_COORD || y < MIN_COORD || y > MAX_COORD) {
            throw new IllegalArgumentException("Window coordinates out of bounds");
        }
        if (width < 0 || width > MAX_DIM || height < 0 || height > MAX_DIM) {
            throw new IllegalArgumentException("Window dimensions out of bounds");
        }
        if (dpiScaleMilli < MIN_DPI_MILLI || dpiScaleMilli > MAX_DPI_MILLI) {
            throw new IllegalArgumentException("dpiScaleMilli must be in 500..4000");
        }
    }

    public Map<String, Object> toMap() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("action", action);
        body.put("window_id", windowId);
        body.put("owner_node_id", ownerNodeId);
        body.put("host_node_id", hostNodeId);
        body.put("target_display_id", targetDisplayId);
        body.put("vdisplay_key", vdisplayKey);
        body.put("app_pid", appPid);
        body.put("x", x);
        body.put("y", y);
        body.put("width", width);
        body.put("height", height);
        body.put("dpi_scale_milli", dpiScaleMilli);
        return body;
    }

    public static String validateRequiredLabel(String value, String fieldName) {
        if (value == null || value.isEmpty() || value.length() > MAX_LABEL_LEN) {
            throw new IllegalArgumentException(fieldName + " must be 1.." + MAX_LABEL_LEN + " characters");
        }
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch <= 0x20 || ch == 0x7F || ch == '"' || ch == '\'' || ch == '\\' || Character.isWhitespace(ch)) {
                throw new IllegalArgumentException(fieldName + " contains invalid characters");
            }
        }
        return value;
    }

    private static String validateOptionalLabel(String value, String fieldName) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        return validateRequiredLabel(value, fieldName);
    }
}

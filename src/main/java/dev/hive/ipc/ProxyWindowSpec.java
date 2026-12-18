package dev.hive.ipc;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Immutable validated specification payload for {@link IpcMessageType#PROXY_WINDOW_CREATE}.
 */
public record ProxyWindowSpec(
    String windowId,
    String ownerNodeId,
    String title,
    int x,
    int y,
    int width,
    int height,
    int dpiScaleMilli,
    boolean chroma444Enabled,
    boolean visible,
    boolean focused,
    boolean dryRun
) {
    public static final int MAX_TITLE_LEN = 128;
    public static final int MIN_COORD = -65536;
    public static final int MAX_COORD = 65536;
    public static final int MIN_WIDTH = 64;
    public static final int MAX_WIDTH = 7680;
    public static final int MIN_HEIGHT = 64;
    public static final int MAX_HEIGHT = 4320;
    public static final int MIN_DPI_MILLI = 500;
    public static final int MAX_DPI_MILLI = 4000;

    public ProxyWindowSpec {
        windowId = TeleportCommand.validateRequiredLabel(windowId, "windowId");
        ownerNodeId = TeleportCommand.validateRequiredLabel(ownerNodeId, "ownerNodeId");
        title = sanitizeTitle(title);
        if (x < MIN_COORD || x > MAX_COORD || y < MIN_COORD || y > MAX_COORD) {
            throw new IllegalArgumentException("Proxy window coordinates out of bounds");
        }
        if (width < MIN_WIDTH || width > MAX_WIDTH || height < MIN_HEIGHT || height > MAX_HEIGHT) {
            throw new IllegalArgumentException("Proxy window dimensions out of bounds");
        }
        if (dpiScaleMilli < MIN_DPI_MILLI || dpiScaleMilli > MAX_DPI_MILLI) {
            throw new IllegalArgumentException("dpiScaleMilli must be in 500..4000");
        }
    }

    public Map<String, Object> toMap() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("window_id", windowId);
        body.put("owner_node_id", ownerNodeId);
        body.put("title", title);
        body.put("x", x);
        body.put("y", y);
        body.put("width", width);
        body.put("height", height);
        body.put("dpi_scale_milli", dpiScaleMilli);
        body.put("chroma444_enabled", chroma444Enabled);
        body.put("visible", visible);
        body.put("focused", focused);
        body.put("dry_run", dryRun);
        return body;
    }

    public static String sanitizeTitle(String rawTitle) {
        if (rawTitle == null || rawTitle.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(Math.min(rawTitle.length(), MAX_TITLE_LEN));
        int i = 0;
        while (i < rawTitle.length() && sb.length() < MAX_TITLE_LEN) {
            int cp = rawTitle.codePointAt(i);
            int charCount = Character.charCount(cp);
            if (cp >= 0x20 && cp != 0x7F) {
                if (sb.length() + charCount > MAX_TITLE_LEN) {
                    break;
                }
                sb.appendCodePoint(cp);
            }
            i += charCount;
        }
        return sb.toString();
    }
}

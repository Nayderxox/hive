package dev.hive.mobile;

import dev.hive.mesh.MonitorRect;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Display specification for a zero-install self-hosted browser {@code WebCodecs} thin display client.
 */
public record WebCodecsDisplaySpec(
    String clientId,
    String nodeId,
    String displayName,
    int widthPx,
    int heightPx,
    int dpiScaleMilli,
    int refreshHz,
    String codec,
    boolean webtransportSupported,
    boolean dryRun
) {
    public static final int MIN_WIDTH_PX = 320;
    public static final int MAX_WIDTH_PX = 7680;
    public static final int MIN_HEIGHT_PX = 240;
    public static final int MAX_HEIGHT_PX = 4320;
    public static final int MIN_DPI_SCALE_MILLI = 500;
    public static final int MAX_DPI_SCALE_MILLI = 4000;
    public static final int MIN_REFRESH_HZ = 24;
    public static final int MAX_REFRESH_HZ = 240;

    private static final double MM_PER_INCH = 25.4;
    private static final double CSS_DPI = 96.0;
    private static final Pattern CLIENT_ID_RE = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final Pattern CODEC_RE = Pattern.compile("^[A-Za-z0-9._-]{4,32}$");

    public WebCodecsDisplaySpec {
        if (!isValidClientId(clientId)) {
            throw new IllegalArgumentException("Invalid WebCodecs client_id");
        }
        nodeId = Security.validateNodeId(nodeId);
        displayName = sanitizeDisplayName(displayName, "Web Display " + clientId);
        if (widthPx < MIN_WIDTH_PX || widthPx > MAX_WIDTH_PX
            || heightPx < MIN_HEIGHT_PX || heightPx > MAX_HEIGHT_PX) {
            throw new IllegalArgumentException("WebCodecs display dimensions out of bounds");
        }
        if (dpiScaleMilli < MIN_DPI_SCALE_MILLI || dpiScaleMilli > MAX_DPI_SCALE_MILLI) {
            throw new IllegalArgumentException("WebCodecs dpi_scale_milli out of bounds");
        }
        if (refreshHz < MIN_REFRESH_HZ || refreshHz > MAX_REFRESH_HZ) {
            throw new IllegalArgumentException("WebCodecs refresh rate out of bounds");
        }
        if (!isValidCodecString(codec)) {
            throw new IllegalArgumentException("Invalid WebCodecs codec string");
        }
    }

    public static boolean isValidClientId(String clientId) {
        if (clientId == null || clientId.contains("..")) {
            return false;
        }
        return CLIENT_ID_RE.matcher(clientId).matches();
    }

    public static boolean isValidCodecString(String codec) {
        if (codec == null || !CODEC_RE.matcher(codec).matches()) {
            return false;
        }
        return "canvas-2d-fallback".equals(codec)
            || codec.startsWith("avc1.")
            || codec.startsWith("hvc1.")
            || codec.startsWith("hev1.")
            || codec.startsWith("vp09.")
            || codec.startsWith("av01.");
    }

    private static String sanitizeDisplayName(String raw, String fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raw.length() && sb.length() < 64; i++) {
            char ch = raw.charAt(i);
            if (ch >= 0x20 && ch != 0x7F) {
                sb.append(ch);
            }
        }
        String cleaned = sb.toString().trim();
        return cleaned.isEmpty() ? fallback : cleaned;
    }

    public int streamWidthPx() {
        return widthPx & ~1;
    }

    public int streamHeightPx() {
        return heightPx & ~1;
    }

    public double physicalWidthMm() {
        double scale = dpiScaleMilli / 1000.0;
        return (streamWidthPx() / scale) * MM_PER_INCH / CSS_DPI;
    }

    public double physicalHeightMm() {
        double scale = dpiScaleMilli / 1000.0;
        return (streamHeightPx() / scale) * MM_PER_INCH / CSS_DPI;
    }

    public MonitorRect toMonitorRect(double originXMm, double originYMm) {
        double scale = dpiScaleMilli / 1000.0;
        return new MonitorRect(
            nodeId,
            "web-" + clientId,
            displayName,
            0,
            0,
            streamWidthPx(),
            streamHeightPx(),
            originXMm,
            originYMm,
            physicalWidthMm(),
            physicalHeightMm(),
            scale,
            refreshHz,
            true,
            false
        );
    }

    public Map<String, Object> toMap() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("client_id", clientId);
        out.put("node_id", nodeId);
        out.put("display_name", displayName);
        out.put("width_px", widthPx);
        out.put("height_px", heightPx);
        out.put("dpi_scale_milli", dpiScaleMilli);
        out.put("refresh_hz", refreshHz);
        out.put("codec", codec);
        out.put("webtransport_supported", webtransportSupported);
        out.put("dry_run", dryRun);
        return Collections.unmodifiableMap(out);
    }

    public static WebCodecsDisplaySpec fromMap(Map<String, Object> map) {
        if (map == null) {
            throw new IllegalArgumentException("WebCodecs display payload cannot be null");
        }
        return new WebCodecsDisplaySpec(
            Json.asString(map.get("client_id"), "").trim(),
            Json.asString(map.get("node_id"), "").trim(),
            Json.asString(map.get("display_name"), ""),
            Json.asInt(map.get("width_px"), 1920),
            Json.asInt(map.get("height_px"), 1080),
            Json.asInt(map.get("dpi_scale_milli"), 1000),
            Json.asInt(map.get("refresh_hz"), 60),
            Json.asString(map.get("codec"), "avc1.640028").trim(),
            Json.asBoolean(map.get("webtransport_supported"), false),
            Json.asBoolean(map.get("dry_run"), true)
        );
    }
}

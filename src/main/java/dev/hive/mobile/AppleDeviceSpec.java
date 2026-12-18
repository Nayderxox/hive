package dev.hive.mobile;

import dev.hive.mesh.MonitorRect;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Display session specification for an iOS/iPadOS device bridged over Apple {@code usbmuxd}
 * and VideoToolbox hardware encoding.
 */
public record AppleDeviceSpec(
    String udid,
    String nodeId,
    String deviceName,
    int widthPx,
    int heightPx,
    int dpi,
    int refreshHz,
    int usbmuxPort,
    String codec,
    boolean dryRun
) {
    public static final int MIN_WIDTH_PX = 320;
    public static final int MAX_WIDTH_PX = 7680;
    public static final int MIN_HEIGHT_PX = 240;
    public static final int MAX_HEIGHT_PX = 4320;
    public static final int MIN_DPI = 120;
    public static final int MAX_DPI = 600;
    public static final int MIN_REFRESH_HZ = 24;
    public static final int MAX_REFRESH_HZ = 120;
    public static final int MIN_USBMUX_PORT = 1024;
    public static final int MAX_USBMUX_PORT = 65535;

    private static final double MM_PER_INCH = 25.4;
    private static final Pattern UDID_RE = Pattern.compile("^[A-Za-z0-9-]{8,64}$");

    public AppleDeviceSpec {
        if (!isValidUdid(udid)) {
            throw new IllegalArgumentException("Invalid Apple UDID");
        }
        nodeId = Security.validateNodeId(nodeId);
        deviceName = sanitizeDisplayName(deviceName, "Apple " + udid);
        if (widthPx < MIN_WIDTH_PX || widthPx > MAX_WIDTH_PX
            || heightPx < MIN_HEIGHT_PX || heightPx > MAX_HEIGHT_PX) {
            throw new IllegalArgumentException("Apple display dimensions out of bounds");
        }
        if (dpi < MIN_DPI || dpi > MAX_DPI) {
            throw new IllegalArgumentException("Apple DPI out of bounds");
        }
        if (refreshHz < MIN_REFRESH_HZ || refreshHz > MAX_REFRESH_HZ) {
            throw new IllegalArgumentException("Apple refresh rate out of bounds");
        }
        if (usbmuxPort < MIN_USBMUX_PORT || usbmuxPort > MAX_USBMUX_PORT) {
            throw new IllegalArgumentException("Apple usbmux port out of bounds");
        }
        if (!"hevc".equals(codec) && !"h264".equals(codec)) {
            throw new IllegalArgumentException("Apple codec must be hevc or h264");
        }
    }

    public static boolean isValidUdid(String udid) {
        if (udid == null || udid.contains("..") || udid.startsWith("-") || udid.endsWith("-")) {
            return false;
        }
        return UDID_RE.matcher(udid).matches();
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
        return (streamWidthPx() * MM_PER_INCH) / dpi;
    }

    public double physicalHeightMm() {
        return (streamHeightPx() * MM_PER_INCH) / dpi;
    }

    public MonitorRect toMonitorRect(double originXMm, double originYMm) {
        double dpiScale = Math.max(0.5, Math.min(4.0, dpi / 132.0));
        return new MonitorRect(
            nodeId,
            "apple-" + udid,
            deviceName,
            0,
            0,
            streamWidthPx(),
            streamHeightPx(),
            originXMm,
            originYMm,
            physicalWidthMm(),
            physicalHeightMm(),
            dpiScale,
            refreshHz,
            true,
            false
        );
    }

    public Map<String, Object> toMap() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("udid", udid);
        out.put("node_id", nodeId);
        out.put("device_name", deviceName);
        out.put("width_px", widthPx);
        out.put("height_px", heightPx);
        out.put("dpi", dpi);
        out.put("refresh_hz", refreshHz);
        out.put("usbmux_port", usbmuxPort);
        out.put("codec", codec);
        out.put("dry_run", dryRun);
        return Collections.unmodifiableMap(out);
    }

    public static AppleDeviceSpec fromMap(Map<String, Object> map) {
        if (map == null) {
            throw new IllegalArgumentException("Apple device payload cannot be null");
        }
        return new AppleDeviceSpec(
            Json.asString(map.get("udid"), "").trim(),
            Json.asString(map.get("node_id"), "").trim(),
            Json.asString(map.get("device_name"), ""),
            Json.asInt(map.get("width_px"), 2732),
            Json.asInt(map.get("height_px"), 2048),
            Json.asInt(map.get("dpi"), 264),
            Json.asInt(map.get("refresh_hz"), 120),
            Json.asInt(map.get("usbmux_port"), 47821),
            Json.asString(map.get("codec"), "hevc").trim(),
            Json.asBoolean(map.get("dry_run"), true)
        );
    }
}

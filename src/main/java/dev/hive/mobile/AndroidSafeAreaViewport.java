package dev.hive.mobile;

import dev.hive.mesh.MonitorRect;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Safe-area viewport specification and physical-mm geometry calculator for Android display sinks
 * (including partially damaged screens such as an S22 Ultra with an intact top strip).
 */
public record AndroidSafeAreaViewport(
    String deviceSerial,
    String nodeId,
    int panelWidthPx,
    int panelHeightPx,
    int dpi,
    int refreshHz,
    int rotationDeg,
    int cropX,
    int cropY,
    int cropWidth,
    int cropHeight,
    boolean dryRun
) {
    public static final int MIN_VIEWPORT_PX = 128;
    public static final int MIN_PANEL_PX = 320;
    public static final int MAX_PANEL_PX = 7680;
    public static final int MIN_DPI = 120;
    public static final int MAX_DPI = 800;
    public static final int MIN_REFRESH_HZ = 24;
    public static final int MAX_REFRESH_HZ = 240;

    private static final double MM_PER_INCH = 25.4;
    private static final Pattern ADB_SERIAL_RE = Pattern.compile("^[A-Za-z0-9._:-]{1,64}$");

    public AndroidSafeAreaViewport {
        if (!isValidAdbSerial(deviceSerial)) {
            throw new IllegalArgumentException("Invalid ADB device serial");
        }
        nodeId = Security.validateNodeId(nodeId);
        if (panelWidthPx < MIN_PANEL_PX || panelWidthPx > MAX_PANEL_PX
            || panelHeightPx < MIN_PANEL_PX || panelHeightPx > MAX_PANEL_PX) {
            throw new IllegalArgumentException("Panel dimensions out of bounds");
        }
        if (dpi < MIN_DPI || dpi > MAX_DPI) {
            throw new IllegalArgumentException("DPI out of bounds");
        }
        if (refreshHz < MIN_REFRESH_HZ || refreshHz > MAX_REFRESH_HZ) {
            throw new IllegalArgumentException("Refresh rate out of bounds");
        }
        if (rotationDeg != 0 && rotationDeg != 90 && rotationDeg != 180 && rotationDeg != 270) {
            throw new IllegalArgumentException("Rotation must be 0, 90, 180, or 270");
        }
        if (cropX == 0 && cropY == 0 && cropWidth == 0 && cropHeight == 0) {
            cropWidth = panelWidthPx;
            cropHeight = panelHeightPx;
        }
        if (cropX < 0 || cropY < 0 || cropWidth < MIN_VIEWPORT_PX || cropHeight < MIN_VIEWPORT_PX) {
            throw new IllegalArgumentException("Safe-area crop below minimum viewport size");
        }
        if (cropX > panelWidthPx - cropWidth || cropY > panelHeightPx - cropHeight) {
            throw new IllegalArgumentException("Safe-area crop exceeds panel bounds");
        }
    }

    public static boolean isValidAdbSerial(String serial) {
        if (serial == null || serial.contains("..")) {
            return false;
        }
        return ADB_SERIAL_RE.matcher(serial).matches();
    }

    public int streamWidthPx() {
        int raw = (rotationDeg == 90 || rotationDeg == 270) ? cropHeight : cropWidth;
        return raw & ~1;
    }

    public int streamHeightPx() {
        int raw = (rotationDeg == 90 || rotationDeg == 270) ? cropWidth : cropHeight;
        return raw & ~1;
    }

    public double physicalWidthMm() {
        return (streamWidthPx() * MM_PER_INCH) / dpi;
    }

    public double physicalHeightMm() {
        return (streamHeightPx() * MM_PER_INCH) / dpi;
    }

    public double usableAreaRatio() {
        return ((double) cropWidth * (double) cropHeight) / ((double) panelWidthPx * (double) panelHeightPx);
    }

    public MonitorRect toMonitorRect(String displayName, double originXMm, double originYMm) {
        String resolvedName = (displayName == null || displayName.isBlank())
            ? ("Android " + deviceSerial)
            : displayName.trim();
        double dpiScale = Math.max(0.5, Math.min(4.0, dpi / 160.0));
        return new MonitorRect(
            nodeId,
            "android-" + deviceSerial,
            resolvedName,
            cropX,
            cropY,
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
        out.put("device_serial", deviceSerial);
        out.put("node_id", nodeId);
        out.put("panel_width_px", panelWidthPx);
        out.put("panel_height_px", panelHeightPx);
        out.put("dpi", dpi);
        out.put("refresh_hz", refreshHz);
        out.put("rotation_deg", rotationDeg);
        out.put("crop_x", cropX);
        out.put("crop_y", cropY);
        out.put("crop_width", cropWidth);
        out.put("crop_height", cropHeight);
        out.put("dry_run", dryRun);
        return Collections.unmodifiableMap(out);
    }

    public static AndroidSafeAreaViewport fromMap(Map<String, Object> map) {
        if (map == null) {
            throw new IllegalArgumentException("Viewport payload cannot be null");
        }
        return new AndroidSafeAreaViewport(
            Json.asString(map.get("device_serial"), "").trim(),
            Json.asString(map.get("node_id"), "").trim(),
            Json.asInt(map.get("panel_width_px"), 1440),
            Json.asInt(map.get("panel_height_px"), 3088),
            Json.asInt(map.get("dpi"), 500),
            Json.asInt(map.get("refresh_hz"), 120),
            Json.asInt(map.get("rotation_deg"), 0),
            Json.asInt(map.get("crop_x"), 0),
            Json.asInt(map.get("crop_y"), 0),
            Json.asInt(map.get("crop_width"), 0),
            Json.asInt(map.get("crop_height"), 0),
            Json.asBoolean(map.get("dry_run"), true)
        );
    }
}

package dev.hive.mesh;

import dev.hive.util.Json;
import java.util.LinkedHashMap;
import java.util.Map;

/** Physical-millimeter and pixel-coordinate descriptor for a single display attached to a Hive node. */
public record MonitorRect(
    String nodeId,
    String displayId,
    String name,
    int xPx,
    int yPx,
    int widthPx,
    int heightPx,
    double originXMm,
    double originYMm,
    double physicalWidthMm,
    double physicalHeightMm,
    double dpiScale,
    int refreshHz,
    boolean primary,
    boolean virtualDisplay
) {
    public MonitorRect {
        if (nodeId == null || nodeId.isBlank()) {
            throw new IllegalArgumentException("nodeId cannot be blank");
        }
        if (displayId == null || displayId.isBlank()) {
            throw new IllegalArgumentException("displayId cannot be blank");
        }
        name = name == null ? "" : name;
        if (widthPx <= 0 || heightPx <= 0) {
            throw new IllegalArgumentException("widthPx and heightPx must be positive");
        }
        if (!Double.isFinite(originXMm) || !Double.isFinite(originYMm)
            || !Double.isFinite(physicalWidthMm) || !Double.isFinite(physicalHeightMm)
            || !Double.isFinite(dpiScale)) {
            throw new IllegalArgumentException("Monitor dimensions and origin must be finite");
        }
        if (physicalWidthMm <= 0.0 || physicalHeightMm <= 0.0) {
            throw new IllegalArgumentException("physicalWidthMm and physicalHeightMm must be positive");
        }
        if (dpiScale <= 0.0) {
            throw new IllegalArgumentException("dpiScale must be positive");
        }
        if (refreshHz <= 0) {
            throw new IllegalArgumentException("refreshHz must be positive");
        }
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("node_id", nodeId);
        map.put("display_id", displayId);
        map.put("name", name);
        map.put("x_px", xPx);
        map.put("y_px", yPx);
        map.put("width_px", widthPx);
        map.put("height_px", heightPx);
        map.put("origin_x_mm", originXMm);
        map.put("origin_y_mm", originYMm);
        map.put("physical_width_mm", physicalWidthMm);
        map.put("physical_height_mm", physicalHeightMm);
        map.put("dpi_scale", dpiScale);
        map.put("refresh_hz", refreshHz);
        map.put("primary", primary);
        map.put("virtual_display", virtualDisplay);
        return map;
    }

    public static MonitorRect fromMap(Map<String, Object> map) {
        if (map == null) {
            throw new IllegalArgumentException("Monitor map cannot be null");
        }
        return new MonitorRect(
            Json.asString(map.get("node_id"), ""),
            Json.asString(map.get("display_id"), ""),
            Json.asString(map.get("name"), ""),
            Json.asInt(map.get("x_px"), 0),
            Json.asInt(map.get("y_px"), 0),
            Json.asInt(map.get("width_px"), 0),
            Json.asInt(map.get("height_px"), 0),
            Json.asDouble(map.get("origin_x_mm"), 0.0),
            Json.asDouble(map.get("origin_y_mm"), 0.0),
            Json.asDouble(map.get("physical_width_mm"), 0.0),
            Json.asDouble(map.get("physical_height_mm"), 0.0),
            Json.asDouble(map.get("dpi_scale"), 1.0),
            Json.asInt(map.get("refresh_hz"), 60),
            Json.asBoolean(map.get("primary"), false),
            Json.asBoolean(map.get("virtual_display"), false)
        );
    }
}

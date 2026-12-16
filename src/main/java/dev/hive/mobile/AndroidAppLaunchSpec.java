package dev.hive.mobile;

import dev.hive.util.Json;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Validated launch specification for pulling an Android app onto a desktop window via
 * {@code scrcpy --new-display --flex-display --start-app}.
 */
public record AndroidAppLaunchSpec(
    String deviceSerial,
    String packageName,
    int widthPx,
    int heightPx,
    int dpi,
    int maxFps,
    int bitrateMbps,
    boolean noVdDestroyContent,
    boolean turnScreenOff,
    boolean dryRun
) {
    private static final Pattern PACKAGE_RE = Pattern.compile(
        "^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$"
    );

    public AndroidAppLaunchSpec {
        if (!AndroidSafeAreaViewport.isValidAdbSerial(deviceSerial)) {
            throw new IllegalArgumentException("Invalid ADB device serial");
        }
        if (packageName == null || packageName.length() > 128 || !PACKAGE_RE.matcher(packageName).matches()) {
            throw new IllegalArgumentException("Invalid Android package name");
        }
        if (widthPx < 320 || widthPx > 4096 || heightPx < 320 || heightPx > 4096) {
            throw new IllegalArgumentException("VirtualDisplay dimensions must be in 320..4096");
        }
        if (dpi < 120 || dpi > 640) {
            throw new IllegalArgumentException("VirtualDisplay DPI must be in 120..640");
        }
        if (maxFps < 15 || maxFps > 120) {
            throw new IllegalArgumentException("maxFps must be in 15..120");
        }
        if (bitrateMbps < 2 || bitrateMbps > 60) {
            throw new IllegalArgumentException("bitrateMbps must be in 2..60");
        }
    }

    public static AndroidAppLaunchSpec fromMap(Map<String, Object> map) {
        if (map == null) {
            throw new IllegalArgumentException("Launch spec payload cannot be null");
        }
        return new AndroidAppLaunchSpec(
            Json.asString(map.get("device_serial"), "").trim(),
            Json.asString(map.get("package_name"), "").trim(),
            Json.asInt(map.get("width_px"), 1080),
            Json.asInt(map.get("height_px"), 1920),
            Json.asInt(map.get("dpi"), 420),
            Json.asInt(map.get("max_fps"), 60),
            Json.asInt(map.get("bitrate_mbps"), 12),
            Json.asBoolean(map.get("no_vd_destroy_content"), true),
            Json.asBoolean(map.get("turn_screen_off"), false),
            Json.asBoolean(map.get("dry_run"), true)
        );
    }
}

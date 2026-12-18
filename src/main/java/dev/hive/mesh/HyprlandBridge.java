package dev.hive.mesh;

import dev.hive.ipc.LayoutWindowSpec;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Pure Java 21 bridge for Hyprland monitor/client telemetry, Aquamarine command building,
 * and {@link GlobalSceneGraph} synchronization.
 */
public final class HyprlandBridge {
    private static final Pattern SIGNATURE_RE = Pattern.compile("^[A-Za-z0-9._-]{1,128}$");
    private static final Pattern OUTPUT_NAME_RE = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final double MM_PER_INCH = 25.4;
    private static final double LOGICAL_DPI = 96.0;

    private HyprlandBridge() {}

    public static boolean isValidSignature(String sig) {
        if (sig == null || sig.contains("..")) {
            return false;
        }
        return SIGNATURE_RE.matcher(sig).matches();
    }

    public static boolean isValidOutputName(String name) {
        if (name == null || name.contains("..")) {
            return false;
        }
        return OUTPUT_NAME_RE.matcher(name).matches();
    }

    public static List<MonitorRect> parseMonitorsJson(String nodeId, String hyprctlMonitorsJson) {
        String validNodeId = Security.validateNodeId(nodeId);
        if (hyprctlMonitorsJson == null || hyprctlMonitorsJson.isBlank()) {
            return List.of();
        }
        Object parsed = Json.parse(hyprctlMonitorsJson);
        if (!(parsed instanceof List<?> list)) {
            throw new IllegalArgumentException("Hyprland monitors JSON must be an array");
        }

        List<MonitorRect> rawMonitors = new ArrayList<>(list.size());
        boolean anyPrimary = false;
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> rawMap)) {
                continue;
            }
            Map<String, Object> m = toStringMap(rawMap);
            if (Json.asBoolean(m.get("disabled"), false)) {
                continue;
            }
            String name = Json.asString(m.get("name"), "").trim();
            if (name.isEmpty()) {
                continue;
            }
            int x = Json.asInt(m.get("x"), 0);
            int y = Json.asInt(m.get("y"), 0);
            int width = Json.asInt(m.get("width"), 0);
            int height = Json.asInt(m.get("height"), 0);
            if (width <= 0 || height <= 0) {
                continue;
            }
            int refreshHz = clampInt((int) Math.round(Json.asDouble(m.get("refreshRate"), 60.0)), 24, 240);
            double scale = clampDouble(Json.asDouble(m.get("scale"), 1.0), 0.5, 4.0);
            boolean focused = Json.asBoolean(m.get("focused"), false);
            if (focused) {
                anyPrimary = true;
            }

            double physW = Json.asDouble(m.get("physicalWidth"), 0.0);
            double physH = Json.asDouble(m.get("physicalHeight"), 0.0);
            if (!Double.isFinite(physW) || physW <= 0.0) {
                physW = (width / scale) * MM_PER_INCH / LOGICAL_DPI;
            }
            if (!Double.isFinite(physH) || physH <= 0.0) {
                physH = (height / scale) * MM_PER_INCH / LOGICAL_DPI;
            }
            double originXMm = (x / scale) * MM_PER_INCH / LOGICAL_DPI;
            double originYMm = (y / scale) * MM_PER_INCH / LOGICAL_DPI;

            String upperName = name.toUpperCase(Locale.ROOT);
            boolean virtualDisplay = upperName.startsWith("HEADLESS-") || upperName.startsWith("HIVE-VD-");

            rawMonitors.add(new MonitorRect(
                validNodeId,
                name,
                name,
                x,
                y,
                width,
                height,
                originXMm,
                originYMm,
                physW,
                physH,
                scale,
                refreshHz,
                focused,
                virtualDisplay
            ));
        }

        if (!anyPrimary && !rawMonitors.isEmpty()) {
            MonitorRect first = rawMonitors.get(0);
            rawMonitors.set(0, new MonitorRect(
                first.nodeId(),
                first.displayId(),
                first.name(),
                first.xPx(),
                first.yPx(),
                first.widthPx(),
                first.heightPx(),
                first.originXMm(),
                first.originYMm(),
                first.physicalWidthMm(),
                first.physicalHeightMm(),
                first.dpiScale(),
                first.refreshHz(),
                true,
                first.virtualDisplay()
            ));
        }

        return List.copyOf(rawMonitors);
    }

    public static long syncMonitorsToSceneGraph(
        String nodeId,
        String hyprctlMonitorsJson,
        GlobalSceneGraph sceneGraph
    ) {
        Objects.requireNonNull(sceneGraph, "sceneGraph");
        List<MonitorRect> monitors = parseMonitorsJson(nodeId, hyprctlMonitorsJson);
        return sceneGraph.updateNodeMonitors(nodeId, monitors);
    }

    public static List<LayoutWindowSpec> parseClientsJson(String nodeId, String hyprctlClientsJson) {
        String validNodeId = Security.validateNodeId(nodeId);
        if (hyprctlClientsJson == null || hyprctlClientsJson.isBlank()) {
            return List.of();
        }
        Object parsed = Json.parse(hyprctlClientsJson);
        if (!(parsed instanceof List<?> list)) {
            throw new IllegalArgumentException("Hyprland clients JSON must be an array");
        }

        List<LayoutWindowSpec> specs = new ArrayList<>(list.size());
        int fallbackIdx = 0;
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> rawMap)) {
                continue;
            }
            Map<String, Object> c = toStringMap(rawMap);
            if (!Json.asBoolean(c.get("mapped"), true)) {
                continue;
            }
            String address = Json.asString(c.get("address"), "").trim();
            String windowId = address.isEmpty() ? ("hypr-win-" + fallbackIdx++) : address;
            Object monObj = c.get("monitor");
            String monitorId;
            if (monObj instanceof Number n) {
                monitorId = String.valueOf(n.longValue());
            } else {
                monitorId = Json.asString(monObj, "").trim();
            }
            if (monitorId.isEmpty()) {
                monitorId = "0";
            }

            int workspaceId = 1;
            Object wsObj = c.get("workspace");
            if (wsObj instanceof Map<?, ?> wsRaw) {
                Map<String, Object> wsMap = toStringMap(wsRaw);
                workspaceId = Json.asInt(wsMap.get("id"), 1);
            }
            workspaceId = clampInt(workspaceId, LayoutWindowSpec.MIN_WORKSPACE_ID, LayoutWindowSpec.MAX_WORKSPACE_ID);

            boolean floating = Json.asBoolean(c.get("floating"), false);
            Object fsRaw = c.get("fullscreen");
            boolean fullscreen = (fsRaw instanceof Number n)
                ? (n.intValue() != 0)
                : Json.asBoolean(fsRaw, false);

            long rawPid = Json.asLong(c.get("pid"), 0L);
            long clampedPid = Math.max(0L, Math.min(0xFFFF_FFFFL, rawPid));

            specs.add(new LayoutWindowSpec(
                windowId,
                validNodeId,
                monitorId,
                workspaceId,
                false,
                floating,
                fullscreen,
                clampedPid,
                false
            ));
        }
        return List.copyOf(specs);
    }

    public static String buildHeadlessCreateCommand(String outputName) {
        if (!isValidOutputName(outputName)) {
            throw new IllegalArgumentException("Invalid Hyprland output name: " + outputName);
        }
        return "output create headless " + outputName;
    }

    public static String buildHeadlessRemoveCommand(String outputName) {
        if (!isValidOutputName(outputName)) {
            throw new IllegalArgumentException("Invalid Hyprland output name: " + outputName);
        }
        return "output remove " + outputName;
    }

    public static String buildMonitorRuleCommand(
        String outputName,
        int width,
        int height,
        int refreshHz,
        double scale
    ) {
        if (!isValidOutputName(outputName)) {
            throw new IllegalArgumentException("Invalid Hyprland output name: " + outputName);
        }
        if (width < 320 || width > 7680 || height < 240 || height > 4320) {
            throw new IllegalArgumentException("Monitor dimensions out of bounds");
        }
        if (refreshHz < 24 || refreshHz > 240) {
            throw new IllegalArgumentException("Refresh rate must be in 24..240 Hz");
        }
        if (!Double.isFinite(scale) || scale < 0.5 || scale > 4.0) {
            throw new IllegalArgumentException("Monitor scale must be in 0.5..4.0");
        }
        return String.format(
            Locale.ROOT,
            "keyword monitor %s,%dx%d@%d,auto,%.2f",
            outputName,
            width,
            height,
            refreshHz,
            scale
        );
    }

    public static boolean shouldDelegateTilingToHyprland(Map<String, Object> probeResp) {
        if (probeResp == null) {
            return false;
        }
        return Json.asBoolean(probeResp.get("hyprland_active"), false);
    }

    public static Map<String, Object> buildLocalPlatformSnapshot(Map<String, Object> nativeProbeOrNull) {
        String osName = System.getProperty("os.name", "unknown");
        boolean isLinux = osName.toLowerCase(Locale.ROOT).contains("linux");
        boolean hyprActive = shouldDelegateTilingToHyprland(nativeProbeOrNull);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("os", osName);
        out.put("is_linux", isLinux);
        out.put("hyprland_active", hyprActive);
        out.put("delegate_wm_to_hyprland", hyprActive);
        if (nativeProbeOrNull != null) {
            out.put("native_probe", Map.copyOf(nativeProbeOrNull));
        }
        return Map.copyOf(out);
    }

    private static Map<String, Object> toStringMap(Map<?, ?> raw) {
        Map<String, Object> out = new LinkedHashMap<>(raw.size());
        for (Map.Entry<?, ?> entry : raw.entrySet()) {
            if (entry.getKey() != null) {
                out.put(String.valueOf(entry.getKey()), entry.getValue());
            }
        }
        return out;
    }

    private static int clampInt(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static double clampDouble(double value, double min, double max) {
        if (!Double.isFinite(value)) {
            return min;
        }
        return Math.max(min, Math.min(max, value));
    }
}

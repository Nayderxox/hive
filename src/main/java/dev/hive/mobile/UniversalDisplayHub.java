package dev.hive.mobile;

import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import dev.hive.security.Security;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Thread-safe coordinator for Milestone 5.3 universal display sinks:
 * iOS/iPadOS ({@code usbmuxd} + VideoToolbox) and zero-install self-hosted browser
 * {@code WebCodecs} thin display clients.
 */
public final class UniversalDisplayHub {
    public static final int MAX_APPLE_DEVICES = 16;
    public static final int MAX_WEB_CLIENTS = 16;
    public static final int MAX_PENDING_JOIN_TOKENS = 64;
    public static final long JOIN_TOKEN_TTL_NANOS = 120_000_000_000L;

    public static final List<String> PREFERRED_CODECS = List.of(
        "hvc1.1.6.L120.90",
        "avc1.640028",
        "av01.0.08M.08",
        "vp09.00.10.08",
        "canvas-2d-fallback"
    );

    private record PlacedApple(AppleDeviceSpec spec, double originXMm, double originYMm) {}

    private record PlacedWeb(WebCodecsDisplaySpec spec, double originXMm, double originYMm) {}

    private final Supplier<NativeEngineSupervisor> supervisorSupplier;
    private final LongSupplier nanoClock;
    private final Map<String, PlacedApple> appleDevices = new LinkedHashMap<>();
    private final Map<String, PlacedWeb> webClients = new LinkedHashMap<>();
    private final Map<String, Long> joinTokens = new LinkedHashMap<>();

    public UniversalDisplayHub(Supplier<NativeEngineSupervisor> supervisorSupplier) {
        this(supervisorSupplier, System::nanoTime);
    }

    public UniversalDisplayHub(
        Supplier<NativeEngineSupervisor> supervisorSupplier,
        LongSupplier nanoClock
    ) {
        this.supervisorSupplier = supervisorSupplier == null ? () -> null : supervisorSupplier;
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
    }

    public static String selectBestWebCodecsProfile(List<String> browserSupportedCodecs) {
        if (browserSupportedCodecs == null || browserSupportedCodecs.isEmpty()) {
            return "canvas-2d-fallback";
        }
        for (String preferred : PREFERRED_CODECS) {
            for (String candidate : browserSupportedCodecs) {
                if (preferred.equals(candidate)) {
                    return preferred;
                }
            }
        }
        for (String candidate : browserSupportedCodecs) {
            if (WebCodecsDisplaySpec.isValidCodecString(candidate)) {
                return candidate;
            }
        }
        return "canvas-2d-fallback";
    }

    public synchronized String issueJoinToken() {
        long now = nanoClock.getAsLong();
        pruneExpiredTokens(now);
        if (joinTokens.size() >= MAX_PENDING_JOIN_TOKENS) {
            Iterator<String> it = joinTokens.keySet().iterator();
            if (it.hasNext()) {
                it.next();
                it.remove();
            }
        }
        String token = Security.randomHex(32);
        joinTokens.put(token, now + JOIN_TOKEN_TTL_NANOS);
        return token;
    }

    public synchronized boolean consumeJoinToken(String candidate) {
        long now = nanoClock.getAsLong();
        pruneExpiredTokens(now);
        if (candidate == null || candidate.length() != 64) {
            return false;
        }
        byte[] candidateBytes = candidate.getBytes(StandardCharsets.UTF_8);
        String matchedKey = null;
        for (String stored : joinTokens.keySet()) {
            byte[] storedBytes = stored.getBytes(StandardCharsets.UTF_8);
            if (MessageDigest.isEqual(storedBytes, candidateBytes)) {
                matchedKey = stored;
            }
        }
        if (matchedKey == null) {
            return false;
        }
        Long expiresAt = joinTokens.remove(matchedKey);
        return expiresAt != null && now <= expiresAt;
    }

    private void pruneExpiredTokens(long now) {
        joinTokens.entrySet().removeIf(entry -> now > entry.getValue());
    }

    public synchronized Map<String, Object> registerAppleDevice(
        AppleDeviceSpec spec,
        double originXMm,
        double originYMm,
        GlobalSceneGraph sceneGraph
    ) throws IOException {
        Objects.requireNonNull(spec, "spec");
        if (!appleDevices.containsKey(spec.udid()) && appleDevices.size() >= MAX_APPLE_DEVICES) {
            throw new IllegalStateException("Apple device registry capacity reached");
        }
        NativeEngineSupervisor supervisor = supervisorSupplier.get();
        if (supervisor != null) {
            supervisor.registerAppleDeviceSession(spec.toMap());
        }
        appleDevices.put(spec.udid(), new PlacedApple(spec, originXMm, originYMm));
        if (sceneGraph != null) {
            syncNodeMonitors(spec.nodeId(), sceneGraph);
        }
        Map<String, Object> out = new LinkedHashMap<>(spec.toMap());
        out.put("stream_width_px", spec.streamWidthPx());
        out.put("stream_height_px", spec.streamHeightPx());
        out.put("physical_width_mm", spec.physicalWidthMm());
        out.put("physical_height_mm", spec.physicalHeightMm());
        out.put("origin_x_mm", originXMm);
        out.put("origin_y_mm", originYMm);
        return Collections.unmodifiableMap(out);
    }

    public synchronized Map<String, Object> removeAppleDevice(
        String udid,
        GlobalSceneGraph sceneGraph
    ) {
        if (!AppleDeviceSpec.isValidUdid(udid)) {
            throw new IllegalArgumentException("Invalid Apple UDID");
        }
        PlacedApple removed = appleDevices.remove(udid);
        if (removed != null && sceneGraph != null) {
            syncNodeMonitors(removed.spec().nodeId(), sceneGraph);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("udid", udid);
        out.put("removed", removed != null);
        return Collections.unmodifiableMap(out);
    }

    public synchronized Map<String, Object> registerWebClient(
        WebCodecsDisplaySpec spec,
        double originXMm,
        double originYMm,
        GlobalSceneGraph sceneGraph
    ) throws IOException {
        Objects.requireNonNull(spec, "spec");
        if (!webClients.containsKey(spec.clientId()) && webClients.size() >= MAX_WEB_CLIENTS) {
            throw new IllegalStateException("WebCodecs client registry capacity reached");
        }
        NativeEngineSupervisor supervisor = supervisorSupplier.get();
        if (supervisor != null) {
            supervisor.registerWebCodecsClient(spec.toMap());
        }
        webClients.put(spec.clientId(), new PlacedWeb(spec, originXMm, originYMm));
        if (sceneGraph != null) {
            syncNodeMonitors(spec.nodeId(), sceneGraph);
        }
        Map<String, Object> out = new LinkedHashMap<>(spec.toMap());
        out.put("stream_width_px", spec.streamWidthPx());
        out.put("stream_height_px", spec.streamHeightPx());
        out.put("physical_width_mm", spec.physicalWidthMm());
        out.put("physical_height_mm", spec.physicalHeightMm());
        out.put("origin_x_mm", originXMm);
        out.put("origin_y_mm", originYMm);
        return Collections.unmodifiableMap(out);
    }

    public synchronized Map<String, Object> removeWebClient(
        String clientId,
        GlobalSceneGraph sceneGraph
    ) {
        if (!WebCodecsDisplaySpec.isValidClientId(clientId)) {
            throw new IllegalArgumentException("Invalid WebCodecs client_id");
        }
        PlacedWeb removed = webClients.remove(clientId);
        if (removed != null && sceneGraph != null) {
            syncNodeMonitors(removed.spec().nodeId(), sceneGraph);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("client_id", clientId);
        out.put("removed", removed != null);
        return Collections.unmodifiableMap(out);
    }

    private void syncNodeMonitors(String nodeId, GlobalSceneGraph sceneGraph) {
        List<MonitorRect> rects = new ArrayList<>();
        for (PlacedApple placed : appleDevices.values()) {
            if (nodeId.equals(placed.spec().nodeId())) {
                rects.add(placed.spec().toMonitorRect(placed.originXMm(), placed.originYMm()));
            }
        }
        for (PlacedWeb placed : webClients.values()) {
            if (nodeId.equals(placed.spec().nodeId())) {
                rects.add(placed.spec().toMonitorRect(placed.originXMm(), placed.originYMm()));
            }
        }
        if (rects.isEmpty()) {
            sceneGraph.removeNode(nodeId);
        } else {
            sceneGraph.updateNodeMonitors(nodeId, rects);
        }
    }

    public synchronized Map<String, Object> snapshot() {
        pruneExpiredTokens(nanoClock.getAsLong());
        List<Map<String, Object>> appleList = new ArrayList<>(appleDevices.size());
        for (PlacedApple placed : appleDevices.values()) {
            AppleDeviceSpec spec = placed.spec();
            Map<String, Object> row = new LinkedHashMap<>(spec.toMap());
            row.put("stream_width_px", spec.streamWidthPx());
            row.put("stream_height_px", spec.streamHeightPx());
            row.put("physical_width_mm", spec.physicalWidthMm());
            row.put("physical_height_mm", spec.physicalHeightMm());
            row.put("origin_x_mm", placed.originXMm());
            row.put("origin_y_mm", placed.originYMm());
            appleList.add(Collections.unmodifiableMap(row));
        }
        List<Map<String, Object>> webList = new ArrayList<>(webClients.size());
        for (PlacedWeb placed : webClients.values()) {
            WebCodecsDisplaySpec spec = placed.spec();
            Map<String, Object> row = new LinkedHashMap<>(spec.toMap());
            row.put("stream_width_px", spec.streamWidthPx());
            row.put("stream_height_px", spec.streamHeightPx());
            row.put("physical_width_mm", spec.physicalWidthMm());
            row.put("physical_height_mm", spec.physicalHeightMm());
            row.put("origin_x_mm", placed.originXMm());
            row.put("origin_y_mm", placed.originYMm());
            webList.add(Collections.unmodifiableMap(row));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("apple_devices", Collections.unmodifiableList(appleList));
        out.put("web_clients", Collections.unmodifiableList(webList));
        out.put("preferred_codecs", PREFERRED_CODECS);
        out.put("pending_join_tokens", joinTokens.size());
        return Collections.unmodifiableMap(out);
    }
}

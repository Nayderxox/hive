package dev.hive.mesh;

import dev.hive.config.ScreenEdge;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Thread-safe physical-millimeter canvas of all displays across the Hive Fabric mesh.
 */
public final class GlobalSceneGraph {
    public static final double EDGE_TOLERANCE_MM = 15.0;
    public static final int MAX_MONITORS_PER_NODE = 32;
    public static final int MAX_NODES = 64;

    public record EdgeCrossingResult(
        String targetNodeId,
        String targetDisplayId,
        int targetXPx,
        int targetYPx,
        double targetPhysicalMm
    ) {}

    private final Map<String, List<MonitorRect>> monitorsByNode = new LinkedHashMap<>();
    private long revision = 0L;

    public synchronized long getRevision() {
        return revision;
    }

    public synchronized long updateNodeMonitors(String nodeId, List<MonitorRect> monitors) {
        String validId = Security.validateNodeId(nodeId);
        Objects.requireNonNull(monitors, "monitors");
        if (monitors.size() > MAX_MONITORS_PER_NODE) {
            throw new IllegalArgumentException("Too many monitors for node (max " + MAX_MONITORS_PER_NODE + ")");
        }
        List<MonitorRect> copy = new ArrayList<>(monitors.size());
        for (MonitorRect rect : monitors) {
            Objects.requireNonNull(rect, "monitor");
            if (!validId.equals(rect.nodeId())) {
                throw new IllegalArgumentException("MonitorRect node_id mismatch: expected " + validId);
            }
            copy.add(rect);
        }
        monitorsByNode.put(validId, copy);
        revision++;
        return revision;
    }

    public synchronized long removeNode(String nodeId) {
        String validId = Security.validateNodeId(nodeId);
        if (monitorsByNode.remove(validId) != null) {
            revision++;
        }
        return revision;
    }

    public synchronized List<MonitorRect> allMonitorsSnapshot() {
        List<MonitorRect> out = new ArrayList<>();
        for (List<MonitorRect> list : monitorsByNode.values()) {
            out.addAll(list);
        }
        return out;
    }

    public synchronized Optional<EdgeCrossingResult> resolveEdgeCrossing(
        String srcNodeId,
        String srcDisplayId,
        ScreenEdge edge,
        double normalizedPosAlongEdge
    ) {
        Objects.requireNonNull(srcNodeId, "srcNodeId");
        Objects.requireNonNull(srcDisplayId, "srcDisplayId");
        Objects.requireNonNull(edge, "edge");

        MonitorRect src = findMonitor(srcNodeId, srcDisplayId);
        if (src == null) {
            return Optional.empty();
        }

        double norm = clamp01(normalizedPosAlongEdge);
        boolean horizontalExit = edge == ScreenEdge.LEFT || edge == ScreenEdge.RIGHT;
        double exitEdgeMm;
        double posMm;
        if (edge == ScreenEdge.RIGHT) {
            exitEdgeMm = src.originXMm() + src.physicalWidthMm();
            posMm = src.originYMm() + norm * src.physicalHeightMm();
        } else if (edge == ScreenEdge.LEFT) {
            exitEdgeMm = src.originXMm();
            posMm = src.originYMm() + norm * src.physicalHeightMm();
        } else if (edge == ScreenEdge.DOWN) {
            exitEdgeMm = src.originYMm() + src.physicalHeightMm();
            posMm = src.originXMm() + norm * src.physicalWidthMm();
        } else {
            exitEdgeMm = src.originYMm();
            posMm = src.originXMm() + norm * src.physicalWidthMm();
        }

        MonitorRect best = null;
        double bestSpanDist = Double.MAX_VALUE;
        double bestEdgeGap = Double.MAX_VALUE;

        for (List<MonitorRect> list : monitorsByNode.values()) {
            for (MonitorRect cand : list) {
                if (cand.nodeId().equals(srcNodeId) && cand.displayId().equals(srcDisplayId)) {
                    continue;
                }
                double candFacingMm = switch (edge) {
                    case RIGHT -> cand.originXMm();
                    case LEFT -> cand.originXMm() + cand.physicalWidthMm();
                    case DOWN -> cand.originYMm();
                    case UP -> cand.originYMm() + cand.physicalHeightMm();
                };
                double edgeGap = Math.abs(candFacingMm - exitEdgeMm);
                if (edgeGap > EDGE_TOLERANCE_MM) {
                    continue;
                }
                double spanStart = horizontalExit ? cand.originYMm() : cand.originXMm();
                double spanLen = horizontalExit ? cand.physicalHeightMm() : cand.physicalWidthMm();
                double spanEnd = spanStart + spanLen;
                double spanDist = posMm < spanStart ? (spanStart - posMm) : (posMm > spanEnd ? (posMm - spanEnd) : 0.0);

                if (best == null
                    || spanDist < bestSpanDist - 1e-6
                    || (Math.abs(spanDist - bestSpanDist) <= 1e-6 && edgeGap < bestEdgeGap)) {
                    best = cand;
                    bestSpanDist = spanDist;
                    bestEdgeGap = edgeGap;
                }
            }
        }

        if (best == null) {
            return Optional.empty();
        }

        if (horizontalExit) {
            double clampedMm = Math.max(best.originYMm(), Math.min(best.originYMm() + best.physicalHeightMm(), posMm));
            double targetNorm = (clampedMm - best.originYMm()) / best.physicalHeightMm();
            int targetXPx = edge == ScreenEdge.RIGHT ? 0 : best.widthPx() - 1;
            int targetYPx = clampInt((int) Math.round(targetNorm * best.heightPx()), 0, best.heightPx() - 1);
            return Optional.of(new EdgeCrossingResult(best.nodeId(), best.displayId(), targetXPx, targetYPx, clampedMm));
        }

        double clampedMm = Math.max(best.originXMm(), Math.min(best.originXMm() + best.physicalWidthMm(), posMm));
        double targetNorm = (clampedMm - best.originXMm()) / best.physicalWidthMm();
        int targetXPx = clampInt((int) Math.round(targetNorm * best.widthPx()), 0, best.widthPx() - 1);
        int targetYPx = edge == ScreenEdge.DOWN ? 0 : best.heightPx() - 1;
        return Optional.of(new EdgeCrossingResult(best.nodeId(), best.displayId(), targetXPx, targetYPx, clampedMm));
    }

    public synchronized Map<String, Object> toMap() {
        Map<String, Object> nodesMap = new LinkedHashMap<>();
        for (var entry : monitorsByNode.entrySet()) {
            List<Map<String, Object>> rects = new ArrayList<>(entry.getValue().size());
            for (MonitorRect rect : entry.getValue()) {
                rects.add(rect.toMap());
            }
            nodesMap.put(entry.getKey(), rects);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("revision", revision);
        out.put("nodes", nodesMap);
        return out;
    }

    public synchronized void mergeRemoteSnapshot(Map<String, Object> remote) {
        if (remote == null) {
            return;
        }
        long remoteRevision = Json.asLong(remote.get("revision"), -1L);
        if (remoteRevision <= this.revision) {
            return;
        }
        Map<String, Object> nodesRaw = Json.asMap(remote.get("nodes"));
        Map<String, List<MonitorRect>> next = new LinkedHashMap<>();
        for (var entry : nodesRaw.entrySet()) {
            if (next.size() >= MAX_NODES) {
                break;
            }
            String validId = Security.validateNodeId(entry.getKey());
            Object val = entry.getValue();
            if (!(val instanceof List<?> rawList)) {
                continue;
            }
            if (rawList.size() > MAX_MONITORS_PER_NODE) {
                continue;
            }
            List<MonitorRect> rects = new ArrayList<>(rawList.size());
            for (Object item : rawList) {
                Map<String, Object> itemMap = Json.asMap(item);
                if (itemMap != null) {
                    MonitorRect rect = MonitorRect.fromMap(itemMap);
                    if (!validId.equals(rect.nodeId())) {
                        continue;
                    }
                    rects.add(rect);
                }
            }
            next.put(validId, rects);
        }
        monitorsByNode.clear();
        monitorsByNode.putAll(next);
        this.revision = remoteRevision;
    }

    private MonitorRect findMonitor(String nodeId, String displayId) {
        List<MonitorRect> list = monitorsByNode.get(nodeId);
        if (list == null) {
            return null;
        }
        for (MonitorRect rect : list) {
            if (rect.displayId().equals(displayId)) {
                return rect;
            }
        }
        return null;
    }

    private static double clamp01(double value) {
        if (!Double.isFinite(value)) {
            return 0.0;
        }
        return Math.max(0.0, Math.min(1.0, value));
    }

    private static int clampInt(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }
}

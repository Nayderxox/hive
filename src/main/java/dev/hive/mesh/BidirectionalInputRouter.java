package dev.hive.mesh;

import dev.hive.config.ScreenEdge;
import dev.hive.ipc.InputEvent;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.security.Security;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Coordinates bidirectional KVM focus transitions across {@link GlobalSceneGraph}
 * and dispatches sink/capture target changes to {@link NativeEngineSupervisor}.
 */
public final class BidirectionalInputRouter {
    private final String localNodeId;
    private final GlobalSceneGraph sceneGraph;
    private final boolean dryRun;

    private String activeNodeId;
    private String activeDisplayId;
    private String localMode = "idle";
    private long transitionCount = 0L;

    public BidirectionalInputRouter(
        String localNodeId,
        GlobalSceneGraph sceneGraph,
        boolean dryRun
    ) {
        this(localNodeId, "display-1", sceneGraph, dryRun);
    }

    public BidirectionalInputRouter(
        String localNodeId,
        String initialDisplayId,
        GlobalSceneGraph sceneGraph,
        boolean dryRun
    ) {
        this.localNodeId = Security.validateNodeId(localNodeId);
        this.sceneGraph = Objects.requireNonNull(sceneGraph, "sceneGraph");
        this.dryRun = dryRun;
        this.activeNodeId = this.localNodeId;
        this.activeDisplayId = Security.validateCliLabel(initialDisplayId, "initialDisplayId", false);
    }

    public synchronized Optional<GlobalSceneGraph.EdgeCrossingResult> handleEdgeHit(
        String srcNodeId,
        String srcDisplayId,
        ScreenEdge edge,
        double normalizedPosAlongEdge
    ) throws IOException {
        return handleEdgeHit(srcNodeId, srcDisplayId, edge, normalizedPosAlongEdge, null);
    }

    public synchronized Optional<GlobalSceneGraph.EdgeCrossingResult> handleEdgeHit(
        String srcNodeId,
        String srcDisplayId,
        ScreenEdge edge,
        double normalizedPosAlongEdge,
        NativeEngineSupervisor supervisor
    ) throws IOException {
        Optional<GlobalSceneGraph.EdgeCrossingResult> crossing = sceneGraph.resolveEdgeCrossing(
            srcNodeId,
            srcDisplayId,
            edge,
            normalizedPosAlongEdge
        );
        if (crossing.isEmpty()) {
            return Optional.empty();
        }
        GlobalSceneGraph.EdgeCrossingResult target = crossing.get();
        this.activeNodeId = target.targetNodeId();
        this.activeDisplayId = target.targetDisplayId();
        this.localMode = localNodeId.equals(this.activeNodeId) ? "idle" : "capture";
        this.transitionCount++;

        if (supervisor != null) {
            supervisor.setInputTarget(this.activeNodeId, this.activeDisplayId, this.localMode, dryRun);
        }
        return crossing;
    }

    public synchronized void activateSink(
        String sourceNodeId,
        String displayId,
        NativeEngineSupervisor supervisor
    ) throws IOException {
        String validSource = Security.validateNodeId(sourceNodeId);
        String validDisplayId = Security.validateCliLabel(displayId, "displayId", false);
        if (validDisplayId.indexOf('"') >= 0 || validDisplayId.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("displayId cannot contain quotes or backslashes");
        }
        this.activeNodeId = localNodeId;
        this.activeDisplayId = validDisplayId;
        this.localMode = "sink";
        this.transitionCount++;
        if (supervisor != null) {
            supervisor.setInputTarget(validSource, validDisplayId, "sink", dryRun);
        }
    }

    public synchronized void setIdle(NativeEngineSupervisor supervisor) throws IOException {
        this.activeNodeId = localNodeId;
        this.localMode = "idle";
        this.transitionCount++;
        if (supervisor != null) {
            supervisor.setInputTarget(this.activeNodeId, this.activeDisplayId, "idle", dryRun);
        }
    }

    public synchronized boolean routeLocalOrRemoteEvent(
        InputEvent event,
        boolean requireAck,
        NativeEngineSupervisor supervisor
    ) throws IOException {
        Objects.requireNonNull(event, "event");
        if (supervisor == null) {
            return false;
        }
        return supervisor.sendInputEvent(event, requireAck);
    }

    public synchronized Map<String, Object> getStateSnapshot() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("local_node_id", localNodeId);
        map.put("active_node_id", activeNodeId);
        map.put("active_display_id", activeDisplayId);
        map.put("local_mode", localMode);
        map.put("transition_count", transitionCount);
        map.put("dry_run", dryRun);
        return map;
    }
}

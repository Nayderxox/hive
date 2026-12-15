package dev.hive.ipc;

/**
 * Lifecycle states for the supervised {@code hive-engine} native sidecar.
 */
public enum EngineState {
    STOPPED,
    STARTING,
    READY,
    DEGRADED,
    FAILED
}

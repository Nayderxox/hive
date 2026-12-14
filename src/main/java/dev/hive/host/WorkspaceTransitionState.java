package dev.hive.host;

/** Explicit lifecycle states for host workspace mode transitions (Standalone / Extend / KVM). */
public enum WorkspaceTransitionState {
    IDLE("idle"),
    TRANSITIONING("transitioning"),
    OPERATIONAL("operational"),
    FAILED("failed"),
    RECOVERING("recovering");

    private final String wireValue;

    WorkspaceTransitionState(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }
}

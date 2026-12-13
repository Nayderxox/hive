package dev.hive.config;

import java.util.Locale;

/** Mutually exclusive workspace interaction modes between Windows host and macOS satellite. */
public enum WorkspaceMode {
    STANDALONE("standalone"),
    EXTEND("extend"),
    KVM("kvm");

    private final String wireValue;

    WorkspaceMode(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public static WorkspaceMode fromWire(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("Workspace mode cannot be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        for (WorkspaceMode m : values()) {
            if (m.wireValue.equals(norm)) {
                return m;
            }
        }
        throw new IllegalArgumentException("Invalid workspace mode: " + raw);
    }
}

package dev.hive.config;

import java.util.Locale;

/** Execution role for a Hive node. */
public enum NodeRole {
    HOST("host"),
    SATELLITE("satellite"),
    PEER("peer");

    private final String wireValue;

    NodeRole(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public static NodeRole fromWire(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("role cannot be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        for (NodeRole r : values()) {
            if (r.wireValue.equals(norm)) {
                return r;
            }
        }
        throw new IllegalArgumentException("Invalid role (expected 'host', 'satellite', or 'peer'): " + raw);
    }
}

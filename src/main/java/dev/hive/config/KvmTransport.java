package dev.hive.config;

import java.util.Locale;

/**
 * Transport mode for KVM input routing between host and satellite.
 */
public enum KvmTransport {
    AUTO("auto"),
    NATIVE_UDP("native_udp"),
    DESKFLOW_SSH("deskflow_ssh");

    private final String wireValue;

    KvmTransport(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public static KvmTransport fromWire(String raw) {
        if (raw == null || raw.isBlank()) {
            return AUTO;
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        for (KvmTransport val : values()) {
            if (val.wireValue.equals(norm)) {
                return val;
            }
        }
        throw new IllegalArgumentException("Invalid kvm_transport: " + raw);
    }
}

package dev.hive.config;

import java.util.Locale;

/** Supported macOS microphone transport backends. */
public enum MicBackend {
    LONGCABLE("longcable"),
    MICBRIDGE("micbridge");

    private final String wireValue;

    MicBackend(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public static MicBackend fromWire(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("mic_backend cannot be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        for (MicBackend b : values()) {
            if (b.wireValue.equals(norm)) {
                return b;
            }
        }
        throw new IllegalArgumentException("mic_backend must be 'longcable' or 'micbridge'");
    }
}

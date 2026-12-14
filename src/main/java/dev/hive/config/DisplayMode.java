package dev.hive.config;

import java.util.Locale;

/** Moonlight display presentation mode on macOS. */
public enum DisplayMode {
    FULLSCREEN("fullscreen"),
    WINDOWED("windowed"),
    BORDERLESS("borderless");

    private final String wireValue;

    DisplayMode(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public static DisplayMode fromWire(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("display_mode cannot be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        for (DisplayMode m : values()) {
            if (m.wireValue.equals(norm)) {
                return m;
            }
        }
        throw new IllegalArgumentException("Invalid display_mode: " + raw);
    }
}

package dev.hive.config;

import java.util.Locale;

/** Physical position of the macOS screen relative to the Windows primary display for Deskflow KVM. */
public enum ScreenEdge {
    LEFT("left"),
    RIGHT("right"),
    UP("up"),
    DOWN("down");

    private final String wireValue;

    ScreenEdge(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }

    public ScreenEdge opposite() {
        return switch (this) {
            case LEFT -> RIGHT;
            case RIGHT -> LEFT;
            case UP -> DOWN;
            case DOWN -> UP;
        };
    }

    /** Parses wire or UI edge strings, mapping {@code top -> UP} and {@code bottom -> DOWN}. */
    public static ScreenEdge fromWire(String raw) {
        if (raw == null) {
            throw new IllegalArgumentException("mac_screen_edge cannot be null");
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT);
        return switch (norm) {
            case "left" -> LEFT;
            case "right" -> RIGHT;
            case "up", "top" -> UP;
            case "down", "bottom" -> DOWN;
            default -> throw new IllegalArgumentException("Invalid mac_screen_edge: " + raw);
        };
    }
}

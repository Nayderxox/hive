package dev.hive.host;

/** Explicit lifecycle states for macOS microphone bridging (Longcable USB/IP or MicBridge). */
public enum MicState {
    DISCONNECTED("disconnected"),
    CONNECTING("connecting"),
    WAITING_FOR_SHARING("waiting_for_sharing"),
    WAITING_FOR_DEVICE("waiting_for_device"),
    ATTACHING("attaching"),
    ACTIVE("active"),
    DISCONNECTING("disconnecting"),
    FAILED("failed");

    private final String wireValue;

    MicState(String wireValue) {
        this.wireValue = wireValue;
    }

    public String wireValue() {
        return wireValue;
    }
}

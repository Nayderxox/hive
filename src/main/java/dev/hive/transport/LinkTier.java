package dev.hive.transport;

/** Ordered transport link tiers from fastest/lowest-latency USB4 P2P down to overlay networks. */
public enum LinkTier {
    USB4_P2P(1, "usb4_p2p"),
    WIRED_LAN(2, "wired_lan"),
    WIFI_LAN(3, "wifi_lan"),
    TAILSCALE(4, "tailscale"),
    UNKNOWN(5, "unknown");

    private final int priority;
    private final String wireValue;

    LinkTier(int priority, String wireValue) {
        this.priority = priority;
        this.wireValue = wireValue;
    }

    public int priority() {
        return priority;
    }

    public String wireValue() {
        return wireValue;
    }
}

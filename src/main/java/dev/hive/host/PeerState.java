package dev.hive.host;

import java.util.LinkedHashMap;
import java.util.Map;

/** Live status snapshot for the paired macOS satellite peer. */
public final class PeerState {
    public String nodeName = "";
    public String ip = "";
    public int rpcPort = 47821;
    public int benchPort = 47823;
    public double lastSeen = 0.0;
    public Map<String, Object> satelliteInfo = new LinkedHashMap<>();

    public PeerState(String initialIp) {
        this.ip = initialIp != null ? initialIp : "";
    }

    public boolean isOnline() {
        return ip != null && !ip.isEmpty() && ((System.currentTimeMillis() / 1000.0) - lastSeen) < 12.0;
    }
}

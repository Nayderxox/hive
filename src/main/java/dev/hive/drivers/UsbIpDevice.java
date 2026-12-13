package dev.hive.drivers;

import java.util.LinkedHashMap;
import java.util.Map;

/** Represents a remote USB/IP device exported by macOS Longcable. */
public final class UsbIpDevice {
    public final String busid;
    public String description;
    public final String vidPid;
    public Integer attachedPort;

    public UsbIpDevice(String busid, String description, String vidPid, Integer attachedPort) {
        this.busid = busid;
        this.description = description;
        this.vidPid = vidPid != null ? vidPid : "";
        this.attachedPort = attachedPort;
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("busid", busid);
        map.put("description", description);
        map.put("vid_pid", vidPid);
        map.put("attached_port", attachedPort);
        return map;
    }
}

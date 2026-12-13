package dev.hive.drivers;

import java.util.LinkedHashMap;
import java.util.Map;

/** Immutable representation of a remote USB/IP device exported by macOS Longcable. */
public record UsbIpDevice(
    String busid,
    String description,
    String vidPid,
    Integer attachedPort
) {
    public UsbIpDevice {
        busid = busid != null ? busid : "";
        description = description != null ? description : "";
        vidPid = vidPid != null ? vidPid : "";
    }

    public UsbIpDevice withAttachedPort(Integer port) {
        return new UsbIpDevice(busid, description, vidPid, port);
    }

    public UsbIpDevice withDescription(String newDescription) {
        return new UsbIpDevice(busid, newDescription, vidPid, attachedPort);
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

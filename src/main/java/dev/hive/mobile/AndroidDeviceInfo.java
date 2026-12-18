package dev.hive.mobile;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Parsed metadata for a connected Android device reported by {@code adb devices -l}.
 */
public record AndroidDeviceInfo(
    String serial,
    String state,
    String model,
    String product,
    String transportId,
    boolean usbConnected
) {
    public AndroidDeviceInfo {
        Objects.requireNonNull(serial, "serial");
        Objects.requireNonNull(state, "state");
        model = model == null ? "" : model;
        product = product == null ? "" : product;
        transportId = transportId == null ? "" : transportId;
    }

    public Map<String, Object> toMap() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("serial", serial);
        out.put("state", state);
        out.put("model", model);
        out.put("product", product);
        out.put("transport_id", transportId);
        out.put("usb_connected", usbConnected);
        return Collections.unmodifiableMap(out);
    }
}

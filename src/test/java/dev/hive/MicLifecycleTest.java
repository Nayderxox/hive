package dev.hive;

import dev.hive.config.HiveConfig;
import dev.hive.config.MicBackend;
import dev.hive.config.NodeRole;
import dev.hive.host.HiveHost;
import dev.hive.host.HostTestFactory;
import dev.hive.host.MicState;
import dev.hive.host.MicUsbController;
import dev.hive.satellite.SatelliteMediaController;
import dev.hive.transfer.FileTransferService;
import dev.hive.util.Json;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Regression tests for microphone lifecycle states, prerequisite distinction, RPC propagation, and cleanup. */
class MicLifecycleTest {
    private static final String TEST_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String USBIP_WITH_MIC = """
        Exportable USB devices
        ======================
        - 10.0.0.9
            2-1    : Generic : Longcable Virtual Mic (1209:0001)
                   : /macos/virtual/longcable-mic
        """;
    private static final String USBIP_OTHER_DEVICE = """
        Exportable USB devices
        ======================
        - 10.0.0.9
            1-3    : Generic : USB Keyboard (0458:706e)
        """;
    private static final String USBIP_PORT_ATTACHED = """
        Imported USB devices
        ====================
        Port 01: <Port in Use> at Full Speed(12Mbps)
               2-1 -> usbip://10.0.0.9:3240/2-1
        """;

    private static HiveConfig hostConfig(MicBackend backend) {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);
        cfg.setPeerIp("10.0.0.9");
        cfg.setMicBackend(backend);
        return cfg;
    }

    @Test
    void satelliteAndHostFailClosedWhenLongcableMissing(@TempDir Path tmp) {
        SatelliteMediaController satMedia = new SatelliteMediaController(
            tmp.resolve("sat"),
            (cmd, log) -> new FakeProcess(true),
            () -> null,
            () -> null,
            () -> null,
            () -> null,
            () -> null,
            () -> Optional.of(false),
            0L
        );
        assertEquals(false, satMedia.toolsStatus().get("longcable"));
        assertEquals(false, satMedia.toolsStatus().get("longcable_installed"));
        assertThrows(
            IllegalStateException.class,
            () -> satMedia.startMic(MicBackend.LONGCABLE, "10.0.0.5", "")
        );

        HiveHost host = HostTestFactory.create(
            hostConfig(MicBackend.LONGCABLE),
            tmp.resolve("host.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> Map.of("backend", "longcable", "longcable_installed", false),
            new FileTransferService(tmp.resolve("inbox")),
            null,
            (cmd, in, t) -> new ProcessUtil.CommandResult(0, "", ""),
            null,
            null,
            null,
            () -> "usbip.exe",
            false,
            0L,
            0L
        );

        assertThrows(IllegalStateException.class, host::connectMic);
        MicUsbController.MicStatusSnapshot snap = host.getMicStatusSnapshot();
        assertEquals(MicState.FAILED, snap.state());
        assertFalse(snap.active());
        assertFalse(snap.longcableInstalled());
        assertFalse(snap.micSharingEnabled());
        assertFalse(snap.usbDeviceAvailable());
        assertFalse(snap.usbDeviceAttached());

        Map<String, Object> modules = Json.asMap(host.getStatus(false).get("modules"));
        assertEquals(false, modules.get("mic_active"));
        assertEquals("failed", modules.get("mic_state"));
    }

    @Test
    void propagatesFailedSatelliteMicStartRpcWithoutSettingMicActive(@TempDir Path tmp) {
        HiveHost host = HostTestFactory.create(
            hostConfig(MicBackend.LONGCABLE),
            tmp.resolve("host.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> {
                if ("mic_start".equals(method)) {
                    throw new IOException("satellite RPC mic_start failed");
                }
                return Map.of("ok", true);
            },
            new FileTransferService(tmp.resolve("inbox")),
            null,
            (cmd, in, t) -> new ProcessUtil.CommandResult(0, "", ""),
            null,
            null,
            null,
            () -> "usbip.exe",
            false,
            0L,
            0L
        );

        IOException thrown = assertThrows(IOException.class, host::connectMic);
        assertTrue(thrown.getMessage().contains("mic_start failed"));
        MicUsbController.MicStatusSnapshot snap = host.getMicStatusSnapshot();
        assertEquals(MicState.FAILED, snap.state());
        assertFalse(snap.active());
        assertEquals(false, Json.asMap(host.getStatus(false).get("modules")).get("mic_active"));
    }

    @Test
    void distinguishesSharingDisabledMissingUsbDeviceAndActiveAttachment(@TempDir Path tmp) throws IOException {
        AtomicBoolean sharingEnabled = new AtomicBoolean(false);
        AtomicReference<String> usbListOutput = new AtomicReference<>("");
        AtomicBoolean attachedOnPort = new AtomicBoolean(false);

        HiveHost host = HostTestFactory.create(
            hostConfig(MicBackend.LONGCABLE),
            tmp.resolve("host.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> {
                if ("mic_start".equals(method)) {
                    return Map.of(
                        "backend", "longcable",
                        "longcable_installed", true,
                        "mic_sharing_enabled", sharingEnabled.get()
                    );
                }
                return Map.of("ok", true);
            },
            new FileTransferService(tmp.resolve("inbox")),
            null,
            (cmd, in, t) -> {
                String sub = cmd.size() > 1 ? cmd.get(1) : "";
                if ("list".equals(sub)) {
                    return new ProcessUtil.CommandResult(0, usbListOutput.get(), "");
                }
                if ("port".equals(sub)) {
                    return new ProcessUtil.CommandResult(0, attachedOnPort.get() ? USBIP_PORT_ATTACHED : "", "");
                }
                if ("attach".equals(sub)) {
                    attachedOnPort.set(true);
                    return new ProcessUtil.CommandResult(0, "attached", "");
                }
                return new ProcessUtil.CommandResult(0, "", "");
            },
            null,
            null,
            null,
            () -> "usbip.exe",
            false,
            0L,
            0L
        );

        // 1. Longcable installed, but sharing disabled -> WAITING_FOR_SHARING & mic_active == false
        Map<String, Object> waitShare = host.connectMic();
        assertEquals("waiting_for_sharing", waitShare.get("state"));
        assertEquals(false, waitShare.get("mic_active"));
        assertEquals(true, waitShare.get("longcable_installed"));
        assertEquals(false, waitShare.get("mic_sharing_enabled"));
        assertEquals(false, waitShare.get("usb_device_available"));
        assertEquals(false, waitShare.get("usb_device_attached"));
        assertFalse(host.getMicStatusSnapshot().active());

        // 2. Sharing enabled, but no matching USB mic exported -> WAITING_FOR_DEVICE & mic_active == false
        sharingEnabled.set(true);
        usbListOutput.set(USBIP_OTHER_DEVICE);
        Map<String, Object> waitDev = host.connectMic();
        assertEquals("waiting_for_device", waitDev.get("state"));
        assertEquals(false, waitDev.get("mic_active"));
        assertEquals(true, waitDev.get("longcable_installed"));
        assertEquals(true, waitDev.get("mic_sharing_enabled"));
        assertEquals(false, waitDev.get("usb_device_available"));
        assertEquals(false, waitDev.get("usb_device_attached"));

        // 3. Matching USB mic exported and attached -> ACTIVE & mic_active == true
        usbListOutput.set(USBIP_WITH_MIC);
        Map<String, Object> active = host.connectMic();
        assertEquals("active", active.get("state"));
        assertEquals(true, active.get("mic_active"));
        assertEquals(true, active.get("longcable_installed"));
        assertEquals(true, active.get("mic_sharing_enabled"));
        assertEquals(true, active.get("usb_device_available"));
        assertEquals(true, active.get("usb_device_attached"));
        assertEquals(1, active.get("port"));
        assertTrue(host.getMicStatusSnapshot().active());

        // 4. Live HostStatusService reconciles detached USB state if peer is online and device disappears
        host.handleRpc("hello", Map.of("node_name", "MacBook", "rpc_port", 47821L, "bench_port", 47823L), "10.0.0.9");
        attachedOnPort.set(false);
        usbListOutput.set("");
        Map<String, Object> modules = Json.asMap(host.getStatus(false).get("modules"));
        assertEquals(false, modules.get("mic_active"));
        Map<String, Object> micStatus = Json.asMap(modules.get("mic_status"));
        assertEquals(false, micStatus.get("usb_device_attached"));
    }

    @Test
    void failedUsbAttachmentPropagatesAndCleansUpRemoteAndReconnectDisconnectCleanPartialState(@TempDir Path tmp)
        throws IOException {
        List<String> rpcCalls = new ArrayList<>();
        List<String> usbipCalls = new ArrayList<>();
        AtomicBoolean attachShouldFail = new AtomicBoolean(true);
        AtomicBoolean attachRegistersPort = new AtomicBoolean(false);
        AtomicBoolean portShowsAttached = new AtomicBoolean(false);

        HiveHost host = HostTestFactory.create(
            hostConfig(MicBackend.LONGCABLE),
            tmp.resolve("host.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> {
                rpcCalls.add(method);
                if ("mic_start".equals(method)) {
                    return Map.of("backend", "longcable", "longcable_installed", true, "mic_sharing_enabled", true);
                }
                return Map.of("ok", true);
            },
            new FileTransferService(tmp.resolve("inbox")),
            null,
            (cmd, in, t) -> {
                String sub = cmd.size() > 1 ? cmd.get(1) : "";
                usbipCalls.add(String.join(" ", cmd));
                if ("list".equals(sub)) {
                    return new ProcessUtil.CommandResult(0, USBIP_WITH_MIC, "");
                }
                if ("attach".equals(sub)) {
                    if (attachShouldFail.get()) {
                        return new ProcessUtil.CommandResult(1, "", "usbip attach failed");
                    }
                    if (attachRegistersPort.get()) {
                        portShowsAttached.set(true);
                    }
                    return new ProcessUtil.CommandResult(0, "attached", "");
                }
                if ("port".equals(sub)) {
                    return new ProcessUtil.CommandResult(0, portShowsAttached.get() ? USBIP_PORT_ATTACHED : "", "");
                }
                if ("detach".equals(sub)) {
                    portShowsAttached.set(false);
                    return new ProcessUtil.CommandResult(0, "detached", "");
                }
                return new ProcessUtil.CommandResult(0, "", "");
            },
            null,
            null,
            null,
            () -> "usbip.exe",
            false,
            0L,
            0L
        );

        // 1. usbip attach returns exit code 1 -> fails closed, mic_stop called, mic_active == false
        assertThrows(IllegalStateException.class, host::connectMic);
        MicUsbController.MicStatusSnapshot fail1 = host.getMicStatusSnapshot();
        assertEquals(MicState.FAILED, fail1.state());
        assertFalse(fail1.active());
        assertTrue(fail1.usbDeviceAvailable());
        assertFalse(fail1.usbDeviceAttached());
        assertTrue(rpcCalls.contains("mic_stop"));

        // 2. usbip attach exits 0, but usbip port does not register attached port -> fails closed
        rpcCalls.clear();
        attachShouldFail.set(false);
        attachRegistersPort.set(false);
        assertThrows(IllegalStateException.class, host::connectMic);
        assertEquals(MicState.FAILED, host.getMicStatusSnapshot().state());
        assertFalse(host.getMicStatusSnapshot().active());
        assertTrue(rpcCalls.contains("mic_stop"));

        // 3. Successful attach, then switch backend config to micbridge and call disconnectMic() -> still detaches USB port!
        rpcCalls.clear();
        usbipCalls.clear();
        attachRegistersPort.set(true);
        Map<String, Object> ok = host.connectMic();
        assertEquals("active", ok.get("state"));
        assertTrue(portShowsAttached.get());

        host.updateConfig(Map.of("mic_backend", "micbridge"));
        host.disconnectMic();
        assertFalse(portShowsAttached.get(), "USB port must be detached even after switching backend");
        assertTrue(usbipCalls.stream().anyMatch(c -> c.contains("detach -p 1")));
        assertTrue(rpcCalls.contains("mic_stop"));
        assertEquals(MicState.DISCONNECTED, host.getMicStatusSnapshot().state());
        assertFalse(host.getMicStatusSnapshot().active());

        // 4. Reconnect with Longcable detaches prior connection then re-attaches cleanly
        host.updateConfig(Map.of("mic_backend", "longcable"));
        usbipCalls.clear();
        rpcCalls.clear();
        host.connectMic();
        assertTrue(portShowsAttached.get());
        host.reconnectMic();
        assertTrue(usbipCalls.stream().anyMatch(c -> c.contains("detach -p 1")));
        assertTrue(rpcCalls.contains("mic_stop"));
        assertEquals(MicState.ACTIVE, host.getMicStatusSnapshot().state());
        assertTrue(host.getMicStatusSnapshot().active());
    }
}

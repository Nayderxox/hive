package dev.hive;

import dev.hive.config.ScreenEdge;
import dev.hive.drivers.Drivers;
import dev.hive.drivers.UsbIpDevice;
import dev.hive.security.Security;
import dev.hive.util.ProcessUtil;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Tests for USB/IP parsing, SSH-only Deskflow INI generation, and deadlock-free bounded {@link ProcessUtil}. */
class DriversTest {
    private static final String SAMPLE_USBIP_LIST = """
        Exportable USB devices
        ======================
        - 192.0.2.20
            2-1    : Generic : pid.codes Test PID (1209:0001)
                   : /macos/virtual/longcable-mic
                   : (Defined at Interface level) (00/00/00)
                   :  0 - Audio/Control Device/? (01/01/00)
           1-3: Example Corp. : USB Input Device (0458:706e) : /sys/devices/pci0000:00/usb1/1-3
        """;

    private static final String SAMPLE_USBIP_PORT = """
        Imported USB devices
        ====================
        Port 01: <Port in Use> at Full Speed(12Mbps)
               Generic : pid.codes Test PID (1209:0001)
               2-1 -> usbip://192.0.2.20:3240/2-1
                   -> remote bus/dev 002/001
        """;

    @Test
    void parsesUsbipListAndPortsWithImmutableRecord() {
        List<UsbIpDevice> devices = Drivers.parseUsbipList(SAMPLE_USBIP_LIST);
        assertEquals(2, devices.size());
        assertEquals("2-1", devices.get(0).busid());
        assertEquals("1209:0001", devices.get(0).vidPid());
        assertTrue(devices.get(0).description().contains("longcable-mic"));
        assertEquals("1-3", devices.get(1).busid());
        assertFalse(devices.get(1).description().contains("/sys/"));

        UsbIpDevice mic = Drivers.pickMicDevice(devices, List.of("longcable", "mic"));
        assertNotNull(mic);
        assertEquals("2-1", mic.busid());
        UsbIpDevice attached = mic.withAttachedPort(1);
        assertEquals(1, attached.attachedPort());
        assertEquals(null, mic.attachedPort());

        Map<String, Integer> ports = Drivers.parseUsbipPorts(SAMPLE_USBIP_PORT);
        assertEquals(1, ports.get("2-1"));
    }

    @Test
    void generatesSshOnlyLoopbackDeskflowConfigsWithoutUnverifiedTlsFallback() {
        String conf = Drivers.generateDeskflowConf("WIN-HOST", "MAC-BOOK", "top");
        assertFalse(conf.contains("section: screens"));
        assertTrue(conf.contains("up = MAC-BOOK"));
        assertTrue(conf.contains("down = WIN-HOST"));
        assertTrue(conf.contains("clipboardSharing = false"));
        assertTrue(conf.contains("switchDelay = 80"));

        String confEnum = Drivers.generateDeskflowConf("WIN-HOST", "MAC-BOOK", ScreenEdge.RIGHT);
        assertTrue(confEnum.contains("right = MAC-BOOK"));
        assertTrue(confEnum.contains("left = WIN-HOST"));

        assertThrows(
            IllegalArgumentException.class,
            () -> Drivers.generateDeskflowConf("bad\nname", "MAC-BOOK", "left")
        );

        String srv = Drivers.generateDeskflowServerSettings("WIN-HOST", "MAC-BOOK", "C:/tmp/layout.conf", 24800);
        assertTrue(srv.contains("interface=127.0.0.1"));
        assertTrue(srv.contains("tlsEnabled=false"));
        assertTrue(srv.contains("checkPeerFingerprints=true"));
        assertFalse(srv.contains("checkPeerFingerprints=false"));
        assertTrue(srv.contains("enableClipboard=false"));

        String cli = Drivers.generateDeskflowClientSettings("MAC-BOOK", 24800);
        assertTrue(cli.contains("remoteHost=127.0.0.1"));
        assertTrue(cli.contains("tlsEnabled=false"));
        assertTrue(cli.contains("checkPeerFingerprints=true"));
        assertFalse(cli.contains("checkPeerFingerprints=false"));
    }

    @Test
    void processUtilHandlesLargeStdinWithoutDeadlockAndEnforcesOutputCapAndTimeout() throws Exception {
        String javaBin = Path.of(
            System.getProperty("java.home"),
            "bin",
            Security.isWindows() ? "java.exe" : "java"
        ).toString();
        String cp = System.getProperty("java.class.path");

        // 1. >192 KiB stdin -> stdout round-trip must NOT deadlock the 64 KiB OS pipe buffer
        String bigPayload = "A".repeat(200_000);
        ProcessUtil.CommandResult echoed = ProcessUtil.runCommandCapture(
            List.of(javaBin, "-cp", cp, EchoTestProcess.class.getName(), "echo"),
            bigPayload,
            10,
            256 * 1024
        );
        assertEquals(0, echoed.exitCode());
        assertFalse(echoed.timedOut());
        assertFalse(echoed.truncated());
        assertEquals(bigPayload.length(), echoed.stdout().length());

        // 2. Bounded output cap prevents OOM while continuing to drain child pipe cleanly
        ProcessUtil.CommandResult flooded = ProcessUtil.runCommandCapture(
            List.of(javaBin, "-cp", cp, EchoTestProcess.class.getName(), "flood"),
            null,
            10,
            4096
        );
        assertEquals(0, flooded.exitCode());
        assertTrue(flooded.truncated());
        assertEquals(4096, flooded.stdout().length());

        // 3. Hung process is terminated on timeout
        ProcessUtil.CommandResult timedOut = ProcessUtil.runCommandCapture(
            List.of(javaBin, "-cp", cp, EchoTestProcess.class.getName(), "sleep"),
            null,
            1,
            4096
        );
        assertTrue(timedOut.timedOut());
        assertEquals(-1, timedOut.exitCode());
    }

    @Test
    void checkWindowsServiceFallsBackToPowerShellWhenScQueryStdoutIsBlank() {
        Assumptions.assumeTrue(Security.isWindows());

        List<List<String>> cmds = new ArrayList<>();
        Map<String, Object> runningRes = Drivers.checkWindowsService(
            List.of("Apollo", "ApolloService"),
            (cmd, in, timeout) -> {
                cmds.add(cmd);
                if ("sc".equals(cmd.get(0)) && "Apollo".equals(cmd.get(2))) {
                    return new ProcessUtil.CommandResult(1060, "", "");
                }
                if ("sc".equals(cmd.get(0)) && "ApolloService".equals(cmd.get(2))) {
                    // Simulates Windows missing sc.exe.mui: exit 0 with empty stdout
                    return new ProcessUtil.CommandResult(0, "", "");
                }
                if ("powershell".equals(cmd.get(0))) {
                    return new ProcessUtil.CommandResult(0, "Running\r\n", "");
                }
                return new ProcessUtil.CommandResult(1, "", "");
            }
        );
        assertEquals(true, runningRes.get("installed"));
        assertEquals(true, runningRes.get("running"));
        assertEquals("ApolloService", runningRes.get("service_name"));
        assertEquals(3, cmds.size());
        assertEquals("powershell", cmds.get(2).get(0));

        // When sc query already reports STOPPED, no PowerShell fallback is needed
        List<List<String>> stoppedCmds = new ArrayList<>();
        Map<String, Object> stoppedRes = Drivers.checkWindowsService(
            List.of("ApolloService"),
            (cmd, in, timeout) -> {
                stoppedCmds.add(cmd);
                return new ProcessUtil.CommandResult(0, "        STATE              : 1  STOPPED\r\n", "");
            }
        );
        assertEquals(true, stoppedRes.get("installed"));
        assertEquals(false, stoppedRes.get("running"));
        assertEquals(1, stoppedCmds.size());
    }
}

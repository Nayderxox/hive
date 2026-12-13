package dev.hive;

import dev.hive.config.HiveConfig;
import dev.hive.config.NodeRole;
import dev.hive.dashboard.DashboardServer;
import dev.hive.drivers.Drivers;
import dev.hive.drivers.UsbIpDevice;
import dev.hive.host.HiveHost;
import dev.hive.host.HostTestFactory;
import dev.hive.launcher.Launcher;
import dev.hive.protocol.BenchServer;
import dev.hive.protocol.HiveCrypto;
import dev.hive.protocol.LanBenchmarkResult;
import dev.hive.protocol.Protocol;
import dev.hive.protocol.ProtocolAuthException;
import dev.hive.protocol.ReplayCache;
import dev.hive.protocol.RpcServer;
import dev.hive.satellite.HiveSatellite;
import dev.hive.satellite.MacOsTelemetry;
import dev.hive.satellite.SatelliteTestFactory;
import dev.hive.security.FileInbox;
import dev.hive.security.Security;
import dev.hive.transfer.FileTransferService;
import dev.hive.util.Json;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Automated functional + adversarial security regression suite (split into focused suites in Commit 5). */
public class HiveTest {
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

    private static final String TEST_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String WRONG_TOKEN = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    @Test
    void testHkdfSha256Rfc5869Vector() {
        byte[] ikm = new byte[22];
        Arrays.fill(ikm, (byte) 0x0b);
        byte[] salt = hexToBytes("000102030405060708090a0b0c");
        byte[] info = hexToBytes("f0f1f2f3f4f5f6f7f8f9");
        byte[] expected = hexToBytes("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

        byte[] actual = HiveCrypto.hkdfSha256(ikm, salt, info, 42);
        assertArrayEquals(expected, actual);
    }

    @Test
    void testJsonCodecRoundTripUnicodeAndRejectsMalformed() {
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("greeting", "Hello \uD83D\uDD25 café 日本語");
        input.put("quotes", "line1\nline2\t\"quoted\"\\slash");
        input.put("count", 42L);
        input.put("ratio", 3.5);
        input.put("enabled", true);
        input.put("nothing", null);
        input.put("items", List.of("a", 1L, false));

        String encoded = Json.stringify(input);
        Map<String, Object> decoded = Json.parseObject(encoded);
        assertEquals("Hello \uD83D\uDD25 café 日本語", decoded.get("greeting"));
        assertEquals("line1\nline2\t\"quoted\"\\slash", decoded.get("quotes"));
        assertEquals(42L, decoded.get("count"));
        assertEquals(3.5, decoded.get("ratio"));
        assertEquals(true, decoded.get("enabled"));
        assertTrue(decoded.containsKey("nothing"));
        assertNull(decoded.get("nothing"));
        assertEquals(List.of("a", 1L, false), decoded.get("items"));

        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":1} trailing"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":\"un\nescaped\"}"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":01}"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":NaN}"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("[".repeat(70) + "]".repeat(70)));
    }

    @Test
    void testUsbipListAndPortParsing() {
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

        Map<String, Integer> ports = Drivers.parseUsbipPorts(SAMPLE_USBIP_PORT);
        assertEquals(1, ports.get("2-1"));
    }

    @Test
    void testDeskflowConfigGenerationAndLoopbackDefault() {
        String conf = Drivers.generateDeskflowConf("WIN-HOST", "MAC-BOOK", "left");
        assertFalse(conf.contains("section: screens"));
        assertTrue(conf.contains("left = MAC-BOOK"));
        assertTrue(conf.contains("right = WIN-HOST"));

        String srv = Drivers.generateDeskflowServerSettings("WIN-HOST", "MAC-BOOK", "C:/tmp/layout.conf", 24800);
        assertTrue(srv.contains("[computer_WIN-HOST]"));
        assertTrue(srv.contains("[computer_MAC-BOOK]"));
        assertTrue(srv.contains("interface=127.0.0.1"));
        assertFalse(srv.contains("checkPeerFingerprints=false"));

        String cli = Drivers.generateDeskflowClientSettings("MAC-BOOK", 24800);
        assertTrue(cli.contains("remoteHost=127.0.0.1"));
        assertFalse(cli.contains("checkPeerFingerprints=false"));
    }

    @Test
    void testChaCha20Poly1305ReplayReflectionTamperStaleAndHeaderMacDos() {
        byte[] senderA = Security.randomBytes(8);
        Map<String, Object> secretMsg = Map.of(
            "method", "clipboard_set",
            "params", Map.of("text", "SUPER_SECRET_2FA_994411")
        );
        byte[] sealed = HiveCrypto.sealMessage(secretMsg, TEST_TOKEN, HiveCrypto.DIR_REQ, senderA, null, "rpc");

        assertFalse(containsBytes(sealed, "SUPER_SECRET_2FA_994411".getBytes(StandardCharsets.UTF_8)));

        ReplayCache cache = new ReplayCache();
        Map<String, Object> opened = HiveCrypto.openMessage(sealed, TEST_TOKEN, HiveCrypto.DIR_REQ, null, cache, "rpc");
        assertEquals(secretMsg, opened);

        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(sealed, TEST_TOKEN, HiveCrypto.DIR_REQ, null, cache, "rpc")
        );

        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(sealed, TEST_TOKEN, HiveCrypto.DIR_REQ, senderA, new ReplayCache(), "rpc")
        );
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(sealed, TEST_TOKEN, HiveCrypto.DIR_RES, null, new ReplayCache(), "rpc")
        );

        byte[] tampered = sealed.clone();
        tampered[tampered.length - 1] ^= 0x01;
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(tampered, TEST_TOKEN, HiveCrypto.DIR_REQ, null, new ReplayCache(), "rpc")
        );

        long staleTs = System.currentTimeMillis() - 120_000L;
        byte[] stale = HiveCrypto.sealMessage(secretMsg, TEST_TOKEN, HiveCrypto.DIR_REQ, null, staleTs, "rpc");
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(stale, TEST_TOKEN, HiveCrypto.DIR_REQ, null, new ReplayCache(), "rpc")
        );

        ByteBuffer hdrBuf = ByteBuffer.allocate(HiveCrypto.HEADER_TOTAL_LEN).order(ByteOrder.BIG_ENDIAN);
        hdrBuf.put(HiveCrypto.frameMagic());
        hdrBuf.put((byte) HiveCrypto.DIR_REQ);
        hdrBuf.put(Security.randomBytes(8));
        hdrBuf.putLong(System.currentTimeMillis());
        hdrBuf.put(Security.randomBytes(12));
        hdrBuf.putInt(24_000_000);
        hdrBuf.put(new byte[32]);
        byte[] forgedHdr = hdrBuf.array();
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.verifyHeader(
                forgedHdr, TEST_TOKEN, HiveCrypto.DIR_REQ, null, HiveCrypto.MAX_RPC_BODY_BYTES, new ReplayCache(), "rpc"
            )
        );
    }

    @Test
    void testSlowlorisTotalDeadlineEnforced() throws IOException {
        try (ServerSocket srv = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            try (Socket cli = new Socket("127.0.0.1", srv.getLocalPort());
                 Socket conn = srv.accept()) {
                cli.getOutputStream().write('A');
                cli.getOutputStream().flush();
                long t0 = System.nanoTime();
                assertThrows(
                    SocketTimeoutException.class,
                    () -> Protocol.recvExact(conn, conn.getInputStream(), 10, t0 + 250_000_000L)
                );
                double elapsedSec = (System.nanoTime() - t0) / 1_000_000_000.0;
                assertTrue(elapsedSec < 1.5, "Expected timeout < 1.5s, got " + elapsedSec);
            }
        }
    }

    @Test
    void testInputInjectionLanIpAndFailClosedKvm(@TempDir Path tmp) throws IOException {
        assertThrows(IllegalArgumentException.class, () -> Security.validatePairToken("short"));
        assertThrows(IllegalArgumentException.class, () -> Security.validateNodeName("host\n[core]\nenableEnterCommand=true"));
        assertThrows(IllegalArgumentException.class, () -> Drivers.generateDeskflowConf("bad\nname", "MAC-BOOK", "left"));
        assertThrows(IllegalArgumentException.class, () -> Security.validateSshUser("-oProxyCommand=calc", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateBusId("--evil"));
        assertThrows(IllegalArgumentException.class, () -> Security.validateCliLabel("-badflag", "app_name", false));

        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("8.8.8.8", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("169.254.169.254", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("127.0.0.1", false));
        assertThrows(IllegalArgumentException.class, () -> Security.validateLanPeerIp("example.com", false));
        assertEquals("10.0.0.5", Security.validateLanPeerIp("10.0.0.5", false));
        assertEquals("100.100.1.2", Security.validateLanPeerIp("100.100.1.2", false));

        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);
        cfg.setPeerIp("10.0.0.9");
        cfg.setMacSshUser("");
        HiveHost host = new HiveHost(cfg, tmp.resolve("host.json"));
        IllegalStateException kvmEx = assertThrows(IllegalStateException.class, host::startKvmRaw);
        assertTrue(kvmEx.getMessage().contains("Fail-closed"));

        Path inbox = tmp.resolve("inbox");
        Path p1 = FileInbox.writeUnique(inbox, "../../etc/passwd", new byte[] { 'a' });
        assertEquals(inbox.toRealPath(), p1.getParent());
        assertEquals("passwd", p1.getFileName().toString());
        Path p2 = FileInbox.writeUnique(inbox, "passwd", new byte[] { 'b' });
        assertNotEquals(p1, p2);
    }

    @Test
    void testAuthenticatedRpcAndBenchRejectWrongToken() throws IOException {
        try (RpcServer srv = new RpcServer("127.0.0.1", 0, TEST_TOKEN, (m, p, ip) -> Map.of("echo", m, "p", p));
             BenchServer bench = new BenchServer("127.0.0.1", 0, TEST_TOKEN)) {
            int port = srv.start();
            int bport = bench.start();

            Map<String, Object> ok = Protocol.rpcCall("127.0.0.1", port, TEST_TOKEN, "ping", Map.of("x", 42), 5.0, null);
            assertEquals(true, ok.get("ok"));
            assertEquals(42L, Json.asMap(Json.asMap(ok.get("result")).get("p")).get("x"));

            assertThrows(
                Exception.class,
                () -> Protocol.rpcCall("127.0.0.1", port, WRONG_TOKEN, "ping", Map.of(), 5.0, null)
            );

            LanBenchmarkResult res = Protocol.runLanBenchmark("127.0.0.1", bport, TEST_TOKEN, 4, 2, 8.0);
            assertTrue(res.throughputMbps() > 50.0);

            assertThrows(
                Exception.class,
                () -> Protocol.runLanBenchmark("127.0.0.1", bport, WRONG_TOKEN, 2, 1, 5.0)
            );
        }
    }

    @Test
    void testDashboardSessionAuthServerPrivacyCsrfDnsRebindingAndEndToEnd(@TempDir Path tmp) throws Exception {
        HiveConfig hostCfg = new HiveConfig();
        hostCfg.setRole(NodeRole.HOST);
        hostCfg.setNodeName("WinHost");
        hostCfg.setPairToken(TEST_TOKEN);
        hostCfg.setPeerIp("10.0.0.22");
        hostCfg.setMacSshUser("demo_user");

        HiveConfig satCfg = new HiveConfig();
        satCfg.setRole(NodeRole.SATELLITE);
        satCfg.setNodeName("MacSatellite");
        satCfg.setPairToken(TEST_TOKEN);

        Path inbox = tmp.resolve("inbox");
        HiveHost host = HostTestFactory.createLoopback(hostCfg, tmp.resolve("host.json"), inbox);
        HiveSatellite sat = SatelliteTestFactory.createLoopback(satCfg, inbox);

        int[] hostPorts = HostTestFactory.startLoopbackServers(host);
        SatelliteTestFactory.startLoopbackServers(sat);
        SatelliteTestFactory.setHostEndpoint(sat, "127.0.0.1", hostPorts[0]);
        sat.sendHello();

        DashboardServer dash = new DashboardServer(host, 0);
        int dashPort = dash.start();
        String authCookie = DashboardServer.SESSION_COOKIE_NAME + "=" + dash.getSessionToken();
        HttpClient http = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

        try {
            HttpResponse<String> unauth = http.send(
                HttpRequest.newBuilder().uri(URI.create("http://127.0.0.1:" + dashPort + "/")).GET().build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, unauth.statusCode());

            HttpResponse<String> privResp = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + dashPort + "/api/status"))
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, privResp.statusCode());
            Map<String, Object> privStatus = Json.parseObject(privResp.body());
            assertEquals("[hidden]", Json.asMap(privStatus.get("host")).get("ip"));
            assertEquals(true, Json.asMap(privStatus.get("peer")).get("online"));

            String dropBody = Json.stringify(Map.of(
                "filename", "hive-security-test.txt",
                "content_b64", Base64.getEncoder().encodeToString("encrypted-payload".getBytes(StandardCharsets.UTF_8))
            ));
            HttpResponse<String> dropResp = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + dashPort + "/api/file/send"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .POST(HttpRequest.BodyPublishers.ofString(dropBody))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, dropResp.statusCode());
            Map<String, Object> drop = Json.parseObject(dropResp.body());
            assertEquals(17L, drop.get("bytes"));
            assertTrue(Files.exists(Path.of(Json.asString(drop.get("saved_to"), ""))));
        } finally {
            dash.stop();
            sat.stop();
            host.stop();
        }
    }

    @Test
    void testClipboardOversizedNoRetryFloodAndShaDedup(@TempDir Path tmp) throws IOException {
        String oversized = "A".repeat(Security.MAX_CLIPBOARD_BYTES + 1024);

        HiveConfig hostCfg = new HiveConfig();
        hostCfg.setRole(NodeRole.HOST);
        hostCfg.setPairToken(TEST_TOKEN);
        hostCfg.setPeerIp("127.0.0.1", true);

        HiveConfig satCfg = new HiveConfig();
        satCfg.setRole(NodeRole.SATELLITE);
        satCfg.setPairToken(TEST_TOKEN);

        List<String> rpcMethods = new ArrayList<>();
        HiveHost host = HostTestFactory.create(
            hostCfg,
            tmp.resolve("host.json"),
            () -> oversized,
            null,
            (method, params, timeout) -> {
                rpcMethods.add(method);
                if ("clipboard_get".equals(method)) {
                    return Map.of("unchanged", true, "sha256", "abc");
                }
                return Map.of("ok", true);
            },
            new FileTransferService(tmp.resolve("inbox")),
            null,
            null,
            null,
            null,
            null,
            null,
            true,
            10L,
            10L
        );
        host.tickClipboardSync();
        host.tickClipboardSync();
        assertFalse(rpcMethods.contains("clipboard_set"));
        long skipLogs = host.getLogsSnapshot().stream().filter(s -> s.contains("Skipped clipboard auto-sync")).count();
        assertEquals(1L, skipLogs);

        AtomicBoolean pbcopyCalled = new AtomicBoolean(false);
        AtomicReference<String> macClip = new AtomicReference<>("hello-mac");
        MacOsTelemetry telemetry = new MacOsTelemetry(
            (cmd, stdin, timeout) -> new dev.hive.util.ProcessUtil.CommandResult(0, "", ""),
            System::nanoTime,
            macClip::get,
            txt -> pbcopyCalled.set(true)
        );
        HiveSatellite sat = SatelliteTestFactory.create(
            satCfg,
            telemetry,
            null,
            new FileTransferService(tmp.resolve("inbox")),
            true
        );

        Map<String, Object> skippedRes = sat.handleRpc("clipboard_set", Map.of("text", oversized), "127.0.0.1");
        assertEquals(true, skippedRes.get("skipped"));
        assertFalse(pbcopyCalled.get());

        Map<String, Object> first = sat.handleRpc("clipboard_get", Map.of(), "127.0.0.1");
        assertEquals("hello-mac", first.get("text"));
        Map<String, Object> second = sat.handleRpc(
            "clipboard_get",
            Map.of("known_sha256", Json.asString(first.get("sha256"), "")),
            "127.0.0.1"
        );
        assertEquals(true, second.get("unchanged"));
    }

    @Test
    void testNullInputRedirectIsReadable() throws Exception {
        ProcessBuilder.Redirect redirect = Launcher.nullInputRedirect();
        assertEquals(ProcessBuilder.Redirect.Type.READ, redirect.type());
        String javaBin = Path.of(System.getProperty("java.home"), "bin", Security.isWindows() ? "java.exe" : "java").toString();
        Process proc = new ProcessBuilder(javaBin, "-version")
            .redirectInput(redirect)
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start();
        assertEquals(0, proc.waitFor());
    }

    private static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static boolean containsBytes(byte[] haystack, byte[] needle) {
        if (needle.length == 0) {
            return true;
        }
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }
}

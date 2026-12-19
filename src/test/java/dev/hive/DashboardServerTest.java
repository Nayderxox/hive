package dev.hive;

import dev.hive.config.HiveConfig;
import dev.hive.config.NodeRole;
import dev.hive.dashboard.BootstrapTokenStore;
import dev.hive.dashboard.DashboardServer;
import dev.hive.host.HiveHost;
import dev.hive.host.HostTestFactory;
import dev.hive.launcher.AppEntry;
import dev.hive.transfer.FileTransferService;
import dev.hive.util.Json;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Adversarial & functional HTTP tests for {@link DashboardServer} and {@link BootstrapTokenStore}. */
class DashboardServerTest {
    private static final String TEST_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    void enforcesSingleUseBootstrapNoncesExpiryAuthBootstrapAndSecurityHeaders(@TempDir Path tmp) throws Exception {
        AtomicLong clock = new AtomicLong(1_000_000_000L);
        BootstrapTokenStore store = new BootstrapTokenStore(30_000L, 16, clock::get);

        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setNodeName("WinHost");
        cfg.setPairToken(TEST_TOKEN);
        cfg.setPeerIp("10.0.0.22");
        cfg.setMacSshUser("demo_user");

        HiveHost host = HostTestFactory.create(
            cfg,
            tmp.resolve("host.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> {
                if ("clipboard_get".equals(method)) {
                    throw new IOException("Peer connection refused");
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
            false,
            10L,
            10L
        );

        try (DashboardServer dash = new DashboardServer(host, 0, store)) {
            int port = dash.start();
            String authCookie = DashboardServer.SESSION_COOKIE_NAME + "=" + dash.getSessionToken();
            HttpClient http = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(5))
                .build();

            // 1. Unauthenticated GET / -> 401
            HttpResponse<String> unauth = http.send(
                HttpRequest.newBuilder().uri(URI.create("http://127.0.0.1:" + port + "/")).GET().build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, unauth.statusCode());

            // 2. Passing raw sessionToken in ?auth= MUST fail (401) — only single-use bootstrap nonces allowed
            HttpResponse<String> rawTokLogin = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/?auth=" + dash.getSessionToken()))
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, rawTokLogin.statusCode());

            // 3. Valid single-use bootstrap nonce works ONCE -> 302 + HttpOnly; SameSite=Strict cookie
            String bootUrl = dash.createBootstrapAuthUrl();
            HttpResponse<String> firstUse = http.send(
                HttpRequest.newBuilder().uri(URI.create(bootUrl)).GET().build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(302, firstUse.statusCode());
            String setCookie = firstUse.headers().firstValue("Set-Cookie").orElse("");
            assertTrue(setCookie.contains("HttpOnly"));
            assertTrue(setCookie.contains("SameSite=Strict"));
            assertTrue(setCookie.contains(DashboardServer.SESSION_COOKIE_NAME + "=" + dash.getSessionToken()));

            // 4. Second use of the SAME bootstrap nonce is burned -> 401
            HttpResponse<String> replayUse = http.send(
                HttpRequest.newBuilder().uri(URI.create(bootUrl)).GET().build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, replayUse.statusCode());

            // 5. Expired bootstrap nonce (>30s monotonic clock) -> 401
            String expiringUrl = dash.createBootstrapAuthUrl();
            clock.addAndGet(31_000_000_000L);
            HttpResponse<String> expiredUse = http.send(
                HttpRequest.newBuilder().uri(URI.create(expiringUrl)).GET().build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, expiredUse.statusCode());

            // 6. POST /api/auth/bootstrap mints a fresh working single-use URL via Bearer + CSRF
            HttpResponse<String> mintResp = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/auth/bootstrap"))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + dash.getSessionToken())
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .POST(HttpRequest.BodyPublishers.ofString("{}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, mintResp.statusCode());
            String mintedUrl = Json.asString(Json.parseObject(mintResp.body()).get("auth_url"), "");
            HttpResponse<String> mintedLogin = http.send(
                HttpRequest.newBuilder().uri(URI.create(mintedUrl)).GET().build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(302, mintedLogin.statusCode());

            // 7. Strict CSP without unsafe-inline
            HttpResponse<String> idx = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/"))
                    .header("Cookie", authCookie)
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, idx.statusCode());
            String csp = idx.headers().firstValue("Content-Security-Policy").orElse("");
            assertTrue(csp.contains("script-src 'self'"));
            assertFalse(csp.contains("unsafe-inline"));

            // 8. Missing CSRF -> 403
            HttpResponse<String> noCsrf = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/status"))
                    .header("Cookie", authCookie)
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, noCsrf.statusCode());

            // 9. DNS rebinding (Host header) -> 403
            try (Socket raw = new Socket("127.0.0.1", port)) {
                OutputStream out = raw.getOutputStream();
                String req = "GET / HTTP/1.1\r\n"
                    + "Host: attacker.example:47822\r\n"
                    + "Cookie: " + authCookie + "\r\n"
                    + "Connection: close\r\n\r\n";
                out.write(req.getBytes(StandardCharsets.US_ASCII));
                out.flush();
                String resp = readUpTo(raw.getInputStream(), 4096);
                assertTrue(resp.startsWith("HTTP/1.1 403"), "Expected 403 for bad Host, got: " + resp);
            }

            // 10. Cross-origin Origin and Sec-Fetch-Site -> 403
            HttpResponse<String> xorigin = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/mode"))
                    .header("Content-Type", "application/json")
                    .header("Origin", "https://evil.example")
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .POST(HttpRequest.BodyPublishers.ofString("{\"mode\":\"standalone\"}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, xorigin.statusCode());

            HttpResponse<String> xsite = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/status"))
                    .header("Sec-Fetch-Site", "cross-site")
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, xsite.statusCode());

            // 11. Non-JSON Content-Type -> 415
            HttpResponse<String> badCt = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/mode"))
                    .header("Content-Type", "text/plain")
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .POST(HttpRequest.BodyPublishers.ofString("mode=standalone"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(415, badCt.statusCode());

            // 12. Oversized Content-Length -> 413 Payload Too Large
            try (Socket raw = new Socket("127.0.0.1", port)) {
                OutputStream out = raw.getOutputStream();
                String req = "POST /api/config HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + port + "\r\n"
                    + "Content-Type: application/json\r\n"
                    + "Cookie: " + authCookie + "\r\n"
                    + "X-Hive-CSRF: " + dash.getCsrfToken() + "\r\n"
                    + "Content-Length: " + (DashboardServer.MAX_HTTP_BODY_BYTES + 1) + "\r\n"
                    + "Connection: close\r\n\r\n";
                out.write(req.getBytes(StandardCharsets.US_ASCII));
                out.flush();
                String resp = readUpTo(raw.getInputStream(), 4096);
                assertTrue(resp.startsWith("HTTP/1.1 413"), "Expected 413 for oversized body, got: " + resp);
            }

            // 13. Strict string field checks (rejects non-strings instead of String.valueOf coercion) -> 400
            HttpResponse<String> nonStrMode = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/mode"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .POST(HttpRequest.BodyPublishers.ofString("{\"mode\":123}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(400, nonStrMode.statusCode());

            HttpResponse<String> nonStrClip = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/clipboard/push"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .POST(HttpRequest.BodyPublishers.ofString("{\"text\":{\"nested\":true}}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(400, nonStrClip.statusCode());

            // 14. Upstream IOException from peer RPC -> 502 Bad Gateway
            HttpResponse<String> peerErr = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/clipboard/pull"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .POST(HttpRequest.BodyPublishers.ofString("{}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(502, peerErr.statusCode());

            // 15. Server-side Privacy Mode default vs ?reveal=1 (raw pair_token never returned)
            HttpResponse<String> privResp = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/status"))
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, privResp.statusCode());
            assertFalse(privResp.body().contains(TEST_TOKEN));
            assertFalse(privResp.body().contains("demo_user"));
            Map<String, Object> privJson = Json.parseObject(privResp.body());
            assertEquals("[hidden]", Json.asMap(privJson.get("host")).get("ip"));
            assertEquals("[hidden]", Json.asMap(privJson.get("peer")).get("ip"));

            HttpResponse<String> revResp = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/status?reveal=1"))
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, revResp.statusCode());
            assertFalse(revResp.body().contains(TEST_TOKEN));
            assertEquals("demo_user", Json.asMap(Json.parseObject(revResp.body()).get("config")).get("mac_ssh_user"));

            // 16. Deduplicated icons served directly from /assets/
            HttpResponse<byte[]> pngResp = http.send(
                HttpRequest.newBuilder().uri(URI.create("http://127.0.0.1:" + port + "/icon.png")).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, pngResp.statusCode());
            try (InputStream expectedPng = DashboardServer.class.getResourceAsStream("/assets/hive.png")) {
                assertArrayEquals(expectedPng.readAllBytes(), pngResp.body());
            }

            HttpResponse<byte[]> icoResp = http.send(
                HttpRequest.newBuilder().uri(URI.create("http://127.0.0.1:" + port + "/favicon.ico")).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, icoResp.statusCode());
            try (InputStream expectedIco = DashboardServer.class.getResourceAsStream("/assets/hive.ico")) {
                assertArrayEquals(expectedIco.readAllBytes(), icoResp.body());
            }
        }
    }

    @Test
    void clipboardPauseResumeEndpointsEnforceCsrfAndExposeStatusWithoutLeakingClipboard(@TempDir Path tmp)
        throws Exception {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);
        cfg.setPeerIp("10.0.0.22");
        cfg.setClipboardAutoSync(true);

        String secretClipboardText = "TOP_SECRET_CLIPBOARD_NEVER_EXPOSED";
        HiveHost host = HostTestFactory.create(
            cfg,
            tmp.resolve("clip-dash.json"),
            () -> secretClipboardText,
            s -> { },
            (method, params, timeout) -> Map.of("ok", true),
            new FileTransferService(tmp.resolve("inbox")),
            null,
            null,
            null,
            null,
            null,
            null,
            false,
            0L,
            0L
        );

        try (DashboardServer dash = new DashboardServer(host, 0)) {
            int port = dash.start();
            String authCookie = DashboardServer.SESSION_COOKIE_NAME + "=" + dash.getSessionToken();
            HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

            // Missing CSRF rejected
            HttpResponse<String> noCsrf = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/clipboard/pause"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", authCookie)
                    .POST(HttpRequest.BodyPublishers.ofString("{}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, noCsrf.statusCode());

            // Pause via API
            HttpResponse<String> paused = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/clipboard/pause"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .POST(HttpRequest.BodyPublishers.ofString("{}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, paused.statusCode());
            assertEquals(true, Json.parseObject(paused.body()).get("paused"));

            HttpResponse<String> statusPaused = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/status?reveal=1"))
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, statusPaused.statusCode());
            Map<String, Object> pausedMods = Json.asMap(Json.parseObject(statusPaused.body()).get("modules"));
            assertEquals(true, pausedMods.get("clipboard_paused"));
            assertEquals("paused", pausedMods.get("clipboard_sync_state"));

            // Resume via API
            HttpResponse<String> resumed = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/clipboard/resume"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .POST(HttpRequest.BodyPublishers.ofString("{}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, resumed.statusCode());
            assertEquals(false, Json.parseObject(resumed.body()).get("paused"));

            // Push clipboard manually and verify raw clipboard contents never leak in status
            HttpResponse<String> pushed = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/clipboard/push"))
                    .header("Content-Type", "application/json")
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .POST(HttpRequest.BodyPublishers.ofString("{}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, pushed.statusCode());

            HttpResponse<String> statusAfter = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/status?reveal=1"))
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, statusAfter.statusCode());
            assertFalse(statusAfter.body().contains(secretClipboardText));
        }
    }

    @Test
    void launcherAndNotificationEndpointsEnforceAuthCsrfAndRedactSecrets(@TempDir Path tmp) throws Exception {
        BootstrapTokenStore store = new BootstrapTokenStore();
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setNodeName("WinHost");
        cfg.setPairToken(TEST_TOKEN);

        HiveHost host = HostTestFactory.create(
            cfg,
            tmp.resolve("hive.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> Map.of("ok", true),
            new FileTransferService(tmp.resolve("inbox")),
            null,
            null,
            null,
            null,
            null,
            null,
            false,
            10L,
            10L
        );

        try (host; DashboardServer dash = new DashboardServer(host, 0, store)) {
            host.getAppIndex().replaceNodeApps(cfg.getNodeId(), java.util.List.of(
                new AppEntry(
                    "win:notepad",
                    cfg.getNodeId(),
                    "Windows",
                    "Notepad",
                    "C:\\Windows\\notepad.exe",
                    "editor",
                    java.util.List.of("text"),
                    true
                )
            ));
            int port = dash.start();
            HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
            String nonce = store.issue();
            HttpResponse<String> authResp = http.send(
                HttpRequest.newBuilder().uri(URI.create("http://127.0.0.1:" + port + "/?auth=" + nonce)).GET().build(),
                HttpResponse.BodyHandlers.ofString()
            );
            String authCookie = authResp.headers().firstValue("Set-Cookie").orElseThrow().split(";", 2)[0];

            // Unauthenticated request rejected
            HttpResponse<String> unauth = http.send(
                HttpRequest.newBuilder().uri(URI.create("http://127.0.0.1:" + port + "/api/launcher/search?q=note")).GET().build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, unauth.statusCode());

            // Authenticated search
            HttpResponse<String> searchResp = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/launcher/search?q=note"))
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, searchResp.statusCode());
            assertTrue(searchResp.body().contains("win:notepad"));

            // POST launch without CSRF rejected
            HttpResponse<String> noCsrf = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/launcher/launch"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"app_id\":\"win:notepad\",\"dry_run\":true}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, noCsrf.statusCode());

            // Authenticated dry-run launch
            HttpResponse<String> launchResp = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/launcher/launch"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"app_id\":\"win:notepad\",\"dry_run\":true}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, launchResp.statusCode());
            assertTrue(launchResp.body().contains("native_local"));

            // Send notification with secret, verify redacted & dismiss
            HttpResponse<String> sendNotif = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/notifications/send"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"app_name\":\"CI\",\"title\":\"Token\",\"body\":\"Bearer secret_token_123456\",\"dry_run\":true}"
                    ))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, sendNotif.statusCode());
            Map<String, Object> sentMap = Json.parseObject(sendNotif.body());
            assertEquals(Boolean.TRUE, sentMap.get("redacted"));
            String notifId = Json.asString(sentMap.get("notification_id"), "");

            HttpResponse<String> listNotif = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/notifications"))
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, listNotif.statusCode());
            assertTrue(listNotif.body().contains(notifId));

            HttpResponse<String> dismissNotif = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/notifications/dismiss"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"notification_id\":\"" + notifId + "\"}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, dismissNotif.statusCode());
            assertTrue(dismissNotif.body().contains("\"dismissed\":true"));

            // Task 6C: /api/vfs/stubs and /api/vfs/remove with CSRF/auth checks
            host.getLazyFileBroker().dropRemoteStub(new dev.hive.ipc.VirtualFileStubSpec(
                "dash-stub-1",
                "1111222233334444",
                "report.pdf",
                8192L,
                4096,
                "",
                "application/pdf",
                true
            ));

            HttpResponse<String> vfsList = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/vfs/stubs"))
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, vfsList.statusCode());
            assertTrue(vfsList.body().contains("dash-stub-1"));

            HttpResponse<String> vfsNoCsrf = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/vfs/remove"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"stub_id\":\"dash-stub-1\"}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, vfsNoCsrf.statusCode());

            HttpResponse<String> vfsRemove = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/vfs/remove"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"stub_id\":\"dash-stub-1\"}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, vfsRemove.statusCode());
            assertTrue(vfsRemove.body().contains("\"removed\":true"));

            HttpResponse<String> platformLinuxNoAuth = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/platform/linux"))
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, platformLinuxNoAuth.statusCode());

            HttpResponse<String> platformLinuxOk = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/platform/linux"))
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, platformLinuxOk.statusCode());
            assertTrue(platformLinuxOk.body().contains("\"hyprland_active\""));

            HttpResponse<String> androidNoAuth = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/mobile/android"))
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, androidNoAuth.statusCode());

            HttpResponse<String> androidGetOk = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/mobile/android"))
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, androidGetOk.statusCode());
            assertTrue(androidGetOk.body().contains("\"viewports\""));

            String viewportJson = """
                {
                  "device_serial": "R5CT12345AB",
                  "node_id": "aaaa5555bbbb6666",
                  "panel_width_px": 1440,
                  "panel_height_px": 3088,
                  "dpi": 500,
                  "refresh_hz": 120,
                  "rotation_deg": 0,
                  "crop_x": 0,
                  "crop_y": 0,
                  "crop_width": 1440,
                  "crop_height": 1600,
                  "dry_run": true
                }
                """;
            HttpResponse<String> androidNoCsrf = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/mobile/android/viewport"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(viewportJson))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, androidNoCsrf.statusCode());

            HttpResponse<String> androidViewportOk = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/mobile/android/viewport"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(viewportJson))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, androidViewportOk.statusCode());
            assertTrue(androidViewportOk.body().contains("\"stream_height_px\":1600"));

            String appLaunchJson = """
                {
                  "device_serial": "R5CT12345AB",
                  "package_name": "com.spotify.music",
                  "width_px": 1080,
                  "height_px": 1920,
                  "dpi": 420,
                  "max_fps": 60,
                  "bitrate_mbps": 12,
                  "flex_display": true,
                  "turn_screen_off": false,
                  "dry_run": true
                }
                """;
            HttpResponse<String> appLaunchNoCsrf = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/mobile/android/app-launch"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(appLaunchJson))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, appLaunchNoCsrf.statusCode());

            HttpResponse<String> appLaunchOk = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/mobile/android/app-launch"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(appLaunchJson))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, appLaunchOk.statusCode());
            assertTrue(appLaunchOk.body().contains("scrcpy"));

            HttpResponse<String> webDisplayNoAuth = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/web-display"))
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, webDisplayNoAuth.statusCode());

            HttpResponse<String> webDisplayOk = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/web-display"))
                    .header("Cookie", authCookie)
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, webDisplayOk.statusCode());
            assertTrue(webDisplayOk.body().contains("hive-display-canvas"));

            HttpResponse<String> webDisplayJsOk = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/web-display.js"))
                    .header("Cookie", authCookie)
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, webDisplayJsOk.statusCode());

            HttpResponse<String> universalGetOk = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/mobile/universal"))
                    .header("Cookie", authCookie)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, universalGetOk.statusCode());
            assertTrue(universalGetOk.body().contains("\"apple_devices\""));

            String appleRegJson = """
                {
                  "udid": "00008110-00123456789A001E",
                  "node_id": "aaaa5555bbbb6666",
                  "device_name": "iPad Pro",
                  "width_px": 2732,
                  "height_px": 2048,
                  "dpi": 264,
                  "refresh_hz": 120,
                  "usbmux_port": 47821,
                  "codec": "hevc",
                  "dry_run": true
                }
                """;
            HttpResponse<String> appleRegOk = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/mobile/apple/register"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(appleRegJson))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, appleRegOk.statusCode());
            assertTrue(appleRegOk.body().contains("\"stream_width_px\":2732"));

            String webRegJson = """
                {
                  "client_id": "web-client-1",
                  "node_id": "cccc7777dddd8888",
                  "display_name": "Browser Tab",
                  "width_px": 1920,
                  "height_px": 1080,
                  "dpi_scale_milli": 1000,
                  "refresh_hz": 60,
                  "codec": "avc1.640028",
                  "webtransport_supported": true,
                  "dry_run": true
                }
                """;
            HttpResponse<String> webRegOk = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/webdisplay/register"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(webRegJson))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, webRegOk.statusCode());
            assertTrue(webRegOk.body().contains("\"stream_width_px\":1920"));

            HttpResponse<String> webUnregOk = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/webdisplay/unregister"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"client_id\":\"web-client-1\"}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, webUnregOk.statusCode());
            assertTrue(webUnregOk.body().contains("\"removed\":true"));

            // Layout enable/config and teleport state endpoints
            HttpResponse<String> layoutEnable = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/layout/enable"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"enabled\":true}"))
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, layoutEnable.statusCode());
            assertTrue(layoutEnable.body().contains("\"enabled\":true"));

            HttpResponse<String> layoutConfGet = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/layout/config"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, layoutConfGet.statusCode());
            assertTrue(layoutConfGet.body().contains("\"config\""));

            HttpResponse<String> tpState = http.send(
                HttpRequest.newBuilder()
                    .uri(URI.create("http://127.0.0.1:" + port + "/api/teleport/state"))
                    .header("Cookie", authCookie)
                    .header("Origin", "http://127.0.0.1:" + port)
                    .header("X-Hive-CSRF", dash.getCsrfToken())
                    .GET()
                    .build(),
                HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, tpState.statusCode());
            assertTrue(tpState.body().contains("\"coordinator\""));
        }
    }

    private static String readUpTo(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        int n;
        while (out.size() < maxBytes && (n = in.read(buf)) >= 0) {
            out.write(buf, 0, n);
        }
        return out.toString(StandardCharsets.UTF_8);
    }
}

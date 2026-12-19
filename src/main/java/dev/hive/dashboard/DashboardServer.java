package dev.hive.dashboard;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.hive.config.ScreenEdge;
import dev.hive.host.HiveHost;
import dev.hive.mesh.MonitorRect;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Hardened loopback-only web dashboard for Hive.
 * Exchanges single-use 30s bootstrap nonces for independent {@code HttpOnly; SameSite=Strict} session cookies,
 * enforces strict Host/Origin/Sec-Fetch-Site/CSRF/CSP/Content-Type checks, maps 4xx/5xx errors accurately,
 * and serves deduplicated icons directly from {@code /assets/}.
 */
public final class DashboardServer implements AutoCloseable {
    public static final int MAX_HTTP_BODY_BYTES = 24 * 1024 * 1024;
    public static final String SESSION_COOKIE_NAME = "hive_session";
    public static final String CSRF_HEADER_NAME = "X-Hive-CSRF";
    public static final String STRICT_CSP =
        "default-src 'none'; script-src 'self'; style-src 'self'; "
            + "connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

    static {
        configureHttpTimeoutsIfUnset();
    }

    private static final class PayloadTooLargeException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        PayloadTooLargeException(String message) {
            super(message);
        }
    }

    private final HiveHost host;
    private final BootstrapTokenStore bootstrapTokens;
    private final String sessionToken = Security.randomHex(32);
    private final String csrfToken = Security.randomHex(32);
    private volatile int port;

    private HttpServer server;
    private ExecutorService executor;

    private final String indexHtmlTemplate;
    private final String webDisplayHtmlTemplate;
    private final byte[] stylesCss;
    private final byte[] appJs;
    private final byte[] webDisplayJs;
    private final byte[] iconPng;
    private final byte[] faviconIco;

    public DashboardServer(HiveHost host, int port) throws IOException {
        this(host, port, new BootstrapTokenStore());
    }

    public DashboardServer(HiveHost host, int port, BootstrapTokenStore bootstrapTokens) throws IOException {
        this.host = Objects.requireNonNull(host, "host");
        this.port = port;
        this.bootstrapTokens = Objects.requireNonNull(bootstrapTokens, "bootstrapTokens");
        this.indexHtmlTemplate = new String(loadResource("/web/index.html", true), StandardCharsets.UTF_8);
        this.webDisplayHtmlTemplate = new String(loadResource("/web/web-display.html", true), StandardCharsets.UTF_8);
        this.stylesCss = loadResource("/web/styles.css", true);
        this.appJs = loadResource("/web/app.js", true);
        this.webDisplayJs = loadResource("/web/web-display.js", true);
        this.iconPng = loadResource("/assets/hive.png", false);
        this.faviconIco = loadResource("/assets/hive.ico", false);
    }

    public int getPort() {
        return port;
    }

    public String getSessionToken() {
        return sessionToken;
    }

    public String getCsrfToken() {
        return csrfToken;
    }

    /** Mints a single-use 30-second bootstrap URL that exchanges into the HttpOnly session cookie. */
    public String createBootstrapAuthUrl() {
        String nonce = bootstrapTokens.issue();
        return "http://127.0.0.1:" + port + "/?auth=" + nonce;
    }

    public synchronized int start() throws IOException {
        configureHttpTimeoutsIfUnset();
        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        this.executor = Executors.newVirtualThreadPerTaskExecutor();
        http.setExecutor(executor);
        http.createContext("/", this::handleExchange);
        this.port = http.getAddress().getPort();
        http.start();
        this.server = http;
        return this.port;
    }

    public synchronized void stop() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
    }

    @Override
    public void close() {
        stop();
    }

    private static void configureHttpTimeoutsIfUnset() {
        setPropIfAbsent("sun.net.httpserver.maxReqTime", "15");
        setPropIfAbsent("sun.net.httpserver.maxRspTime", "30");
        setPropIfAbsent("sun.net.httpserver.drainAmount", "0");
        setPropIfAbsent("sun.net.httpserver.nodelay", "true");
    }

    private static void setPropIfAbsent(String key, String value) {
        if (System.getProperty(key) == null) {
            System.setProperty(key, value);
        }
    }

    private void handleExchange(HttpExchange exchange) throws IOException {
        try {
            String method = exchange.getRequestMethod().toUpperCase(Locale.ROOT);
            if ("GET".equals(method)) {
                handleGet(exchange);
            } else if ("POST".equals(method)) {
                handlePost(exchange);
            } else {
                sendJson(exchange, Map.of("error", "Method not allowed"), 405);
            }
        } catch (PayloadTooLargeException e) {
            sendJson(exchange, Map.of("error", e.getMessage()), 413);
        } catch (IllegalArgumentException e) {
            sendJson(exchange, Map.of("error", safeMessage(e, "Bad request")), 400);
        } catch (IllegalStateException e) {
            sendJson(exchange, Map.of("error", safeMessage(e, "Precondition failed")), 409);
        } catch (IOException e) {
            throw e;
        } catch (RuntimeException e) {
            sendJson(exchange, Map.of("error", "Internal server error"), 500);
        } finally {
            exchange.close();
        }
    }

    private void handleGet(HttpExchange exchange) throws IOException {
        String rawPath = exchange.getRequestURI().getRawPath();
        String route = rawPath != null && !rawPath.isEmpty() ? rawPath : "/";
        Map<String, String> query = parseQuery(exchange.getRequestURI().getRawQuery());

        if (("/".equals(route) || "/index.html".equals(route)) && query.containsKey("auth")) {
            if (!checkRequest(exchange, false, false, false)) {
                return;
            }
            String candidate = query.getOrDefault("auth", "");
            if (!bootstrapTokens.consume(candidate)) {
                sendJson(exchange, Map.of("error", "Invalid, expired, or already-used bootstrap token"), 401);
                return;
            }
            Headers respHeaders = exchange.getResponseHeaders();
            addSecurityHeaders(respHeaders);
            respHeaders.set(
                "Set-Cookie",
                SESSION_COOKIE_NAME + "=" + sessionToken + "; HttpOnly; SameSite=Strict; Path=/"
            );
            respHeaders.set("Location", "/");
            exchange.sendResponseHeaders(302, -1);
            return;
        }

        if ("/".equals(route) || "/index.html".equals(route)) {
            if (!checkRequest(exchange, true, false, false)) {
                return;
            }
            byte[] body = indexHtmlTemplate.replace("__CSRF_TOKEN__", csrfToken).getBytes(StandardCharsets.UTF_8);
            sendBytes(exchange, body, "text/html; charset=utf-8", 200);
            return;
        }
        if ("/styles.css".equals(route)) {
            if (!checkRequest(exchange, true, false, false)) {
                return;
            }
            sendBytes(exchange, stylesCss, "text/css; charset=utf-8", 200);
            return;
        }
        if ("/app.js".equals(route)) {
            if (!checkRequest(exchange, true, false, false)) {
                return;
            }
            sendBytes(exchange, appJs, "application/javascript; charset=utf-8", 200);
            return;
        }
        if ("/web-display".equals(route)) {
            if (!checkRequest(exchange, true, false, false)) {
                return;
            }
            byte[] body = webDisplayHtmlTemplate.replace("__CSRF_TOKEN__", csrfToken).getBytes(StandardCharsets.UTF_8);
            sendBytes(exchange, body, "text/html; charset=utf-8", 200);
            return;
        }
        if ("/web-display.js".equals(route)) {
            if (!checkRequest(exchange, true, false, false)) {
                return;
            }
            sendBytes(exchange, webDisplayJs, "application/javascript; charset=utf-8", 200);
            return;
        }
        if ("/icon.png".equals(route) && iconPng.length > 0) {
            if (!checkRequest(exchange, false, false, false)) {
                return;
            }
            sendBytes(exchange, iconPng, "image/png", 200);
            return;
        }
        if ("/favicon.ico".equals(route) && faviconIco.length > 0) {
            if (!checkRequest(exchange, false, false, false)) {
                return;
            }
            sendBytes(exchange, faviconIco, "image/x-icon", 200);
            return;
        }
        if ("/api/status".equals(route)) {
            if (!checkRequest(exchange, true, true, false)) {
                return;
            }
            boolean reveal = "1".equals(query.get("reveal"));
            sendJson(exchange, host.getStatus(reveal), 200);
            return;
        }
        if ("/api/topology".equals(route)) {
            if (!checkRequest(exchange, true, true, false)) {
                return;
            }
            sendJson(exchange, host.getTopologySnapshot(), 200);
            return;
        }
        if ("/api/launcher/search".equals(route)) {
            if (!checkRequest(exchange, true, true, false)) {
                return;
            }
            String q = query.getOrDefault("q", "");
            String cursorNode = query.getOrDefault("cursor_node", "");
            int limit = 20;
            String rawLimit = query.get("limit");
            if (rawLimit != null && !rawLimit.isBlank()) {
                try {
                    limit = Integer.parseInt(rawLimit.trim());
                } catch (NumberFormatException ignored) {
                    limit = 20;
                }
            }
            sendJson(exchange, host.searchLauncherApps(q, cursorNode, limit), 200);
            return;
        }
        if ("/api/notifications".equals(route)) {
            if (!checkRequest(exchange, true, true, false)) {
                return;
            }
            boolean includeDismissed = "1".equals(query.get("include_dismissed"));
            sendJson(exchange, host.getNotificationsSnapshot(includeDismissed), 200);
            return;
        }
        if ("/api/vfs/stubs".equals(route)) {
            if (!checkRequest(exchange, true, true, false)) {
                return;
            }
            sendJson(exchange, host.getVfsStubsSnapshot(), 200);
            return;
        }
        if ("/api/platform/linux".equals(route)) {
            if (!checkRequest(exchange, true, true, false)) {
                return;
            }
            sendJson(exchange, host.getLinuxPlatformSnapshot(), 200);
            return;
        }
        if ("/api/mobile/android".equals(route)) {
            if (!checkRequest(exchange, true, true, false)) {
                return;
            }
            sendJson(exchange, host.getAndroidBridgeSnapshot(), 200);
            return;
        }
        if ("/api/mobile/universal".equals(route)) {
            if (!checkRequest(exchange, true, true, false)) {
                return;
            }
            sendJson(exchange, host.getUniversalDisplaySnapshot(), 200);
            return;
        }
        if ("/api/layout/state".equals(route)) {
            if (!checkRequest(exchange, true, true, false)) {
                return;
            }
            sendJson(exchange, host.getLayoutStateSnapshot(), 200);
            return;
        }
        if ("/api/layout/config".equals(route)) {
            if (!checkRequest(exchange, true, true, false)) {
                return;
            }
            sendJson(exchange, host.getLayoutConfig(), 200);
            return;
        }
        if ("/api/teleport/state".equals(route)) {
            if (!checkRequest(exchange, true, true, false)) {
                return;
            }
            sendJson(exchange, host.getTeleportState(), 200);
            return;
        }
        sendJson(exchange, Map.of("error", "Not found"), 404);
    }

    private void handlePost(HttpExchange exchange) throws IOException {
        if (!checkRequest(exchange, true, true, true)) {
            return;
        }
        String route = exchange.getRequestURI().getRawPath();
        if (route == null) {
            route = "/";
        }
        Map<String, Object> body = readJsonBody(exchange);
        Map<String, Object> responsePayload;
        boolean triggerShutdown = false;
        try {
            switch (route) {
                case "/api/auth/bootstrap" -> {
                    String nonce = bootstrapTokens.issue();
                    Map<String, Object> resp = new LinkedHashMap<>();
                    resp.put("nonce", nonce);
                    resp.put("auth_url", "http://127.0.0.1:" + port + "/?auth=" + nonce);
                    resp.put("expires_in_s", bootstrapTokens.getTtlSeconds());
                    responsePayload = resp;
                }
                case "/api/mic/connect" -> responsePayload = host.connectMic();
                case "/api/mic/reconnect" -> responsePayload = host.reconnectMic();
                case "/api/mic/disconnect" -> responsePayload = host.disconnectMic();
                case "/api/usb/attach" -> responsePayload = host.attachUsbDevice(requireString(body, "busid"));
                case "/api/usb/detach" -> responsePayload = host.detachUsbPort(requireInt(body, "port"));
                case "/api/mode" -> responsePayload = host.setWorkspaceMode(requireString(body, "mode"));
                case "/api/workspace/recover" -> responsePayload = host.recoverWorkspace();
                case "/api/screen/start" -> responsePayload = host.startExtendedScreen();
                case "/api/screen/stop" -> responsePayload = host.stopExtendedScreen();
                case "/api/kvm/start" -> responsePayload = host.startKvm();
                case "/api/kvm/stop" -> responsePayload = host.stopKvm();
                case "/api/clipboard/push" -> responsePayload = host.pushClipboardToMac(optionalString(body, "text"));
                case "/api/clipboard/pull" -> responsePayload = host.pullClipboardFromMac();
                case "/api/clipboard/pause" -> responsePayload = host.pauseClipboardSync();
                case "/api/clipboard/resume" -> responsePayload = host.resumeClipboardSync();
                case "/api/file/send" -> responsePayload = host.sendFileToMac(
                    requireString(body, "filename"),
                    requireString(body, "content_b64")
                );
                case "/api/bench" -> responsePayload = host.runBenchmark();
                case "/api/peer/boot" -> responsePayload = host.bootPairedPeer();
                case "/api/daemon/shutdown" -> {
                    responsePayload = Map.of("stopping", true);
                    triggerShutdown = true;
                }
                case "/api/config" -> responsePayload = host.updateConfig(body);
                case "/api/topology/monitors" -> responsePayload = host.updateTopologyMonitors(
                    requireString(body, "node_id"),
                    parseMonitorsList(body.get("monitors"))
                );
                case "/api/topology/edge-test" -> responsePayload = host.testTopologyEdgeCrossing(
                    requireString(body, "src_node_id"),
                    requireString(body, "src_display_id"),
                    ScreenEdge.fromWire(requireString(body, "edge")),
                    Json.asDouble(body.get("norm_pos"), 0.5)
                );
                case "/api/topology/sink-toggle" -> responsePayload = host.setInputRouterMode(
                    requireString(body, "mode"),
                    optionalString(body, "peer_node_id"),
                    optionalString(body, "display_id")
                );
                case "/api/launcher/launch" -> responsePayload = host.launchLauncherApp(
                    requireString(body, "app_id"),
                    optionalString(body, "cursor_node_id"),
                    optionalString(body, "cursor_display_id"),
                    Json.asBoolean(body.get("dry_run"), false)
                );
                case "/api/notifications/send" -> responsePayload = host.sendMirroredNotification(
                    optionalString(body, "app_name"),
                    requireString(body, "title"),
                    optionalString(body, "body"),
                    optionalString(body, "urgency"),
                    Json.asBoolean(body.get("dry_run"), false)
                );
                case "/api/notifications/dismiss" -> responsePayload = host.dismissMirroredNotification(
                    requireString(body, "notification_id")
                );
                case "/api/vfs/remove" -> responsePayload = host.removeVfsStub(
                    requireString(body, "stub_id")
                );
                case "/api/mobile/android/viewport" -> responsePayload = host.registerAndroidSinkViewport(body);
                case "/api/mobile/android/app-launch" -> responsePayload = host.launchAndroidVirtualApp(body);
                case "/api/mobile/apple/register" -> responsePayload = host.registerAppleDisplay(body);
                case "/api/webdisplay/register" -> responsePayload = host.registerWebDisplayClient(body);
                case "/api/webdisplay/unregister" -> responsePayload = host.unregisterWebDisplayClient(
                    requireString(body, "client_id")
                );
                case "/api/layout/config" -> responsePayload = host.loadLayoutConfig(
                    requireString(body, "config")
                );
                case "/api/layout/enable" -> responsePayload = host.setTilerEnabled(
                    Json.asBoolean(body.get("enabled"), false)
                );
                case "/api/layout/dispatch" -> responsePayload = host.dispatchLayoutAction(
                    requireString(body, "dispatcher"),
                    optionalString(body, "arg")
                );
                case "/api/layout/sync" -> responsePayload = host.syncLayoutMonitors();
                case "/api/teleport/window" -> responsePayload = host.teleportWindow(
                    requireString(body, "window_id"),
                    optionalString(body, "target")
                );
                case "/api/teleport/return" -> responsePayload = host.returnTeleportedWindow(
                    requireString(body, "window_id")
                );
                default -> {
                    sendJson(exchange, Map.of("error", "Not found"), 404);
                    return;
                }
            }
        } catch (IOException exc) {
            sendJson(exchange, Map.of("error", safeMessage(exc, "Peer communication failed")), 502);
            return;
        } catch (PayloadTooLargeException exc) {
            sendJson(exchange, Map.of("error", safeMessage(exc, "Payload too large")), 413);
            return;
        } catch (IllegalArgumentException exc) {
            sendJson(exchange, Map.of("error", safeMessage(exc, "Invalid request")), 400);
            return;
        } catch (IllegalStateException exc) {
            sendJson(exchange, Map.of("error", safeMessage(exc, "Operation conflict")), 409);
            return;
        } catch (RuntimeException exc) {
            sendJson(exchange, Map.of("error", "Internal server error"), 500);
            return;
        }

        sendJson(exchange, responsePayload, 200);
        if (triggerShutdown) {
            host.triggerShutdown();
        }
    }

    private boolean checkRequest(
        HttpExchange exchange,
        boolean requireSession,
        boolean requireCsrf,
        boolean requireJson
    ) throws IOException {
        Headers req = exchange.getRequestHeaders();

        String hostHdr = firstTrimmedLower(req, "Host");
        Set<String> allowedHosts = Set.of(
            "127.0.0.1:" + port,
            "localhost:" + port,
            "127.0.0.1",
            "localhost"
        );
        if (!allowedHosts.contains(hostHdr)) {
            sendJson(exchange, Map.of("error", "Forbidden Host header (DNS rebinding protection)"), 403);
            return false;
        }

        String origin = firstTrimmedLower(req, "Origin");
        if (!origin.isEmpty()) {
            Set<String> allowedOrigins = Set.of("http://127.0.0.1:" + port, "http://localhost:" + port);
            if (!allowedOrigins.contains(origin)) {
                sendJson(exchange, Map.of("error", "Forbidden cross-origin request"), 403);
                return false;
            }
        }

        String secFetch = firstTrimmedLower(req, "Sec-Fetch-Site");
        if (!secFetch.isEmpty() && !"same-origin".equals(secFetch) && !"none".equals(secFetch)) {
            sendJson(exchange, Map.of("error", "Forbidden cross-site request"), 403);
            return false;
        }

        if (requireSession && !isSessionAuthenticated(req)) {
            sendJson(
                exchange,
                Map.of("error", "Authentication required — launch Hive or open a valid single-use bootstrap URL."),
                401
            );
            return false;
        }

        if (requireJson) {
            String rawCtype = firstTrimmedLower(req, "Content-Type");
            int semi = rawCtype.indexOf(';');
            String ctype = (semi >= 0 ? rawCtype.substring(0, semi) : rawCtype).trim();
            if (!"application/json".equals(ctype)) {
                sendJson(exchange, Map.of("error", "Content-Type must be application/json"), 415);
                return false;
            }
        }

        if (requireCsrf) {
            String rawProvided = req.getFirst(CSRF_HEADER_NAME);
            String provided = rawProvided == null ? "" : rawProvided.trim();
            if (!constantTimeEquals(csrfToken, provided)) {
                sendJson(exchange, Map.of("error", "Missing or invalid CSRF token"), 403);
                return false;
            }
        }
        return true;
    }

    private boolean isSessionAuthenticated(Headers req) {
        String rawAuth = req.getFirst("Authorization");
        if (rawAuth != null) {
            String auth = rawAuth.trim();
            if (auth.startsWith("Bearer ")) {
                if (constantTimeEquals(sessionToken, auth.substring(7).trim())) {
                    return true;
                }
            }
        }
        String cookieHeader = req.getFirst("Cookie");
        if (cookieHeader != null && !cookieHeader.isEmpty()) {
            String[] parts = cookieHeader.split(";");
            for (String part : parts) {
                int eq = part.indexOf('=');
                if (eq > 0) {
                    String name = part.substring(0, eq).trim();
                    if (SESSION_COOKIE_NAME.equals(name)) {
                        String val = part.substring(eq + 1).trim();
                        if (val.length() >= 2 && val.startsWith("\"") && val.endsWith("\"")) {
                            val = val.substring(1, val.length() - 1);
                        }
                        if (constantTimeEquals(sessionToken, val)) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    private static Map<String, Object> readJsonBody(HttpExchange exchange) throws IOException {
        String lenHdr = exchange.getRequestHeaders().getFirst("Content-Length");
        if (lenHdr != null && !lenHdr.isBlank()) {
            long declared;
            try {
                declared = Long.parseLong(lenHdr.trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid Content-Length header", e);
            }
            if (declared < 0L) {
                throw new IllegalArgumentException("Negative Content-Length header");
            }
            if (declared > MAX_HTTP_BODY_BYTES) {
                throw new PayloadTooLargeException("Request body too large (max " + MAX_HTTP_BODY_BYTES + " bytes)");
            }
            if (declared == 0L) {
                return Map.of();
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        try (InputStream in = exchange.getRequestBody()) {
            int total = 0;
            int n;
            while ((n = in.read(buf)) >= 0) {
                total += n;
                if (total > MAX_HTTP_BODY_BYTES) {
                    throw new PayloadTooLargeException("Request body too large (max " + MAX_HTTP_BODY_BYTES + " bytes)");
                }
                out.write(buf, 0, n);
            }
        }
        if (out.size() == 0) {
            return Map.of();
        }
        String raw = out.toString(StandardCharsets.UTF_8);
        return Json.parseObject(raw);
    }

    private static String requireString(Map<String, Object> body, String key) {
        if (!body.containsKey(key) || body.get(key) == null) {
            throw new IllegalArgumentException("Missing required field: " + key);
        }
        Object val = body.get(key);
        if (!(val instanceof String s)) {
            throw new IllegalArgumentException("Field '" + key + "' must be a JSON string");
        }
        return s;
    }

    private static String optionalString(Map<String, Object> body, String key) {
        if (!body.containsKey(key) || body.get(key) == null) {
            return null;
        }
        Object val = body.get(key);
        if (!(val instanceof String s)) {
            throw new IllegalArgumentException("Field '" + key + "' must be a JSON string");
        }
        return s;
    }

    private static int requireInt(Map<String, Object> body, String key) {
        if (!body.containsKey(key) || body.get(key) == null) {
            throw new IllegalArgumentException("Missing required field: " + key);
        }
        return Json.asInt(body.get(key), 0);
    }

    private static String safeMessage(Throwable t, String fallback) {
        String msg = t.getMessage();
        return (msg != null && !msg.isBlank()) ? Security.sanitizeLogMessage(msg) : fallback;
    }

    private static void addSecurityHeaders(Headers headers) {
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("X-Frame-Options", "DENY");
        headers.set("Referrer-Policy", "no-referrer");
        headers.set("Cache-Control", "no-store");
        headers.set("Cross-Origin-Resource-Policy", "same-origin");
        headers.set("Content-Security-Policy", STRICT_CSP);
    }

    private static void sendBytes(HttpExchange exchange, byte[] content, String contentType, int status)
        throws IOException {
        Headers headers = exchange.getResponseHeaders();
        addSecurityHeaders(headers);
        headers.set("Content-Type", contentType);
        if (status >= 400) {
            headers.set("Connection", "close");
        }
        exchange.sendResponseHeaders(status, content.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(content);
        }
    }

    private static void sendJson(HttpExchange exchange, Map<String, Object> payload, int status) throws IOException {
        byte[] raw = Json.stringify(payload).getBytes(StandardCharsets.UTF_8);
        sendBytes(exchange, raw, "application/json; charset=utf-8", status);
    }

    private static String firstTrimmedLower(Headers headers, String name) {
        String val = headers.getFirst(name);
        return val == null ? "" : val.trim().toLowerCase(Locale.ROOT);
    }

    private static boolean constantTimeEquals(String expected, String actual) {
        if (expected == null || actual == null) {
            return false;
        }
        return MessageDigest.isEqual(
            expected.getBytes(StandardCharsets.UTF_8),
            actual.getBytes(StandardCharsets.UTF_8)
        );
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> map = new HashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return map;
        }
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            String key = eq >= 0 ? pair.substring(0, eq) : pair;
            String val = eq >= 0 ? pair.substring(eq + 1) : "";
            map.put(
                URLDecoder.decode(key, StandardCharsets.UTF_8),
                URLDecoder.decode(val, StandardCharsets.UTF_8)
            );
        }
        return map;
    }

    private static List<MonitorRect> parseMonitorsList(Object rawList) {
        if (!(rawList instanceof List<?> items)) {
            throw new IllegalArgumentException("monitors must be a JSON array");
        }
        List<MonitorRect> monitors = new ArrayList<>(items.size());
        for (Object item : items) {
            Map<String, Object> itemMap = Json.asMap(item);
            if (itemMap == null) {
                throw new IllegalArgumentException("Each monitor entry must be a JSON object");
            }
            monitors.add(MonitorRect.fromMap(itemMap));
        }
        return monitors;
    }

    private static byte[] loadResource(String path, boolean required) throws IOException {
        try (InputStream is = DashboardServer.class.getResourceAsStream(path)) {
            if (is == null) {
                if (required) {
                    throw new IOException("Missing bundled resource: " + path);
                }
                return new byte[0];
            }
            return is.readAllBytes();
        }
    }
}

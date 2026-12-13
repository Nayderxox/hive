package dev.hive.dashboard;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.hive.host.HiveHost;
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
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Hardened loopback-only web dashboard for Hive.
 * Enforces session auth cookies/Bearer tokens, strict Host allowlist, Origin/Sec-Fetch-Site checks,
 * JSON Content-Type validation, per-boot CSRF token, strict CSP, and server-side privacy masking.
 */
public final class DashboardServer {
    public static final int MAX_HTTP_BODY_BYTES = 24 * 1024 * 1024;
    public static final String SESSION_COOKIE_NAME = "hive_session";
    public static final String CSRF_HEADER_NAME = "X-Hive-CSRF";
    public static final String STRICT_CSP =
        "default-src 'none'; script-src 'self'; style-src 'self'; "
            + "connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

    private final HiveHost host;
    private volatile int port;
    public final String sessionToken = Security.randomHex(32);
    public final String csrfToken = Security.randomHex(32);

    private HttpServer server;
    private ExecutorService executor;

    private final String indexHtmlTemplate;
    private final byte[] stylesCss;
    private final byte[] appJs;
    private final byte[] iconPng;
    private final byte[] faviconIco;

    public DashboardServer(HiveHost host, int port) throws IOException {
        this.host = host;
        this.port = port;
        this.indexHtmlTemplate = new String(loadResource("/web/index.html", true), StandardCharsets.UTF_8);
        this.stylesCss = loadResource("/web/styles.css", true);
        this.appJs = loadResource("/web/app.js", true);
        this.iconPng = loadResource("/web/icon.png", false);
        this.faviconIco = loadResource("/web/favicon.ico", false);
    }

    public int getPort() {
        return port;
    }

    public String getAuthUrl() {
        return "http://127.0.0.1:" + port + "/?auth=" + sessionToken;
    }

    public int start() throws IOException {
        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        this.executor = Executors.newVirtualThreadPerTaskExecutor();
        http.setExecutor(executor);
        http.createContext("/", this::handleExchange);
        this.port = http.getAddress().getPort();
        http.start();
        this.server = http;
        return this.port;
    }

    public void stop() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
        if (executor != null) {
            executor.close();
            executor = null;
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
        } catch (IOException e) {
            throw e;
        } catch (RuntimeException e) {
            sendJson(exchange, Map.of("error", e.getMessage() != null ? e.getMessage() : "Bad request"), 400);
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
            if (!constantTimeEquals(sessionToken, candidate)) {
                sendJson(exchange, Map.of("error", "Invalid session auth token"), 401);
                return;
            }
            Headers respHeaders = exchange.getResponseHeaders();
            addSecurityHeaders(respHeaders);
            respHeaders.set("Set-Cookie", SESSION_COOKIE_NAME + "=" + sessionToken + "; HttpOnly; SameSite=Strict; Path=/");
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
        try {
            Map<String, Object> body = readJsonBody(exchange);
            switch (route) {
                case "/api/mic/connect" -> sendJson(exchange, host.connectMic(), 200);
                case "/api/mic/reconnect" -> sendJson(exchange, host.reconnectMic(), 200);
                case "/api/mic/disconnect" -> sendJson(exchange, host.disconnectMic(), 200);
                case "/api/usb/attach" -> sendJson(exchange, host.attachUsbDevice(requireString(body, "busid")), 200);
                case "/api/usb/detach" -> sendJson(exchange, host.detachUsbPort(requireInt(body, "port")), 200);
                case "/api/mode" -> sendJson(exchange, host.setWorkspaceMode(requireString(body, "mode")), 200);
                case "/api/screen/start" -> sendJson(exchange, host.startExtendedScreen(), 200);
                case "/api/screen/stop" -> sendJson(exchange, host.stopExtendedScreen(), 200);
                case "/api/kvm/start" -> sendJson(exchange, host.startKvm(), 200);
                case "/api/kvm/stop" -> sendJson(exchange, host.stopKvm(), 200);
                case "/api/clipboard/push" -> {
                    Object txt = body.get("text");
                    sendJson(exchange, host.pushClipboardToMac(txt != null ? String.valueOf(txt) : null), 200);
                }
                case "/api/clipboard/pull" -> sendJson(exchange, host.pullClipboardFromMac(), 200);
                case "/api/file/send" -> sendJson(
                    exchange,
                    host.sendFileToMac(requireString(body, "filename"), requireString(body, "content_b64")),
                    200
                );
                case "/api/bench" -> sendJson(exchange, host.runBenchmark(), 200);
                case "/api/peer/boot" -> sendJson(exchange, host.bootPairedPeer(), 200);
                case "/api/daemon/shutdown" -> {
                    sendJson(exchange, Map.of("stopping", true), 200);
                    host.triggerShutdown();
                }
                case "/api/config" -> sendJson(exchange, host.updateConfig(body), 200);
                default -> sendJson(exchange, Map.of("error", "Not found"), 404);
            }
        } catch (IOException | RuntimeException exc) {
            String msg = exc.getMessage() != null ? exc.getMessage() : exc.getClass().getSimpleName();
            sendJson(exchange, Map.of("error", msg), 400);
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
                Map.of("error", "Authentication required — open the tokenized URL printed in your Hive terminal."),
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
            long declared = Long.parseLong(lenHdr.trim());
            if (declared < 0L || declared > MAX_HTTP_BODY_BYTES) {
                throw new IllegalArgumentException("Request body too large (max " + MAX_HTTP_BODY_BYTES + " bytes)");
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
                    throw new IllegalArgumentException("Request body too large (max " + MAX_HTTP_BODY_BYTES + " bytes)");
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
        return String.valueOf(body.get(key));
    }

    private static int requireInt(Map<String, Object> body, String key) {
        if (!body.containsKey(key) || body.get(key) == null) {
            throw new IllegalArgumentException("Missing required field: " + key);
        }
        return Json.asInt(body.get(key), 0);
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

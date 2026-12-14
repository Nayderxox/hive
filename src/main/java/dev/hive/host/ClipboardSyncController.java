package dev.hive.host;

import dev.hive.security.Security;
import dev.hive.util.Json;
import dev.hive.util.ProcessUtil;
import java.awt.GraphicsEnvironment;
import java.awt.Toolkit;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Synchronized Windows clipboard bridge and SHA-256 deduplicated auto-sync controller.
 * Enforces the 2 MiB clipboard cap, supports immediate pause/resume, blocks sensitive
 * credentials during auto-sync, and never logs clipboard contents.
 */
public final class ClipboardSyncController {
    private static final int MAX_SENSITIVE_SCAN_CHARS = 65_536;
    private static final Pattern PEM_PRIVATE_KEY_RE =
        Pattern.compile("-----BEGIN (?:[A-Z0-9]{1,24} ){0,4}PRIVATE KEY(?: BLOCK)?-----");
    private static final Pattern API_TOKEN_RE = Pattern.compile(
        "(?:\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b"
            + "|\\bgh[pousr]_[A-Za-z0-9]{20,255}\\b"
            + "|\\bgithub_pat_[A-Za-z0-9_]{20,255}\\b"
            + "|\\bxox[baprs]-[A-Za-z0-9-]{10,128}\\b"
            + "|\\bsk-(?:(?:live|test|proj|ant)-)?[A-Za-z0-9_-]{20,255}\\b"
            + "|\\bAIza[0-9A-Za-z_-]{35}\\b)"
    );
    private static final Pattern JWT_RE =
        Pattern.compile("\\beyJ[A-Za-z0-9_-]{8,512}\\.eyJ[A-Za-z0-9_-]{8,512}\\.[A-Za-z0-9_-]{8,512}\\b");
    private static final Pattern AUTH_HEADER_RE = Pattern.compile(
        "(?i)(?:^|\\s)Authorization\\s*:\\s*(?:Bearer|Basic)\\s+[A-Za-z0-9._~+/=-]{8,512}"
            + "|^\\s*Bearer\\s+[A-Za-z0-9._~+/-]{16,512}=*\\s*$"
    );
    private static final Pattern CREDENTIAL_URI_RE =
        Pattern.compile("\\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^/\\s:@]{1,64}:[^/\\s@]{1,128}@[^\\s/]{1,255}");
    private static final Pattern ENV_SECRET_ASSIGN_RE = Pattern.compile(
        "(?im)^\\s*(?:export\\s+)?[A-Z0-9_]{0,40}"
            + "(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_TOKEN|PRIVATE_KEY|PAIR_TOKEN|AUTH_TOKEN)"
            + "[A-Z0-9_]{0,40}\\s*=\\s*\\S+"
    );
    private static final Pattern HEX_SECRET_256_RE = Pattern.compile("^[0-9a-fA-F]{64}$");
    private static final Pattern UUID_RE = Pattern.compile(
        "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    );
    private static final Pattern DRIVE_PATH_RE = Pattern.compile("^[A-Za-z]:[\\\\/].*");

    /** Immutable snapshot of clipboard privacy state and sensitive-content filtering counters. */
    public record ClipboardStatusSnapshot(
        boolean paused,
        boolean sensitiveFilterEnabled,
        long skippedSensitiveCount,
        String lastSkippedReason
    ) {
        public ClipboardStatusSnapshot {
            lastSkippedReason = lastSkippedReason != null ? lastSkippedReason : "";
        }

        public static ClipboardStatusSnapshot initial() {
            return new ClipboardStatusSnapshot(false, true, 0L, "");
        }
    }

    private final ReentrantLock lock = new ReentrantLock();
    private final Supplier<String> clipboardReader;
    private final Consumer<String> clipboardWriter;
    private final HiveHost.RpcCaller satelliteCaller;
    private final Consumer<String> logger;

    private String lastWinClipSha = "";
    private String lastMacClipSha = "";
    private volatile boolean paused;
    private final AtomicLong skippedSensitiveCount = new AtomicLong();
    private volatile String lastSkippedReason = "";

    public ClipboardSyncController(
        Supplier<String> clipboardReader,
        Consumer<String> clipboardWriter,
        HiveHost.RpcCaller satelliteCaller,
        Consumer<String> logger
    ) {
        this.clipboardReader = Objects.requireNonNull(clipboardReader, "clipboardReader");
        this.clipboardWriter = Objects.requireNonNull(clipboardWriter, "clipboardWriter");
        this.satelliteCaller = Objects.requireNonNull(satelliteCaller, "satelliteCaller");
        this.logger = Objects.requireNonNull(logger, "logger");
    }

    public boolean isPaused() {
        return paused;
    }

    public ClipboardStatusSnapshot getStatusSnapshot() {
        return new ClipboardStatusSnapshot(paused, true, skippedSensitiveCount.get(), lastSkippedReason);
    }

    public Map<String, Object> pauseSync() {
        lock.lock();
        try {
            paused = true;
            logger.accept("Clipboard auto-sync paused");
            return Map.of("paused", true, "state", "paused");
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> resumeSync() {
        lock.lock();
        try {
            // Snapshot local clipboard digest while locked so secrets copied during pause are not synced on resume
            String current = safeReadLocal();
            lastWinClipSha = current.isEmpty() ? "" : Security.sha256Hex(current.getBytes(StandardCharsets.UTF_8));
            paused = false;
            lastSkippedReason = "";
            logger.accept("Clipboard auto-sync resumed");
            return Map.of("paused", false, "state", "resumed");
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> pushClipboardToMac(String text) throws IOException {
        lock.lock();
        try {
            String payload = text == null ? safeReadLocal() : text;
            byte[] raw = payload.getBytes(StandardCharsets.UTF_8);
            if (raw.length > Security.MAX_CLIPBOARD_BYTES) {
                throw new IllegalArgumentException(
                    "Clipboard payload exceeds " + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit"
                );
            }
            String digest = raw.length > 0 ? Security.sha256Hex(raw) : "";
            Map<String, Object> res = satelliteCaller.call(
                "clipboard_set",
                Map.of("text", payload, "strict", true),
                8.0
            );
            lastWinClipSha = digest;
            lastMacClipSha = digest;
            logger.accept("Pushed encrypted clipboard to macOS (" + payload.length() + " chars)");
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("pushed_chars", payload.length());
            out.put("satellite", res);
            return out;
        } finally {
            lock.unlock();
        }
    }

    public Map<String, Object> pullClipboardFromMac() throws IOException {
        lock.lock();
        try {
            Map<String, Object> res = satelliteCaller.call("clipboard_get", Map.of(), 8.0);
            if (Json.asBoolean(res.get("skipped"), false)) {
                throw new IllegalArgumentException(
                    Json.asString(res.get("reason"), "Clipboard payload exceeds 2 MiB limit")
                );
            }
            String text = Json.asString(res.get("text"), "");
            byte[] raw = text.getBytes(StandardCharsets.UTF_8);
            if (raw.length > Security.MAX_CLIPBOARD_BYTES) {
                throw new IllegalArgumentException(
                    "Clipboard payload exceeds " + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit"
                );
            }
            String digest = Json.asString(res.get("sha256"), raw.length > 0 ? Security.sha256Hex(raw) : "");
            clipboardWriter.accept(text);
            lastWinClipSha = digest;
            lastMacClipSha = digest;
            logger.accept("Pulled encrypted clipboard from macOS (" + text.length() + " chars)");
            return Map.of("pulled_chars", text.length());
        } finally {
            lock.unlock();
        }
    }

    public void tickClipboardSync() {
        lock.lock();
        try {
            if (paused) {
                return;
            }
            String winNow = safeReadLocal();
            byte[] winRaw = !winNow.isEmpty() ? winNow.getBytes(StandardCharsets.UTF_8) : new byte[0];
            String winSha = winRaw.length > 0 ? Security.sha256Hex(winRaw) : "";
            if (!winNow.isEmpty() && !winSha.equals(lastWinClipSha)) {
                if (winRaw.length > Security.MAX_CLIPBOARD_BYTES) {
                    lastWinClipSha = winSha;
                    logger.accept(
                        "Skipped clipboard auto-sync (" + (winRaw.length / 1024) + " KiB exceeds "
                            + (Security.MAX_CLIPBOARD_BYTES / (1024 * 1024)) + " MiB limit)"
                    );
                    return;
                }
                String sensitive = detectSensitiveCategory(winNow);
                if (sensitive != null) {
                    lastWinClipSha = winSha;
                    recordSensitiveSkipLocked(sensitive, "Windows");
                    return;
                }
                satelliteCaller.call("clipboard_set", Map.of("text", winNow), 2.0);
                lastWinClipSha = winSha;
                lastMacClipSha = winSha;
                lastSkippedReason = "";
                return;
            }

            Map<String, Object> res = satelliteCaller.call(
                "clipboard_get",
                Map.of("known_sha256", lastMacClipSha),
                2.0
            );
            if (Json.asBoolean(res.get("unchanged"), false) || Json.asBoolean(res.get("skipped"), false)) {
                String resSha = Json.asString(res.get("sha256"), "");
                if (!resSha.isEmpty()) {
                    lastMacClipSha = resSha;
                }
                return;
            }
            String macNow = Json.asString(res.get("text"), "");
            if (macNow.isEmpty()) {
                return;
            }
            byte[] macRaw = macNow.getBytes(StandardCharsets.UTF_8);
            String macSha = Json.asString(res.get("sha256"), Security.sha256Hex(macRaw));
            if (macRaw.length > Security.MAX_CLIPBOARD_BYTES) {
                lastMacClipSha = macSha;
                return;
            }
            if (!macSha.equals(lastMacClipSha)) {
                String sensitive = detectSensitiveCategory(macNow);
                if (sensitive != null) {
                    lastMacClipSha = macSha;
                    recordSensitiveSkipLocked(sensitive, "macOS");
                    return;
                }
                clipboardWriter.accept(macNow);
                lastMacClipSha = macSha;
                lastWinClipSha = macSha;
                lastSkippedReason = "";
            }
        } catch (IOException | RuntimeException ignored) {
            // Transient clipboard poll failures are non-fatal
        } finally {
            lock.unlock();
        }
    }

    private void recordSensitiveSkipLocked(String category, String source) {
        skippedSensitiveCount.incrementAndGet();
        lastSkippedReason = category;
        logger.accept(
            "Skipped clipboard auto-sync from " + source
                + " (sensitive content detected: " + category + ")"
        );
    }

    /**
     * Heuristically classifies likely credentials, keys, or tokens so automatic clipboard sync
     * avoids mirroring secrets across machines. Never returns or logs clipboard content.
     */
    public static String detectSensitiveCategory(String text) {
        if (text == null || text.isEmpty()) {
            return null;
        }
        String sample = text.length() > MAX_SENSITIVE_SCAN_CHARS
            ? text.substring(0, MAX_SENSITIVE_SCAN_CHARS)
            : text;

        if (PEM_PRIVATE_KEY_RE.matcher(sample).find()) {
            return "private_key";
        }
        if (API_TOKEN_RE.matcher(sample).find()) {
            return "api_token";
        }
        if (JWT_RE.matcher(sample).find()) {
            return "jwt";
        }
        if (AUTH_HEADER_RE.matcher(sample).find()) {
            return "auth_header";
        }
        if (CREDENTIAL_URI_RE.matcher(sample).find()) {
            return "credential_uri";
        }
        if (ENV_SECRET_ASSIGN_RE.matcher(sample).find()) {
            return "credential_assignment";
        }

        String trimmed = sample.trim();
        if (HEX_SECRET_256_RE.matcher(trimmed).matches()) {
            return "hex_secret";
        }
        if (isLuhnCardNumber(trimmed)) {
            return "payment_card";
        }
        if (isProbablePassword(trimmed)) {
            return "probable_password";
        }
        return null;
    }

    private static boolean isLuhnCardNumber(String trimmed) {
        if (trimmed.length() < 13 || trimmed.length() > 25) {
            return false;
        }
        int digitCount = 0;
        int sum = 0;
        boolean doubleDigit = false;
        int[] digits = new int[19];
        for (int i = 0; i < trimmed.length(); i++) {
            char ch = trimmed.charAt(i);
            if (ch >= '0' && ch <= '9') {
                if (digitCount >= 19) {
                    return false;
                }
                digits[digitCount++] = ch - '0';
            } else if (ch != ' ' && ch != '-') {
                return false;
            }
        }
        if (digitCount < 13) {
            return false;
        }
        for (int i = digitCount - 1; i >= 0; i--) {
            int d = digits[i];
            if (doubleDigit) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            doubleDigit = !doubleDigit;
        }
        return sum % 10 == 0;
    }

    private static boolean isProbablePassword(String trimmed) {
        int len = trimmed.length();
        if (len < 12 || len > 128) {
            return false;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.startsWith("http://")
            || lower.startsWith("https://")
            || lower.startsWith("file://")
            || trimmed.startsWith("/")
            || trimmed.startsWith("~/")
            || DRIVE_PATH_RE.matcher(trimmed).matches()
            || UUID_RE.matcher(trimmed).matches()) {
            return false;
        }
        boolean hasUpper = false;
        boolean hasLower = false;
        boolean hasDigit = false;
        boolean hasSymbol = false;
        int[] counts = new int[96];
        int unique = 0;
        for (int i = 0; i < len; i++) {
            char ch = trimmed.charAt(i);
            if (Character.isWhitespace(ch) || ch < 33 || ch > 126) {
                return false;
            }
            if (ch >= 'A' && ch <= 'Z') {
                hasUpper = true;
            } else if (ch >= 'a' && ch <= 'z') {
                hasLower = true;
            } else if (ch >= '0' && ch <= '9') {
                hasDigit = true;
            } else {
                hasSymbol = true;
            }
            int bucket = ch - 33;
            if (counts[bucket] == 0) {
                unique++;
            }
            counts[bucket]++;
        }
        int classes = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
        if (classes < 3 || (!hasDigit && !hasSymbol) || unique < 10) {
            return false;
        }
        double entropy = 0.0;
        for (int c : counts) {
            if (c > 0) {
                double p = (double) c / len;
                entropy -= p * (Math.log(p) / Math.log(2.0));
            }
        }
        return entropy >= 3.4;
    }

    private String safeReadLocal() {
        String val = clipboardReader.get();
        return val != null ? val : "";
    }

    public static String readWindowsClipboard() {
        if (!Security.isWindows()) {
            return "";
        }
        if (!GraphicsEnvironment.isHeadless()) {
            try {
                Object data = Toolkit.getDefaultToolkit().getSystemClipboard().getData(DataFlavor.stringFlavor);
                if (data instanceof String s) {
                    return s;
                }
            } catch (Exception ignored) {
                // Fall back to PowerShell
            }
        }
        try {
            ProcessUtil.CommandResult proc = ProcessUtil.runCommandCapture(
                List.of("powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"),
                null,
                3
            );
            return proc.exitCode() == 0 ? proc.stdout() : "";
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return "";
        }
    }

    public static void writeWindowsClipboard(String text) {
        if (!Security.isWindows()) {
            return;
        }
        String payload = text != null ? text : "";
        if (!GraphicsEnvironment.isHeadless()) {
            try {
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(payload), null);
                return;
            } catch (Exception ignored) {
                // Fall back to PowerShell
            }
        }
        try {
            ProcessUtil.runCommandCapture(
                List.of("powershell", "-NoProfile", "-Command", "Set-Clipboard -Value ([Console]::In.ReadToEnd())"),
                payload,
                3
            );
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
        }
    }
}

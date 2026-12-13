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
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Synchronized Windows clipboard bridge and SHA-256 deduplicated auto-sync controller.
 * Enforces the 2 MiB clipboard cap before transmitting to prevent retry floods.
 */
public final class ClipboardSyncController {
    private final ReentrantLock lock = new ReentrantLock();
    private final Supplier<String> clipboardReader;
    private final Consumer<String> clipboardWriter;
    private final HiveHost.RpcCaller satelliteCaller;
    private final Consumer<String> logger;

    private String lastWinClipSha = "";
    private String lastMacClipSha = "";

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
                satelliteCaller.call("clipboard_set", Map.of("text", winNow), 2.0);
                lastWinClipSha = winSha;
                lastMacClipSha = winSha;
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
                clipboardWriter.accept(macNow);
                lastMacClipSha = macSha;
                lastWinClipSha = macSha;
            }
        } catch (IOException | RuntimeException ignored) {
            // Transient clipboard poll failures are non-fatal
        } finally {
            lock.unlock();
        }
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

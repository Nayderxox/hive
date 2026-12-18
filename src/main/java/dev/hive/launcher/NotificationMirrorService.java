package dev.hive.launcher;

import dev.hive.security.Security;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Thread-safe bounded mirrored notification store with secret/OTP redaction
 * and injectable local OS notification sink.
 */
public final class NotificationMirrorService {
    public static final int MAX_HISTORY = 100;

    private static final Pattern PRIVATE_KEY_RE = Pattern.compile(
        "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
    );
    private static final Pattern BEARER_RE = Pattern.compile(
        "(?i)\\bBearer\\s+[A-Za-z0-9._~+/=-]{8,}"
    );
    private static final Pattern TOKEN_PREFIX_RE = Pattern.compile(
        "\\b(?:ghp|github_pat|sk|AIza)[_-]?[A-Za-z0-9_-]{8,}"
    );
    private static final Pattern OTP_CONTEXT_RE = Pattern.compile(
        "(?i)\\b(?:otp|code|verify|verification|passcode|pin|2fa|mfa)\\b([^\\n]{0,24}?)\\b(\\d{6,8})\\b"
            + "|\\b(\\d{6,8})\\b([^\\n]{0,24}?)\\b(?:otp|code|verify|verification|passcode|pin|2fa|mfa)\\b"
    );

    @FunctionalInterface
    public interface LocalNotificationSink {
        void display(MirroredNotification notification) throws IOException;
    }

    public record RedactionResult(String text, boolean redacted) {}

    private final LocalNotificationSink localSink;
    private final Map<String, MirroredNotification> notifications = new LinkedHashMap<>();

    public NotificationMirrorService() {
        this(defaultLocalSink());
    }

    public NotificationMirrorService(LocalNotificationSink localSink) {
        this.localSink = Objects.requireNonNull(localSink, "localSink");
    }

    public static RedactionResult redactSensitiveText(String text) {
        if (text == null || text.isEmpty()) {
            return new RedactionResult("", false);
        }
        String current = text;
        boolean changed = false;

        String next = PRIVATE_KEY_RE.matcher(current).replaceAll("[REDACTED]");
        if (!next.equals(current)) {
            changed = true;
            current = next;
        }

        next = BEARER_RE.matcher(current).replaceAll("Bearer [REDACTED]");
        if (!next.equals(current)) {
            changed = true;
            current = next;
        }

        next = TOKEN_PREFIX_RE.matcher(current).replaceAll("[REDACTED]");
        if (!next.equals(current)) {
            changed = true;
            current = next;
        }

        Matcher otpMatcher = OTP_CONTEXT_RE.matcher(current);
        StringBuilder sb = new StringBuilder();
        boolean otpChanged = false;
        while (otpMatcher.find()) {
            otpChanged = true;
            String match = otpMatcher.group();
            String masked = match.replaceAll("\\b\\d{6,8}\\b", "[REDACTED]");
            otpMatcher.appendReplacement(sb, Matcher.quoteReplacement(masked));
        }
        if (otpChanged) {
            otpMatcher.appendTail(sb);
            current = sb.toString();
            changed = true;
        }

        return new RedactionResult(current, changed);
    }

    public MirroredNotification ingest(MirroredNotification incoming, boolean dryRun) throws IOException {
        Objects.requireNonNull(incoming, "incoming");
        RedactionResult titleRes = redactSensitiveText(incoming.title());
        RedactionResult bodyRes = redactSensitiveText(incoming.body());
        MirroredNotification sanitized = incoming.withRedacted(
            titleRes.text(),
            bodyRes.text(),
            titleRes.redacted() || bodyRes.redacted()
        );

        synchronized (this) {
            MirroredNotification existing = notifications.get(sanitized.notificationId());
            if (existing != null) {
                return existing;
            }
            if (notifications.size() >= MAX_HISTORY) {
                String oldestKey = notifications.keySet().iterator().next();
                notifications.remove(oldestKey);
            }
            notifications.put(sanitized.notificationId(), sanitized);
        }

        if (!dryRun && !sanitized.dismissed()) {
            localSink.display(sanitized);
        }
        return sanitized;
    }

    public synchronized boolean dismiss(String notificationId) {
        if (notificationId == null || notificationId.isBlank()) {
            return false;
        }
        String key = notificationId.trim();
        MirroredNotification existing = notifications.get(key);
        if (existing == null) {
            return false;
        }
        notifications.put(key, existing.withDismissed(true));
        return true;
    }

    public synchronized boolean markRead(String notificationId) {
        if (notificationId == null || notificationId.isBlank()) {
            return false;
        }
        String key = notificationId.trim();
        MirroredNotification existing = notifications.get(key);
        if (existing == null) {
            return false;
        }
        notifications.put(key, existing.withRead(true));
        return true;
    }

    public synchronized List<MirroredNotification> listActive(boolean includeDismissed) {
        List<MirroredNotification> out = new ArrayList<>();
        for (MirroredNotification n : notifications.values()) {
            if (includeDismissed || !n.dismissed()) {
                out.add(n);
            }
        }
        return List.copyOf(out);
    }

    public synchronized Map<String, Object> snapshot() {
        List<MirroredNotification> active = listActive(false);
        List<Map<String, Object>> activeMaps = new ArrayList<>(active.size());
        for (MirroredNotification n : active) {
            activeMaps.add(n.toMap());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total_count", notifications.size());
        out.put("active_count", active.size());
        out.put("notifications", activeMaps);
        return out;
    }

    public static LocalNotificationSink defaultLocalSink() {
        return notification -> {
            String title = notification.appName() + ": " + notification.title();
            String body = notification.body();
            if (Security.isMac()) {
                Launcher.macNotify(title, body);
                return;
            }
            if (Security.isLinux()) {
                try {
                    new ProcessBuilder("notify-send", "--", title, body)
                        .redirectInput(ProcessUtil.nullInputRedirect())
                        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                        .redirectError(ProcessBuilder.Redirect.DISCARD)
                        .start();
                } catch (IOException ignored) {
                    // Best-effort Linux desktop notification
                }
            }
        };
    }
}

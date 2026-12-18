package dev.hive.launcher;

import dev.hive.security.Security;
import dev.hive.util.Json;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Immutable mirrored notification record with bounded fields.
 */
public record MirroredNotification(
    String notificationId,
    String sourceNodeId,
    String sourceNodeName,
    String appName,
    String title,
    String body,
    String urgency,
    long createdAtMs,
    boolean read,
    boolean dismissed,
    boolean redacted
) {
    private static final Pattern ID_RE = Pattern.compile("^[A-Za-z0-9._:-]{1,96}$");
    private static final int MAX_NODE_NAME_LEN = 64;
    private static final int MAX_APP_NAME_LEN = 64;
    private static final int MAX_TITLE_LEN = 80;
    private static final int MAX_BODY_LEN = 240;

    public MirroredNotification {
        if (notificationId == null || !ID_RE.matcher(notificationId.trim()).matches()) {
            throw new IllegalArgumentException("notificationId must match [A-Za-z0-9._:-]{1,96}");
        }
        notificationId = notificationId.trim();
        sourceNodeId = Security.validateNodeId(sourceNodeId);
        sourceNodeName = sanitizeBounded(sourceNodeName, MAX_NODE_NAME_LEN, sourceNodeId);
        appName = sanitizeBounded(appName, MAX_APP_NAME_LEN, "Hive");
        title = sanitizeBounded(title, MAX_TITLE_LEN, "Notification");
        body = sanitizeBounded(body, MAX_BODY_LEN, "");
        urgency = normalizeUrgency(urgency);
        if (createdAtMs <= 0L) {
            createdAtMs = System.currentTimeMillis();
        }
    }

    public MirroredNotification withRedacted(String nextTitle, String nextBody, boolean wasRedacted) {
        return new MirroredNotification(
            notificationId,
            sourceNodeId,
            sourceNodeName,
            appName,
            nextTitle,
            nextBody,
            urgency,
            createdAtMs,
            read,
            dismissed,
            redacted || wasRedacted
        );
    }

    public MirroredNotification withRead(boolean nextRead) {
        return new MirroredNotification(
            notificationId,
            sourceNodeId,
            sourceNodeName,
            appName,
            title,
            body,
            urgency,
            createdAtMs,
            nextRead,
            dismissed,
            redacted
        );
    }

    public MirroredNotification withDismissed(boolean nextDismissed) {
        return new MirroredNotification(
            notificationId,
            sourceNodeId,
            sourceNodeName,
            appName,
            title,
            body,
            urgency,
            createdAtMs,
            read,
            nextDismissed,
            redacted
        );
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("notification_id", notificationId);
        map.put("source_node_id", sourceNodeId);
        map.put("source_node_name", sourceNodeName);
        map.put("app_name", appName);
        map.put("title", title);
        map.put("body", body);
        map.put("urgency", urgency);
        map.put("created_at_ms", createdAtMs);
        map.put("read", read);
        map.put("dismissed", dismissed);
        map.put("redacted", redacted);
        return map;
    }

    public static MirroredNotification fromMap(Map<String, Object> raw) {
        Objects.requireNonNull(raw, "raw");
        return new MirroredNotification(
            Json.asString(raw.get("notification_id"), ""),
            Json.asString(raw.get("source_node_id"), ""),
            Json.asString(raw.get("source_node_name"), ""),
            Json.asString(raw.get("app_name"), "Hive"),
            Json.asString(raw.get("title"), "Notification"),
            Json.asString(raw.get("body"), ""),
            Json.asString(raw.get("urgency"), "normal"),
            Json.asLong(raw.get("created_at_ms"), System.currentTimeMillis()),
            Json.asBoolean(raw.get("read"), false),
            Json.asBoolean(raw.get("dismissed"), false),
            Json.asBoolean(raw.get("redacted"), false)
        );
    }

    private static String normalizeUrgency(String raw) {
        if (raw == null) {
            return "normal";
        }
        String lower = raw.trim().toLowerCase(java.util.Locale.ROOT);
        return switch (lower) {
            case "low", "normal", "critical" -> lower;
            default -> throw new IllegalArgumentException("urgency must be low, normal, or critical");
        };
    }

    private static String sanitizeBounded(String value, int maxLen, String fallback) {
        if (value == null) {
            return fallback;
        }
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch >= 0x20 && ch != 0x7F) {
                sb.append(ch);
            }
        }
        String cleaned = sb.toString().trim();
        if (cleaned.isEmpty()) {
            return fallback;
        }
        if (cleaned.length() > maxLen) {
            return cleaned.substring(0, maxLen);
        }
        return cleaned;
    }
}

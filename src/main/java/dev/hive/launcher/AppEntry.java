package dev.hive.launcher;

import dev.hive.security.Security;
import dev.hive.util.Json;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Immutable allowlisted application entry indexed on a Hive node.
 */
public record AppEntry(
    String appId,
    String nodeId,
    String osName,
    String displayName,
    String launchTarget,
    String category,
    List<String> keywords,
    boolean supportsProxyLaunch
) {
    private static final Pattern APP_ID_RE = Pattern.compile("^[A-Za-z0-9._:-]{1,96}$");
    private static final int MAX_NAME_LEN = 96;
    private static final int MAX_TARGET_LEN = 260;
    private static final int MAX_CATEGORY_LEN = 64;
    private static final int MAX_KEYWORDS = 24;

    public AppEntry {
        if (appId == null || !APP_ID_RE.matcher(appId.trim()).matches()) {
            throw new IllegalArgumentException("appId must match [A-Za-z0-9._:-]{1,96}");
        }
        appId = appId.trim();
        nodeId = Security.validateNodeId(nodeId);
        osName = sanitizeBounded(osName, "osName", MAX_NAME_LEN, false);
        displayName = sanitizeBounded(displayName, "displayName", MAX_NAME_LEN, false);
        launchTarget = sanitizeLaunchTarget(launchTarget);
        String cat = sanitizeBounded(category, "category", MAX_CATEGORY_LEN, true);
        category = cat.isEmpty() ? "app" : cat;

        List<String> cleanKeywords = new ArrayList<>();
        if (keywords != null) {
            for (String kw : keywords) {
                if (cleanKeywords.size() >= MAX_KEYWORDS) {
                    break;
                }
                if (kw != null) {
                    String cleaned = stripControlChars(kw).trim();
                    if (!cleaned.isEmpty()) {
                        if (cleaned.length() > MAX_NAME_LEN) {
                            cleaned = cleaned.substring(0, MAX_NAME_LEN);
                        }
                        cleanKeywords.add(cleaned);
                    }
                }
            }
        }
        keywords = List.copyOf(cleanKeywords);
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("app_id", appId);
        map.put("node_id", nodeId);
        map.put("os_name", osName);
        map.put("display_name", displayName);
        map.put("launch_target", launchTarget);
        map.put("category", category);
        map.put("keywords", keywords);
        map.put("supports_proxy_launch", supportsProxyLaunch);
        return map;
    }

    public static AppEntry fromMap(Map<String, Object> raw) {
        Objects.requireNonNull(raw, "raw");
        List<String> kws = new ArrayList<>();
        Object rawKws = raw.get("keywords");
        if (rawKws instanceof List<?> list) {
            for (Object item : list) {
                if (item != null) {
                    kws.add(String.valueOf(item));
                }
            }
        }
        return new AppEntry(
            Json.asString(raw.get("app_id"), ""),
            Json.asString(raw.get("node_id"), ""),
            Json.asString(raw.get("os_name"), ""),
            Json.asString(raw.get("display_name"), ""),
            Json.asString(raw.get("launch_target"), ""),
            Json.asString(raw.get("category"), "app"),
            kws,
            Json.asBoolean(raw.get("supports_proxy_launch"), true)
        );
    }

    private static String sanitizeLaunchTarget(String value) {
        if (value == null) {
            throw new IllegalArgumentException("launchTarget cannot be null");
        }
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch == '\0' || ch == '\r' || ch == '\n') {
                throw new IllegalArgumentException("launchTarget cannot contain NUL or newline characters");
            }
        }
        String trimmed = stripControlChars(value).trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_TARGET_LEN) {
            throw new IllegalArgumentException("launchTarget must be 1.." + MAX_TARGET_LEN + " characters");
        }
        return trimmed;
    }

    private static String sanitizeBounded(String value, String fieldName, int maxLen, boolean allowBlank) {
        String cleaned = value == null ? "" : stripControlChars(value).trim();
        if (!allowBlank && cleaned.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " cannot be blank");
        }
        if (cleaned.length() > maxLen) {
            return cleaned.substring(0, maxLen);
        }
        return cleaned;
    }

    private static String stripControlChars(String value) {
        StringBuilder sb = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch >= 0x20 && ch != 0x7F) {
                sb.append(ch);
            }
        }
        return sb.toString();
    }
}

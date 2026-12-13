package dev.hive.security;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Pattern;

/** Input validation, private-network enforcement, and path safety helpers for Hive. */
public final class Security {
    public static final int MIN_PAIR_TOKEN_LEN = 16;
    public static final int MAX_CLIPBOARD_BYTES = 2 * 1024 * 1024;
    public static final int MAX_FILE_BYTES = 15 * 1024 * 1024;
    public static final int MAX_FILE_B64_CHARS = 21 * 1024 * 1024;
    public static final long MAX_LOG_BYTES = 2L * 1024 * 1024;

    private static final Pattern NODE_NAME_RE = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");
    private static final Pattern SSH_USER_RE = Pattern.compile("^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$");
    private static final Pattern BUSID_RE = Pattern.compile("^[0-9]{1,3}-[0-9]{1,3}(?:\\.[0-9]{1,3}){0,6}$");
    private static final Pattern SAFE_LABEL_RE = Pattern.compile("^[^-\\x00-\\x1f\\x7f][^\\x00-\\x1f\\x7f]{0,127}$");
    private static final Pattern SAFE_FILENAME_CHARS_RE = Pattern.compile("[^A-Za-z0-9._ -]");
    private static final Pattern UNSAFE_NODE_CHARS_RE = Pattern.compile("[^A-Za-z0-9_-]");

    private static final SecureRandom RNG = new SecureRandom();

    private Security() {}

    public static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    public static boolean isMac() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return os.contains("mac") || os.contains("darwin");
    }

    public static String osDisplayName() {
        if (isWindows()) {
            return "Windows";
        }
        if (isMac()) {
            return "Darwin";
        }
        return System.getProperty("os.name", "Linux");
    }

    public static String validatePairToken(String token) {
        if (token == null || token.length() < MIN_PAIR_TOKEN_LEN) {
            throw new IllegalArgumentException("pair_token must be at least " + MIN_PAIR_TOKEN_LEN + " characters");
        }
        for (int i = 0; i < token.length(); i++) {
            char ch = token.charAt(i);
            if (Character.isWhitespace(ch) || ch < 32 || ch == 127) {
                throw new IllegalArgumentException("pair_token must not contain whitespace or control characters");
            }
        }
        return token;
    }

    public static String sanitizeNodeName(String value) {
        return sanitizeNodeName(value, "Hive-Node");
    }

    public static String sanitizeNodeName(String value, String fallback) {
        String raw = value == null ? "" : value.trim();
        String cleaned = UNSAFE_NODE_CHARS_RE.matcher(raw).replaceAll("-");
        int start = 0;
        int end = cleaned.length();
        while (start < end && cleaned.charAt(start) == '-') {
            start++;
        }
        while (end > start && cleaned.charAt(end - 1) == '-') {
            end--;
        }
        cleaned = cleaned.substring(start, end);
        if (cleaned.length() > 64) {
            cleaned = cleaned.substring(0, 64);
        }
        String upper = cleaned.toUpperCase(Locale.ROOT);
        if (cleaned.isEmpty() || "UNKNOWN".equals(upper) || "LOCALHOST".equals(upper)) {
            return fallback;
        }
        return cleaned;
    }

    public static String validateNodeName(String value) {
        if (value == null || !NODE_NAME_RE.matcher(value).matches()) {
            throw new IllegalArgumentException("node_name must match ^[A-Za-z0-9_-]{1,64}$");
        }
        return value;
    }

    public static String validateIpAddress(String value, boolean allowEmpty, boolean lanOnly) {
        String text = value == null ? "" : value.trim();
        if (text.isEmpty()) {
            if (allowEmpty) {
                return "";
            }
            throw new IllegalArgumentException("IP address cannot be empty");
        }
        InetAddress addr = parseLiteralIp(text);
        if (lanOnly) {
            boolean allowed = addr.isSiteLocalAddress()
                || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || isTailscaleCgnat(addr)
                || isIpv6Ula(addr);
            if (!allowed || addr.isMulticastAddress() || addr.isAnyLocalAddress()) {
                throw new IllegalArgumentException(
                    "Refusing non-LAN / public IP address (private LAN, loopback, or Tailscale only)"
                );
            }
        }
        return addr.getHostAddress();
    }

    private static boolean isTailscaleCgnat(InetAddress addr) {
        if (!(addr instanceof Inet4Address)) {
            return false;
        }
        byte[] b = addr.getAddress();
        return (b[0] & 0xFF) == 100 && (b[1] & 0xC0) == 64;
    }

    private static boolean isIpv6Ula(InetAddress addr) {
        if (!(addr instanceof Inet6Address)) {
            return false;
        }
        byte[] b = addr.getAddress();
        return (b[0] & 0xFE) == 0xFC;
    }

    private static InetAddress parseLiteralIp(String text) {
        byte[] v4 = tryParseIpv4(text);
        if (v4 != null) {
            try {
                return InetAddress.getByAddress(v4);
            } catch (UnknownHostException e) {
                throw new IllegalArgumentException("Invalid IPv4 literal: " + text, e);
            }
        }
        byte[] v6 = tryParseIpv6(text);
        if (v6 != null) {
            try {
                return InetAddress.getByAddress(v6);
            } catch (UnknownHostException e) {
                throw new IllegalArgumentException("Invalid IPv6 literal: " + text, e);
            }
        }
        throw new IllegalArgumentException("Invalid IP address literal (hostnames are not allowed): " + text);
    }

    private static byte[] tryParseIpv4(String text) {
        String[] parts = text.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] bytes = new byte[4];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 3) {
                return null;
            }
            if (p.length() > 1 && p.charAt(0) == '0') {
                return null;
            }
            for (int j = 0; j < p.length(); j++) {
                char c = p.charAt(j);
                if (c < '0' || c > '9') {
                    return null;
                }
            }
            int val = Integer.parseInt(p);
            if (val < 0 || val > 255) {
                return null;
            }
            bytes[i] = (byte) val;
        }
        return bytes;
    }

    private static byte[] tryParseIpv6(String raw) {
        if (!raw.contains(":")) {
            return null;
        }
        String text = raw;
        if (text.startsWith("[") && text.endsWith("]") && text.length() >= 2) {
            return null;
        }
        int doubleColon = text.indexOf("::");
        if (doubleColon != text.lastIndexOf("::")) {
            return null;
        }
        String leftPart = doubleColon >= 0 ? text.substring(0, doubleColon) : text;
        String rightPart = doubleColon >= 0 ? text.substring(doubleColon + 2) : "";

        String[] leftTokens = leftPart.isEmpty() ? new String[0] : leftPart.split(":", -1);
        String[] rightTokens = rightPart.isEmpty() ? new String[0] : rightPart.split(":", -1);

        int[] leftWords;
        byte[] embeddedV4 = null;
        int rightCount = rightTokens.length;
        if (doubleColon < 0) {
            if (leftTokens.length > 0 && leftTokens[leftTokens.length - 1].contains(".")) {
                embeddedV4 = tryParseIpv4(leftTokens[leftTokens.length - 1]);
                if (embeddedV4 == null) {
                    return null;
                }
                leftTokens = Arrays.copyOf(leftTokens, leftTokens.length - 1);
                leftWords = parseIpv6HexOnly(leftTokens);
                if (leftWords == null) {
                    return null;
                }
            } else {
                leftWords = parseIpv6HexOnly(leftTokens);
                if (leftWords == null) {
                    return null;
                }
            }
            int totalWords = leftWords.length + (embeddedV4 != null ? 2 : 0);
            if (totalWords != 8) {
                return null;
            }
            byte[] out = new byte[16];
            int idx = 0;
            for (int w : leftWords) {
                out[idx++] = (byte) ((w >> 8) & 0xFF);
                out[idx++] = (byte) (w & 0xFF);
            }
            if (embeddedV4 != null) {
                System.arraycopy(embeddedV4, 0, out, idx, 4);
            }
            return out;
        }

        if (rightCount > 0 && rightTokens[rightTokens.length - 1].contains(".")) {
            embeddedV4 = tryParseIpv4(rightTokens[rightTokens.length - 1]);
            if (embeddedV4 == null) {
                return null;
            }
            rightTokens = Arrays.copyOf(rightTokens, rightTokens.length - 1);
        }
        leftWords = parseIpv6HexOnly(leftTokens);
        int[] rightWords = parseIpv6HexOnly(rightTokens);
        if (leftWords == null || rightWords == null) {
            return null;
        }
        int usedWords = leftWords.length + rightWords.length + (embeddedV4 != null ? 2 : 0);
        if (usedWords > 7) {
            return null;
        }
        int zeroWords = 8 - usedWords;
        byte[] out = new byte[16];
        int idx = 0;
        for (int w : leftWords) {
            out[idx++] = (byte) ((w >> 8) & 0xFF);
            out[idx++] = (byte) (w & 0xFF);
        }
        idx += zeroWords * 2;
        for (int w : rightWords) {
            out[idx++] = (byte) ((w >> 8) & 0xFF);
            out[idx++] = (byte) (w & 0xFF);
        }
        if (embeddedV4 != null) {
            System.arraycopy(embeddedV4, 0, out, idx, 4);
        }
        return out;
    }

    private static int[] parseIpv6HexOnly(String[] tokens) {
        int[] out = new int[tokens.length];
        for (int i = 0; i < tokens.length; i++) {
            String tok = tokens[i];
            if (tok.isEmpty() || tok.length() > 4) {
                return null;
            }
            int val = 0;
            for (int j = 0; j < tok.length(); j++) {
                int digit = Character.digit(tok.charAt(j), 16);
                if (digit < 0) {
                    return null;
                }
                val = (val << 4) | digit;
            }
            out[i] = val;
        }
        return out;
    }

    public static String validateSshUser(String value, boolean allowEmpty) {
        String text = value == null ? "" : value.trim();
        if (text.isEmpty()) {
            if (allowEmpty) {
                return "";
            }
            throw new IllegalArgumentException("SSH username cannot be empty");
        }
        if (!SSH_USER_RE.matcher(text).matches()) {
            throw new IllegalArgumentException("Invalid SSH username");
        }
        return text;
    }

    public static String validateBusId(String value) {
        String text = value == null ? "" : value.trim();
        if (!BUSID_RE.matcher(text).matches()) {
            throw new IllegalArgumentException("Invalid USB/IP busid format");
        }
        return text;
    }

    public static int validateUsbPort(int value) {
        if (value < 0 || value > 255) {
            throw new IllegalArgumentException("USB/IP port must be between 0 and 255");
        }
        return value;
    }

    public static int validateTcpPort(int value) {
        if (value < 1 || value > 65535) {
            throw new IllegalArgumentException("TCP/UDP port must be between 1 and 65535");
        }
        return value;
    }

    public static String validateCliLabel(String value, String fieldName, boolean allowEmpty) {
        String text = value == null ? "" : value.trim();
        if (text.isEmpty()) {
            if (allowEmpty) {
                return "";
            }
            throw new IllegalArgumentException(fieldName + " cannot be empty");
        }
        if (!SAFE_LABEL_RE.matcher(text).matches()) {
            throw new IllegalArgumentException(
                "Invalid " + fieldName + " (leading '-' and control characters are disallowed)"
            );
        }
        return text;
    }

    public static Path safeInboxPath(Path inboxDir, String rawFilename) throws IOException {
        String raw = rawFilename == null ? "" : rawFilename;
        int sepIdx = Math.max(raw.lastIndexOf('/'), raw.lastIndexOf('\\'));
        String baseName = (sepIdx >= 0 ? raw.substring(sepIdx + 1) : raw).trim();
        baseName = SAFE_FILENAME_CHARS_RE.matcher(baseName).replaceAll("_");
        while (baseName.startsWith(".")) {
            baseName = baseName.substring(1);
        }
        if (baseName.isEmpty() || ".".equals(baseName) || "..".equals(baseName)) {
            throw new IllegalArgumentException("Invalid filename");
        }
        if (baseName.length() > 180) {
            baseName = baseName.substring(0, 180);
        }

        if (Files.isSymbolicLink(inboxDir)) {
            throw new SecurityException("Refusing to write into symlinked inbox directory");
        }
        Files.createDirectories(inboxDir);
        chmodOwnerOnly(inboxDir, true);
        Path resolvedInbox = inboxDir.toRealPath();

        int dotIdx = baseName.lastIndexOf('.');
        String stem = dotIdx > 0 ? baseName.substring(0, dotIdx) : baseName;
        String suffix = dotIdx > 0 ? baseName.substring(dotIdx) : "";
        if (stem.isEmpty()) {
            stem = "file";
        }

        Path candidate = resolvedInbox.resolve(baseName);
        int counter = 1;
        while (Files.exists(candidate, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(candidate)) {
            candidate = resolvedInbox.resolve(stem + "_" + counter + suffix);
            counter++;
            if (counter > 1000) {
                throw new IllegalStateException("Too many duplicate filenames in inbox");
            }
        }

        Path normalized = candidate.toAbsolutePath().normalize();
        if (!resolvedInbox.equals(normalized.getParent())) {
            throw new SecurityException("Path traversal blocked");
        }
        return normalized;
    }

    public static void chmodOwnerOnly(Path path, boolean isDir) {
        if (isWindows()) {
            return;
        }
        try {
            Files.setPosixFilePermissions(
                path,
                PosixFilePermissions.fromString(isDir ? "rwx------" : "rw-------")
            );
        } catch (IOException | UnsupportedOperationException ignored) {
        }
    }

    public static Path prepareBoundedLog(Path logDir, String name, long maxBytes) throws IOException {
        Files.createDirectories(logDir);
        chmodOwnerOnly(logDir, true);
        Path path = logDir.resolve(name + ".log");
        if (Files.exists(path) && Files.size(path) > maxBytes) {
            Path backup = logDir.resolve(name + ".log.old");
            try {
                Files.deleteIfExists(backup);
                Files.move(path, backup);
            } catch (IOException ignored) {
            }
        }
        if (!Files.exists(path)) {
            Files.createFile(path);
        }
        chmodOwnerOnly(path, false);
        return path;
    }

    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(data);
            return bytesToHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static byte[] randomBytes(int n) {
        byte[] out = new byte[n];
        RNG.nextBytes(out);
        return out;
    }

    public static String randomHex(int numBytes) {
        return bytesToHex(randomBytes(numBytes));
    }

    public static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}

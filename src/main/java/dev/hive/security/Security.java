package dev.hive.security;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Pattern;

/** Input validation, private-network enforcement, log sanitization, and crypto helpers for Hive. */
public final class Security {
    public static final int PAIR_TOKEN_HEX_LEN = 64;
    public static final int MIN_PAIR_TOKEN_LEN = PAIR_TOKEN_HEX_LEN;
    public static final int LEGACY_MIN_PAIR_TOKEN_LEN = 16;
    private static final int MIN_PAIR_TOKEN_DISTINCT_HEX = 8;
    private static final int MIN_PAIR_TOKEN_DISTINCT_BYTES = 8;
    public static final int MAX_CLIPBOARD_BYTES = 2 * 1024 * 1024;
    public static final int MAX_FILE_BYTES = 15 * 1024 * 1024;
    public static final int MAX_FILE_B64_CHARS = 21 * 1024 * 1024;
    public static final long MAX_LOG_BYTES = 2L * 1024 * 1024;
    private static final int MAX_LOG_MESSAGE_LEN = 512;

    private static final Pattern PAIR_TOKEN_HEX_RE = Pattern.compile("^[0-9a-fA-F]{64}$");
    private static final Pattern NODE_NAME_RE = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");
    private static final Pattern SSH_USER_RE = Pattern.compile("^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$");
    private static final Pattern BUSID_RE = Pattern.compile("^[0-9]{1,3}-[0-9]{1,3}(?:\\.[0-9]{1,3}){0,6}$");
    private static final Pattern SAFE_LABEL_RE = Pattern.compile("^[^-\\x00-\\x1f\\x7f][^\\x00-\\x1f\\x7f]{0,127}$");
    private static final Pattern UNSAFE_NODE_CHARS_RE = Pattern.compile("[^A-Za-z0-9_-]");
    private static final Pattern MAC_REPO_DIR_RE = Pattern.compile("^(?:~(?:/[A-Za-z0-9._/ -]{0,254})?|/[A-Za-z0-9._/ -]{0,255})$");
    private static final Pattern NODE_ID_RE = Pattern.compile("^[0-9a-f]{16}$");

    private static final SecureRandom RNG = new SecureRandom();

    private Security() {}

    public static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    public static boolean isMac() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return os.contains("mac") || os.contains("darwin");
    }

    public static boolean isLinux() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        return os.contains("nux") || os.contains("nix");
    }

    public static String osDisplayName() {
        if (isWindows()) {
            return "Windows";
        }
        if (isMac()) {
            return "Darwin";
        }
        if (isLinux()) {
            return "Linux";
        }
        return System.getProperty("os.name", "Linux");
    }

    public static String validateNodeId(String value) {
        if (value == null) {
            throw new IllegalArgumentException("node_id cannot be null");
        }
        String normalized = value.trim().toLowerCase(Locale.ROOT);
        if (!NODE_ID_RE.matcher(normalized).matches()) {
            throw new IllegalArgumentException("node_id must be a 16-character lowercase hex string");
        }
        return normalized;
    }

    public static String generateNodeId() {
        return randomHex(8);
    }

    /**
     * Validates a 256-bit (64-character) hexadecimal pairing token and rejects degenerate or low-entropy patterns.
     *
     * @return canonical lowercase 64-character hexadecimal token
     */
    public static String validatePairToken(String token) {
        if (token == null || !PAIR_TOKEN_HEX_RE.matcher(token).matches()) {
            throw new IllegalArgumentException(
                "pair_token must be a " + PAIR_TOKEN_HEX_LEN + "-character (256-bit) hexadecimal string"
            );
        }
        String normalized = token.toLowerCase(Locale.ROOT);
        int hexMask = 0;
        boolean[] seenBytes = new boolean[256];
        int distinctBytes = 0;
        byte[] rawBytes = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = asciiHexValue(normalized.charAt(i * 2));
            int lo = asciiHexValue(normalized.charAt(i * 2 + 1));
            hexMask |= 1 << hi;
            hexMask |= 1 << lo;
            int b = (hi << 4) | lo;
            rawBytes[i] = (byte) b;
            if (!seenBytes[b]) {
                seenBytes[b] = true;
                distinctBytes++;
            }
        }
        int distinctHex = Integer.bitCount(hexMask);
        if (distinctHex < MIN_PAIR_TOKEN_DISTINCT_HEX
            || distinctBytes < MIN_PAIR_TOKEN_DISTINCT_BYTES
            || isRepeatingBytePattern(rawBytes, 1)
            || isRepeatingBytePattern(rawBytes, 2)
            || isRepeatingBytePattern(rawBytes, 4)) {
            throw new IllegalArgumentException(
                "pair_token is too weak (low entropy or repeating pattern); generate a random 256-bit hex token"
            );
        }
        return normalized;
    }

    /** Returns true iff {@code token} satisfies the 256-bit hex and entropy policy. */
    public static boolean isValidPairToken(String token) {
        if (token == null || !PAIR_TOKEN_HEX_RE.matcher(token).matches()) {
            return false;
        }
        try {
            validatePairToken(token);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Returns true if {@code token} matches legacy pre-256-bit-hex format (>=16 chars without control/whitespace). */
    public static boolean isLegacyPairToken(String token) {
        if (token == null || token.length() < LEGACY_MIN_PAIR_TOKEN_LEN) {
            return false;
        }
        for (int i = 0; i < token.length(); i++) {
            char ch = token.charAt(i);
            if (Character.isWhitespace(ch) || ch < 32 || ch == 127) {
                return false;
            }
        }
        try {
            validatePairToken(token);
            return false;
        } catch (IllegalArgumentException e) {
            return true;
        }
    }

    private static boolean isRepeatingBytePattern(byte[] data, int period) {
        if (period <= 0 || data.length % period != 0) {
            return false;
        }
        for (int i = period; i < data.length; i++) {
            if (data[i] != data[i % period]) {
                return false;
            }
        }
        return true;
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

    /**
     * Validates a literal IP address without invoking DNS resolution.
     *
     * @param value         raw IP string
     * @param allowEmpty    whether blank input is allowed
     * @param lanOnly       when true, allows only RFC 1918, Tailscale CGNAT (100.64.0.0/10), IPv6 ULA (fc00::/7),
     *                      and optionally loopback; explicitly rejects link-local (169.254.0.0/16 & fe80::/10)
     * @param allowLoopback whether loopback addresses (127.0.0.0/8, ::1) are permitted when {@code lanOnly} is true
     */
    public static String validateIpAddress(String value, boolean allowEmpty, boolean lanOnly, boolean allowLoopback) {
        String text = value == null ? "" : value.trim();
        if (text.isEmpty()) {
            if (allowEmpty) {
                return "";
            }
            throw new IllegalArgumentException("IP address cannot be empty");
        }
        InetAddress addr = parseLiteralIp(text);
        if (lanOnly) {
            if (addr.isLinkLocalAddress()) {
                throw new IllegalArgumentException(
                    "Refusing link-local IP address (169.254.0.0/16 and fe80::/10 are disallowed)"
                );
            }
            if (addr.isLoopbackAddress()) {
                if (!allowLoopback) {
                    throw new IllegalArgumentException("Refusing loopback IP address for LAN peer");
                }
                return addr.getHostAddress();
            }
            if (addr.isMulticastAddress()
                || addr.isAnyLocalAddress()
                || isIpv4ThisNetwork(addr)
                || isIpv4Broadcast(addr)) {
                throw new IllegalArgumentException("Refusing multicast, broadcast, or unspecified IP address");
            }
            boolean allowed = isRfc1918(addr) || isTailscaleCgnat(addr) || isIpv6Ula(addr);
            if (!allowed) {
                throw new IllegalArgumentException(
                    "Refusing non-LAN / public IP address (RFC 1918, IPv6 ULA, or Tailscale only)"
                );
            }
        }
        return addr.getHostAddress();
    }

    public static String validateLanPeerIp(String value, boolean allowEmpty) {
        return validateIpAddress(value, allowEmpty, true, false);
    }

    /** Returns true iff {@code ip} is a literal private-LAN (or allowed loopback) peer IP address. */
    public static boolean isAllowedPeerAddress(String ip, boolean allowLoopback) {
        String text = ip == null ? "" : ip.trim();
        if (text.isEmpty()) {
            return false;
        }
        InetAddress addr = tryParseLiteralIp(text);
        if (addr == null || addr.isLinkLocalAddress()) {
            return false;
        }
        if (addr.isLoopbackAddress()) {
            return allowLoopback;
        }
        if (addr.isMulticastAddress()
            || addr.isAnyLocalAddress()
            || isIpv4ThisNetwork(addr)
            || isIpv4Broadcast(addr)) {
            return false;
        }
        return isRfc1918(addr) || isTailscaleCgnat(addr) || isIpv6Ula(addr);
    }

    /**
     * Validates a bind address string without DNS resolution.
     * Permits wildcard ({@code 0.0.0.0} or {@code ::}), private LAN (RFC 1918 / Tailscale / IPv6 ULA),
     * and loopback when {@code allowLoopback} is true.
     */
    public static String validateBindAddress(String value, boolean allowEmpty, boolean allowLoopback) {
        String text = value == null ? "" : value.trim();
        if (text.isEmpty()) {
            if (allowEmpty) {
                return "";
            }
            throw new IllegalArgumentException("Bind address cannot be empty");
        }
        InetAddress addr = parseLiteralBindAddress(text, allowLoopback);
        if (addr.isAnyLocalAddress()) {
            return (addr instanceof Inet6Address) ? "::" : "0.0.0.0";
        }
        return addr.getHostAddress();
    }

    /** Parses and validates a non-empty literal bind address without invoking DNS resolution. */
    public static InetAddress parseLiteralBindAddress(String value, boolean allowLoopback) {
        String text = value == null ? "" : value.trim();
        if (text.isEmpty()) {
            throw new IllegalArgumentException("Bind address cannot be empty");
        }
        InetAddress addr = parseLiteralIp(text);
        if (addr.isAnyLocalAddress()) {
            return addr;
        }
        if (addr.isLinkLocalAddress()) {
            throw new IllegalArgumentException(
                "Refusing link-local bind address (169.254.0.0/16 and fe80::/10 are disallowed)"
            );
        }
        if (addr.isLoopbackAddress()) {
            if (!allowLoopback) {
                throw new IllegalArgumentException("Refusing loopback bind address");
            }
            return addr;
        }
        if (addr.isMulticastAddress() || isIpv4ThisNetwork(addr) || isIpv4Broadcast(addr)) {
            throw new IllegalArgumentException("Refusing multicast, broadcast, or invalid bind address");
        }
        boolean allowed = isRfc1918(addr) || isTailscaleCgnat(addr) || isIpv6Ula(addr);
        if (!allowed) {
            throw new IllegalArgumentException(
                "Refusing non-LAN / public bind address (use 0.0.0.0, ::, RFC 1918, IPv6 ULA, or Tailscale)"
            );
        }
        return addr;
    }

    private static boolean isRfc1918(InetAddress addr) {
        if (!(addr instanceof Inet4Address)) {
            return false;
        }
        return addr.isSiteLocalAddress();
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

    private static boolean isIpv4ThisNetwork(InetAddress addr) {
        if (!(addr instanceof Inet4Address)) {
            return false;
        }
        return (addr.getAddress()[0] & 0xFF) == 0;
    }

    private static boolean isIpv4Broadcast(InetAddress addr) {
        if (!(addr instanceof Inet4Address)) {
            return false;
        }
        byte[] b = addr.getAddress();
        return (b[0] & 0xFF) == 255
            && (b[1] & 0xFF) == 255
            && (b[2] & 0xFF) == 255
            && (b[3] & 0xFF) == 255;
    }

    private static InetAddress tryParseLiteralIp(String text) {
        byte[] v4 = tryParseIpv4(text);
        if (v4 != null) {
            try {
                return InetAddress.getByAddress(v4);
            } catch (UnknownHostException e) {
                return null;
            }
        }
        byte[] v6 = tryParseIpv6(text);
        if (v6 != null) {
            try {
                return InetAddress.getByAddress(v6);
            } catch (UnknownHostException e) {
                return null;
            }
        }
        return null;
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
            int val = 0;
            for (int j = 0; j < p.length(); j++) {
                char c = p.charAt(j);
                if (c < '0' || c > '9') {
                    return null;
                }
                val = val * 10 + (c - '0');
            }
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
        if (raw.startsWith("[") || raw.endsWith("]") || raw.contains("%")) {
            return null;
        }
        int doubleColon = raw.indexOf("::");
        if (doubleColon != raw.lastIndexOf("::")) {
            return null;
        }
        String leftPart = doubleColon >= 0 ? raw.substring(0, doubleColon) : raw;
        String rightPart = doubleColon >= 0 ? raw.substring(doubleColon + 2) : "";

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
            }
            leftWords = parseIpv6HexOnly(leftTokens);
            if (leftWords == null) {
                return null;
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
                int digit = asciiHexValue(tok.charAt(j));
                if (digit < 0) {
                    return null;
                }
                val = (val << 4) | digit;
            }
            out[i] = val;
        }
        return out;
    }

    private static int asciiHexValue(char ch) {
        if (ch >= '0' && ch <= '9') {
            return ch - '0';
        }
        if (ch >= 'a' && ch <= 'f') {
            return 10 + (ch - 'a');
        }
        if (ch >= 'A' && ch <= 'F') {
            return 10 + (ch - 'A');
        }
        return -1;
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

    /** Strict allowlist validation for a macOS repository path used in remote SSH boot. */
    public static String validateMacRepoDir(String value, boolean allowEmpty) {
        String text = value == null ? "" : value.trim();
        if (text.isEmpty()) {
            if (allowEmpty) {
                return "";
            }
            throw new IllegalArgumentException("mac_repo_dir cannot be empty");
        }
        if (!MAC_REPO_DIR_RE.matcher(text).matches()) {
            throw new IllegalArgumentException(
                "Invalid mac_repo_dir (must be an absolute or ~/ POSIX path with safe characters only)"
            );
        }
        for (String segment : text.split("/")) {
            if ("..".equals(segment)) {
                throw new IllegalArgumentException("Invalid mac_repo_dir (parent traversal '..' disallowed)");
            }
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

    /** Strips control characters, newlines, and bidi format characters to prevent log forging. */
    public static String sanitizeLogMessage(String message) {
        if (message == null || message.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(Math.min(message.length(), MAX_LOG_MESSAGE_LEN));
        for (int i = 0; i < message.length() && sb.length() < MAX_LOG_MESSAGE_LEN; i++) {
            char ch = message.charAt(i);
            if (ch == '\r' || ch == '\n' || ch == '\t' || ch == '\u0085' || ch == '\u2028' || ch == '\u2029') {
                sb.append(' ');
            } else if (!Character.isISOControl(ch) && Character.getType(ch) != Character.FORMAT) {
                sb.append(ch);
            }
        }
        return sb.toString().trim();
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

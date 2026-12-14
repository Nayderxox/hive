package dev.hive.util;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Strict RFC 8259 JSON parser and serializer with bounded nesting depth,
 * ASCII-only numeric lexing, strict typed extractors, and serialization cycle detection.
 */
public final class Json {
    public static final int MAX_DEPTH = 64;
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private Json() {}

    public static Object parse(String text) {
        if (text == null) {
            throw new IllegalArgumentException("JSON input cannot be null");
        }
        Parser parser = new Parser(text);
        Object value = parser.parseValue(0);
        parser.skipWhitespace();
        if (!parser.isAtEnd()) {
            throw new IllegalArgumentException("Unexpected trailing JSON content at index " + parser.pos);
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String text) {
        Object parsed = parse(text);
        if (!(parsed instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("Expected JSON object");
        }
        return (Map<String, Object>) map;
    }

    public static String stringify(Object value) {
        StringBuilder sb = new StringBuilder();
        IdentityHashMap<Object, Boolean> visiting = new IdentityHashMap<>();
        writeValue(sb, value, false, 0, 0, visiting);
        return sb.toString();
    }

    public static String stringifyPretty(Object value) {
        StringBuilder sb = new StringBuilder();
        IdentityHashMap<Object, Boolean> visiting = new IdentityHashMap<>();
        writeValue(sb, value, true, 0, 0, visiting);
        return sb.toString();
    }

    public static String asString(Object value, String defaultValue) {
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof String s) {
            return s;
        }
        throw new IllegalArgumentException("Expected JSON string, got: " + value.getClass().getSimpleName());
    }

    public static boolean asBoolean(Object value, boolean defaultValue) {
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Boolean b) {
            return b;
        }
        throw new IllegalArgumentException("Expected JSON boolean, got: " + value.getClass().getSimpleName());
    }

    public static int asInt(Object value, int defaultValue) {
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Integer i) {
            return i;
        }
        if (value instanceof Short s) {
            return s.intValue();
        }
        if (value instanceof Byte b) {
            return b.intValue();
        }
        if (value instanceof Long l) {
            if (l < Integer.MIN_VALUE || l > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("Integer overflow: " + l);
            }
            return l.intValue();
        }
        throw new IllegalArgumentException("Expected exact JSON integer, got: " + value.getClass().getSimpleName());
    }

    public static long asLong(Object value, long defaultValue) {
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Long l) {
            return l;
        }
        if (value instanceof Integer i) {
            return i.longValue();
        }
        if (value instanceof Short s) {
            return s.longValue();
        }
        if (value instanceof Byte b) {
            return b.longValue();
        }
        throw new IllegalArgumentException("Expected exact JSON long, got: " + value.getClass().getSimpleName());
    }

    public static double asDouble(Object value, double defaultValue) {
        if (value == null) {
            return defaultValue;
        }
        if (value instanceof Number n) {
            double d = n.doubleValue();
            if (!Double.isFinite(d)) {
                throw new IllegalArgumentException("Non-finite number not allowed");
            }
            return d;
        }
        throw new IllegalArgumentException("Expected JSON number, got: " + value.getClass().getSimpleName());
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> asMap(Object value) {
        if (value == null) {
            return new LinkedHashMap<>();
        }
        if (!(value instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("Expected JSON object");
        }
        return (Map<String, Object>) map;
    }

    public static List<String> asStringList(Object value) {
        if (value == null) {
            return new ArrayList<>();
        }
        if (!(value instanceof List<?> list)) {
            throw new IllegalArgumentException("Expected JSON array");
        }
        List<String> out = new ArrayList<>(list.size());
        for (Object item : list) {
            if (!(item instanceof String s)) {
                throw new IllegalArgumentException("Expected string element in JSON array");
            }
            out.add(s);
        }
        return out;
    }

    private static void writeValue(
        StringBuilder sb,
        Object value,
        boolean pretty,
        int indent,
        int depth,
        IdentityHashMap<Object, Boolean> visiting
    ) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException("JSON serialization exceeds max depth (" + MAX_DEPTH + ")");
        }
        if (value == null) {
            sb.append("null");
            return;
        }
        if (value instanceof Boolean b) {
            sb.append(b ? "true" : "false");
            return;
        }
        if (value instanceof Double d) {
            if (!Double.isFinite(d)) {
                throw new IllegalArgumentException("Non-finite float not allowed in JSON");
            }
            sb.append(d);
            return;
        }
        if (value instanceof Float f) {
            if (!Float.isFinite(f)) {
                throw new IllegalArgumentException("Non-finite float not allowed in JSON");
            }
            sb.append(f);
            return;
        }
        if (value instanceof Number n) {
            sb.append(n);
            return;
        }
        if (value instanceof String s) {
            writeString(sb, s);
            return;
        }
        if (value instanceof Map<?, ?> map) {
            if (visiting.put(map, Boolean.TRUE) != null) {
                throw new IllegalArgumentException("Cyclic reference detected during JSON serialization");
            }
            try {
                writeObject(sb, map, pretty, indent, depth + 1, visiting);
            } finally {
                visiting.remove(map);
            }
            return;
        }
        if (value instanceof List<?> list) {
            if (visiting.put(list, Boolean.TRUE) != null) {
                throw new IllegalArgumentException("Cyclic reference detected during JSON serialization");
            }
            try {
                writeArray(sb, list, pretty, indent, depth + 1, visiting);
            } finally {
                visiting.remove(list);
            }
            return;
        }
        writeString(sb, String.valueOf(value));
    }

    private static void writeObject(
        StringBuilder sb,
        Map<?, ?> map,
        boolean pretty,
        int indent,
        int depth,
        IdentityHashMap<Object, Boolean> visiting
    ) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException("JSON serialization exceeds max depth (" + MAX_DEPTH + ")");
        }
        sb.append('{');
        if (!map.isEmpty()) {
            boolean first = true;
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                if (pretty) {
                    sb.append('\n');
                    appendIndent(sb, indent + 2);
                }
                writeString(sb, String.valueOf(entry.getKey()));
                sb.append(pretty ? ": " : ":");
                writeValue(sb, entry.getValue(), pretty, indent + 2, depth, visiting);
            }
            if (pretty) {
                sb.append('\n');
                appendIndent(sb, indent);
            }
        }
        sb.append('}');
    }

    private static void writeArray(
        StringBuilder sb,
        List<?> list,
        boolean pretty,
        int indent,
        int depth,
        IdentityHashMap<Object, Boolean> visiting
    ) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException("JSON serialization exceeds max depth (" + MAX_DEPTH + ")");
        }
        sb.append('[');
        if (!list.isEmpty()) {
            boolean first = true;
            for (Object item : list) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                if (pretty) {
                    sb.append('\n');
                    appendIndent(sb, indent + 2);
                }
                writeValue(sb, item, pretty, indent + 2, depth, visiting);
            }
            if (pretty) {
                sb.append('\n');
                appendIndent(sb, indent);
            }
        }
        sb.append(']');
    }

    private static void appendIndent(StringBuilder sb, int spaces) {
        for (int i = 0; i < spaces; i++) {
            sb.append(' ');
        }
    }

    private static void writeString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (ch < 0x20) {
                        sb.append("\\u00");
                        sb.append(HEX[(ch >>> 4) & 0xF]);
                        sb.append(HEX[ch & 0xF]);
                    } else {
                        sb.append(ch);
                    }
                }
            }
        }
        sb.append('"');
    }

    private static boolean isAsciiDigit(char ch) {
        return ch >= '0' && ch <= '9';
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

    private static final class Parser {
        private final String src;
        private int pos;

        Parser(String src) {
            this.src = src;
        }

        boolean isAtEnd() {
            return pos >= src.length();
        }

        void skipWhitespace() {
            while (pos < src.length()) {
                char c = src.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        Object parseValue(int depth) {
            if (depth > MAX_DEPTH) {
                throw new IllegalArgumentException("JSON nesting exceeds max depth (" + MAX_DEPTH + ")");
            }
            skipWhitespace();
            if (isAtEnd()) {
                throw new IllegalArgumentException("Unexpected end of JSON");
            }
            char c = src.charAt(pos);
            return switch (c) {
                case '{' -> parseObject(depth + 1);
                case '[' -> parseArray(depth + 1);
                case '"' -> parseString();
                case 't' -> parseLiteral("true", Boolean.TRUE);
                case 'f' -> parseLiteral("false", Boolean.FALSE);
                case 'n' -> parseLiteral("null", null);
                default -> {
                    if (c == '-' || isAsciiDigit(c)) {
                        yield parseNumber();
                    }
                    throw new IllegalArgumentException("Unexpected token '" + c + "' at index " + pos);
                }
            };
        }

        private Map<String, Object> parseObject(int depth) {
            pos++; // skip '{'
            skipWhitespace();
            Map<String, Object> map = new LinkedHashMap<>();
            if (!isAtEnd() && src.charAt(pos) == '}') {
                pos++;
                return map;
            }
            while (true) {
                skipWhitespace();
                if (isAtEnd() || src.charAt(pos) != '"') {
                    throw new IllegalArgumentException("Expected object key string at index " + pos);
                }
                String key = parseString();
                skipWhitespace();
                if (isAtEnd() || src.charAt(pos) != ':') {
                    throw new IllegalArgumentException("Expected ':' after key at index " + pos);
                }
                pos++;
                Object val = parseValue(depth);
                map.put(key, val);
                skipWhitespace();
                if (isAtEnd()) {
                    throw new IllegalArgumentException("Unterminated JSON object");
                }
                char next = src.charAt(pos);
                if (next == '}') {
                    pos++;
                    return map;
                }
                if (next != ',') {
                    throw new IllegalArgumentException("Expected ',' or '}' at index " + pos);
                }
                pos++;
            }
        }

        private List<Object> parseArray(int depth) {
            pos++; // skip '['
            skipWhitespace();
            List<Object> list = new ArrayList<>();
            if (!isAtEnd() && src.charAt(pos) == ']') {
                pos++;
                return list;
            }
            while (true) {
                list.add(parseValue(depth));
                skipWhitespace();
                if (isAtEnd()) {
                    throw new IllegalArgumentException("Unterminated JSON array");
                }
                char next = src.charAt(pos);
                if (next == ']') {
                    pos++;
                    return list;
                }
                if (next != ',') {
                    throw new IllegalArgumentException("Expected ',' or ']' at index " + pos);
                }
                pos++;
            }
        }

        private String parseString() {
            pos++; // skip opening '"'
            StringBuilder sb = new StringBuilder();
            while (pos < src.length()) {
                char c = src.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw new IllegalArgumentException("Unescaped control character in JSON string");
                }
                if (c == '\\') {
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated escape sequence in JSON string");
                    }
                    char esc = src.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            if (pos + 4 > src.length()) {
                                throw new IllegalArgumentException("Invalid \\u escape at index " + pos);
                            }
                            int codePoint = 0;
                            for (int i = 0; i < 4; i++) {
                                int hv = asciiHexValue(src.charAt(pos + i));
                                if (hv < 0) {
                                    throw new IllegalArgumentException("Invalid hex in \\u escape at index " + pos);
                                }
                                codePoint = (codePoint << 4) | hv;
                            }
                            pos += 4;
                            sb.append((char) codePoint);
                        }
                        default -> throw new IllegalArgumentException("Invalid JSON escape '\\" + esc + "'");
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        private Object parseLiteral(String expected, Object value) {
            if (!src.startsWith(expected, pos)) {
                throw new IllegalArgumentException("Invalid JSON literal at index " + pos);
            }
            pos += expected.length();
            return value;
        }

        private Number parseNumber() {
            int start = pos;
            if (src.charAt(pos) == '-') {
                pos++;
                if (isAtEnd()) {
                    throw new IllegalArgumentException("Invalid JSON number '-'");
                }
            }
            if (src.charAt(pos) == '0') {
                pos++;
                if (!isAtEnd() && isAsciiDigit(src.charAt(pos))) {
                    throw new IllegalArgumentException("Leading zeros disallowed in JSON number");
                }
            } else if (src.charAt(pos) >= '1' && src.charAt(pos) <= '9') {
                while (!isAtEnd() && isAsciiDigit(src.charAt(pos))) {
                    pos++;
                }
            } else {
                throw new IllegalArgumentException("Invalid JSON number at index " + start);
            }

            boolean isFloat = false;
            if (!isAtEnd() && src.charAt(pos) == '.') {
                isFloat = true;
                pos++;
                if (isAtEnd() || !isAsciiDigit(src.charAt(pos))) {
                    throw new IllegalArgumentException("Expected digit after '.' in JSON number");
                }
                while (!isAtEnd() && isAsciiDigit(src.charAt(pos))) {
                    pos++;
                }
            }
            if (!isAtEnd() && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E')) {
                isFloat = true;
                pos++;
                if (!isAtEnd() && (src.charAt(pos) == '+' || src.charAt(pos) == '-')) {
                    pos++;
                }
                if (isAtEnd() || !isAsciiDigit(src.charAt(pos))) {
                    throw new IllegalArgumentException("Expected exponent digits in JSON number");
                }
                while (!isAtEnd() && isAsciiDigit(src.charAt(pos))) {
                    pos++;
                }
            }
            String token = src.substring(start, pos);
            try {
                if (isFloat) {
                    double d = Double.parseDouble(token);
                    if (!Double.isFinite(d)) {
                        throw new IllegalArgumentException("Non-finite JSON number: " + token);
                    }
                    return d;
                }
                return Long.parseLong(token);
            } catch (NumberFormatException e) {
                if (!isFloat) {
                    double d = Double.parseDouble(token);
                    if (!Double.isFinite(d)) {
                        throw new IllegalArgumentException("Non-finite JSON number: " + token, e);
                    }
                    return d;
                }
                throw new IllegalArgumentException("Invalid JSON number: " + token, e);
            }
        }
    }
}

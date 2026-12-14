package dev.hive;

import dev.hive.util.Json;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Strict RFC 8259 parsing, coercion, overflow, and serialization cycle/depth tests for {@link Json}. */
class JsonTest {
    @Test
    void roundTripsUnicodeAndRejectsMalformedSyntax() {
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("greeting", "Hello \uD83D\uDD25 café 日本語");
        input.put("quotes", "line1\nline2\t\"quoted\"\\slash");
        input.put("count", 42L);
        input.put("ratio", 3.5);
        input.put("enabled", true);
        input.put("nothing", null);
        input.put("items", List.of("a", 1L, false));

        Map<String, Object> decoded = Json.parseObject(Json.stringifyPretty(input));
        assertEquals("Hello \uD83D\uDD25 café 日本語", decoded.get("greeting"));
        assertEquals("line1\nline2\t\"quoted\"\\slash", decoded.get("quotes"));
        assertEquals(42L, decoded.get("count"));
        assertEquals(3.5, decoded.get("ratio"));
        assertEquals(true, decoded.get("enabled"));
        assertTrue(decoded.containsKey("nothing"));
        assertNull(decoded.get("nothing"));
        assertEquals(List.of("a", 1L, false), decoded.get("items"));

        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":1} trailing"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":\"un\nescaped\"}"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":01}"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":NaN}"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("[".repeat(70) + "]".repeat(70)));
    }

    @Test
    void enforcesAsciiOnlyDigitsAndRejectsHugeIntOverflow() {
        // Arabic-Indic digits must be rejected in integer, fraction, and exponent positions
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":\u0661\u0662}"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":1.\u0662}"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":1e\u0662}"));
        assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":\"\\u+001\"}"));

        // Huge integer overflowing Long AND Double to Infinity must be rejected
        String huge = "{\"n\":1" + "0".repeat(400) + "}";
        assertThrows(IllegalArgumentException.class, () -> Json.parse(huge));
    }

    @Test
    void enforcesStrictTypeExtractorsWithoutCoercionOrTruncation() {
        assertThrows(IllegalArgumentException.class, () -> Json.asBoolean("nope", false));
        assertThrows(IllegalArgumentException.class, () -> Json.asBoolean("true", false));
        assertThrows(IllegalArgumentException.class, () -> Json.asBoolean(1, false));
        assertEquals(true, Json.asBoolean(Boolean.TRUE, false));
        assertEquals(false, Json.asBoolean(null, false));

        assertThrows(IllegalArgumentException.class, () -> Json.asInt(3.5, 0));
        assertThrows(IllegalArgumentException.class, () -> Json.asInt(1.0, 0));
        assertThrows(IllegalArgumentException.class, () -> Json.asInt(Long.MAX_VALUE, 0));
        assertThrows(IllegalArgumentException.class, () -> Json.asInt((long) Integer.MIN_VALUE - 1L, 0));
        assertThrows(IllegalArgumentException.class, () -> Json.asInt("42", 0));
        assertEquals(42, Json.asInt(42L, 0));

        assertThrows(IllegalArgumentException.class, () -> Json.asLong(2.5, 0L));
        assertThrows(IllegalArgumentException.class, () -> Json.asString(123, ""));
        assertThrows(IllegalArgumentException.class, () -> Json.asString(Map.of("k", "v"), ""));
        assertThrows(IllegalArgumentException.class, () -> Json.asDouble(Double.NaN, 0.0));
        assertThrows(IllegalArgumentException.class, () -> Json.asStringList(List.of("ok", 42)));
    }

    @Test
    void detectsSerializationCyclesAndDepthWhileAllowingSharedDagNodes() {
        Map<String, Object> cyclicMap = new LinkedHashMap<>();
        cyclicMap.put("self", cyclicMap);
        assertThrows(IllegalArgumentException.class, () -> Json.stringify(cyclicMap));

        List<Object> cyclicList = new ArrayList<>();
        cyclicList.add(cyclicList);
        assertThrows(IllegalArgumentException.class, () -> Json.stringify(cyclicList));

        Map<String, Object> deep = new LinkedHashMap<>();
        Map<String, Object> cur = deep;
        for (int i = 0; i < 70; i++) {
            Map<String, Object> next = new LinkedHashMap<>();
            cur.put("n", next);
            cur = next;
        }
        assertThrows(IllegalArgumentException.class, () -> Json.stringify(deep));

        // Shared non-cyclic reference (DAG) must serialize cleanly
        Map<String, Object> shared = Map.of("k", "v");
        Map<String, Object> dag = new LinkedHashMap<>();
        dag.put("first", shared);
        dag.put("second", shared);
        assertEquals("{\"first\":{\"k\":\"v\"},\"second\":{\"k\":\"v\"}}", Json.stringify(dag));
    }
}

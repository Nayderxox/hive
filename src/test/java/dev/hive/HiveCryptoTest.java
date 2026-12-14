package dev.hive;

import dev.hive.protocol.HiveCrypto;
import dev.hive.protocol.ProtocolAuthException;
import dev.hive.protocol.ReplayCache;
import dev.hive.security.Security;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Unit & adversarial security tests for HIVE_V4 ChaCha20-Poly1305, HKDF-SHA256, and BenchV4 framing. */
class HiveCryptoTest {
    private static final String TEST_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String WRONG_TOKEN = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    @Test
    void hkdfSha256MatchesRfc5869TestCases() {
        // RFC 5869 Appendix A.1 Test Case 1
        byte[] ikm1 = new byte[22];
        Arrays.fill(ikm1, (byte) 0x0b);
        byte[] salt1 = hexToBytes("000102030405060708090a0b0c");
        byte[] info1 = hexToBytes("f0f1f2f3f4f5f6f7f8f9");
        byte[] expected1 = hexToBytes(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        assertArrayEquals(expected1, HiveCrypto.hkdfSha256(ikm1, salt1, info1, 42));

        // RFC 5869 Appendix A.3 Test Case 3 (empty salt & empty info)
        byte[] ikm3 = new byte[22];
        Arrays.fill(ikm3, (byte) 0x0b);
        byte[] expected3 = hexToBytes(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
        assertArrayEquals(expected3, HiveCrypto.hkdfSha256(ikm3, new byte[0], new byte[0], 42));
    }

    @Test
    void hiveV4ConfidentialityTamperReflectionDirectionStaleFutureAndHeaderMacDos() {
        byte[] senderA = Security.randomBytes(8);
        HiveCrypto.KeyRing keys = HiveCrypto.KeyRing.forToken(TEST_TOKEN);
        Map<String, Object> secretMsg = Map.of(
            "method", "clipboard_set",
            "params", Map.of("text", "SUPER_SECRET_2FA_994411")
        );
        byte[] sealed = HiveCrypto.sealMessage(secretMsg, keys, HiveCrypto.DIR_REQ, senderA, null, "rpc");

        // 1. Confidentiality: plaintext absent on wire
        assertFalse(containsBytes(sealed, "SUPER_SECRET_2FA_994411".getBytes(StandardCharsets.UTF_8)));

        // 2. Normal AEAD decryption succeeds
        ReplayCache cache = new ReplayCache();
        Map<String, Object> opened = HiveCrypto.openMessage(sealed, keys, HiveCrypto.DIR_REQ, null, cache, "rpc");
        assertEquals(secretMsg, opened);

        // 3. Replay rejected immediately
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(sealed, keys, HiveCrypto.DIR_REQ, null, cache, "rpc")
        );

        // 4. Reflection: own senderId OR wrong direction rejected
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(sealed, keys, HiveCrypto.DIR_REQ, senderA, new ReplayCache(), "rpc")
        );
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(sealed, keys, HiveCrypto.DIR_RES, null, new ReplayCache(), "rpc")
        );

        // 5. Wrong token & domain separation (rpc vs disc)
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(sealed, WRONG_TOKEN, HiveCrypto.DIR_REQ, null, new ReplayCache(), "rpc")
        );
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(sealed, keys, HiveCrypto.DIR_REQ, null, new ReplayCache(), "disc")
        );

        // 6. Tamper ciphertext, header core, and header MAC
        byte[] tamperBody = sealed.clone();
        tamperBody[tamperBody.length - 1] ^= 0x01;
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(tamperBody, keys, HiveCrypto.DIR_REQ, null, new ReplayCache(), "rpc")
        );

        byte[] tamperHdr = sealed.clone();
        tamperHdr[10] ^= 0x01;
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(tamperHdr, keys, HiveCrypto.DIR_REQ, null, new ReplayCache(), "rpc")
        );

        byte[] tamperMac = sealed.clone();
        tamperMac[HiveCrypto.HEADER_CORE_LEN + 2] ^= (byte) 0x80;
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(tamperMac, keys, HiveCrypto.DIR_REQ, null, new ReplayCache(), "rpc")
        );

        // 7. Stale (-60s) and future (+60s) timestamps rejected
        long staleMs = System.currentTimeMillis() - 60_000L;
        byte[] stale = HiveCrypto.sealMessage(secretMsg, keys, HiveCrypto.DIR_REQ, null, staleMs, "rpc");
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(stale, keys, HiveCrypto.DIR_REQ, null, new ReplayCache(), "rpc")
        );

        long futureMs = System.currentTimeMillis() + 60_000L;
        byte[] future = HiveCrypto.sealMessage(secretMsg, keys, HiveCrypto.DIR_REQ, null, futureMs, "rpc");
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.openMessage(future, keys, HiveCrypto.DIR_REQ, null, new ReplayCache(), "rpc")
        );

        // 8. Forged 24 MiB 69-byte header rejected BEFORE ciphertext allocation
        ByteBuffer forged = ByteBuffer.allocate(HiveCrypto.HEADER_TOTAL_LEN).order(ByteOrder.BIG_ENDIAN);
        forged.put(HiveCrypto.frameMagic());
        forged.put((byte) HiveCrypto.DIR_REQ);
        forged.put(Security.randomBytes(8));
        forged.putLong(System.currentTimeMillis());
        forged.put(Security.randomBytes(12));
        forged.putInt(24_000_000);
        forged.put(new byte[32]);
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.verifyHeader(
                forged.array(), keys, HiveCrypto.DIR_REQ, null, HiveCrypto.MAX_RPC_BODY_BYTES, new ReplayCache(), "rpc"
            )
        );
    }

    @Test
    void discoveryDomainSeparationHidesHostname() {
        byte[] beacon = HiveCrypto.sealMessage(
            Map.of("magic", HiveCrypto.MAGIC, "node_name", "PRIVATE-LAPTOP"),
            TEST_TOKEN,
            HiveCrypto.DIR_DISC,
            null,
            null,
            "disc"
        );
        assertFalse(containsBytes(beacon, "PRIVATE-LAPTOP".getBytes(StandardCharsets.UTF_8)));
        Map<String, Object> opened = HiveCrypto.openMessage(
            beacon, TEST_TOKEN, HiveCrypto.DIR_DISC, null, new ReplayCache(), "disc"
        );
        assertEquals("PRIVATE-LAPTOP", opened.get("node_name"));
    }

    @Test
    void benchV4HeaderAuthenticatesParametersAndBlocksReflectionAndRangeAbuse() {
        HiveCrypto.KeyRing keys = HiveCrypto.KeyRing.forToken(TEST_TOKEN);
        HiveCrypto.KeyRing wrongKeys = HiveCrypto.KeyRing.forToken(WRONG_TOKEN);
        byte[] clientId = Security.randomBytes(8);
        byte[] nonce = Security.randomBytes(16);
        long nowMs = System.currentTimeMillis();

        byte[] pingHdr = HiveCrypto.buildBenchHeader(
            keys, HiveCrypto.benchMagicPing(), clientId, nowMs, nonce, 12L
        );
        assertEquals(HiveCrypto.BENCH_HEADER_TOTAL_LEN, pingHdr.length);

        ReplayCache cache = new ReplayCache();
        HiveCrypto.VerifiedBenchHeader verified = HiveCrypto.verifyBenchHeader(pingHdr, keys, null, cache);
        assertTrue(verified.isPing());
        assertEquals(12L, verified.param());

        // Replay rejected
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.verifyBenchHeader(pingHdr, keys, null, cache)
        );

        // Reflected senderId rejected
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.verifyBenchHeader(pingHdr, keys, clientId, new ReplayCache())
        );

        // Wrong token rejected
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.verifyBenchHeader(pingHdr, wrongKeys, null, new ReplayCache())
        );

        // Tampering param (bytes 36..43) breaks MAC
        byte[] tamperedParam = pingHdr.clone();
        tamperedParam[43] = 50;
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.verifyBenchHeader(tamperedParam, keys, null, new ReplayCache())
        );

        // Out-of-bounds param rejected even with valid MAC
        byte[] badBulk = HiveCrypto.buildBenchHeader(
            keys,
            HiveCrypto.benchMagicBulk(),
            clientId,
            nowMs,
            Security.randomBytes(16),
            HiveCrypto.BENCH_MAX_BULK_BYTES + 1L
        );
        assertThrows(
            ProtocolAuthException.class,
            () -> HiveCrypto.verifyBenchHeader(badBulk, keys, null, new ReplayCache())
        );
    }

    private static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static boolean containsBytes(byte[] haystack, byte[] needle) {
        if (needle.length == 0) {
            return true;
        }
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }
}

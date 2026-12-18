package dev.hive.protocol;

import dev.hive.security.Security;
import dev.hive.util.Json;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Hardened HIVE_V4 cryptographic framing using ChaCha20-Poly1305 (RFC 8439),
 * HKDF-SHA256 (RFC 5869), cached {@link KeyRing} subkeys, epoch-ms timestamps,
 * and unified 76-byte MAC-authenticated benchmark headers.
 */
public final class HiveCrypto {
    public static final String MAGIC = "HIVE_V4";
    public static final String MAGIC_V5 = "HIVE_V5";
    public static final String HKDF_INFO_PREFIX = "hive-v4:";
    public static final String HKDF_V5_INFO_PREFIX = "hive-v5:";

    public static final int DIR_REQ = 0x01;
    public static final int DIR_RES = 0x02;
    public static final int DIR_DISC = 0x03;

    public static final int HEADER_CORE_LEN = 37;
    public static final int HEADER_TOTAL_LEN = 69;
    public static final int AEAD_TAG_LEN = 16;
    public static final int MAX_RPC_BODY_BYTES = 24 * 1024 * 1024 + AEAD_TAG_LEN;

    public static final int BENCH_HEADER_CORE_LEN = 44;
    public static final int BENCH_HEADER_TOTAL_LEN = 76;
    public static final int BENCH_MAX_PINGS = 50;
    public static final long BENCH_MAX_BULK_BYTES = 32L * 1024L * 1024L;

    private static final byte[] FRAME_MAGIC = "HIV4".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HKDF_SALT = "hive-v4-hkdf-salt-2026".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BENCH_MAGIC_PING = "BPNG".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BENCH_MAGIC_BULK = "BBLK".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HDR_MAC_PREFIX = "HDR:".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] LOCAL_SENDER_ID = Security.randomBytes(8);
    private static final ReplayCache DEFAULT_REPLAY_CACHE = new ReplayCache();

    public record VerifiedHeader(byte[] headerCore, byte[] nonce, int ctLen) {
        public VerifiedHeader {
            headerCore = headerCore.clone();
            nonce = nonce.clone();
        }

        @Override
        public byte[] headerCore() {
            return headerCore.clone();
        }

        @Override
        public byte[] nonce() {
            return nonce.clone();
        }
    }

    public record VerifiedBenchHeader(
        boolean isPing,
        byte[] senderId,
        long timestampMs,
        byte[] nonce,
        long param
    ) {
        public VerifiedBenchHeader {
            senderId = senderId.clone();
            nonce = nonce.clone();
        }

        @Override
        public byte[] senderId() {
            return senderId.clone();
        }

        @Override
        public byte[] nonce() {
            return nonce.clone();
        }
    }

    /** Immutable per-token subkey ring caching HKDF-SHA256 derived keys to avoid redundant KDF work. */
    public static final class KeyRing {
        private final String infoPrefix;
        private final byte[] prk;
        private final SecretKeySpec rpcAead;
        private final SecretKeySpec rpcHdr;
        private final SecretKeySpec discAead;
        private final SecretKeySpec discHdr;
        private final SecretKeySpec benchAuth;
        private final ConcurrentHashMap<String, SecretKeySpec> extraKeys = new ConcurrentHashMap<>();

        private KeyRing(String token) {
            this(
                Security.validatePairToken(token).getBytes(StandardCharsets.UTF_8),
                HKDF_SALT,
                HKDF_INFO_PREFIX
            );
        }

        private KeyRing(byte[] ikm, byte[] salt, String infoPrefix) {
            this.infoPrefix = infoPrefix;
            this.prk = hmacSha256(salt, ikm);
            this.rpcAead = new SecretKeySpec(expandScope("rpc-aead"), "ChaCha20");
            this.rpcHdr = new SecretKeySpec(expandScope("rpc-hdr"), "HmacSHA256");
            this.discAead = new SecretKeySpec(expandScope("disc-aead"), "ChaCha20");
            this.discHdr = new SecretKeySpec(expandScope("disc-hdr"), "HmacSHA256");
            this.benchAuth = new SecretKeySpec(expandScope("bench-auth"), "HmacSHA256");
        }

        public static KeyRing forToken(String token) {
            return new KeyRing(token);
        }

        public static KeyRing forDerivedSecret(byte[] sharedSecret, byte[] salt) {
            if (sharedSecret == null || sharedSecret.length < 32) {
                throw new IllegalArgumentException("sharedSecret must be at least 32 bytes");
            }
            if (salt == null || salt.length < 16) {
                throw new IllegalArgumentException("salt must be at least 16 bytes");
            }
            return new KeyRing(sharedSecret, salt, HKDF_V5_INFO_PREFIX);
        }

        public byte[] deriveExtraKey(String purpose) {
            if (purpose == null || purpose.isBlank()) {
                throw new IllegalArgumentException("purpose cannot be blank");
            }
            return expandScope(purpose);
        }

        SecretKeySpec aeadKey(String scope) {
            if ("rpc".equals(scope)) {
                return rpcAead;
            }
            if ("disc".equals(scope)) {
                return discAead;
            }
            return extraKeys.computeIfAbsent(
                scope + "-aead",
                purpose -> new SecretKeySpec(expandScope(purpose), "ChaCha20")
            );
        }

        SecretKeySpec hdrKey(String scope) {
            if ("rpc".equals(scope)) {
                return rpcHdr;
            }
            if ("disc".equals(scope)) {
                return discHdr;
            }
            return extraKeys.computeIfAbsent(
                scope + "-hdr",
                purpose -> new SecretKeySpec(expandScope(purpose), "HmacSHA256")
            );
        }

        SecretKeySpec benchAuthKey() {
            return benchAuth;
        }

        private byte[] expandScope(String purpose) {
            byte[] info = (this.infoPrefix + purpose).getBytes(StandardCharsets.US_ASCII);
            return hkdfExpand(prk, info, 32);
        }
    }

    private HiveCrypto() {}

    public static byte[] frameMagic() {
        return FRAME_MAGIC.clone();
    }

    public static byte[] hkdfSalt() {
        return HKDF_SALT.clone();
    }

    public static byte[] benchMagicPing() {
        return BENCH_MAGIC_PING.clone();
    }

    public static byte[] benchMagicBulk() {
        return BENCH_MAGIC_BULK.clone();
    }

    public static byte[] localSenderId() {
        return LOCAL_SENDER_ID.clone();
    }

    public static ReplayCache defaultReplayCache() {
        return DEFAULT_REPLAY_CACHE;
    }

    /** RFC 5869 HKDF-SHA256 using standard JDK HmacSHA256. */
    public static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int length) {
        if (length < 0 || length > 255 * 32) {
            throw new IllegalArgumentException("Invalid HKDF output length: " + length);
        }
        byte[] effectiveSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
        byte[] prk = hmacSha256(effectiveSalt, ikm);
        return hkdfExpand(prk, info, length);
    }

    private static byte[] hkdfExpand(byte[] prk, byte[] info, int length) {
        byte[] effectiveInfo = info == null ? new byte[0] : info;
        byte[] okm = new byte[length];
        byte[] t = new byte[0];
        int offset = 0;
        int counter = 1;
        while (offset < length) {
            t = hmacSha256(prk, t, effectiveInfo, new byte[] { (byte) counter });
            int copy = Math.min(t.length, length - offset);
            System.arraycopy(t, 0, okm, offset, copy);
            offset += copy;
            counter++;
        }
        return okm;
    }

    public static byte[] deriveSubkey(String token, String purpose) {
        String normalized = Security.validatePairToken(token);
        byte[] ikm = normalized.getBytes(StandardCharsets.UTF_8);
        byte[] info = (HKDF_INFO_PREFIX + purpose).getBytes(StandardCharsets.US_ASCII);
        return hkdfSha256(ikm, HKDF_SALT, info, 32);
    }

    public static byte[] hmacSha256(byte[] key, byte[]... parts) {
        return hmacSha256(new SecretKeySpec(key, "HmacSHA256"), parts);
    }

    private static byte[] hmacSha256(SecretKeySpec keySpec, byte[]... parts) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(keySpec);
            for (byte[] part : parts) {
                if (part != null && part.length > 0) {
                    mac.update(part);
                }
            }
            return mac.doFinal();
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("HmacSHA256 failure", e);
        }
    }

    public static byte[] sealMessage(Map<String, Object> message, String token, int direction) {
        return sealMessage(message, KeyRing.forToken(token), direction, null, null, "rpc");
    }

    public static byte[] sealMessage(
        Map<String, Object> message,
        String token,
        int direction,
        byte[] senderId,
        Long tsMillis,
        String keyScope
    ) {
        return sealMessage(message, KeyRing.forToken(token), direction, senderId, tsMillis, keyScope);
    }

    public static byte[] sealMessage(
        Map<String, Object> message,
        KeyRing keys,
        int direction,
        byte[] senderId,
        Long tsMillis,
        String keyScope
    ) {
        String scope = keyScope == null ? "rpc" : keyScope;
        SecretKeySpec aeadKey = keys.aeadKey(scope);
        SecretKeySpec hdrKey = keys.hdrKey(scope);

        byte[] plaintext = Json.stringify(message).getBytes(StandardCharsets.UTF_8);
        int ctLen = plaintext.length + AEAD_TAG_LEN;
        if (ctLen > MAX_RPC_BODY_BYTES) {
            throw new IllegalArgumentException("Message exceeds max frame size");
        }

        byte[] sid = senderId != null ? senderId : LOCAL_SENDER_ID;
        if (sid.length != 8) {
            throw new IllegalArgumentException("sender_id must be 8 bytes");
        }

        byte[] nonce = Security.randomBytes(12);
        long stampMs = tsMillis != null ? tsMillis : System.currentTimeMillis();

        ByteBuffer bb = ByteBuffer.allocate(HEADER_CORE_LEN).order(ByteOrder.BIG_ENDIAN);
        bb.put(FRAME_MAGIC);
        bb.put((byte) direction);
        bb.put(sid);
        bb.putLong(stampMs);
        bb.put(nonce);
        bb.putInt(ctLen);
        byte[] headerCore = bb.array();

        byte[] headerMac = hmacSha256(hdrKey, HDR_MAC_PREFIX, headerCore);
        byte[] ciphertext = encryptChaCha20Poly1305(aeadKey, nonce, headerCore, plaintext);

        byte[] frame = new byte[HEADER_TOTAL_LEN + ciphertext.length];
        System.arraycopy(headerCore, 0, frame, 0, HEADER_CORE_LEN);
        System.arraycopy(headerMac, 0, frame, HEADER_CORE_LEN, 32);
        System.arraycopy(ciphertext, 0, frame, HEADER_TOTAL_LEN, ciphertext.length);
        return frame;
    }

    public static VerifiedHeader verifyHeader(
        byte[] headerBytes,
        String token,
        Integer expectedDirection,
        byte[] rejectSenderId,
        int maxBodyBytes,
        ReplayCache replayCache,
        String keyScope
    ) {
        return verifyHeader(
            headerBytes,
            KeyRing.forToken(token),
            expectedDirection,
            rejectSenderId,
            maxBodyBytes,
            replayCache,
            keyScope
        );
    }

    public static VerifiedHeader verifyHeader(
        byte[] headerBytes,
        KeyRing keys,
        Integer expectedDirection,
        byte[] rejectSenderId,
        int maxBodyBytes,
        ReplayCache replayCache,
        String keyScope
    ) {
        if (headerBytes == null || headerBytes.length != HEADER_TOTAL_LEN) {
            throw new ProtocolAuthException("Truncated HIVE_V4 header");
        }
        byte[] headerCore = Arrays.copyOfRange(headerBytes, 0, HEADER_CORE_LEN);
        byte[] headerMac = Arrays.copyOfRange(headerBytes, HEADER_CORE_LEN, HEADER_TOTAL_LEN);

        ByteBuffer bb = ByteBuffer.wrap(headerCore).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[4];
        bb.get(magic);
        int direction = bb.get() & 0xFF;
        byte[] senderId = new byte[8];
        bb.get(senderId);
        long stampMs = bb.getLong();
        byte[] nonce = new byte[12];
        bb.get(nonce);
        long ctLenUnsigned = bb.getInt() & 0xFFFFFFFFL;

        if (!MessageDigest.isEqual(magic, FRAME_MAGIC)) {
            throw new ProtocolAuthException("Invalid protocol magic");
        }

        String scope = keyScope == null ? "rpc" : keyScope;
        byte[] expectedHdrMac = hmacSha256(keys.hdrKey(scope), HDR_MAC_PREFIX, headerCore);
        if (!MessageDigest.isEqual(expectedHdrMac, headerMac)) {
            throw new ProtocolAuthException("Invalid pair token or tampered header");
        }

        if (expectedDirection != null && direction != expectedDirection) {
            throw new ProtocolAuthException("Unexpected frame direction (reflection blocked)");
        }
        if (rejectSenderId != null && MessageDigest.isEqual(senderId, rejectSenderId)) {
            throw new ProtocolAuthException("Reflected own-instance frame rejected");
        }
        if (ctLenUnsigned < AEAD_TAG_LEN || ctLenUnsigned > maxBodyBytes) {
            throw new IllegalArgumentException("Invalid ciphertext length (" + ctLenUnsigned + ")");
        }

        if (replayCache != null) {
            replayCache.checkAndRecord(nonce, stampMs);
        }
        return new VerifiedHeader(headerCore, nonce, (int) ctLenUnsigned);
    }

    public static Map<String, Object> openMessage(
        byte[] raw,
        String token,
        Integer expectedDirection,
        byte[] rejectSenderId,
        ReplayCache replayCache,
        String keyScope
    ) {
        return openMessage(raw, KeyRing.forToken(token), expectedDirection, rejectSenderId, replayCache, keyScope);
    }

    public static Map<String, Object> openMessage(
        byte[] raw,
        KeyRing keys,
        Integer expectedDirection,
        byte[] rejectSenderId,
        ReplayCache replayCache,
        String keyScope
    ) {
        if (raw == null || raw.length < HEADER_TOTAL_LEN + AEAD_TAG_LEN) {
            throw new ProtocolAuthException("Malformed or truncated HIVE_V4 frame");
        }
        VerifiedHeader hdr = verifyHeader(
            Arrays.copyOfRange(raw, 0, HEADER_TOTAL_LEN),
            keys,
            expectedDirection,
            rejectSenderId,
            MAX_RPC_BODY_BYTES,
            replayCache,
            keyScope
        );
        if (raw.length != HEADER_TOTAL_LEN + hdr.ctLen()) {
            throw new ProtocolAuthException("Frame length mismatch");
        }
        byte[] ciphertext = Arrays.copyOfRange(raw, HEADER_TOTAL_LEN, raw.length);
        String scope = keyScope == null ? "rpc" : keyScope;
        byte[] plaintext = decryptChaCha20Poly1305(keys.aeadKey(scope), hdr.nonce(), hdr.headerCore(), ciphertext);
        return Json.parseObject(new String(plaintext, StandardCharsets.UTF_8));
    }

    /** Builds a unified 76-byte MAC-authenticated HIVE_V4 benchmark header (BPNG or BBLK). */
    public static byte[] buildBenchHeader(
        KeyRing keys,
        byte[] mode4,
        byte[] senderId,
        long timestampMs,
        byte[] nonce16,
        long param
    ) {
        if (mode4 == null || mode4.length != 4) {
            throw new IllegalArgumentException("Benchmark mode must be 4 bytes");
        }
        if (senderId == null || senderId.length != 8) {
            throw new IllegalArgumentException("senderId must be 8 bytes");
        }
        if (nonce16 == null || nonce16.length != 16) {
            throw new IllegalArgumentException("nonce must be 16 bytes");
        }
        ByteBuffer core = ByteBuffer.allocate(BENCH_HEADER_CORE_LEN).order(ByteOrder.BIG_ENDIAN);
        core.put(mode4);
        core.put(senderId);
        core.putLong(timestampMs);
        core.put(nonce16);
        core.putLong(param);
        byte[] coreBytes = core.array();

        byte[] tag = hmacSha256(keys.benchAuthKey(), coreBytes);
        byte[] full = new byte[BENCH_HEADER_TOTAL_LEN];
        System.arraycopy(coreBytes, 0, full, 0, BENCH_HEADER_CORE_LEN);
        System.arraycopy(tag, 0, full, BENCH_HEADER_CORE_LEN, 32);
        return full;
    }

    public static byte[] buildBenchHeader(
        String token,
        byte[] mode4,
        byte[] senderId,
        long timestampMs,
        byte[] nonce16,
        long param
    ) {
        return buildBenchHeader(KeyRing.forToken(token), mode4, senderId, timestampMs, nonce16, param);
    }

    /** Verifies a 76-byte HIVE_V4 benchmark header before executing any ping/bulk server work. */
    public static VerifiedBenchHeader verifyBenchHeader(
        byte[] headerBytes,
        KeyRing keys,
        byte[] rejectSenderId,
        ReplayCache replayCache
    ) {
        if (headerBytes == null || headerBytes.length != BENCH_HEADER_TOTAL_LEN) {
            throw new ProtocolAuthException("Truncated HIVE_V4 bench header");
        }
        byte[] core = Arrays.copyOfRange(headerBytes, 0, BENCH_HEADER_CORE_LEN);
        byte[] tag = Arrays.copyOfRange(headerBytes, BENCH_HEADER_CORE_LEN, BENCH_HEADER_TOTAL_LEN);

        ByteBuffer bb = ByteBuffer.wrap(core).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[4];
        bb.get(magic);
        byte[] senderId = new byte[8];
        bb.get(senderId);
        long timestampMs = bb.getLong();
        byte[] nonce = new byte[16];
        bb.get(nonce);
        long param = bb.getLong();

        boolean isPing = MessageDigest.isEqual(magic, BENCH_MAGIC_PING);
        boolean isBulk = MessageDigest.isEqual(magic, BENCH_MAGIC_BULK);
        if (!isPing && !isBulk) {
            throw new ProtocolAuthException("Invalid benchmark protocol magic");
        }

        byte[] expectedTag = hmacSha256(keys.benchAuthKey(), core);
        if (!MessageDigest.isEqual(expectedTag, tag)) {
            throw new ProtocolAuthException("Invalid benchmark auth tag or tampered parameter");
        }

        if (rejectSenderId != null && MessageDigest.isEqual(senderId, rejectSenderId)) {
            throw new ProtocolAuthException("Reflected benchmark request rejected");
        }

        if (isPing) {
            if (param < 1L || param > BENCH_MAX_PINGS) {
                throw new ProtocolAuthException("Benchmark ping count out of range: " + param);
            }
        } else {
            if (param < 1L || param > BENCH_MAX_BULK_BYTES) {
                throw new ProtocolAuthException("Benchmark bulk byte count out of range: " + param);
            }
        }

        if (replayCache != null) {
            replayCache.checkAndRecord(nonce, timestampMs);
        }
        return new VerifiedBenchHeader(isPing, senderId, timestampMs, nonce, param);
    }

    static byte[] decryptPayload(KeyRing keys, String scope, VerifiedHeader hdr, byte[] ciphertext) {
        return decryptChaCha20Poly1305(keys.aeadKey(scope), hdr.nonce(), hdr.headerCore(), ciphertext);
    }

    private static byte[] encryptChaCha20Poly1305(
        SecretKeySpec keySpec,
        byte[] nonce,
        byte[] aad,
        byte[] plaintext
    ) {
        try {
            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new IvParameterSpec(nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ChaCha20-Poly1305 encryption failure", e);
        }
    }

    private static byte[] decryptChaCha20Poly1305(
        SecretKeySpec keySpec,
        byte[] nonce,
        byte[] aad,
        byte[] ciphertext
    ) {
        try {
            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.DECRYPT_MODE, keySpec, new IvParameterSpec(nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(ciphertext);
        } catch (AEADBadTagException e) {
            throw new ProtocolAuthException("ChaCha20-Poly1305 authentication failed (tampered payload)", e);
        } catch (GeneralSecurityException e) {
            throw new ProtocolAuthException("ChaCha20-Poly1305 decryption failed", e);
        }
    }
}

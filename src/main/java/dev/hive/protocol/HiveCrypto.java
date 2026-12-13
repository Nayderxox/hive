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
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Hardened HIVE_V3 cryptographic framing using ChaCha20-Poly1305 (RFC 8439) and HKDF-SHA256 (RFC 5869).
 */
public final class HiveCrypto {
    public static final String MAGIC = "HIVE_V3";
    public static final byte[] FRAME_MAGIC = "HIV3".getBytes(StandardCharsets.US_ASCII);
    public static final byte[] HKDF_SALT = "hive-v3-hkdf-salt-2026".getBytes(StandardCharsets.US_ASCII);
    public static final String HKDF_INFO_PREFIX = "hive-v3:";

    public static final int DIR_REQ = 0x01;
    public static final int DIR_RES = 0x02;
    public static final int DIR_DISC = 0x03;

    public static final int HEADER_CORE_LEN = 37;
    public static final int HEADER_TOTAL_LEN = 69;
    public static final int AEAD_TAG_LEN = 16;
    public static final int MAX_RPC_BODY_BYTES = 24 * 1024 * 1024 + AEAD_TAG_LEN;

    public static final byte[] BENCH_MAGIC_PING = "PING".getBytes(StandardCharsets.US_ASCII);
    public static final byte[] BENCH_MAGIC_BULK = "BULK".getBytes(StandardCharsets.US_ASCII);

    private static final byte[] HDR_MAC_PREFIX = "HDR:".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] LOCAL_SENDER_ID = Security.randomBytes(8);
    public static final ReplayCache DEFAULT_REPLAY_CACHE = new ReplayCache();

    public record VerifiedHeader(byte[] headerCore, byte[] nonce, int ctLen) {}

    private HiveCrypto() {}

    public static byte[] localSenderId() {
        return LOCAL_SENDER_ID.clone();
    }

    /** RFC 5869 HKDF-SHA256 using standard JDK HmacSHA256. */
    public static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int length) {
        if (length < 0 || length > 255 * 32) {
            throw new IllegalArgumentException("Invalid HKDF output length: " + length);
        }
        byte[] effectiveSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
        byte[] effectiveInfo = info == null ? new byte[0] : info;

        byte[] prk = hmacSha256(effectiveSalt, ikm);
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
        Security.validatePairToken(token);
        byte[] ikm = token.getBytes(StandardCharsets.UTF_8);
        byte[] info = (HKDF_INFO_PREFIX + purpose).getBytes(StandardCharsets.US_ASCII);
        return hkdfSha256(ikm, HKDF_SALT, info, 32);
    }

    public static byte[] hmacSha256(byte[] key, byte[]... parts) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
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
        return sealMessage(message, token, direction, null, null, "rpc");
    }

    public static byte[] sealMessage(
        Map<String, Object> message,
        String token,
        int direction,
        byte[] senderId,
        Double tsSeconds,
        String keyScope
    ) {
        String scope = keyScope == null ? "rpc" : keyScope;
        byte[] aeadKey = deriveSubkey(token, scope + "-aead");
        byte[] hdrKey = deriveSubkey(token, scope + "-hdr");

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
        double stamp = tsSeconds != null ? tsSeconds : (System.currentTimeMillis() / 1000.0);

        ByteBuffer bb = ByteBuffer.allocate(HEADER_CORE_LEN).order(ByteOrder.BIG_ENDIAN);
        bb.put(FRAME_MAGIC);
        bb.put((byte) direction);
        bb.put(sid);
        bb.putDouble(stamp);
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
        if (headerBytes == null || headerBytes.length != HEADER_TOTAL_LEN) {
            throw new ProtocolAuthException("Truncated HIVE_V3 header");
        }
        byte[] headerCore = Arrays.copyOfRange(headerBytes, 0, HEADER_CORE_LEN);
        byte[] headerMac = Arrays.copyOfRange(headerBytes, HEADER_CORE_LEN, HEADER_TOTAL_LEN);

        ByteBuffer bb = ByteBuffer.wrap(headerCore).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[4];
        bb.get(magic);
        int direction = bb.get() & 0xFF;
        byte[] senderId = new byte[8];
        bb.get(senderId);
        double stamp = bb.getDouble();
        byte[] nonce = new byte[12];
        bb.get(nonce);
        long ctLenUnsigned = bb.getInt() & 0xFFFFFFFFL;

        if (!MessageDigest.isEqual(magic, FRAME_MAGIC)) {
            throw new ProtocolAuthException("Invalid protocol magic");
        }

        String scope = keyScope == null ? "rpc" : keyScope;
        byte[] hdrKey = deriveSubkey(token, scope + "-hdr");
        byte[] expectedHdrMac = hmacSha256(hdrKey, HDR_MAC_PREFIX, headerCore);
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
            replayCache.checkAndRecord(nonce, stamp);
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
        if (raw == null || raw.length < HEADER_TOTAL_LEN + AEAD_TAG_LEN) {
            throw new ProtocolAuthException("Malformed or truncated HIVE_V3 frame");
        }
        VerifiedHeader hdr = verifyHeader(
            Arrays.copyOfRange(raw, 0, HEADER_TOTAL_LEN),
            token,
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
        byte[] aeadKey = deriveSubkey(token, scope + "-aead");
        byte[] plaintext = decryptChaCha20Poly1305(aeadKey, hdr.nonce(), hdr.headerCore(), ciphertext);
        return Json.parseObject(new String(plaintext, StandardCharsets.UTF_8));
    }

    public static byte[] benchAuthTag(String token, byte[] mode4, double stamp, byte[] nonce16) {
        byte[] key = deriveSubkey(token, "bench-auth");
        ByteBuffer tsBuf = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putDouble(stamp);
        return hmacSha256(key, mode4, tsBuf.array(), nonce16);
    }

    static byte[] encryptChaCha20Poly1305(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) {
        try {
            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("ChaCha20-Poly1305 encryption failure", e);
        }
    }

    static byte[] decryptChaCha20Poly1305(byte[] key, byte[] nonce, byte[] aad, byte[] ciphertext) {
        try {
            Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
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

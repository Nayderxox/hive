package dev.hive.protocol;

import dev.hive.security.Security;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Objects;
import javax.crypto.KeyAgreement;

/**
 * HIVE_V5 X25519 ephemeral Perfect Forward Secrecy (PFS) key exchange bound to the
 * 256-bit pre-shared {@code pair_token} via HKDF-SHA256.
 */
public final class SessionKeyExchange {
    public static final long DEFAULT_SESSION_TTL_NANOS = 3_600_000_000_000L;
    public static final long ROTATE_BEFORE_EXPIRY_NANOS = 600_000_000_000L;
    private static final byte[] SALT_DOMAIN = "hive-v5-pfs-2026".getBytes(StandardCharsets.US_ASCII);

    public record EphemeralKeyPair(KeyPair keyPair, byte[] x509PublicKey) {
        public EphemeralKeyPair {
            Objects.requireNonNull(keyPair, "keyPair");
            Objects.requireNonNull(x509PublicKey, "x509PublicKey");
            x509PublicKey = x509PublicKey.clone();
        }

        @Override
        public byte[] x509PublicKey() {
            return x509PublicKey.clone();
        }
    }

    public record SessionKeys(
        String sessionIdHex,
        long expiresAtNanos,
        HiveCrypto.KeyRing keyRing,
        byte[] mediaKey32,
        byte[] inputKey32
    ) {
        public SessionKeys {
            Objects.requireNonNull(sessionIdHex, "sessionIdHex");
            Objects.requireNonNull(keyRing, "keyRing");
            Objects.requireNonNull(mediaKey32, "mediaKey32");
            Objects.requireNonNull(inputKey32, "inputKey32");
            mediaKey32 = mediaKey32.clone();
            inputKey32 = inputKey32.clone();
        }

        @Override
        public byte[] mediaKey32() {
            return mediaKey32.clone();
        }

        @Override
        public byte[] inputKey32() {
            return inputKey32.clone();
        }

        public boolean isExpired(long nowNanos) {
            return (expiresAtNanos - nowNanos) <= 0L;
        }

        public boolean needsRotation(long nowNanos) {
            return ((expiresAtNanos - ROTATE_BEFORE_EXPIRY_NANOS) - nowNanos) <= 0L;
        }
    }

    private SessionKeyExchange() {}

    public static EphemeralKeyPair generateEphemeralKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
            KeyPair kp = kpg.generateKeyPair();
            return new EphemeralKeyPair(kp, kp.getPublic().getEncoded());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("X25519 KeyPairGenerator unavailable", e);
        }
    }

    public static byte[] computeSharedSecret(PrivateKey localPrivateKey, byte[] remoteX509PublicKey) {
        if (localPrivateKey == null) {
            throw new ProtocolAuthException("localPrivateKey cannot be null");
        }
        if (remoteX509PublicKey == null || remoteX509PublicKey.length == 0) {
            throw new ProtocolAuthException("remoteX509PublicKey cannot be empty");
        }
        try {
            KeyFactory kf = KeyFactory.getInstance("X25519");
            PublicKey remotePub = kf.generatePublic(new X509EncodedKeySpec(remoteX509PublicKey));
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(localPrivateKey);
            ka.doPhase(remotePub, true);
            byte[] secret = ka.generateSecret();
            if (secret.length != 32 || allZero(secret)) {
                throw new ProtocolAuthException("Rejected all-zero X25519 shared secret");
            }
            return secret;
        } catch (GeneralSecurityException e) {
            throw new ProtocolAuthException("X25519 key agreement failed: " + e.getMessage(), e);
        }
    }

    public static SessionKeys deriveSessionKeys(
        String pairToken,
        byte[] sharedSecret,
        byte[] localPub,
        byte[] remotePub,
        byte[] nonceA,
        byte[] nonceB,
        long nowNanos,
        long ttlNanos
    ) {
        String normalizedToken = Security.validatePairToken(pairToken);
        if (sharedSecret == null || sharedSecret.length != 32) {
            throw new IllegalArgumentException("sharedSecret must be 32 bytes");
        }
        if (localPub == null || localPub.length == 0 || remotePub == null || remotePub.length == 0) {
            throw new IllegalArgumentException("Ephemeral public keys must be non-empty");
        }
        if (nonceA == null || nonceA.length != 16 || nonceB == null || nonceB.length != 16) {
            throw new IllegalArgumentException("Nonces must be 16 bytes each");
        }
        if (ttlNanos <= 0L) {
            throw new IllegalArgumentException("ttlNanos must be positive");
        }

        byte[] firstPub;
        byte[] secondPub;
        if (Arrays.compareUnsigned(localPub, remotePub) <= 0) {
            firstPub = localPub;
            secondPub = remotePub;
        } else {
            firstPub = remotePub;
            secondPub = localPub;
        }

        byte[] salt;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(SALT_DOMAIN);
            md.update(normalizedToken.getBytes(StandardCharsets.UTF_8));
            md.update(nonceA);
            md.update(nonceB);
            md.update(firstPub);
            md.update(secondPub);
            salt = md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }

        HiveCrypto.KeyRing ring = HiveCrypto.KeyRing.forDerivedSecret(sharedSecret, salt);
        byte[] mediaKey32 = ring.deriveExtraKey("udp-media");
        byte[] inputKey32 = ring.deriveExtraKey("udp-input");
        byte[] sessionIdBytes = Arrays.copyOf(ring.deriveExtraKey("session-id"), 16);
        return new SessionKeys(
            Security.bytesToHex(sessionIdBytes),
            nowNanos + ttlNanos,
            ring,
            mediaKey32,
            inputKey32
        );
    }

    public static boolean verifySessionId(String expectedHex, String actualHex) {
        if (expectedHex == null || actualHex == null) {
            return false;
        }
        return MessageDigest.isEqual(
            expectedHex.getBytes(StandardCharsets.UTF_8),
            actualHex.getBytes(StandardCharsets.UTF_8)
        );
    }

    private static boolean allZero(byte[] data) {
        int acc = 0;
        for (byte b : data) {
            acc |= b & 0xFF;
        }
        return acc == 0;
    }
}

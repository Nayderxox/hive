package dev.hive;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.protocol.HiveCrypto;
import dev.hive.protocol.ProtocolAuthException;
import dev.hive.protocol.ReplayCache;
import dev.hive.protocol.SessionKeyExchange;
import dev.hive.security.Security;
import java.util.Base64;
import java.util.Map;
import org.junit.jupiter.api.Test;

final class SessionKeyExchangeTest {
    private static final String TOKEN_A = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String TOKEN_B = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    @Test
    void initiatorAndResponderDeriveIdenticalKeysAndSealFrames() {
        SessionKeyExchange.EphemeralKeyPair alice = SessionKeyExchange.generateEphemeralKeyPair();
        SessionKeyExchange.EphemeralKeyPair bob = SessionKeyExchange.generateEphemeralKeyPair();
        byte[] nonceA = Security.randomBytes(16);
        byte[] nonceB = Security.randomBytes(16);
        long now = 1_000_000L;

        byte[] aliceSecret = SessionKeyExchange.computeSharedSecret(
            alice.keyPair().getPrivate(),
            bob.x509PublicKey()
        );
        byte[] bobSecret = SessionKeyExchange.computeSharedSecret(
            bob.keyPair().getPrivate(),
            alice.x509PublicKey()
        );
        assertArrayEquals(aliceSecret, bobSecret);

        SessionKeyExchange.SessionKeys aliceKeys = SessionKeyExchange.deriveSessionKeys(
            TOKEN_A,
            aliceSecret,
            alice.x509PublicKey(),
            bob.x509PublicKey(),
            nonceA,
            nonceB,
            now,
            SessionKeyExchange.DEFAULT_SESSION_TTL_NANOS
        );
        SessionKeyExchange.SessionKeys bobKeys = SessionKeyExchange.deriveSessionKeys(
            TOKEN_A,
            bobSecret,
            bob.x509PublicKey(),
            alice.x509PublicKey(),
            nonceA,
            nonceB,
            now,
            SessionKeyExchange.DEFAULT_SESSION_TTL_NANOS
        );

        assertTrue(SessionKeyExchange.verifySessionId(aliceKeys.sessionIdHex(), bobKeys.sessionIdHex()));
        assertArrayEquals(aliceKeys.mediaKey32(), bobKeys.mediaKey32());
        assertArrayEquals(aliceKeys.inputKey32(), bobKeys.inputKey32());

        byte[] senderAlice = Security.randomBytes(8);
        byte[] senderBob = Security.randomBytes(8);
        byte[] frame = HiveCrypto.sealMessage(
            Map.of("protocol", HiveCrypto.MAGIC_V5, "hello", "fabric"),
            aliceKeys.keyRing(),
            HiveCrypto.DIR_REQ,
            senderAlice,
            null,
            "rpc"
        );
        Map<String, Object> opened = HiveCrypto.openMessage(
            frame,
            bobKeys.keyRing(),
            HiveCrypto.DIR_REQ,
            senderBob,
            new ReplayCache(),
            "rpc"
        );
        assertEquals(HiveCrypto.MAGIC_V5, opened.get("protocol"));
        assertEquals("fabric", opened.get("hello"));

        assertFalse(aliceKeys.isExpired(now + 1000L));
        assertFalse(aliceKeys.needsRotation(now + 1000L));
        assertTrue(aliceKeys.needsRotation(now + SessionKeyExchange.DEFAULT_SESSION_TTL_NANOS - 1000L));
        assertTrue(aliceKeys.isExpired(now + SessionKeyExchange.DEFAULT_SESSION_TTL_NANOS));
    }

    @Test
    void wrongPairTokenProducesDifferentSessionKeys() {
        SessionKeyExchange.EphemeralKeyPair alice = SessionKeyExchange.generateEphemeralKeyPair();
        SessionKeyExchange.EphemeralKeyPair bob = SessionKeyExchange.generateEphemeralKeyPair();
        byte[] nonceA = Security.randomBytes(16);
        byte[] nonceB = Security.randomBytes(16);
        byte[] secret = SessionKeyExchange.computeSharedSecret(alice.keyPair().getPrivate(), bob.x509PublicKey());

        SessionKeyExchange.SessionKeys keysA = SessionKeyExchange.deriveSessionKeys(
            TOKEN_A, secret, alice.x509PublicKey(), bob.x509PublicKey(), nonceA, nonceB, 0L, 60_000_000_000L
        );
        SessionKeyExchange.SessionKeys keysB = SessionKeyExchange.deriveSessionKeys(
            TOKEN_B, secret, bob.x509PublicKey(), alice.x509PublicKey(), nonceA, nonceB, 0L, 60_000_000_000L
        );

        assertNotEquals(keysA.sessionIdHex(), keysB.sessionIdHex());
        assertFalse(SessionKeyExchange.verifySessionId(keysA.sessionIdHex(), keysB.sessionIdHex()));
    }

    @Test
    void rejectsInvalidOrLowOrderPublicKeys() {
        SessionKeyExchange.EphemeralKeyPair alice = SessionKeyExchange.generateEphemeralKeyPair();
        // X.509 SubjectPublicKeyInfo for X25519 with 32 zero bytes as public key
        byte[] zeroX509 = Base64.getDecoder().decode("MCowBQYDK2VuAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==");

        assertThrows(
            ProtocolAuthException.class,
            () -> SessionKeyExchange.computeSharedSecret(alice.keyPair().getPrivate(), zeroX509)
        );
        assertThrows(
            ProtocolAuthException.class,
            () -> SessionKeyExchange.computeSharedSecret(alice.keyPair().getPrivate(), new byte[] { 1, 2, 3 })
        );
    }
}

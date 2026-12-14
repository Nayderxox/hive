package dev.hive;

import dev.hive.config.HiveConfig;
import dev.hive.config.NodeRole;
import dev.hive.protocol.HiveCrypto;
import dev.hive.security.Security;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Regression tests for 256-bit hex pairing tokens, hidden-entry enforcement, and explicit migration. */
class PairingSecurityTest {
    private static final String VALID_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    void enforces256BitHexFormatAndRejectsMalformedOrWeakTokens() {
        // Malformed lengths, non-hex characters, whitespace/control chars
        for (String bad : new String[] {
            null,
            "",
            "short",
            "abcdefghijklmnop",
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
            "g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde ",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n"
        }) {
            assertThrows(IllegalArgumentException.class, () -> Security.validatePairToken(bad), "Should reject: " + bad);
        }

        // Weak 64-char hex patterns (low entropy or repeating 1/2/4-byte periods)
        for (String weak : new String[] {
            "0".repeat(64),
            "a".repeat(64),
            "ab".repeat(32),
            "0123".repeat(16),
            "deadbeef".repeat(8)
        }) {
            assertThrows(IllegalArgumentException.class, () -> Security.validatePairToken(weak), "Should reject weak: " + weak);
        }

        // Valid CSPRNG 256-bit hex tokens and uppercase normalization
        String generated = Security.randomHex(32);
        assertEquals(64, generated.length());
        assertEquals(generated, Security.validatePairToken(generated));

        String upper = VALID_TOKEN.toUpperCase();
        assertEquals(VALID_TOKEN, Security.validatePairToken(upper));
        assertArrayEquals(
            HiveCrypto.deriveSubkey(VALID_TOKEN, "rpc-aead"),
            HiveCrypto.deriveSubkey(upper, "rpc-aead")
        );
    }

    @Test
    void refusesSilentFallbackToVisibleTokenEntryWhenConsoleUnavailable() throws IOException {
        BufferedReader visibleReader = new BufferedReader(new StringReader(VALID_TOKEN + "\n"));
        IllegalStateException err = assertThrows(
            IllegalStateException.class,
            () -> HiveMain.readSecretToken(
                null,
                false,
                visibleReader,
                name -> null,
                "Token: "
            )
        );
        assertTrue(err.getMessage().contains("Refusing visible pair_token entry"));
        // Verify visible stdin line was NEVER consumed as a fallback
        assertEquals(VALID_TOKEN, visibleReader.readLine());

        // Explicit --token-stdin reads from piped stdin when opted in
        String fromStdin = HiveMain.readSecretToken(
            null,
            true,
            new BufferedReader(new StringReader(VALID_TOKEN + "\n")),
            name -> null,
            "Token: "
        );
        assertEquals(VALID_TOKEN, fromStdin);

        // HIVE_PAIR_TOKEN env var works without visible prompt fallback
        String fromEnv = HiveMain.readSecretToken(
            null,
            false,
            new BufferedReader(new StringReader("")),
            name -> "HIVE_PAIR_TOKEN".equals(name) ? VALID_TOKEN : null,
            "Token: "
        );
        assertEquals(VALID_TOKEN, fromEnv);

        // Interactive hidden Console works and clears char[] buffer after reading
        char[] rawSecret = VALID_TOKEN.toCharArray();
        String fromConsole = HiveMain.readSecretToken(
            (fmt, args) -> rawSecret,
            false,
            new BufferedReader(new StringReader("")),
            name -> null,
            "Token: "
        );
        assertEquals(VALID_TOKEN, fromConsole);
        assertTrue(Arrays.equals(new char[rawSecret.length], rawSecret), "char[] buffer must be wiped");
    }

    @Test
    void enforcesExplicitMigrationAndPreservesExistingSettings(@TempDir Path tmp) throws IOException {
        Path hostCfgPath = tmp.resolve("legacy-host.json");
        Files.writeString(
            hostCfgPath,
            """
            {
              "role": "host",
              "pair_token": "legacy-nonhex-token-1234",
              "peer_ip": "10.0.0.25",
              "mac_ssh_user": "alex",
              "rpc_port": 47899
            }
            """,
            StandardCharsets.UTF_8
        );

        // 1. Normal load rejects legacy token with explicit migration guidance
        IllegalArgumentException loadErr = assertThrows(
            IllegalArgumentException.class,
            () -> HiveConfig.load(hostCfgPath, false)
        );
        assertTrue(loadErr.getMessage().contains("Legacy pair_token"));
        assertTrue(loadErr.getMessage().contains("--migrate-token"));

        // 2. Running hive pair without --migrate-token or --rotate-token fails closed
        IllegalStateException noFlagErr = assertThrows(
            IllegalStateException.class,
            () -> HiveMain.runPair(
                new String[] { "pair", "--role", "host", "--config", hostCfgPath.toString() },
                null,
                new BufferedReader(new StringReader("\n\n")),
                k -> null
            )
        );
        assertTrue(noFlagErr.getMessage().contains("--migrate-token"));

        // 3. Explicit --migrate-token upgrades host token to valid 256-bit hex while preserving peer_ip/ssh/ports
        int rc = HiveMain.runPair(
            new String[] { "pair", "--role", "host", "--config", hostCfgPath.toString(), "--migrate-token" },
            null,
            new BufferedReader(new StringReader("\n\n")),
            k -> null
        );
        assertEquals(0, rc);
        HiveConfig migratedHost = HiveConfig.load(hostCfgPath, false);
        assertEquals("10.0.0.25", migratedHost.getPeerIp());
        assertEquals("alex", migratedHost.getMacSshUser());
        assertEquals(47899, migratedHost.getRpcPort());
        String newToken = Security.validatePairToken(migratedHost.getPairToken());

        // 4. Explicit --rotate-token rotates an already-valid 256-bit token
        int rotRc = HiveMain.runPair(
            new String[] { "pair", "--role", "host", "--config", hostCfgPath.toString(), "--rotate-token" },
            null,
            new BufferedReader(new StringReader("\n\n")),
            k -> null
        );
        assertEquals(0, rotRc);
        HiveConfig rotatedHost = HiveConfig.load(hostCfgPath, false);
        assertNotEquals(newToken, rotatedHost.getPairToken());

        // 5. Satellite legacy migration requires hidden Console / HIVE_PAIR_TOKEN / --token-stdin and preserves peer_ip
        Path satCfgPath = tmp.resolve("legacy-sat.json");
        Files.writeString(
            satCfgPath,
            """
            {
              "role": "satellite",
              "pair_token": "legacy-nonhex-token-1234",
              "peer_ip": "10.0.0.10"
            }
            """,
            StandardCharsets.UTF_8
        );
        // Without hidden console, refuses visible token entry even during --migrate-token
        assertThrows(
            IllegalStateException.class,
            () -> HiveMain.runPair(
                new String[] { "pair", "--role", "satellite", "--config", satCfgPath.toString(), "--migrate-token" },
                null,
                new BufferedReader(new StringReader("\n" + rotatedHost.getPairToken() + "\n")),
                k -> null
            )
        );
        // With hidden Console, upgrades cleanly
        int satRc = HiveMain.runPair(
            new String[] { "pair", "--role", "satellite", "--config", satCfgPath.toString(), "--migrate-token" },
            (fmt, args) -> rotatedHost.getPairToken().toCharArray(),
            new BufferedReader(new StringReader("\n")),
            k -> null
        );
        assertEquals(0, satRc);
        HiveConfig migratedSat = HiveConfig.load(satCfgPath, false);
        assertEquals(NodeRole.SATELLITE, migratedSat.getRole());
        assertEquals("10.0.0.10", migratedSat.getPeerIp());
        assertEquals(rotatedHost.getPairToken(), migratedSat.getPairToken());
        assertFalse(Security.isLegacyPairToken(migratedSat.getPairToken()));
    }
}

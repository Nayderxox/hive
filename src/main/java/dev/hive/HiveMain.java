package dev.hive;

import dev.hive.config.HiveConfig;
import dev.hive.config.NodeRole;
import dev.hive.dashboard.DashboardServer;
import dev.hive.drivers.Drivers;
import dev.hive.host.HiveHost;
import dev.hive.launcher.Launcher;
import dev.hive.mesh.HiveNode;
import dev.hive.protocol.LanBenchmarkResult;
import dev.hive.protocol.Protocol;
import dev.hive.satellite.HiveSatellite;
import dev.hive.security.SecureFiles;
import dev.hive.security.Security;
import dev.hive.util.Json;
import dev.hive.util.ProcessUtil;
import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

/** Thin CLI router (`java -jar target/hive.jar <app|pair|host|satellite|mesh|bench>`) with manifest-driven VERSION. */
public final class HiveMain {
    public static final String VERSION = readManifestVersion();

    private HiveMain() {}

    static String readManifestVersion() {
        Package pkg = HiveMain.class.getPackage();
        String impl = pkg != null ? pkg.getImplementationVersion() : null;
        return (impl != null && !impl.isBlank()) ? impl : "3.0.0-dev";
    }

    public static void main(String[] args) {
        int code;
        try {
            code = run(args);
        } catch (IllegalArgumentException | IllegalStateException e) {
            System.err.println("Error: " + e.getMessage());
            code = 2;
        } catch (Exception e) {
            System.err.println("Error: " + (e.getMessage() != null ? e.getMessage() : e.toString()));
            code = 1;
        }
        if (code != 0) {
            System.exit(code);
        }
    }

    public static int run(String[] args) throws Exception {
        if (args == null || args.length == 0 || "-h".equals(args[0]) || "--help".equals(args[0])) {
            printMainHelp();
            return 0;
        }
        if ("--version".equals(args[0]) || "-V".equals(args[0])) {
            System.out.println("hive " + VERSION);
            return 0;
        }

        String cmd = args[0];
        if (hasHelpFlag(args)) {
            printSubHelp(cmd);
            return 0;
        }

        return switch (cmd) {
            case "app" -> cmdApp(args);
            case "pair" -> cmdPair(args);
            case "host" -> cmdHost(args);
            case "satellite" -> cmdSatellite(args);
            case "mesh" -> cmdMesh(args);
            case "bench" -> cmdBench(args);
            default -> {
                System.err.println("Unknown command: " + cmd);
                printMainHelp();
                yield 2;
            }
        };
    }

    interface SecretConsole {
        char[] readPassword(String fmt, Object... args);
    }

    private static int cmdPair(String[] args) throws IOException {
        Console console = System.console();
        SecretConsole secretConsole = console != null ? console::readPassword : null;
        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        return runPair(args, secretConsole, reader, System::getenv);
    }

    static int runPair(
        String[] args,
        SecretConsole secretConsole,
        BufferedReader reader,
        Function<String, String> envLookup
    ) throws IOException {
        String roleArg = null;
        String configArg = null;
        String hostArg = null;
        String tokenFileArg = null;
        boolean rotateToken = false;
        boolean migrateToken = false;
        boolean allowStdinToken = false;
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--role" -> roleArg = requireArgValue(args, ++i, "--role");
                case "--config" -> configArg = requireArgValue(args, ++i, "--config");
                case "--host" -> hostArg = requireArgValue(args, ++i, "--host");
                case "--token-file" -> tokenFileArg = requireArgValue(args, ++i, "--token-file");
                case "--rotate-token" -> rotateToken = true;
                case "--migrate-token" -> migrateToken = true;
                case "--token-stdin" -> allowStdinToken = true;
                default -> throw new IllegalArgumentException("Unknown option for pair: " + args[i]);
            }
        }
        if (roleArg == null) {
            throw new IllegalArgumentException("pair requires --role host or --role satellite");
        }
        if (allowStdinToken && tokenFileArg != null) {
            throw new IllegalArgumentException("Cannot combine --token-stdin and --token-file");
        }
        NodeRole role = NodeRole.fromWire(roleArg);

        Path cfgPath = configArg != null ? Path.of(configArg) : HiveConfig.defaultConfigPath();
        HiveConfig.MigrationLoadResult loaded = HiveConfig.loadForMigration(cfgPath);
        boolean existedBefore = loaded.existed();
        HiveConfig cfg = loaded.config();
        cfg.setRole(role);

        if (loaded.hadLegacyOrInvalidToken() && !migrateToken && !rotateToken) {
            throw new IllegalStateException(
                "Existing config at " + cfgPath + " contains a legacy or weak pair_token. "
                    + "Run 'hive pair --role " + role.wireValue() + " --migrate-token' to upgrade explicitly "
                    + "(or '--rotate-token' on host), then re-pair the satellite."
            );
        }

        boolean tokenUpdated = false;
        if (role == NodeRole.PEER) {
            if (hostArg != null) {
                String validPeer = Security.validateLanPeerIp(hostArg, false);
                cfg.setPeerIp(validPeer);
                List<String> peers = new ArrayList<>(cfg.getKnownPeers());
                if (!peers.contains(validPeer)) {
                    peers.add(validPeer);
                }
                cfg.setKnownPeers(peers);
            }
            if (rotateToken || (migrateToken && loaded.hadLegacyOrInvalidToken())) {
                cfg.setPairToken(Security.randomHex(32));
                tokenUpdated = true;
            } else {
                String token = readSecretToken(
                    secretConsole,
                    allowStdinToken,
                    tokenFileArg != null ? Path.of(tokenFileArg) : null,
                    reader,
                    envLookup,
                    "Paste 64-hex pair_token to join an existing mesh (hidden, blank keeps/generates local): "
                );
                if (!token.isEmpty()) {
                    cfg.setPairToken(Security.validatePairToken(token));
                    tokenUpdated = true;
                }
            }
        } else if (role == NodeRole.SATELLITE) {
            if (hostArg != null) {
                cfg.setPeerIp(Security.validateLanPeerIp(hostArg, false));
            } else if (!allowStdinToken) {
                String hostIp = promptLine(reader, "Windows Host LAN IP [" + cfg.getPeerIp() + "]: ");
                if (hostIp.isEmpty()) {
                    hostIp = cfg.getPeerIp();
                }
                if (!hostIp.isEmpty()) {
                    cfg.setPeerIp(Security.validateLanPeerIp(hostIp, false));
                }
            }
            boolean tokenRequired = !existedBefore || loaded.hadLegacyOrInvalidToken() || migrateToken || rotateToken;
            String prompt = tokenRequired
                ? "Paste 64-hex pair_token from Windows ~/.hive/config.json (hidden): "
                : "Paste 64-hex pair_token to update (hidden, blank keeps current): ";
            String token = readSecretToken(
                secretConsole,
                allowStdinToken,
                tokenFileArg != null ? Path.of(tokenFileArg) : null,
                reader,
                envLookup,
                prompt
            );
            if (!token.isEmpty()) {
                cfg.setPairToken(Security.validatePairToken(token));
                tokenUpdated = true;
            } else if (tokenRequired) {
                throw new IllegalArgumentException(
                    "Satellite pairing requires a 64-character (256-bit) hexadecimal pair_token "
                        + "from Windows ~/.hive/config.json"
                );
            }
        } else {
            if (rotateToken || (migrateToken && loaded.hadLegacyOrInvalidToken())) {
                cfg.setPairToken(Security.randomHex(32));
                tokenUpdated = true;
            }
            String peerIp = promptLine(
                reader,
                "macOS Satellite LAN IP (optional, blank for auto) [" + cfg.getPeerIp() + "]: "
            );
            if (peerIp.isEmpty()) {
                peerIp = cfg.getPeerIp();
            }
            cfg.setPeerIp(Security.validateLanPeerIp(peerIp, true));
            String sshUser = promptLine(
                reader,
                "macOS SSH username for encrypted KVM & auto-boot [" + cfg.getMacSshUser() + "]: "
            );
            if (sshUser.isEmpty()) {
                sshUser = cfg.getMacSshUser();
            }
            cfg.setMacSshUser(Security.validateSshUser(sshUser, true));
        }

        Path saved = cfg.save(cfgPath);
        System.out.println("Saved paired configuration to " + saved + " (owner-only permissions).");
        if (role == NodeRole.HOST && tokenUpdated) {
            System.out.println(
                "Generated a new 256-bit hexadecimal pair_token in " + saved
                    + ". Re-pair macOS with: ./hive pair --role satellite --migrate-token"
            );
        }
        return 0;
    }

    static String readSecretToken(
        SecretConsole secretConsole,
        boolean allowStdinToken,
        BufferedReader reader,
        Function<String, String> envLookup,
        String prompt
    ) throws IOException {
        return readSecretToken(secretConsole, allowStdinToken, null, reader, envLookup, prompt);
    }

    static String readSecretToken(
        SecretConsole secretConsole,
        boolean allowStdinToken,
        Path tokenFile,
        BufferedReader reader,
        Function<String, String> envLookup,
        String prompt
    ) throws IOException {
        if (tokenFile != null) {
            if (Files.isSymbolicLink(tokenFile) || !Files.isRegularFile(tokenFile)) {
                throw new IllegalArgumentException("token_file must be a regular non-symlink file");
            }
            if (Files.size(tokenFile) > 1024L) {
                throw new IllegalArgumentException("token_file exceeds maximum expected size (1024 bytes)");
            }
            return Files.readString(tokenFile, StandardCharsets.UTF_8).trim();
        }
        if (secretConsole != null) {
            char[] chars = secretConsole.readPassword("%s", prompt);
            if (chars == null) {
                return "";
            }
            try {
                return new String(chars).trim();
            } finally {
                Arrays.fill(chars, '\0');
            }
        }
        if (allowStdinToken) {
            String line = reader != null ? reader.readLine() : null;
            return line == null ? "" : line.trim();
        }
        String envTok = envLookup != null ? envLookup.apply("HIVE_PAIR_TOKEN") : null;
        if (envTok != null && !envTok.trim().isEmpty()) {
            return envTok.trim();
        }
        throw new IllegalStateException(
            "Refusing visible pair_token entry because no interactive hidden console is available. "
                + "Run 'hive pair' in an interactive terminal, set HIVE_PAIR_TOKEN, "
                + "or pass --token-stdin / --token-file when piping from a secret manager."
        );
    }

    private static int cmdApp(String[] args) throws IOException {
        String configArg = null;
        for (int i = 1; i < args.length; i++) {
            if ("--config".equals(args[i])) {
                configArg = requireArgValue(args, ++i, "--config");
            } else {
                throw new IllegalArgumentException("Unknown option for app: " + args[i]);
            }
        }
        Path cfgPath = configArg != null ? Path.of(configArg) : HiveConfig.defaultConfigPath();
        HiveConfig cfg = HiveConfig.load(cfgPath, true);

        if (Security.isMac() || cfg.getRole() == NodeRole.SATELLITE) {
            OptionalLong uidOpt = getPosixUid();
            Path plist = Path.of(System.getProperty("user.home"), "Library", "LaunchAgents", "com.hive.satellite.plist");
            if (uidOpt.isPresent() && Files.exists(plist)) {
                long uid = uidOpt.getAsLong();
                try {
                    ProcessUtil.runCommandCapture(List.of("launchctl", "bootstrap", "gui/" + uid, plist.toString()), null, 5);
                    ProcessUtil.runCommandCapture(List.of("launchctl", "kickstart", "gui/" + uid + "/com.hive.satellite"), null, 5);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            } else {
                spawnDetachedSatellite(cfgPath);
            }
            Path longcableApp = Drivers.findLongcableAppBundle();
            if (longcableApp != null) {
                new ProcessBuilder("open", "-g", longcableApp.toString()).start();
            }

            boolean connected = false;
            if (!cfg.getPeerIp().isEmpty()) {
                String safeIp = Security.validateLanPeerIp(cfg.getPeerIp(), false);
                Map<String, Object> helloParams = new LinkedHashMap<>();
                helloParams.put("node_name", cfg.getNodeName());
                helloParams.put("rpc_port", cfg.getRpcPort());
                helloParams.put("bench_port", cfg.getBenchPort());
                try {
                    Map<String, Object> resp = Protocol.rpcCall(
                        safeIp,
                        cfg.getRpcPort(),
                        cfg.getPairToken(),
                        "hello",
                        helloParams,
                        2.5,
                        null
                    );
                    connected = Json.asBoolean(resp.get("ok"), false);
                } catch (IOException | RuntimeException e) {
                    if (!cfg.getWinSshUser().isEmpty()) {
                        try {
                            Launcher.remoteBootWindowsHost(safeIp, cfg.getWinSshUser());
                            Thread.sleep(2500L);
                            Map<String, Object> resp = Protocol.rpcCall(
                                safeIp,
                                cfg.getRpcPort(),
                                cfg.getPairToken(),
                                "hello",
                                helloParams,
                                2.5,
                                null
                            );
                            connected = Json.asBoolean(resp.get("ok"), false);
                        } catch (IOException | RuntimeException ignored) {
                            // Windows host did not wake within window
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                    }
                }
            }

            if (connected) {
                Launcher.macNotify("Hive Connected", "Paired with Windows host — Mic & KVM auto-connecting.");
            } else {
                Launcher.macNotify("Hive Ready", "Satellite & Longcable started — waiting for Windows host.");
            }
            return 0;
        }

        Map<String, Object> runtime = Launcher.readLiveHostRuntime(cfgPath);
        if (runtime == null) {
            Launcher.spawnDetachedHostDaemon(cfgPath);
            for (int i = 0; i < 30; i++) {
                try {
                    Thread.sleep(250L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                runtime = Launcher.readLiveHostRuntime(cfgPath);
                if (runtime != null) {
                    break;
                }
            }
        } else if (cfg.isTrustedAutoBoot() && !cfg.getPeerIp().isEmpty() && !cfg.getMacSshUser().isEmpty()) {
            try {
                Launcher.triggerLocalHostApi(runtime, "/api/peer/boot", null);
            } catch (IOException | RuntimeException ignored) {
                // Best-effort peer wake on re-attach
            }
        }

        if (runtime == null) {
            System.err.println("Hive host daemon did not start within timeout.");
            Path logFile = SecureFiles.resolveParentDir(cfgPath).resolve("logs").resolve("host-daemon.log");
            if (Files.isRegularFile(logFile)) {
                try {
                    List<String> lines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
                    String lastNonEmpty = "";
                    for (int i = lines.size() - 1; i >= 0; i--) {
                        if (!lines.get(i).isBlank()) {
                            lastNonEmpty = lines.get(i).trim();
                            break;
                        }
                    }
                    System.err.println(
                        "Check log: " + logFile + (lastNonEmpty.isEmpty() ? "" : " (" + lastNonEmpty + ")")
                    );
                } catch (IOException ignored) {
                    // Best-effort diagnostic output
                }
            }
            return 1;
        }

        String authUrl = Launcher.requestBootstrapUrl(runtime);
        Launcher.openDesktopAppWindow(authUrl);
        return 0;
    }

    /** Applies runtime-only CLI overrides to a copy of host config without persisting to disk. */
    static HiveConfig applyHostCliOverrides(
        HiveConfig base,
        String peerArg,
        String tokenArg,
        Integer dashPortArg,
        boolean noBroadcast
    ) {
        return applyHostCliOverrides(base, peerArg, null, tokenArg, dashPortArg, noBroadcast);
    }

    /** Applies runtime-only CLI overrides (including bind address) without persisting to disk. */
    static HiveConfig applyHostCliOverrides(
        HiveConfig base,
        String peerArg,
        String bindArg,
        String tokenArg,
        Integer dashPortArg,
        boolean noBroadcast
    ) {
        HiveConfig runtimeCfg = base.copy();
        runtimeCfg.setRole(NodeRole.HOST);
        if (peerArg != null) {
            runtimeCfg.setPeerIp(Security.validateLanPeerIp(peerArg, false));
        }
        if (bindArg != null) {
            runtimeCfg.setBindAddress(bindArg);
        }
        String tok = resolveTokenArg(tokenArg);
        if (tok != null) {
            runtimeCfg.setPairToken(tok);
        }
        if (dashPortArg != null) {
            runtimeCfg.setDashboardPort(Security.validateTcpPort(dashPortArg));
        }
        if (noBroadcast) {
            runtimeCfg.setEnableUdpDiscovery(false);
        }
        runtimeCfg.validate();
        return runtimeCfg;
    }

    /** Applies runtime-only CLI overrides to a copy of satellite config without persisting to disk. */
    static HiveConfig applySatelliteCliOverrides(
        HiveConfig base,
        String hostArg,
        String tokenArg,
        boolean noBroadcast
    ) {
        return applySatelliteCliOverrides(base, hostArg, null, tokenArg, noBroadcast);
    }

    /** Applies runtime-only CLI overrides (including bind address) without persisting to disk. */
    static HiveConfig applySatelliteCliOverrides(
        HiveConfig base,
        String hostArg,
        String bindArg,
        String tokenArg,
        boolean noBroadcast
    ) {
        HiveConfig runtimeCfg = base.copy();
        runtimeCfg.setRole(NodeRole.SATELLITE);
        String tok = resolveTokenArg(tokenArg);
        if (tok != null) {
            runtimeCfg.setPairToken(tok);
        }
        if (hostArg != null) {
            runtimeCfg.setPeerIp(Security.validateLanPeerIp(hostArg, false));
        }
        if (bindArg != null) {
            runtimeCfg.setBindAddress(bindArg);
        }
        if (noBroadcast) {
            runtimeCfg.setEnableUdpDiscovery(false);
        }
        runtimeCfg.validate();
        return runtimeCfg;
    }

    private static int cmdHost(String[] args) throws IOException {
        String configArg = null;
        String peerArg = null;
        String bindArg = null;
        String tokenArg = null;
        Integer dashPortArg = null;
        boolean noBrowser = false;
        boolean noBroadcast = false;

        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--config" -> configArg = requireArgValue(args, ++i, "--config");
                case "--peer" -> peerArg = requireArgValue(args, ++i, "--peer");
                case "--bind" -> bindArg = requireArgValue(args, ++i, "--bind");
                case "--token" -> tokenArg = requireArgValue(args, ++i, "--token");
                case "--dashboard-port" -> dashPortArg = Integer.parseInt(requireArgValue(args, ++i, "--dashboard-port"));
                case "--no-browser" -> noBrowser = true;
                case "--no-broadcast" -> noBroadcast = true;
                default -> throw new IllegalArgumentException("Unknown option for host: " + args[i]);
            }
        }

        Path cfgPath = configArg != null ? Path.of(configArg) : HiveConfig.defaultConfigPath();
        HiveConfig loaded = HiveConfig.load(cfgPath, true);
        HiveConfig cfg = applyHostCliOverrides(loaded, peerArg, bindArg, tokenArg, dashPortArg, noBroadcast);

        HiveHost host = new HiveHost(cfg, cfgPath);
        host.start();
        DashboardServer dash = null;
        int port;
        try {
            dash = new DashboardServer(host, cfg.getDashboardPort());
            port = dash.start();
            Launcher.writeRuntimeState(
                cfgPath,
                NodeRole.HOST.wireValue(),
                port,
                dash.getSessionToken(),
                dash.getCsrfToken()
            );
        } catch (IOException | RuntimeException e) {
            if (dash != null) {
                dash.stop();
            }
            host.stop();
            throw e;
        }

        DashboardServer activeDash = dash;
        CountDownLatch stopLatch = new CountDownLatch(1);
        CountDownLatch cleanupDone = new CountDownLatch(1);
        AtomicBoolean cleanedUp = new AtomicBoolean(false);
        Runnable cleanup = () -> {
            if (cleanedUp.compareAndSet(false, true)) {
                try {
                    Launcher.clearRuntimeState(cfgPath);
                } finally {
                    try {
                        activeDash.stop();
                    } finally {
                        try {
                            host.stop();
                        } finally {
                            cleanupDone.countDown();
                        }
                    }
                }
            }
        };

        host.setShutdownCallback(stopLatch::countDown);
        Thread hook = new Thread(() -> {
            stopLatch.countDown();
            try {
                if (!cleanupDone.await(5L, TimeUnit.SECONDS)) {
                    cleanup.run();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                cleanup.run();
            }
        }, "hive-host-sig");
        Runtime.getRuntime().addShutdownHook(hook);

        if (!noBrowser) {
            String authUrl = dash.createBootstrapAuthUrl();
            System.out.println("=".repeat(68));
            System.out.println("Hive Windows Primary Host running on " + Protocol.getPrimaryLanIp());
            System.out.println("Desktop App URL (single-use 30s bootstrap — do not share):\n  " + authUrl);
            System.out.println("Config: " + cfgPath);
            System.out.println("=".repeat(68));
            Launcher.openDesktopAppWindow(authUrl);
        }

        try {
            stopLatch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            cleanup.run();
            removeShutdownHookQuietly(hook);
        }
        return 0;
    }

    private static int cmdSatellite(String[] args) throws IOException {
        String configArg = null;
        String hostArg = null;
        String bindArg = null;
        String tokenArg = null;
        boolean noBroadcast = false;

        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--config" -> configArg = requireArgValue(args, ++i, "--config");
                case "--host" -> hostArg = requireArgValue(args, ++i, "--host");
                case "--bind" -> bindArg = requireArgValue(args, ++i, "--bind");
                case "--token" -> tokenArg = requireArgValue(args, ++i, "--token");
                case "--no-broadcast" -> noBroadcast = true;
                default -> throw new IllegalArgumentException("Unknown option for satellite: " + args[i]);
            }
        }

        Path cfgPath = configArg != null ? Path.of(configArg) : HiveConfig.defaultConfigPath();
        HiveConfig loaded = HiveConfig.load(cfgPath, true);
        HiveConfig cfg = applySatelliteCliOverrides(loaded, hostArg, bindArg, tokenArg, noBroadcast);

        HiveSatellite sat = new HiveSatellite(cfg);
        sat.start();

        CountDownLatch stopLatch = new CountDownLatch(1);
        CountDownLatch cleanupDone = new CountDownLatch(1);
        AtomicBoolean cleanedUp = new AtomicBoolean(false);
        Runnable cleanup = () -> {
            if (cleanedUp.compareAndSet(false, true)) {
                try {
                    sat.stop();
                } finally {
                    cleanupDone.countDown();
                }
            }
        };

        Thread hook = new Thread(() -> {
            stopLatch.countDown();
            try {
                if (!cleanupDone.await(5L, TimeUnit.SECONDS)) {
                    cleanup.run();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                cleanup.run();
            }
        }, "hive-sat-sig");
        Runtime.getRuntime().addShutdownHook(hook);

        try {
            stopLatch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            cleanup.run();
            removeShutdownHookQuietly(hook);
        }
        return 0;
    }

    private static int cmdMesh(String[] args) throws IOException {
        String configArg = null;
        String bindArg = null;
        List<String> peerArgs = new ArrayList<>();
        boolean noBroadcast = false;

        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--config" -> configArg = requireArgValue(args, ++i, "--config");
                case "--bind" -> bindArg = requireArgValue(args, ++i, "--bind");
                case "--peer" -> peerArgs.add(requireArgValue(args, ++i, "--peer"));
                case "--no-broadcast" -> noBroadcast = true;
                default -> throw new IllegalArgumentException("Unknown option for mesh: " + args[i]);
            }
        }

        Path cfgPath = configArg != null ? Path.of(configArg) : HiveConfig.defaultConfigPath();
        HiveConfig cfg = HiveConfig.load(cfgPath, true).copy();
        cfg.setRole(NodeRole.PEER);
        if (bindArg != null) {
            cfg.setBindAddress(bindArg);
        }
        if (noBroadcast) {
            cfg.setEnableUdpDiscovery(false);
        }
        if (!peerArgs.isEmpty()) {
            List<String> merged = new ArrayList<>(cfg.getKnownPeers());
            for (String p : peerArgs) {
                String valid = Security.validateLanPeerIp(p, false);
                if (!merged.contains(valid)) {
                    merged.add(valid);
                }
            }
            cfg.setKnownPeers(merged);
        }

        HiveNode node = new HiveNode(cfg);
        node.start();
        for (String peerIp : cfg.getKnownPeers()) {
            try {
                node.connectPeer(peerIp, cfg.getRpcPort());
            } catch (IOException ignored) {
                // Peer may come online later via discovery or retry
            }
        }

        CountDownLatch stopLatch = new CountDownLatch(1);
        CountDownLatch cleanupDone = new CountDownLatch(1);
        AtomicBoolean cleanedUp = new AtomicBoolean(false);
        Runnable cleanup = () -> {
            if (cleanedUp.compareAndSet(false, true)) {
                try {
                    node.close();
                } finally {
                    cleanupDone.countDown();
                }
            }
        };

        Thread hook = new Thread(() -> {
            stopLatch.countDown();
            try {
                if (!cleanupDone.await(5L, TimeUnit.SECONDS)) {
                    cleanup.run();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                cleanup.run();
            }
        }, "hive-mesh-sig");
        Runtime.getRuntime().addShutdownHook(hook);

        try {
            stopLatch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            cleanup.run();
            removeShutdownHookQuietly(hook);
        }
        return 0;
    }

    private static int cmdBench(String[] args) throws IOException {
        String target = null;
        String configArg = null;
        String tokenArg = null;
        int port = HiveConfig.DEFAULT_BENCH_PORT;
        int pings = 12;
        int mb = 16;

        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--config" -> configArg = requireArgValue(args, ++i, "--config");
                case "--token" -> tokenArg = requireArgValue(args, ++i, "--token");
                case "--port" -> port = Integer.parseInt(requireArgValue(args, ++i, "--port"));
                case "--pings" -> pings = Integer.parseInt(requireArgValue(args, ++i, "--pings"));
                case "--mb" -> mb = Integer.parseInt(requireArgValue(args, ++i, "--mb"));
                default -> {
                    if (args[i].startsWith("-")) {
                        throw new IllegalArgumentException("Unknown option for bench: " + args[i]);
                    }
                    if (target != null) {
                        throw new IllegalArgumentException("Unexpected extra positional argument: " + args[i]);
                    }
                    target = args[i];
                }
            }
        }
        if (target == null) {
            throw new IllegalArgumentException("bench requires <target> peer LAN IP address");
        }

        Path cfgPath = configArg != null ? Path.of(configArg) : HiveConfig.defaultConfigPath();
        String token = resolveTokenArg(tokenArg);
        if (token == null) {
            HiveConfig cfg = HiveConfig.load(cfgPath, false);
            token = cfg.getPairToken();
        }
        LanBenchmarkResult res = Protocol.runLanBenchmark(
            Security.validateLanPeerIp(target, false),
            Security.validateTcpPort(port),
            Security.validatePairToken(token),
            pings,
            mb,
            8.0
        );
        System.out.println(Json.stringifyPretty(res.toMap()));
        return 0;
    }

    private static void removeShutdownHookQuietly(Thread hook) {
        try {
            Runtime.getRuntime().removeShutdownHook(hook);
        } catch (IllegalStateException ignored) {
            // Shutdown already in progress
        }
    }

    private static String resolveTokenArg(String cliToken) {
        if (cliToken != null && !cliToken.isEmpty()) {
            System.err.println(
                "[Security Notice] Passing --token on the command line can expose it in shell history and process lists. "
                    + "Prefer `hive pair` or the HIVE_PAIR_TOKEN environment variable."
            );
            return Security.validatePairToken(cliToken);
        }
        String envTok = System.getenv("HIVE_PAIR_TOKEN");
        if (envTok != null && !envTok.trim().isEmpty()) {
            return Security.validatePairToken(envTok.trim());
        }
        return null;
    }

    private static void spawnDetachedSatellite(Path cfgPath) throws IOException {
        Path repoRoot = Drivers.resolveRepoRoot();
        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        Path jar = repoRoot.resolve("target").resolve("hive.jar");
        List<String> cmd = Files.isRegularFile(jar)
            ? List.of(javaBin, "-Djava.awt.headless=true", "-jar", jar.toString(), "satellite", "--config", cfgPath.toString())
            : List.of(
                javaBin, "-Djava.awt.headless=true", "-cp", System.getProperty("java.class.path"),
                "dev.hive.HiveMain", "satellite", "--config", cfgPath.toString()
            );
        new ProcessBuilder(cmd)
            .directory(repoRoot.toFile())
            .redirectInput(ProcessUtil.nullInputRedirect())
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start();
    }

    static OptionalLong getPosixUid() {
        if (Security.isWindows()) {
            return OptionalLong.empty();
        }
        try {
            ProcessUtil.CommandResult res = ProcessUtil.runCommandCapture(List.of("id", "-u"), null, 2);
            if (res.exitCode() == 0) {
                long uid = Long.parseLong(res.stdout().trim());
                if (uid > 0L) {
                    return OptionalLong.of(uid);
                }
            }
        } catch (IOException | InterruptedException | NumberFormatException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
        }
        return OptionalLong.empty();
    }

    private static String promptLine(BufferedReader reader, String prompt) throws IOException {
        System.out.print(prompt);
        System.out.flush();
        String line = reader.readLine();
        return line == null ? "" : line.trim();
    }

    private static String requireArgValue(String[] args, int idx, String flag) {
        if (idx >= args.length) {
            throw new IllegalArgumentException("Missing value for " + flag);
        }
        return args[idx];
    }

    private static boolean hasHelpFlag(String[] args) {
        for (int i = 1; i < args.length; i++) {
            if ("-h".equals(args[i]) || "--help".equals(args[i])) {
                return true;
            }
        }
        return false;
    }

    private static void printMainHelp() {
        System.out.println("""
            usage: hive <command> [options]

            Hive v3.0.0 Fabric: cross-OS Windows/macOS/Linux/mobile unified workstation & mesh over LAN.

            commands:
              app        Open Hive as a standalone desktop app and auto-handshake paired peer
              pair       Interactive pairing wizard (hidden token input via Console)
              host       Run Windows primary host daemon + desktop UI
              satellite  Run macOS satellite daemon
              mesh       Run symmetric N-node Hive Fabric mesh daemon
              bench      Run authenticated LAN latency + throughput test against a Hive peer

            options:
              -h, --help     Show this help message and exit
              -V, --version  Print Hive version""");
    }

    private static void printSubHelp(String cmd) {
        switch (cmd) {
            case "app" -> System.out.println("usage: hive app [--config PATH]");
            case "pair" -> System.out.println(
                "usage: hive pair --role {host,satellite,peer} [--config PATH] [--host IP] [--migrate-token] [--rotate-token] [--token-stdin] [--token-file PATH]"
            );
            case "host" -> System.out.println(
                "usage: hive host [--config PATH] [--peer IP] [--bind IP] [--token TOKEN] [--dashboard-port PORT] [--no-browser] [--no-broadcast]"
            );
            case "satellite" -> System.out.println(
                "usage: hive satellite [--config PATH] [--host IP] [--bind IP] [--token TOKEN] [--no-broadcast]"
            );
            case "mesh" -> System.out.println(
                "usage: hive mesh [--config PATH] [--bind IP] [--peer IP] [--no-broadcast]"
            );
            case "bench" -> System.out.println(
                "usage: hive bench <target_ip> [--config PATH] [--token TOKEN] [--port 47823] [--pings 12] [--mb 16]"
            );
            default -> printMainHelp();
        }
    }
}

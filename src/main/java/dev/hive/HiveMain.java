package dev.hive;

import dev.hive.config.HiveConfig;
import dev.hive.dashboard.DashboardServer;
import dev.hive.drivers.Drivers;
import dev.hive.host.HiveHost;
import dev.hive.launcher.Launcher;
import dev.hive.protocol.LanBenchmarkResult;
import dev.hive.protocol.Protocol;
import dev.hive.satellite.HiveSatellite;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.BufferedReader;
import java.io.Console;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;

/** CLI entrypoint (`java -jar target/hive.jar <app|pair|host|satellite|bench>`). */
public final class HiveMain {
    public static final String VERSION = "1.0.0";

    private HiveMain() {}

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
            case "bench" -> cmdBench(args);
            default -> {
                System.err.println("Unknown command: " + cmd);
                printMainHelp();
                yield 2;
            }
        };
    }

    private static int cmdPair(String[] args) throws IOException {
        String role = null;
        String configArg = null;
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--role" -> role = requireArgValue(args, ++i, "--role");
                case "--config" -> configArg = requireArgValue(args, ++i, "--config");
                default -> throw new IllegalArgumentException("Unknown option for pair: " + args[i]);
            }
        }
        if (!"host".equals(role) && !"satellite".equals(role)) {
            throw new IllegalArgumentException("pair requires --role host or --role satellite");
        }

        Path cfgPath = configArg != null ? Path.of(configArg) : HiveConfig.defaultConfigPath();
        HiveConfig cfg = HiveConfig.load(cfgPath, true);
        cfg.role = role;

        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        if ("satellite".equals(role)) {
            String hostIp = promptLine(reader, "Windows Host LAN IP [" + cfg.peerIp + "]: ");
            if (hostIp.isEmpty()) {
                hostIp = cfg.peerIp;
            }
            if (!hostIp.isEmpty()) {
                cfg.peerIp = Security.validateIpAddress(hostIp, false, true);
            }
            String token = promptSecret(reader, "Paste pair_token from Windows ~/.hive/config.json (hidden): ");
            if (!token.isEmpty()) {
                cfg.pairToken = Security.validatePairToken(token);
            }
        } else {
            String peerIp = promptLine(
                reader,
                "macOS Satellite LAN IP (optional, blank for auto) [" + cfg.peerIp + "]: "
            );
            if (peerIp.isEmpty()) {
                peerIp = cfg.peerIp;
            }
            cfg.peerIp = Security.validateIpAddress(peerIp, true, true);
            String sshUser = promptLine(
                reader,
                "macOS SSH username for encrypted KVM & auto-boot [" + cfg.macSshUser + "]: "
            );
            if (sshUser.isEmpty()) {
                sshUser = cfg.macSshUser;
            }
            cfg.macSshUser = Security.validateSshUser(sshUser, true);
        }

        Path saved = cfg.save(cfgPath);
        System.out.println("Saved paired configuration to " + saved + " (owner-only permissions on POSIX).");
        return 0;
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

        if (Security.isMac() || "satellite".equals(cfg.role)) {
            long uid = getPosixUid();
            Path plist = Path.of(System.getProperty("user.home"), "Library", "LaunchAgents", "com.hive.satellite.plist");
            if (Files.exists(plist)) {
                try {
                    Drivers.runCommandCapture(List.of("launchctl", "bootstrap", "gui/" + uid, plist.toString()), null, 5);
                    Drivers.runCommandCapture(List.of("launchctl", "kickstart", "gui/" + uid + "/com.hive.satellite"), null, 5);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            } else {
                spawnDetachedSatellite(cfgPath);
            }
            if (Files.exists(Path.of("/Applications/Longcable.app"))) {
                new ProcessBuilder("open", "-g", "/Applications/Longcable.app").start();
            }

            boolean connected = false;
            if (cfg.peerIp != null && !cfg.peerIp.isEmpty()) {
                Map<String, Object> helloParams = new LinkedHashMap<>();
                helloParams.put("node_name", cfg.nodeName);
                helloParams.put("rpc_port", cfg.rpcPort);
                helloParams.put("bench_port", cfg.benchPort);
                try {
                    String safeIp = Security.validateIpAddress(cfg.peerIp, false, true);
                    Map<String, Object> resp = Protocol.rpcCall(
                        safeIp,
                        cfg.rpcPort,
                        cfg.pairToken,
                        "hello",
                        helloParams,
                        2.5,
                        null
                    );
                    connected = Json.asBoolean(resp.get("ok"), false);
                } catch (IOException | RuntimeException e) {
                    if (cfg.winSshUser != null && !cfg.winSshUser.isEmpty()) {
                        try {
                            Launcher.remoteBootWindowsHost(cfg.peerIp, cfg.winSshUser);
                            Thread.sleep(2500);
                            Map<String, Object> resp = Protocol.rpcCall(
                                cfg.peerIp,
                                cfg.rpcPort,
                                cfg.pairToken,
                                "hello",
                                helloParams,
                                2.5,
                                null
                            );
                            connected = Json.asBoolean(resp.get("ok"), false);
                        } catch (IOException | RuntimeException ignored) {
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
                    Thread.sleep(250);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                runtime = Launcher.readLiveHostRuntime(cfgPath);
                if (runtime != null) {
                    break;
                }
            }
        } else if (cfg.trustedAutoBoot && cfg.peerIp != null && !cfg.peerIp.isEmpty()
            && cfg.macSshUser != null && !cfg.macSshUser.isEmpty()) {
            try {
                Launcher.triggerLocalHostApi(runtime, "/api/peer/boot", null);
            } catch (IOException | RuntimeException ignored) {
            }
        }

        if (runtime == null) {
            System.err.println("Hive host daemon did not start within timeout.");
            Path logFile = cfgPath.getParent().resolve("logs").resolve("host-daemon.log");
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
                    System.err.println("Check log: " + logFile + (lastNonEmpty.isEmpty() ? "" : " (" + lastNonEmpty + ")"));
                } catch (IOException ignored) {
                }
            }
            return 1;
        }

        String authUrl = "http://127.0.0.1:" + Json.asInt(runtime.get("port"), cfg.dashboardPort)
            + "/?auth=" + Json.asString(runtime.get("session_token"), "");
        Launcher.openDesktopAppWindow(authUrl);
        return 0;
    }

    private static int cmdHost(String[] args) throws IOException {
        String configArg = null;
        String peerArg = null;
        String tokenArg = null;
        Integer dashPortArg = null;
        boolean noBrowser = false;
        boolean noBroadcast = false;

        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--config" -> configArg = requireArgValue(args, ++i, "--config");
                case "--peer" -> peerArg = requireArgValue(args, ++i, "--peer");
                case "--token" -> tokenArg = requireArgValue(args, ++i, "--token");
                case "--dashboard-port" -> dashPortArg = Integer.parseInt(requireArgValue(args, ++i, "--dashboard-port"));
                case "--no-browser" -> noBrowser = true;
                case "--no-broadcast" -> noBroadcast = true;
                default -> throw new IllegalArgumentException("Unknown option for host: " + args[i]);
            }
        }

        Path cfgPath = configArg != null ? Path.of(configArg) : HiveConfig.defaultConfigPath();
        HiveConfig cfg = HiveConfig.load(cfgPath, true);
        cfg.role = "host";
        if (peerArg != null) {
            cfg.peerIp = Security.validateIpAddress(peerArg, false, true);
        }
        String tok = resolveTokenArg(tokenArg);
        if (tok != null) {
            cfg.pairToken = tok;
        }
        if (dashPortArg != null) {
            cfg.dashboardPort = Security.validateTcpPort(dashPortArg);
        }
        if (noBroadcast) {
            cfg.enableUdpDiscovery = false;
        }
        cfg.save(cfgPath);

        HiveHost host = new HiveHost(cfg, cfgPath);
        host.start();
        DashboardServer dash = new DashboardServer(host, cfg.dashboardPort);
        int port = dash.start();
        Launcher.writeRuntimeState(cfgPath, "host", port, dash.sessionToken, dash.csrfToken);

        CountDownLatch stopLatch = new CountDownLatch(1);
        host.setShutdownCallback(stopLatch::countDown);
        Runtime.getRuntime().addShutdownHook(new Thread(stopLatch::countDown, "hive-host-sig"));

        String authUrl = dash.getAuthUrl();
        if (!noBrowser) {
            System.out.println("=".repeat(68));
            System.out.println("Hive Windows Primary Host running on " + Protocol.getPrimaryLanIp());
            System.out.println("Desktop App URL (authenticated — do not share):\n  " + authUrl);
            System.out.println("Config: " + cfgPath);
            System.out.println("=".repeat(68));
            Launcher.openDesktopAppWindow(authUrl);
        }

        try {
            stopLatch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            Launcher.clearRuntimeState(cfgPath);
            dash.stop();
            host.stop();
        }
        return 0;
    }

    private static int cmdSatellite(String[] args) throws IOException {
        String configArg = null;
        String hostArg = null;
        String tokenArg = null;
        boolean noBroadcast = false;

        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--config" -> configArg = requireArgValue(args, ++i, "--config");
                case "--host" -> hostArg = requireArgValue(args, ++i, "--host");
                case "--token" -> tokenArg = requireArgValue(args, ++i, "--token");
                case "--no-broadcast" -> noBroadcast = true;
                default -> throw new IllegalArgumentException("Unknown option for satellite: " + args[i]);
            }
        }

        Path cfgPath = configArg != null ? Path.of(configArg) : HiveConfig.defaultConfigPath();
        HiveConfig cfg = HiveConfig.load(cfgPath, true);
        cfg.role = "satellite";
        String tok = resolveTokenArg(tokenArg);
        if (tok != null) {
            cfg.pairToken = tok;
        }
        if (hostArg != null) {
            cfg.peerIp = Security.validateIpAddress(hostArg, false, true);
        }
        if (noBroadcast) {
            cfg.enableUdpDiscovery = false;
        }
        cfg.save(cfgPath);

        HiveSatellite sat = new HiveSatellite(cfg);
        sat.start();

        CountDownLatch stopLatch = new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(stopLatch::countDown, "hive-sat-sig"));
        try {
            stopLatch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            sat.stop();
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
            token = cfg.pairToken;
        }
        LanBenchmarkResult res = Protocol.runLanBenchmark(
            Security.validateIpAddress(target, false, true),
            Security.validateTcpPort(port),
            Security.validatePairToken(token),
            pings,
            mb,
            8.0
        );
        System.out.println(Json.stringifyPretty(res.toMap()));
        return 0;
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
            .redirectInput(Launcher.nullInputRedirect())
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start();
    }

    private static long getPosixUid() {
        try {
            Drivers.CommandResult res = Drivers.runCommandCapture(List.of("id", "-u"), null, 2);
            if (res.exitCode() == 0) {
                return Long.parseLong(res.stdout().trim());
            }
        } catch (IOException | InterruptedException | NumberFormatException ignored) {
        }
        return 0L;
    }

    private static String promptLine(BufferedReader reader, String prompt) throws IOException {
        System.out.print(prompt);
        System.out.flush();
        String line = reader.readLine();
        return line == null ? "" : line.trim();
    }

    private static String promptSecret(BufferedReader reader, String prompt) throws IOException {
        Console console = System.console();
        if (console != null) {
            char[] chars = console.readPassword("%s", prompt);
            return chars == null ? "" : new String(chars).trim();
        }
        return promptLine(reader, prompt);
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

            Treat a Windows 11 PC (primary) + macOS laptop as one unified PC over LAN.

            commands:
              app        Open Hive as a standalone desktop app and auto-handshake paired peer
              pair       Interactive pairing wizard (hidden token input via Console)
              host       Run Windows primary host daemon + desktop UI
              satellite  Run macOS satellite daemon
              bench      Run authenticated LAN latency + throughput test against a Hive peer

            options:
              -h, --help     Show this help message and exit
              -V, --version  Print Hive version""");
    }

    private static void printSubHelp(String cmd) {
        switch (cmd) {
            case "app" -> System.out.println("usage: hive app [--config PATH]");
            case "pair" -> System.out.println("usage: hive pair --role {host,satellite} [--config PATH]");
            case "host" -> System.out.println(
                "usage: hive host [--config PATH] [--peer IP] [--token TOKEN] [--dashboard-port PORT] [--no-browser] [--no-broadcast]"
            );
            case "satellite" -> System.out.println(
                "usage: hive satellite [--config PATH] [--host IP] [--token TOKEN] [--no-broadcast]"
            );
            case "bench" -> System.out.println(
                "usage: hive bench <target_ip> [--config PATH] [--token TOKEN] [--port 47823] [--pings 12] [--mb 16]"
            );
            default -> printMainHelp();
        }
    }
}

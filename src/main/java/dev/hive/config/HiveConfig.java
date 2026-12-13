package dev.hive.config;

import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Persistent configuration for Hive host (Windows) and satellite (macOS). */
public final class HiveConfig {
    public static final int DEFAULT_DISCOVERY_PORT = 47820;
    public static final int DEFAULT_RPC_PORT = 47821;
    public static final int DEFAULT_DASHBOARD_PORT = 47822;
    public static final int DEFAULT_BENCH_PORT = 47823;

    public String role = "host";
    public String nodeName = defaultNodeName();
    public String pairToken = Security.randomHex(32);

    public int discoveryPort = DEFAULT_DISCOVERY_PORT;
    public int rpcPort = DEFAULT_RPC_PORT;
    public int dashboardPort = DEFAULT_DASHBOARD_PORT;
    public int benchPort = DEFAULT_BENCH_PORT;

    public String peerIp = "";
    public boolean enableUdpDiscovery = true;

    public String micBackend = "longcable";
    public boolean autoAttachMic = true;
    public boolean keepMacAwake = true;
    public List<String> micMatchKeywords = new ArrayList<>(List.of("longcable", "mic", "audio"));
    public String micbridgeWinDevice = "CABLE Input";
    public String micbridgeMacDevice = "";

    public String moonlightAppName = "Desktop";
    public int moonlightFps = 60;
    public int moonlightBitrateKbps = 25000;
    public String moonlightDisplayMode = "fullscreen";
    public boolean moonlightAudioOnMac = false;

    public String macScreenEdge = "left";
    public boolean deskflowCrypto = true;
    public boolean deskflowSshTunnel = true;
    public String macSshUser = "";
    public String winSshUser = "";
    public String macRepoDir = "";

    public boolean trustedAutoBoot = true;
    public boolean trustedAutoConnectMic = true;
    public boolean trustedAutoConnectKvm = false;

    public boolean clipboardAutoSync = false;

    public static Path defaultConfigPath() {
        String base = System.getenv("HIVE_CONFIG_DIR");
        if (base != null && !base.isBlank()) {
            return Path.of(base.trim()).resolve("config.json");
        }
        return Path.of(System.getProperty("user.home"), ".hive", "config.json");
    }

    public static String defaultNodeName() {
        String fallback = Security.isWindows() ? "Windows-PC" : "MacBook";
        try {
            String host = InetAddress.getLocalHost().getHostName();
            return Security.sanitizeNodeName(host, fallback);
        } catch (UnknownHostException e) {
            return fallback;
        }
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("role", role);
        map.put("node_name", nodeName);
        map.put("pair_token", pairToken);
        map.put("discovery_port", discoveryPort);
        map.put("rpc_port", rpcPort);
        map.put("dashboard_port", dashboardPort);
        map.put("bench_port", benchPort);
        map.put("peer_ip", peerIp);
        map.put("enable_udp_discovery", enableUdpDiscovery);
        map.put("mic_backend", micBackend);
        map.put("auto_attach_mic", autoAttachMic);
        map.put("keep_mac_awake", keepMacAwake);
        map.put("mic_match_keywords", new ArrayList<>(micMatchKeywords));
        map.put("micbridge_win_device", micbridgeWinDevice);
        map.put("micbridge_mac_device", micbridgeMacDevice);
        map.put("moonlight_app_name", moonlightAppName);
        map.put("moonlight_fps", moonlightFps);
        map.put("moonlight_bitrate_kbps", moonlightBitrateKbps);
        map.put("moonlight_display_mode", moonlightDisplayMode);
        map.put("moonlight_audio_on_mac", moonlightAudioOnMac);
        map.put("mac_screen_edge", macScreenEdge);
        map.put("deskflow_crypto", deskflowCrypto);
        map.put("deskflow_ssh_tunnel", deskflowSshTunnel);
        map.put("mac_ssh_user", macSshUser);
        map.put("win_ssh_user", winSshUser);
        map.put("mac_repo_dir", macRepoDir);
        map.put("trusted_auto_boot", trustedAutoBoot);
        map.put("trusted_auto_connect_mic", trustedAutoConnectMic);
        map.put("trusted_auto_connect_kvm", trustedAutoConnectKvm);
        map.put("clipboard_auto_sync", clipboardAutoSync);
        return map;
    }

    public Path save(Path path) throws IOException {
        Security.validatePairToken(pairToken);
        nodeName = Security.sanitizeNodeName(nodeName);
        Path target = path != null ? path : defaultConfigPath();
        Path parent = target.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
            Security.chmodOwnerOnly(parent, true);
        }
        Files.writeString(target, Json.stringifyPretty(toMap()), StandardCharsets.UTF_8);
        Security.chmodOwnerOnly(target, false);
        return target;
    }

    public static HiveConfig load(Path path, boolean createIfMissing) throws IOException {
        Path target = path != null ? path : defaultConfigPath();
        if (Files.exists(target)) {
            String rawText = Files.readString(target, StandardCharsets.UTF_8);
            Map<String, Object> raw = Json.parseObject(rawText);
            HiveConfig cfg = new HiveConfig();
            if (raw.containsKey("role")) cfg.role = Json.asString(raw.get("role"), cfg.role);
            if (raw.containsKey("node_name")) cfg.nodeName = Json.asString(raw.get("node_name"), cfg.nodeName);
            if (raw.containsKey("pair_token")) cfg.pairToken = Json.asString(raw.get("pair_token"), cfg.pairToken);
            if (raw.containsKey("discovery_port")) cfg.discoveryPort = Json.asInt(raw.get("discovery_port"), cfg.discoveryPort);
            if (raw.containsKey("rpc_port")) cfg.rpcPort = Json.asInt(raw.get("rpc_port"), cfg.rpcPort);
            if (raw.containsKey("dashboard_port")) cfg.dashboardPort = Json.asInt(raw.get("dashboard_port"), cfg.dashboardPort);
            if (raw.containsKey("bench_port")) cfg.benchPort = Json.asInt(raw.get("bench_port"), cfg.benchPort);
            if (raw.containsKey("peer_ip")) cfg.peerIp = Json.asString(raw.get("peer_ip"), cfg.peerIp);
            if (raw.containsKey("enable_udp_discovery")) cfg.enableUdpDiscovery = Json.asBoolean(raw.get("enable_udp_discovery"), cfg.enableUdpDiscovery);
            if (raw.containsKey("mic_backend")) cfg.micBackend = Json.asString(raw.get("mic_backend"), cfg.micBackend);
            if (raw.containsKey("auto_attach_mic")) cfg.autoAttachMic = Json.asBoolean(raw.get("auto_attach_mic"), cfg.autoAttachMic);
            if (raw.containsKey("keep_mac_awake")) cfg.keepMacAwake = Json.asBoolean(raw.get("keep_mac_awake"), cfg.keepMacAwake);
            if (raw.containsKey("mic_match_keywords") && raw.get("mic_match_keywords") != null) {
                cfg.micMatchKeywords = Json.asStringList(raw.get("mic_match_keywords"));
            }
            if (raw.containsKey("micbridge_win_device")) cfg.micbridgeWinDevice = Json.asString(raw.get("micbridge_win_device"), cfg.micbridgeWinDevice);
            if (raw.containsKey("micbridge_mac_device")) cfg.micbridgeMacDevice = Json.asString(raw.get("micbridge_mac_device"), cfg.micbridgeMacDevice);
            if (raw.containsKey("moonlight_app_name")) cfg.moonlightAppName = Json.asString(raw.get("moonlight_app_name"), cfg.moonlightAppName);
            if (raw.containsKey("moonlight_fps")) cfg.moonlightFps = Json.asInt(raw.get("moonlight_fps"), cfg.moonlightFps);
            if (raw.containsKey("moonlight_bitrate_kbps")) cfg.moonlightBitrateKbps = Json.asInt(raw.get("moonlight_bitrate_kbps"), cfg.moonlightBitrateKbps);
            if (raw.containsKey("moonlight_display_mode")) cfg.moonlightDisplayMode = Json.asString(raw.get("moonlight_display_mode"), cfg.moonlightDisplayMode);
            if (raw.containsKey("moonlight_audio_on_mac")) cfg.moonlightAudioOnMac = Json.asBoolean(raw.get("moonlight_audio_on_mac"), cfg.moonlightAudioOnMac);
            if (raw.containsKey("mac_screen_edge")) cfg.macScreenEdge = Json.asString(raw.get("mac_screen_edge"), cfg.macScreenEdge);
            if (raw.containsKey("deskflow_crypto")) cfg.deskflowCrypto = Json.asBoolean(raw.get("deskflow_crypto"), cfg.deskflowCrypto);
            if (raw.containsKey("deskflow_ssh_tunnel")) cfg.deskflowSshTunnel = Json.asBoolean(raw.get("deskflow_ssh_tunnel"), cfg.deskflowSshTunnel);
            if (raw.containsKey("mac_ssh_user")) cfg.macSshUser = Json.asString(raw.get("mac_ssh_user"), cfg.macSshUser);
            if (raw.containsKey("win_ssh_user")) cfg.winSshUser = Json.asString(raw.get("win_ssh_user"), cfg.winSshUser);
            if (raw.containsKey("mac_repo_dir")) cfg.macRepoDir = Json.asString(raw.get("mac_repo_dir"), cfg.macRepoDir);
            if (raw.containsKey("trusted_auto_boot")) cfg.trustedAutoBoot = Json.asBoolean(raw.get("trusted_auto_boot"), cfg.trustedAutoBoot);
            if (raw.containsKey("trusted_auto_connect_mic")) cfg.trustedAutoConnectMic = Json.asBoolean(raw.get("trusted_auto_connect_mic"), cfg.trustedAutoConnectMic);
            if (raw.containsKey("trusted_auto_connect_kvm")) cfg.trustedAutoConnectKvm = Json.asBoolean(raw.get("trusted_auto_connect_kvm"), cfg.trustedAutoConnectKvm);
            if (raw.containsKey("clipboard_auto_sync")) cfg.clipboardAutoSync = Json.asBoolean(raw.get("clipboard_auto_sync"), cfg.clipboardAutoSync);

            cfg.nodeName = Security.sanitizeNodeName(cfg.nodeName);
            Security.validatePairToken(cfg.pairToken);
            return cfg;
        }
        HiveConfig cfg = new HiveConfig();
        if (createIfMissing) {
            cfg.save(target);
        }
        return cfg;
    }
}

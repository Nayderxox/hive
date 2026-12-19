package dev.hive.config;

import dev.hive.security.SecureFiles;
import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Encapsulated persistent configuration for Hive host (Windows) and satellite (macOS).
 * Validates all fields on load and save and persists atomically with owner-only permissions.
 */
public final class HiveConfig {
    public static final int DEFAULT_DISCOVERY_PORT = 47820;
    public static final int DEFAULT_RPC_PORT = 47821;
    public static final int DEFAULT_DASHBOARD_PORT = 47822;
    public static final int DEFAULT_BENCH_PORT = 47823;
    public static final int MIN_MOONLIGHT_FPS = 15;
    public static final int MAX_MOONLIGHT_FPS = 240;
    public static final int MIN_MOONLIGHT_BITRATE_KBPS = 1000;
    public static final int MAX_MOONLIGHT_BITRATE_KBPS = 150000;

    public record MigrationLoadResult(HiveConfig config, boolean existed, boolean hadLegacyOrInvalidToken) {
        public MigrationLoadResult {
            config = config != null ? config.copy() : null;
        }

        @Override
        public HiveConfig config() {
            return config != null ? config.copy() : null;
        }
    }

    private NodeRole role = NodeRole.HOST;
    private String nodeName = defaultNodeName();
    private String pairToken = Security.randomHex(32);

    private int discoveryPort = DEFAULT_DISCOVERY_PORT;
    private int rpcPort = DEFAULT_RPC_PORT;
    private int dashboardPort = DEFAULT_DASHBOARD_PORT;
    private int benchPort = DEFAULT_BENCH_PORT;

    private String peerIp = "";
    private String bindAddress = "";
    private boolean enableUdpDiscovery = true;

    private MicBackend micBackend = MicBackend.LONGCABLE;
    private boolean autoAttachMic = true;
    private boolean keepMacAwake = true;
    private List<String> micMatchKeywords = new ArrayList<>(List.of("longcable", "mic", "audio"));
    private String micbridgeWinDevice = "CABLE Input";
    private String micbridgeMacDevice = "";

    private String moonlightAppName = "Desktop";
    private int moonlightFps = 60;
    private int moonlightBitrateKbps = 25000;
    private DisplayMode moonlightDisplayMode = DisplayMode.FULLSCREEN;
    private boolean moonlightAudioOnMac = false;

    private ScreenEdge macScreenEdge = ScreenEdge.LEFT;
    private String macSshUser = "";
    private String winSshUser = "";
    private String macRepoDir = "";

    private boolean trustedAutoBoot = true;
    private boolean trustedAutoConnectMic = true;
    private boolean trustedAutoConnectKvm = false;

    private boolean clipboardAutoSync = false;

    private String nodeId = Security.generateNodeId();
    private List<String> knownPeers = new ArrayList<>();
    private boolean preferUsb4Transport = true;
    private String nativeEnginePath = "";
    private KvmTransport kvmTransport = KvmTransport.AUTO;
    private boolean deskflowClipboardSync = false;
    private int deskflowSwitchDelayMs = 80;
    private boolean tilerEnabled = false;

    public HiveConfig() {}

    public HiveConfig copy() {
        HiveConfig c = new HiveConfig();
        c.role = this.role;
        c.nodeName = this.nodeName;
        c.pairToken = this.pairToken;
        c.discoveryPort = this.discoveryPort;
        c.rpcPort = this.rpcPort;
        c.dashboardPort = this.dashboardPort;
        c.benchPort = this.benchPort;
        c.peerIp = this.peerIp;
        c.bindAddress = this.bindAddress;
        c.enableUdpDiscovery = this.enableUdpDiscovery;
        c.micBackend = this.micBackend;
        c.autoAttachMic = this.autoAttachMic;
        c.keepMacAwake = this.keepMacAwake;
        c.micMatchKeywords = new ArrayList<>(this.micMatchKeywords);
        c.micbridgeWinDevice = this.micbridgeWinDevice;
        c.micbridgeMacDevice = this.micbridgeMacDevice;
        c.moonlightAppName = this.moonlightAppName;
        c.moonlightFps = this.moonlightFps;
        c.moonlightBitrateKbps = this.moonlightBitrateKbps;
        c.moonlightDisplayMode = this.moonlightDisplayMode;
        c.moonlightAudioOnMac = this.moonlightAudioOnMac;
        c.macScreenEdge = this.macScreenEdge;
        c.macSshUser = this.macSshUser;
        c.winSshUser = this.winSshUser;
        c.macRepoDir = this.macRepoDir;
        c.trustedAutoBoot = this.trustedAutoBoot;
        c.trustedAutoConnectMic = this.trustedAutoConnectMic;
        c.trustedAutoConnectKvm = this.trustedAutoConnectKvm;
        c.clipboardAutoSync = this.clipboardAutoSync;
        c.nodeId = this.nodeId;
        c.knownPeers = new ArrayList<>(this.knownPeers);
        c.preferUsb4Transport = this.preferUsb4Transport;
        c.nativeEnginePath = this.nativeEnginePath;
        c.kvmTransport = this.kvmTransport;
        c.deskflowClipboardSync = this.deskflowClipboardSync;
        c.deskflowSwitchDelayMs = this.deskflowSwitchDelayMs;
        c.tilerEnabled = this.tilerEnabled;
        return c;
    }

    public NodeRole getRole() {
        return role;
    }

    public void setRole(NodeRole role) {
        this.role = Objects.requireNonNull(role, "role");
    }

    public String getNodeName() {
        return nodeName;
    }

    public void setNodeName(String nodeName) {
        this.nodeName = Security.sanitizeNodeName(nodeName);
    }

    public String getPairToken() {
        return pairToken;
    }

    public void setPairToken(String pairToken) {
        this.pairToken = Security.validatePairToken(pairToken);
    }

    public int getDiscoveryPort() {
        return discoveryPort;
    }

    public void setDiscoveryPort(int discoveryPort) {
        this.discoveryPort = Security.validateTcpPort(discoveryPort);
    }

    public int getRpcPort() {
        return rpcPort;
    }

    public void setRpcPort(int rpcPort) {
        this.rpcPort = Security.validateTcpPort(rpcPort);
    }

    public int getDashboardPort() {
        return dashboardPort;
    }

    public void setDashboardPort(int dashboardPort) {
        this.dashboardPort = Security.validateTcpPort(dashboardPort);
    }

    public int getBenchPort() {
        return benchPort;
    }

    public void setBenchPort(int benchPort) {
        this.benchPort = Security.validateTcpPort(benchPort);
    }

    public String getPeerIp() {
        return peerIp;
    }

    public void setPeerIp(String peerIp) {
        this.peerIp = Security.validateLanPeerIp(peerIp, true);
    }

    public void setPeerIp(String peerIp, boolean allowLoopback) {
        this.peerIp = Security.validateIpAddress(peerIp, true, true, allowLoopback);
    }

    public String getBindAddress() {
        return bindAddress;
    }

    public String effectiveBindAddress() {
        return bindAddress.isEmpty() ? "0.0.0.0" : bindAddress;
    }

    public void setBindAddress(String bindAddress) {
        this.bindAddress = Security.validateBindAddress(bindAddress, true, false);
    }

    public void setBindAddress(String bindAddress, boolean allowLoopback) {
        this.bindAddress = Security.validateBindAddress(bindAddress, true, allowLoopback);
    }

    public boolean isEnableUdpDiscovery() {
        return enableUdpDiscovery;
    }

    public void setEnableUdpDiscovery(boolean enableUdpDiscovery) {
        this.enableUdpDiscovery = enableUdpDiscovery;
    }

    public MicBackend getMicBackend() {
        return micBackend;
    }

    public void setMicBackend(MicBackend micBackend) {
        this.micBackend = Objects.requireNonNull(micBackend, "micBackend");
    }

    public boolean isAutoAttachMic() {
        return autoAttachMic;
    }

    public void setAutoAttachMic(boolean autoAttachMic) {
        this.autoAttachMic = autoAttachMic;
    }

    public boolean isKeepMacAwake() {
        return keepMacAwake;
    }

    public void setKeepMacAwake(boolean keepMacAwake) {
        this.keepMacAwake = keepMacAwake;
    }

    public List<String> getMicMatchKeywords() {
        return Collections.unmodifiableList(micMatchKeywords);
    }

    public void setMicMatchKeywords(List<String> keywords) {
        if (keywords == null) {
            throw new IllegalArgumentException("mic_match_keywords cannot be null");
        }
        List<String> cleaned = new ArrayList<>(keywords.size());
        for (String kw : keywords) {
            if (kw != null && !kw.isBlank()) {
                cleaned.add(kw.trim());
            }
        }
        this.micMatchKeywords = cleaned;
    }

    public String getMicbridgeWinDevice() {
        return micbridgeWinDevice;
    }

    public void setMicbridgeWinDevice(String micbridgeWinDevice) {
        this.micbridgeWinDevice = Security.validateCliLabel(micbridgeWinDevice, "micbridge_win_device", false);
    }

    public String getMicbridgeMacDevice() {
        return micbridgeMacDevice;
    }

    public void setMicbridgeMacDevice(String micbridgeMacDevice) {
        this.micbridgeMacDevice = Security.validateCliLabel(micbridgeMacDevice, "micbridge_mac_device", true);
    }

    public String getMoonlightAppName() {
        return moonlightAppName;
    }

    public void setMoonlightAppName(String moonlightAppName) {
        this.moonlightAppName = Security.validateCliLabel(moonlightAppName, "moonlight_app_name", false);
    }

    public int getMoonlightFps() {
        return moonlightFps;
    }

    public void setMoonlightFps(int moonlightFps) {
        if (moonlightFps < MIN_MOONLIGHT_FPS || moonlightFps > MAX_MOONLIGHT_FPS) {
            throw new IllegalArgumentException(
                "moonlight_fps must be between " + MIN_MOONLIGHT_FPS + " and " + MAX_MOONLIGHT_FPS
            );
        }
        this.moonlightFps = moonlightFps;
    }

    public int getMoonlightBitrateKbps() {
        return moonlightBitrateKbps;
    }

    public void setMoonlightBitrateKbps(int moonlightBitrateKbps) {
        if (moonlightBitrateKbps < MIN_MOONLIGHT_BITRATE_KBPS || moonlightBitrateKbps > MAX_MOONLIGHT_BITRATE_KBPS) {
            throw new IllegalArgumentException(
                "moonlight_bitrate_kbps must be between "
                    + MIN_MOONLIGHT_BITRATE_KBPS + " and " + MAX_MOONLIGHT_BITRATE_KBPS
            );
        }
        this.moonlightBitrateKbps = moonlightBitrateKbps;
    }

    public DisplayMode getMoonlightDisplayMode() {
        return moonlightDisplayMode;
    }

    public void setMoonlightDisplayMode(DisplayMode moonlightDisplayMode) {
        this.moonlightDisplayMode = Objects.requireNonNull(moonlightDisplayMode, "moonlightDisplayMode");
    }

    public boolean isMoonlightAudioOnMac() {
        return moonlightAudioOnMac;
    }

    public void setMoonlightAudioOnMac(boolean moonlightAudioOnMac) {
        this.moonlightAudioOnMac = moonlightAudioOnMac;
    }

    public ScreenEdge getMacScreenEdge() {
        return macScreenEdge;
    }

    public void setMacScreenEdge(ScreenEdge macScreenEdge) {
        this.macScreenEdge = Objects.requireNonNull(macScreenEdge, "macScreenEdge");
    }

    public String getMacSshUser() {
        return macSshUser;
    }

    public void setMacSshUser(String macSshUser) {
        this.macSshUser = Security.validateSshUser(macSshUser, true);
    }

    public String getWinSshUser() {
        return winSshUser;
    }

    public void setWinSshUser(String winSshUser) {
        this.winSshUser = Security.validateSshUser(winSshUser, true);
    }

    public String getMacRepoDir() {
        return macRepoDir;
    }

    public void setMacRepoDir(String macRepoDir) {
        this.macRepoDir = Security.validateMacRepoDir(macRepoDir, true);
    }

    public boolean isTrustedAutoBoot() {
        return trustedAutoBoot;
    }

    public void setTrustedAutoBoot(boolean trustedAutoBoot) {
        this.trustedAutoBoot = trustedAutoBoot;
    }

    public boolean isTrustedAutoConnectMic() {
        return trustedAutoConnectMic;
    }

    public void setTrustedAutoConnectMic(boolean trustedAutoConnectMic) {
        this.trustedAutoConnectMic = trustedAutoConnectMic;
    }

    public boolean isTrustedAutoConnectKvm() {
        return trustedAutoConnectKvm;
    }

    public void setTrustedAutoConnectKvm(boolean trustedAutoConnectKvm) {
        this.trustedAutoConnectKvm = trustedAutoConnectKvm;
    }

    public boolean isClipboardAutoSync() {
        return clipboardAutoSync;
    }

    public void setClipboardAutoSync(boolean clipboardAutoSync) {
        this.clipboardAutoSync = clipboardAutoSync;
    }

    public String getNodeId() {
        return nodeId;
    }

    public void setNodeId(String nodeId) {
        this.nodeId = Security.validateNodeId(nodeId);
    }

    public List<String> getKnownPeers() {
        return Collections.unmodifiableList(new ArrayList<>(knownPeers));
    }

    public void setKnownPeers(List<String> peers) {
        setKnownPeers(peers, false);
    }

    public void setKnownPeers(List<String> peers, boolean allowLoopback) {
        if (peers == null) {
            throw new IllegalArgumentException("known_peers cannot be null");
        }
        List<String> cleaned = new ArrayList<>(peers.size());
        for (String raw : peers) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String validated = Security.validateIpAddress(raw.trim(), false, true, allowLoopback);
            if (!cleaned.contains(validated)) {
                cleaned.add(validated);
            }
        }
        this.knownPeers = cleaned;
    }

    public boolean isPreferUsb4Transport() {
        return preferUsb4Transport;
    }

    public void setPreferUsb4Transport(boolean preferUsb4Transport) {
        this.preferUsb4Transport = preferUsb4Transport;
    }

    public String getNativeEnginePath() {
        return nativeEnginePath;
    }

    public void setNativeEnginePath(String nativeEnginePath) {
        this.nativeEnginePath = Security.validateCliLabel(nativeEnginePath, "native_engine_path", true);
    }

    public KvmTransport getKvmTransport() {
        return kvmTransport;
    }

    public void setKvmTransport(KvmTransport kvmTransport) {
        this.kvmTransport = Objects.requireNonNull(kvmTransport, "kvmTransport");
    }

    public boolean isDeskflowClipboardSync() {
        return deskflowClipboardSync;
    }

    public void setDeskflowClipboardSync(boolean deskflowClipboardSync) {
        this.deskflowClipboardSync = deskflowClipboardSync;
    }

    public int getDeskflowSwitchDelayMs() {
        return deskflowSwitchDelayMs;
    }

    public void setDeskflowSwitchDelayMs(int deskflowSwitchDelayMs) {
        if (deskflowSwitchDelayMs < 0 || deskflowSwitchDelayMs > 2000) {
            throw new IllegalArgumentException("deskflow_switch_delay_ms must be between 0 and 2000");
        }
        this.deskflowSwitchDelayMs = deskflowSwitchDelayMs;
    }

    public boolean isTilerEnabled() {
        return tilerEnabled;
    }

    public void setTilerEnabled(boolean tilerEnabled) {
        this.tilerEnabled = tilerEnabled;
    }

    public void validate() {
        validate(false);
    }

    public void validate(boolean allowLoopbackPeer) {
        Objects.requireNonNull(role, "role");
        nodeName = Security.sanitizeNodeName(nodeName);
        Security.validateNodeName(nodeName);
        Security.validatePairToken(pairToken);
        Security.validateTcpPort(discoveryPort);
        Security.validateTcpPort(rpcPort);
        Security.validateTcpPort(dashboardPort);
        Security.validateTcpPort(benchPort);
        peerIp = Security.validateIpAddress(peerIp, true, true, allowLoopbackPeer);
        bindAddress = Security.validateBindAddress(bindAddress, true, allowLoopbackPeer);
        Objects.requireNonNull(micBackend, "mic_backend");
        Objects.requireNonNull(micMatchKeywords, "mic_match_keywords");
        micbridgeWinDevice = Security.validateCliLabel(micbridgeWinDevice, "micbridge_win_device", false);
        micbridgeMacDevice = Security.validateCliLabel(micbridgeMacDevice, "micbridge_mac_device", true);
        moonlightAppName = Security.validateCliLabel(moonlightAppName, "moonlight_app_name", false);
        if (moonlightFps < MIN_MOONLIGHT_FPS || moonlightFps > MAX_MOONLIGHT_FPS) {
            throw new IllegalArgumentException("moonlight_fps out of range");
        }
        if (moonlightBitrateKbps < MIN_MOONLIGHT_BITRATE_KBPS || moonlightBitrateKbps > MAX_MOONLIGHT_BITRATE_KBPS) {
            throw new IllegalArgumentException("moonlight_bitrate_kbps out of range");
        }
        Objects.requireNonNull(moonlightDisplayMode, "moonlight_display_mode");
        Objects.requireNonNull(macScreenEdge, "mac_screen_edge");
        macSshUser = Security.validateSshUser(macSshUser, true);
        winSshUser = Security.validateSshUser(winSshUser, true);
        macRepoDir = Security.validateMacRepoDir(macRepoDir, true);
        nodeId = Security.validateNodeId(nodeId);
        setKnownPeers(knownPeers, allowLoopbackPeer);
        nativeEnginePath = Security.validateCliLabel(nativeEnginePath, "native_engine_path", true);
    }

    public static Path defaultConfigPath() {
        String base = System.getenv("HIVE_CONFIG_DIR");
        if (base != null && !base.isBlank()) {
            return Path.of(base.trim()).resolve("config.json");
        }
        return Path.of(System.getProperty("user.home"), ".hive", "config.json");
    }

    public static String defaultNodeName() {
        String fallback;
        if (Security.isWindows()) {
            fallback = "Windows-PC";
        } else if (Security.isMac()) {
            fallback = "MacBook";
        } else if (Security.isLinux()) {
            fallback = "Linux-PC";
        } else {
            fallback = "Hive-Node";
        }
        try {
            String host = InetAddress.getLocalHost().getHostName();
            return Security.sanitizeNodeName(host, fallback);
        } catch (UnknownHostException e) {
            return fallback;
        }
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("role", role.wireValue());
        map.put("node_name", nodeName);
        map.put("pair_token", pairToken);
        map.put("discovery_port", discoveryPort);
        map.put("rpc_port", rpcPort);
        map.put("dashboard_port", dashboardPort);
        map.put("bench_port", benchPort);
        map.put("peer_ip", peerIp);
        map.put("bind_address", bindAddress);
        map.put("enable_udp_discovery", enableUdpDiscovery);
        map.put("mic_backend", micBackend.wireValue());
        map.put("auto_attach_mic", autoAttachMic);
        map.put("keep_mac_awake", keepMacAwake);
        map.put("mic_match_keywords", new ArrayList<>(micMatchKeywords));
        map.put("micbridge_win_device", micbridgeWinDevice);
        map.put("micbridge_mac_device", micbridgeMacDevice);
        map.put("moonlight_app_name", moonlightAppName);
        map.put("moonlight_fps", moonlightFps);
        map.put("moonlight_bitrate_kbps", moonlightBitrateKbps);
        map.put("moonlight_display_mode", moonlightDisplayMode.wireValue());
        map.put("moonlight_audio_on_mac", moonlightAudioOnMac);
        map.put("mac_screen_edge", macScreenEdge.wireValue());
        map.put("mac_ssh_user", macSshUser);
        map.put("win_ssh_user", winSshUser);
        map.put("mac_repo_dir", macRepoDir);
        map.put("trusted_auto_boot", trustedAutoBoot);
        map.put("trusted_auto_connect_mic", trustedAutoConnectMic);
        map.put("trusted_auto_connect_kvm", trustedAutoConnectKvm);
        map.put("clipboard_auto_sync", clipboardAutoSync);
        map.put("node_id", nodeId);
        map.put("known_peers", new ArrayList<>(knownPeers));
        map.put("prefer_usb4_transport", preferUsb4Transport);
        map.put("native_engine_path", nativeEnginePath);
        map.put("kvm_transport", kvmTransport.wireValue());
        map.put("deskflow_clipboard_sync", deskflowClipboardSync);
        map.put("deskflow_switch_delay_ms", deskflowSwitchDelayMs);
        map.put("tiler_enabled", tilerEnabled);
        return map;
    }

    public Path save(Path path) throws IOException {
        return save(path, false);
    }

    public Path save(Path path, boolean allowLoopbackPeer) throws IOException {
        validate(allowLoopbackPeer);
        Path target = path != null ? path : defaultConfigPath();
        return SecureFiles.writeOwnerOnlyAtomic(target, Json.stringifyPretty(toMap()));
    }

    public static HiveConfig load(Path path, boolean createIfMissing) throws IOException {
        Path target = path != null ? path : defaultConfigPath();
        if (Files.exists(target)) {
            String rawText = Files.readString(target, StandardCharsets.UTF_8);
            Map<String, Object> raw = Json.parseObject(rawText);
            HiveConfig cfg = parseRawFields(raw);
            if (raw.containsKey("pair_token") && raw.get("pair_token") != null) {
                String rawToken = Json.asString(raw.get("pair_token"), "");
                try {
                    cfg.setPairToken(rawToken);
                } catch (IllegalArgumentException e) {
                    if (Security.isLegacyPairToken(rawToken)) {
                        throw new IllegalArgumentException(
                            "Legacy pair_token detected in " + target
                                + ". HIVE_V4 requires a 256-bit (64-char hex) pair_token. "
                                + "Migrate with: 'hive pair --role host --migrate-token' on Windows, "
                                + "then 'hive pair --role satellite --migrate-token' on macOS.",
                            e
                        );
                    }
                    throw new IllegalArgumentException(
                        "Invalid pair_token in " + target + ": " + e.getMessage()
                            + ". Re-pair with 'hive pair --role <host|satellite> --migrate-token'.",
                        e
                    );
                }
            }
            cfg.validate();
            return cfg;
        }
        HiveConfig cfg = new HiveConfig();
        if (createIfMissing) {
            cfg.save(target);
        }
        return cfg;
    }

    /**
     * Loads an existing configuration for explicit token migration or rotation without failing
     * on a legacy or weak {@code pair_token}.
     */
    public static MigrationLoadResult loadForMigration(Path path) throws IOException {
        Path target = path != null ? path : defaultConfigPath();
        if (!Files.exists(target)) {
            return new MigrationLoadResult(new HiveConfig(), false, false);
        }
        String rawText = Files.readString(target, StandardCharsets.UTF_8);
        Map<String, Object> raw = Json.parseObject(rawText);
        HiveConfig cfg = parseRawFields(raw);
        boolean badOrLegacyToken = true;
        if (raw.containsKey("pair_token") && raw.get("pair_token") != null) {
            String rawToken = Json.asString(raw.get("pair_token"), "");
            try {
                cfg.setPairToken(rawToken);
                badOrLegacyToken = false;
            } catch (IllegalArgumentException ignored) {
                // Keep placeholder 256-bit token on draft and flag for explicit migration/re-pairing
            }
        }
        cfg.validate();
        return new MigrationLoadResult(cfg, true, badOrLegacyToken);
    }

    private static HiveConfig parseRawFields(Map<String, Object> raw) {
        HiveConfig cfg = new HiveConfig();
        if (raw.containsKey("role") && raw.get("role") != null) {
            cfg.setRole(NodeRole.fromWire(Json.asString(raw.get("role"), "")));
        }
        if (raw.containsKey("node_name") && raw.get("node_name") != null) {
            cfg.setNodeName(Json.asString(raw.get("node_name"), cfg.nodeName));
        }
        if (raw.containsKey("discovery_port") && raw.get("discovery_port") != null) {
            cfg.setDiscoveryPort(Json.asInt(raw.get("discovery_port"), cfg.discoveryPort));
        }
        if (raw.containsKey("rpc_port") && raw.get("rpc_port") != null) {
            cfg.setRpcPort(Json.asInt(raw.get("rpc_port"), cfg.rpcPort));
        }
        if (raw.containsKey("dashboard_port") && raw.get("dashboard_port") != null) {
            cfg.setDashboardPort(Json.asInt(raw.get("dashboard_port"), cfg.dashboardPort));
        }
        if (raw.containsKey("bench_port") && raw.get("bench_port") != null) {
            cfg.setBenchPort(Json.asInt(raw.get("bench_port"), cfg.benchPort));
        }
        if (raw.containsKey("peer_ip") && raw.get("peer_ip") != null) {
            cfg.setPeerIp(Json.asString(raw.get("peer_ip"), ""));
        }
        if (raw.containsKey("bind_address") && raw.get("bind_address") != null) {
            cfg.setBindAddress(Json.asString(raw.get("bind_address"), ""));
        }
        if (raw.containsKey("enable_udp_discovery") && raw.get("enable_udp_discovery") != null) {
            cfg.setEnableUdpDiscovery(Json.asBoolean(raw.get("enable_udp_discovery"), cfg.enableUdpDiscovery));
        }
        if (raw.containsKey("mic_backend") && raw.get("mic_backend") != null) {
            cfg.setMicBackend(MicBackend.fromWire(Json.asString(raw.get("mic_backend"), "")));
        }
        if (raw.containsKey("auto_attach_mic") && raw.get("auto_attach_mic") != null) {
            cfg.setAutoAttachMic(Json.asBoolean(raw.get("auto_attach_mic"), cfg.autoAttachMic));
        }
        if (raw.containsKey("keep_mac_awake") && raw.get("keep_mac_awake") != null) {
            cfg.setKeepMacAwake(Json.asBoolean(raw.get("keep_mac_awake"), cfg.keepMacAwake));
        }
        if (raw.containsKey("mic_match_keywords") && raw.get("mic_match_keywords") != null) {
            cfg.setMicMatchKeywords(Json.asStringList(raw.get("mic_match_keywords")));
        }
        if (raw.containsKey("micbridge_win_device") && raw.get("micbridge_win_device") != null) {
            cfg.setMicbridgeWinDevice(Json.asString(raw.get("micbridge_win_device"), ""));
        }
        if (raw.containsKey("micbridge_mac_device") && raw.get("micbridge_mac_device") != null) {
            cfg.setMicbridgeMacDevice(Json.asString(raw.get("micbridge_mac_device"), ""));
        }
        if (raw.containsKey("moonlight_app_name") && raw.get("moonlight_app_name") != null) {
            cfg.setMoonlightAppName(Json.asString(raw.get("moonlight_app_name"), ""));
        }
        if (raw.containsKey("moonlight_fps") && raw.get("moonlight_fps") != null) {
            cfg.setMoonlightFps(Json.asInt(raw.get("moonlight_fps"), cfg.moonlightFps));
        }
        if (raw.containsKey("moonlight_bitrate_kbps") && raw.get("moonlight_bitrate_kbps") != null) {
            cfg.setMoonlightBitrateKbps(Json.asInt(raw.get("moonlight_bitrate_kbps"), cfg.moonlightBitrateKbps));
        }
        if (raw.containsKey("moonlight_display_mode") && raw.get("moonlight_display_mode") != null) {
            cfg.setMoonlightDisplayMode(DisplayMode.fromWire(Json.asString(raw.get("moonlight_display_mode"), "")));
        }
        if (raw.containsKey("moonlight_audio_on_mac") && raw.get("moonlight_audio_on_mac") != null) {
            cfg.setMoonlightAudioOnMac(Json.asBoolean(raw.get("moonlight_audio_on_mac"), cfg.moonlightAudioOnMac));
        }
        if (raw.containsKey("mac_screen_edge") && raw.get("mac_screen_edge") != null) {
            cfg.setMacScreenEdge(ScreenEdge.fromWire(Json.asString(raw.get("mac_screen_edge"), "")));
        }
        if (raw.containsKey("mac_ssh_user") && raw.get("mac_ssh_user") != null) {
            cfg.setMacSshUser(Json.asString(raw.get("mac_ssh_user"), ""));
        }
        if (raw.containsKey("win_ssh_user") && raw.get("win_ssh_user") != null) {
            cfg.setWinSshUser(Json.asString(raw.get("win_ssh_user"), ""));
        }
        if (raw.containsKey("mac_repo_dir") && raw.get("mac_repo_dir") != null) {
            cfg.setMacRepoDir(Json.asString(raw.get("mac_repo_dir"), ""));
        }
        if (raw.containsKey("trusted_auto_boot") && raw.get("trusted_auto_boot") != null) {
            cfg.setTrustedAutoBoot(Json.asBoolean(raw.get("trusted_auto_boot"), cfg.trustedAutoBoot));
        }
        if (raw.containsKey("trusted_auto_connect_mic") && raw.get("trusted_auto_connect_mic") != null) {
            cfg.setTrustedAutoConnectMic(Json.asBoolean(raw.get("trusted_auto_connect_mic"), cfg.trustedAutoConnectMic));
        }
        if (raw.containsKey("trusted_auto_connect_kvm") && raw.get("trusted_auto_connect_kvm") != null) {
            cfg.setTrustedAutoConnectKvm(Json.asBoolean(raw.get("trusted_auto_connect_kvm"), cfg.trustedAutoConnectKvm));
        }
        if (raw.containsKey("clipboard_auto_sync") && raw.get("clipboard_auto_sync") != null) {
            cfg.setClipboardAutoSync(Json.asBoolean(raw.get("clipboard_auto_sync"), cfg.clipboardAutoSync));
        }
        if (raw.containsKey("node_id") && raw.get("node_id") != null) {
            cfg.setNodeId(Json.asString(raw.get("node_id"), cfg.nodeId));
        }
        if (raw.containsKey("known_peers") && raw.get("known_peers") != null) {
            cfg.setKnownPeers(Json.asStringList(raw.get("known_peers")));
        }
        if (raw.containsKey("prefer_usb4_transport") && raw.get("prefer_usb4_transport") != null) {
            cfg.setPreferUsb4Transport(Json.asBoolean(raw.get("prefer_usb4_transport"), cfg.preferUsb4Transport));
        }
        if (raw.containsKey("native_engine_path") && raw.get("native_engine_path") != null) {
            cfg.setNativeEnginePath(Json.asString(raw.get("native_engine_path"), ""));
        }
        if (raw.containsKey("kvm_transport") && raw.get("kvm_transport") != null) {
            cfg.setKvmTransport(KvmTransport.fromWire(Json.asString(raw.get("kvm_transport"), "auto")));
        }
        cfg.setDeskflowClipboardSync(Json.asBoolean(raw.get("deskflow_clipboard_sync"), cfg.deskflowClipboardSync));
        if (raw.containsKey("deskflow_switch_delay_ms") && raw.get("deskflow_switch_delay_ms") != null) {
            cfg.setDeskflowSwitchDelayMs(Json.asInt(raw.get("deskflow_switch_delay_ms"), cfg.deskflowSwitchDelayMs));
        }
        cfg.setTilerEnabled(Json.asBoolean(raw.get("tiler_enabled"), cfg.tilerEnabled));
        return cfg;
    }
}

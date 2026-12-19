package dev.hive.ipc;

import dev.hive.protocol.SessionKeyExchange;
import dev.hive.security.SecureFiles;
import dev.hive.security.Security;
import dev.hive.util.Json;
import dev.hive.util.ProcessUtil;
import java.io.EOFException;
import java.io.IOException;
import java.io.OutputStream;
import java.net.SocketTimeoutException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Supervises the isolated C++20 {@code hive-engine} child process over an owner-only
 * {@code AF_UNIX} domain socket with stdin secret delivery and HMAC-SHA256 authentication.
 */
public final class NativeEngineSupervisor implements AutoCloseable {
    private static final long[] DEFAULT_RESTART_BACKOFF_MS = {100L, 250L, 500L, 1000L, 2000L};
    private static final int MAX_UNIX_PATH_BYTES = 96;
    private static final int MAX_CRASHES_IN_WINDOW = 5;
    private static final long CRASH_WINDOW_NANOS = 60_000_000_000L;
    private static final long HANDSHAKE_TIMEOUT_MS = 2000L;
    private static final long WATCHDOG_INTERVAL_MS = 1500L;
    private static final byte[] AUTH_DOMAIN = "HIVE-IPC-AUTH-V1".getBytes(StandardCharsets.US_ASCII);

    private final Path explicitBinaryPath;
    private final Path runDir;
    private final long[] restartBackoffMs;
    private final AtomicReference<EngineState> state = new AtomicReference<>(EngineState.STOPPED);
    private final AtomicInteger restartCount = new AtomicInteger(0);
    private final Object ioLock = new Object();
    private final Object writeLock = new Object();
    private final Deque<Long> crashTimestampsNanos = new ArrayDeque<>();
    private final CopyOnWriteArrayList<Consumer<IpcFrame>> eventListeners = new CopyOnWriteArrayList<>();
    private final AtomicReference<CompletableFuture<IpcFrame>> pendingRpcResponse = new AtomicReference<>();

    private volatile boolean stopping = false;
    private volatile Process childProcess;
    private ServerSocketChannel serverChannel;
    private final AtomicReference<SocketChannel> clientChannel = new AtomicReference<>();
    private volatile Path activeSocketPath;
    private CountDownLatch watchdogStopLatch;
    private Thread watchdogThread;
    private volatile Thread readerThread;
    private volatile ExecutorService eventExecutor;

    public NativeEngineSupervisor() {
        this(null, defaultRunDir(), DEFAULT_RESTART_BACKOFF_MS);
    }

    public NativeEngineSupervisor(Path explicitBinaryPath, Path runDir, long[] restartBackoffMs) {
        this.explicitBinaryPath = explicitBinaryPath;
        this.runDir = Objects.requireNonNull(runDir, "runDir");
        long[] backoff = (restartBackoffMs == null || restartBackoffMs.length == 0)
            ? DEFAULT_RESTART_BACKOFF_MS
            : restartBackoffMs.clone();
        this.restartBackoffMs = backoff;
    }

    public synchronized void start() throws IOException {
        EngineState cur = state.get();
        if (cur == EngineState.READY || cur == EngineState.STARTING) {
            return;
        }
        stopping = false;
        crashTimestampsNanos.clear();
        state.set(EngineState.STARTING);
        try {
            launchAndAuthenticate();
            state.set(EngineState.READY);
        } catch (IOException | RuntimeException e) {
            cleanupActiveResources();
            state.set(EngineState.STOPPED);
            throw e;
        }

        CountDownLatch stopLatch = new CountDownLatch(1);
        this.watchdogStopLatch = stopLatch;
        Thread wd = new Thread(() -> runWatchdog(stopLatch), "hive-engine-watchdog");
        wd.setDaemon(true);
        wd.start();
        this.watchdogThread = wd;
    }

    public synchronized void stop() {
        stopping = true;
        CountDownLatch latch = this.watchdogStopLatch;
        if (latch != null) {
            latch.countDown();
            this.watchdogStopLatch = null;
        }
        Thread wd = this.watchdogThread;
        if (wd != null && wd != Thread.currentThread()) {
            try {
                wd.join(2000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            this.watchdogThread = null;
        }

        synchronized (ioLock) {
            SocketChannel ch = this.clientChannel.get();
            if (ch != null && ch.isOpen()) {
                try {
                    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(500L);
                    synchronized (writeLock) {
                        new IpcFrame(IpcMessageType.SHUTDOWN, 0, new byte[0]).writeTo(ch, deadline);
                    }
                } catch (IOException ignored) {
                    /* best-effort graceful shutdown */
                }
            }
            cleanupActiveResources();
        }
        state.set(EngineState.STOPPED);
    }

    @Override
    public void close() {
        stop();
    }

    public EngineState getState() {
        return state.get();
    }

    public int getRestartCount() {
        return restartCount.get();
    }

    public Path getActiveSocketPath() {
        return activeSocketPath;
    }

    public Optional<ProcessHandle> childHandle() {
        Process p = this.childProcess;
        return p != null ? Optional.of(p.toHandle()) : Optional.empty();
    }

    public void addEventListener(Consumer<IpcFrame> listener) {
        if (listener != null) {
            eventListeners.addIfAbsent(listener);
        }
    }

    public void removeEventListener(Consumer<IpcFrame> listener) {
        if (listener != null) {
            eventListeners.remove(listener);
        }
    }

    public long ping(long timeoutMs) throws IOException {
        if (timeoutMs <= 0L) {
            throw new IllegalArgumentException("timeoutMs must be positive");
        }
        long startNanos = System.nanoTime();
        byte[] payload = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(startNanos).array();
        IpcFrame resp = exchangeFrame(
            new IpcFrame(IpcMessageType.PING, IpcMessageType.FLAG_ACK_REQUIRED, payload),
            timeoutMs
        );
        long endNanos = System.nanoTime();
        if (resp.type() != IpcMessageType.PONG || resp.payload().length != 12) {
            throw new IOException("Unexpected PONG response type=" + resp.type() + " len=" + resp.payload().length);
        }
        long echoed = ByteBuffer.wrap(resp.payload(), 0, 8).order(ByteOrder.BIG_ENDIAN).getLong();
        if (echoed != startNanos) {
            throw new IOException("PONG timestamp mismatch");
        }
        return Math.max(1L, endNanos - startNanos);
    }

    public void pushSessionKeys(String peerNodeId, SessionKeyExchange.SessionKeys keys) throws IOException {
        String validPeerId = Security.validateNodeId(peerNodeId);
        Objects.requireNonNull(keys, "keys");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("peer_node_id", validPeerId);
        body.put("session_id", keys.sessionIdHex());
        body.put("media_key_hex", Security.bytesToHex(keys.mediaKey32()));
        body.put("input_key_hex", Security.bytesToHex(keys.inputKey32()));
        byte[] jsonBytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);

        IpcFrame ack = exchangeFrame(
            new IpcFrame(IpcMessageType.SESSION_KEYS_PUSH, IpcMessageType.FLAG_ACK_REQUIRED, jsonBytes),
            HANDSHAKE_TIMEOUT_MS
        );
        if (ack.type() != IpcMessageType.SESSION_KEYS_ACK) {
            throw new IOException("Unexpected SESSION_KEYS_ACK type=" + ack.type());
        }
        String ackSessionId = new String(ack.payload(), StandardCharsets.UTF_8);
        if (!keys.sessionIdHex().equals(ackSessionId)) {
            throw new IOException("SESSION_KEYS_ACK session_id mismatch");
        }
    }

    public void setInputTarget(String targetNodeId, String displayId, String mode, boolean dryRun)
        throws IOException {
        setInputTarget(targetNodeId, displayId, mode, dryRun, false);
    }

    public void setInputTarget(
        String targetNodeId,
        String displayId,
        String mode,
        boolean dryRun,
        boolean swapCmdCtrl
    ) throws IOException {
        String validPeerId = Security.validateNodeId(targetNodeId);
        String validDisplayId = Security.validateCliLabel(displayId, "display_id", false);
        if (validDisplayId.indexOf('"') >= 0 || validDisplayId.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("display_id cannot contain quotes or backslashes");
        }
        Objects.requireNonNull(mode, "mode");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("target_node_id", validPeerId);
        body.put("display_id", validDisplayId);
        body.put("mode", mode);
        body.put("dry_run", dryRun);
        body.put("swap_cmd_ctrl", swapCmdCtrl);
        byte[] jsonBytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);

        IpcFrame ack = exchangeFrame(
            new IpcFrame(IpcMessageType.INPUT_TARGET_SET, IpcMessageType.FLAG_ACK_REQUIRED, jsonBytes),
            HANDSHAKE_TIMEOUT_MS
        );
        if (ack.type() != IpcMessageType.INPUT_TARGET_ACK) {
            throw new IOException("Unexpected INPUT_TARGET_ACK type=" + ack.type());
        }
    }

    public Map<String, Object> configureUdpInput(
        String sessionId,
        String bindIp,
        int listenPort,
        String peerIp,
        int peerPort,
        long sessionEpoch,
        boolean allowLoopback
    ) throws IOException {
        String validSessionId = Security.validateCliLabel(sessionId, "session_id", false);
        if (listenPort < 0 || listenPort > 65535) {
            throw new IllegalArgumentException("listenPort must be in 0..65535");
        }
        if (peerPort < 0 || peerPort > 65535) {
            throw new IllegalArgumentException("peerPort must be in 0..65535");
        }
        boolean hasPeerIp = peerIp != null && !peerIp.isBlank();
        if (hasPeerIp != (peerPort > 0)) {
            throw new IllegalArgumentException("peerIp and peerPort must both be set or both omitted");
        }
        if (sessionEpoch < 0L || sessionEpoch > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("sessionEpoch must fit in uint32");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("session_id", validSessionId);
        if (bindIp != null && !bindIp.isBlank()) {
            String trimmedBind = bindIp.trim();
            if ("0.0.0.0".equals(trimmedBind) || "::".equals(trimmedBind)) {
                body.put("bind_ip", trimmedBind);
            } else {
                body.put("bind_ip", Security.validateIpAddress(trimmedBind, false, true, allowLoopback));
            }
        }
        body.put("listen_port", listenPort);
        if (peerIp != null && !peerIp.isBlank()) {
            body.put("peer_ip", Security.validateIpAddress(peerIp.trim(), false, true, allowLoopback));
        }
        body.put("peer_port", peerPort);
        body.put("session_epoch", sessionEpoch);
        body.put("allow_loopback", allowLoopback);
        byte[] jsonBytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);

        IpcFrame ack = exchangeFrame(
            new IpcFrame(IpcMessageType.INPUT_UDP_CONFIGURE, IpcMessageType.FLAG_ACK_REQUIRED, jsonBytes),
            HANDSHAKE_TIMEOUT_MS
        );
        if (ack.type() != IpcMessageType.INPUT_TARGET_ACK) {
            throw new IOException("Unexpected INPUT_UDP_CONFIGURE ack type=" + ack.type());
        }
        return new LinkedHashMap<>(Json.parseObject(new String(ack.payload(), StandardCharsets.UTF_8)));
    }

    public boolean sendInputEvent(InputEvent event, boolean requireAck) throws IOException {
        Objects.requireNonNull(event, "event");
        byte[] payload = event.encode();
        int flags = requireAck ? IpcMessageType.FLAG_ACK_REQUIRED : 0;

        IpcFrame req = new IpcFrame(IpcMessageType.INPUT_EVENT, flags, payload);
        if (!requireAck) {
            sendFrameNoAck(req, HANDSHAKE_TIMEOUT_MS);
            return true;
        }
        IpcFrame ack = exchangeFrame(req, HANDSHAKE_TIMEOUT_MS);
        if (ack.type() != IpcMessageType.INPUT_TARGET_ACK) {
            throw new IOException("Unexpected INPUT_EVENT ack type=" + ack.type());
        }
        Map<String, Object> parsed = Json.parseObject(new String(ack.payload(), StandardCharsets.UTF_8));
        return Json.asBoolean(parsed.get("injected"), false);
    }

    public Map<String, Object> getInputStats(long timeoutMs) throws IOException {
        if (timeoutMs <= 0L) {
            throw new IllegalArgumentException("timeoutMs must be positive");
        }
        IpcFrame resp = exchangeFrame(
            new IpcFrame(IpcMessageType.INPUT_STATS_REQ, IpcMessageType.FLAG_ACK_REQUIRED, new byte[0]),
            timeoutMs
        );
        if (resp.type() != IpcMessageType.INPUT_STATS_RESP) {
            throw new IOException("Unexpected INPUT_STATS_RESP type=" + resp.type());
        }
        Map<String, Object> parsed = Json.parseObject(new String(resp.payload(), StandardCharsets.UTF_8));
        return new LinkedHashMap<>(parsed);
    }

    public Map<String, Object> getGameGuardStatus(long timeoutMs) throws IOException {
        if (timeoutMs <= 0L) {
            throw new IllegalArgumentException("timeoutMs must be positive");
        }
        IpcFrame resp = exchangeFrame(
            new IpcFrame(IpcMessageType.INPUT_GAME_GUARD_STATUS, IpcMessageType.FLAG_ACK_REQUIRED, new byte[0]),
            timeoutMs
        );
        if (resp.type() != IpcMessageType.INPUT_GAME_GUARD_STATUS) {
            throw new IOException("Unexpected INPUT_GAME_GUARD_STATUS type=" + resp.type());
        }
        Map<String, Object> parsed = Json.parseObject(new String(resp.payload(), StandardCharsets.UTF_8));
        return new LinkedHashMap<>(parsed);
    }

    public Map<String, Object> configureUdpStream(
        String sessionId,
        String bindIp,
        int listenPort,
        String peerIp,
        int peerPort,
        long sessionEpoch,
        boolean allowLoopback,
        int maxShardBytes,
        int fecParityShards
    ) throws IOException {
        String validSessionId = Security.validateCliLabel(sessionId, "session_id", false);
        if (listenPort < 0 || listenPort > 65535) {
            throw new IllegalArgumentException("listenPort must be in 0..65535");
        }
        if (peerPort < 0 || peerPort > 65535) {
            throw new IllegalArgumentException("peerPort must be in 0..65535");
        }
        boolean hasPeerIp = peerIp != null && !peerIp.isBlank();
        if (hasPeerIp != (peerPort > 0)) {
            throw new IllegalArgumentException("peerIp and peerPort must both be set or both omitted");
        }
        if (sessionEpoch < 0L || sessionEpoch > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("sessionEpoch must fit in uint32");
        }
        if (maxShardBytes < 256 || maxShardBytes > 8600) {
            throw new IllegalArgumentException("maxShardBytes must be in 256..8600");
        }
        if (fecParityShards < 0 || fecParityShards > 32) {
            throw new IllegalArgumentException("fecParityShards must be in 0..32");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("session_id", validSessionId);
        if (bindIp != null && !bindIp.isBlank()) {
            String trimmedBind = bindIp.trim();
            if ("0.0.0.0".equals(trimmedBind) || "::".equals(trimmedBind)) {
                body.put("bind_ip", trimmedBind);
            } else {
                body.put("bind_ip", Security.validateIpAddress(trimmedBind, false, true, allowLoopback));
            }
        }
        body.put("listen_port", listenPort);
        if (peerIp != null && !peerIp.isBlank()) {
            body.put("peer_ip", Security.validateIpAddress(peerIp.trim(), false, true, allowLoopback));
        }
        body.put("peer_port", peerPort);
        body.put("session_epoch", sessionEpoch);
        body.put("allow_loopback", allowLoopback);
        body.put("max_shard_bytes", maxShardBytes);
        body.put("fec_parity_shards", fecParityShards);
        byte[] jsonBytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);

        IpcFrame ack = exchangeFrame(
            new IpcFrame(IpcMessageType.STREAM_UDP_CONFIGURE, IpcMessageType.FLAG_ACK_REQUIRED, jsonBytes),
            HANDSHAKE_TIMEOUT_MS
        );
        if (ack.type() != IpcMessageType.STREAM_ACK) {
            throw new IOException("Unexpected STREAM_UDP_CONFIGURE ack type=" + ack.type());
        }
        return new LinkedHashMap<>(Json.parseObject(new String(ack.payload(), StandardCharsets.UTF_8)));
    }

    public Map<String, Object> sendStreamFrame(int streamKind, int flags, byte[] payload) throws IOException {
        if (streamKind < 1 || streamKind > 5) {
            throw new IllegalArgumentException("streamKind must be in 1..5");
        }
        if (flags < 0 || flags > 255) {
            throw new IllegalArgumentException("flags must be in 0..255");
        }
        Objects.requireNonNull(payload, "payload");
        if (payload.length < 1 || payload.length > 262144) {
            throw new IllegalArgumentException("payload length must be in 1..262144");
        }
        byte[] frameBytes = new byte[2 + payload.length];
        frameBytes[0] = (byte) streamKind;
        frameBytes[1] = (byte) flags;
        System.arraycopy(payload, 0, frameBytes, 2, payload.length);

        IpcFrame ack = exchangeFrame(
            new IpcFrame(IpcMessageType.STREAM_SEND_FRAME, IpcMessageType.FLAG_ACK_REQUIRED, frameBytes),
            HANDSHAKE_TIMEOUT_MS
        );
        if (ack.type() != IpcMessageType.STREAM_ACK) {
            throw new IOException("Unexpected STREAM_SEND_FRAME ack type=" + ack.type());
        }
        return new LinkedHashMap<>(Json.parseObject(new String(ack.payload(), StandardCharsets.UTF_8)));
    }

    public Map<String, Object> getStreamStats(long timeoutMs) throws IOException {
        if (timeoutMs <= 0L) {
            throw new IllegalArgumentException("timeoutMs must be positive");
        }
        IpcFrame resp = exchangeFrame(
            new IpcFrame(IpcMessageType.STREAM_STATS_REQ, IpcMessageType.FLAG_ACK_REQUIRED, new byte[0]),
            timeoutMs
        );
        if (resp.type() != IpcMessageType.STREAM_STATS_RESP) {
            throw new IOException("Unexpected STREAM_STATS_RESP type=" + resp.type());
        }
        Map<String, Object> parsed = Json.parseObject(new String(resp.payload(), StandardCharsets.UTF_8));
        return new LinkedHashMap<>(parsed);
    }

    public Map<String, Object> getStreamCapabilities(long timeoutMs) throws IOException {
        if (timeoutMs <= 0L) {
            throw new IllegalArgumentException("timeoutMs must be positive");
        }
        IpcFrame resp = exchangeFrame(
            new IpcFrame(IpcMessageType.STREAM_CAPABILITIES_REQ, IpcMessageType.FLAG_ACK_REQUIRED, new byte[0]),
            timeoutMs
        );
        if (resp.type() != IpcMessageType.STREAM_CAPABILITIES_RESP) {
            throw new IOException("Unexpected STREAM_CAPABILITIES_RESP type=" + resp.type());
        }
        Map<String, Object> parsed = Json.parseObject(new String(resp.payload(), StandardCharsets.UTF_8));
        return new LinkedHashMap<>(parsed);
    }

    public Map<String, Object> startStreamPipeline(
        String role,
        String codec,
        int width,
        int height,
        int fps,
        int bitrateKbps,
        int displayIndex,
        boolean dryRun
    ) throws IOException {
        return startStreamPipeline(role, codec, width, height, fps, bitrateKbps, displayIndex, dryRun, 0L);
    }

    public Map<String, Object> startStreamPipeline(
        String role,
        String codec,
        int width,
        int height,
        int fps,
        int bitrateKbps,
        int displayIndex,
        boolean dryRun,
        long targetWindowHandle
    ) throws IOException {
        Objects.requireNonNull(role, "role");
        Objects.requireNonNull(codec, "codec");
        String normRole = role.trim().toLowerCase(Locale.ROOT);
        if (!"sender".equals(normRole) && !"receiver".equals(normRole) && !"loopback".equals(normRole)) {
            throw new IllegalArgumentException("role must be sender, receiver, or loopback");
        }
        String normCodec = codec.trim().toLowerCase(Locale.ROOT);
        if (!"hevc".equals(normCodec) && !"h264".equals(normCodec)) {
            throw new IllegalArgumentException("codec must be hevc or h264");
        }
        if (width < 64 || width > 7680) {
            throw new IllegalArgumentException("width must be in 64..7680");
        }
        if (height < 64 || height > 4320) {
            throw new IllegalArgumentException("height must be in 64..4320");
        }
        if (fps < 1 || fps > 240) {
            throw new IllegalArgumentException("fps must be in 1..240");
        }
        if (bitrateKbps < 100 || bitrateKbps > 200000) {
            throw new IllegalArgumentException("bitrateKbps must be in 100..200000");
        }
        if (displayIndex < 0 || displayIndex > 64) {
            throw new IllegalArgumentException("displayIndex must be in 0..64");
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("role", normRole);
        body.put("codec", normCodec);
        body.put("width", width);
        body.put("height", height);
        body.put("fps", fps);
        body.put("bitrate_kbps", bitrateKbps);
        body.put("display_index", displayIndex);
        body.put("dry_run", dryRun);
        if (targetWindowHandle != 0L) {
            body.put("target_window_handle", targetWindowHandle);
        }
        byte[] jsonBytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);

        IpcFrame ack = exchangeFrame(
            new IpcFrame(IpcMessageType.STREAM_PIPELINE_START, IpcMessageType.FLAG_ACK_REQUIRED, jsonBytes),
            5000L
        );
        if (ack.type() != IpcMessageType.STREAM_ACK) {
            throw new IOException("Unexpected STREAM_PIPELINE_START ack type=" + ack.type());
        }
        return new LinkedHashMap<>(Json.parseObject(new String(ack.payload(), StandardCharsets.UTF_8)));
    }

    public void stopStreamPipeline() throws IOException {
        IpcFrame ack = exchangeFrame(
            new IpcFrame(IpcMessageType.STREAM_PIPELINE_STOP, IpcMessageType.FLAG_ACK_REQUIRED, new byte[0]),
            HANDSHAKE_TIMEOUT_MS
        );
        if (ack.type() != IpcMessageType.STREAM_ACK) {
            throw new IOException("Unexpected STREAM_PIPELINE_STOP ack type=" + ack.type());
        }
    }

    public Map<String, Object> startAudioPipeline(
        String role,
        String codec,
        int sampleRate,
        int channels,
        int frameMs,
        long targetPid,
        boolean dryRun
    ) throws IOException {
        Objects.requireNonNull(role, "role");
        Objects.requireNonNull(codec, "codec");
        String normRole = role.trim().toLowerCase(Locale.ROOT);
        if (!"capture".equals(normRole) && !"playback".equals(normRole) && !"duplex".equals(normRole)) {
            throw new IllegalArgumentException("role must be capture, playback, or duplex");
        }
        String normCodec = codec.trim().toLowerCase(Locale.ROOT);
        if (!"ima_adpcm".equals(normCodec) && !"pcm16".equals(normCodec)) {
            throw new IllegalArgumentException("codec must be ima_adpcm or pcm16");
        }
        if (sampleRate < 8000 || sampleRate > 48000) {
            throw new IllegalArgumentException("sampleRate must be in 8000..48000");
        }
        if (channels != 1 && channels != 2) {
            throw new IllegalArgumentException("channels must be 1 or 2");
        }
        if (frameMs != 10 && frameMs != 20) {
            throw new IllegalArgumentException("frameMs must be 10 or 20");
        }
        if (targetPid < 0L || targetPid > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("targetPid must fit in uint32");
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("role", normRole);
        body.put("codec", normCodec);
        body.put("sample_rate", sampleRate);
        body.put("channels", channels);
        body.put("frame_ms", frameMs);
        body.put("target_pid", targetPid);
        body.put("dry_run", dryRun);
        byte[] jsonBytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);

        IpcFrame ack = exchangeFrame(
            new IpcFrame(IpcMessageType.AUDIO_PIPELINE_START, IpcMessageType.FLAG_ACK_REQUIRED, jsonBytes),
            5000L
        );
        if (ack.type() != IpcMessageType.STREAM_ACK) {
            throw new IOException("Unexpected AUDIO_PIPELINE_START ack type=" + ack.type());
        }
        return new LinkedHashMap<>(Json.parseObject(new String(ack.payload(), StandardCharsets.UTF_8)));
    }

    public void stopAudioPipeline() throws IOException {
        IpcFrame ack = exchangeFrame(
            new IpcFrame(IpcMessageType.AUDIO_PIPELINE_STOP, IpcMessageType.FLAG_ACK_REQUIRED, new byte[0]),
            HANDSHAKE_TIMEOUT_MS
        );
        if (ack.type() != IpcMessageType.STREAM_ACK) {
            throw new IOException("Unexpected AUDIO_PIPELINE_STOP ack type=" + ack.type());
        }
    }

    public Map<String, Object> setAudioRoute(
        String routeMode,
        String activeNodeId,
        boolean muted
    ) throws IOException {
        Objects.requireNonNull(routeMode, "routeMode");
        String normMode = routeMode.trim().toLowerCase(Locale.ROOT);
        if (!"local".equals(normMode) && !"follow_focus".equals(normMode) && !"pinned".equals(normMode)) {
            throw new IllegalArgumentException("routeMode must be local, follow_focus, or pinned");
        }
        String validNodeId = (activeNodeId == null || activeNodeId.isBlank())
            ? ""
            : Security.validateCliLabel(activeNodeId, "active_node_id", false);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("route_mode", normMode);
        body.put("active_node_id", validNodeId);
        body.put("muted", muted);
        byte[] jsonBytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);

        IpcFrame ack = exchangeFrame(
            new IpcFrame(IpcMessageType.AUDIO_ROUTE_SET, IpcMessageType.FLAG_ACK_REQUIRED, jsonBytes),
            HANDSHAKE_TIMEOUT_MS
        );
        if (ack.type() != IpcMessageType.STREAM_ACK) {
            throw new IOException("Unexpected AUDIO_ROUTE_SET ack type=" + ack.type());
        }
        return new LinkedHashMap<>(Json.parseObject(new String(ack.payload(), StandardCharsets.UTF_8)));
    }

    public Map<String, Object> createVirtualDisplay(
        String displayKey,
        String targetNodeId,
        int widthPx,
        int heightPx,
        int dpiScaleMilli,
        int refreshHz,
        boolean hidpi,
        boolean dryRun
    ) throws IOException {
        String validKey = TeleportCommand.validateRequiredLabel(displayKey, "displayKey");
        String validTarget = TeleportCommand.validateRequiredLabel(targetNodeId, "targetNodeId");
        if (widthPx < 320 || widthPx > 7680 || heightPx < 240 || heightPx > 4320) {
            throw new IllegalArgumentException("Virtual display dimensions out of bounds");
        }
        if (dpiScaleMilli < 500 || dpiScaleMilli > 4000) {
            throw new IllegalArgumentException("dpiScaleMilli must be in 500..4000");
        }
        if (refreshHz < 24 || refreshHz > 240) {
            throw new IllegalArgumentException("refreshHz must be in 24..240");
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("display_key", validKey);
        body.put("target_node_id", validTarget);
        body.put("width_px", widthPx);
        body.put("height_px", heightPx);
        body.put("dpi_scale_milli", dpiScaleMilli);
        body.put("refresh_hz", refreshHz);
        body.put("hidpi", hidpi);
        body.put("dry_run", dryRun);
        return sendProxyJsonExpectAck(IpcMessageType.VDISPLAY_CREATE, body, HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> destroyVirtualDisplay(String displayKey) throws IOException {
        String validKey = TeleportCommand.validateRequiredLabel(displayKey, "displayKey");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("display_key", validKey);
        return sendProxyJsonExpectAck(IpcMessageType.VDISPLAY_DESTROY, body, HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> listVirtualDisplays(long timeoutMs) throws IOException {
        return sendProxyEmptyExpectType(
            IpcMessageType.VDISPLAY_LIST_REQ,
            IpcMessageType.VDISPLAY_LIST_RESP,
            timeoutMs
        );
    }

    public Map<String, Object> sendTeleportCommand(TeleportCommand command) throws IOException {
        Objects.requireNonNull(command, "command");
        return sendProxyJsonExpectAck(IpcMessageType.TELEPORT_COMMAND, command.toMap(), HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> getTeleportState(long timeoutMs) throws IOException {
        return sendProxyEmptyExpectType(
            IpcMessageType.TELEPORT_STATE_REQ,
            IpcMessageType.TELEPORT_STATE_RESP,
            timeoutMs
        );
    }

    public Map<String, Object> createProxyWindow(ProxyWindowSpec spec) throws IOException {
        Objects.requireNonNull(spec, "spec");
        return sendProxyJsonExpectAck(IpcMessageType.PROXY_WINDOW_CREATE, spec.toMap(), HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> updateProxyWindow(
        String windowId,
        int x,
        int y,
        int width,
        int height,
        boolean visible,
        boolean focused,
        boolean presentFrame,
        long framePtsUs
    ) throws IOException {
        String validWinId = TeleportCommand.validateRequiredLabel(windowId, "windowId");
        if (x < ProxyWindowSpec.MIN_COORD || x > ProxyWindowSpec.MAX_COORD
            || y < ProxyWindowSpec.MIN_COORD || y > ProxyWindowSpec.MAX_COORD) {
            throw new IllegalArgumentException("Proxy window coordinates out of bounds");
        }
        if (width < ProxyWindowSpec.MIN_WIDTH || width > ProxyWindowSpec.MAX_WIDTH
            || height < ProxyWindowSpec.MIN_HEIGHT || height > ProxyWindowSpec.MAX_HEIGHT) {
            throw new IllegalArgumentException("Proxy window dimensions out of bounds");
        }
        if (framePtsUs < 0L) {
            throw new IllegalArgumentException("framePtsUs must be non-negative");
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("window_id", validWinId);
        body.put("x", x);
        body.put("y", y);
        body.put("width", width);
        body.put("height", height);
        body.put("visible", visible);
        body.put("focused", focused);
        body.put("present_frame", presentFrame);
        body.put("frame_pts_us", framePtsUs);
        return sendProxyJsonExpectAck(IpcMessageType.PROXY_WINDOW_UPDATE, body, HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> destroyProxyWindow(String windowId) throws IOException {
        String validWinId = TeleportCommand.validateRequiredLabel(windowId, "windowId");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("window_id", validWinId);
        return sendProxyJsonExpectAck(IpcMessageType.PROXY_WINDOW_DESTROY, body, HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> listProxyWindows(long timeoutMs) throws IOException {
        return sendProxyEmptyExpectType(
            IpcMessageType.PROXY_WINDOW_LIST_REQ,
            IpcMessageType.PROXY_WINDOW_LIST_RESP,
            timeoutMs
        );
    }

    public Map<String, Object> upsertPopupWindow(PopupWindowSpec spec) throws IOException {
        Objects.requireNonNull(spec, "spec");
        return sendProxyJsonExpectAck(IpcMessageType.POPUP_SYNC, spec.toMap(), HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> dismissPopupWindow(String popupId) throws IOException {
        String validPopupId = TeleportCommand.validateRequiredLabel(popupId, "popupId");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("op", "dismiss");
        body.put("popup_id", validPopupId);
        return sendProxyJsonExpectAck(IpcMessageType.POPUP_SYNC, body, HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> listPopupWindows(String parentWindowId, long timeoutMs) throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("op", "list");
        if (parentWindowId != null && !parentWindowId.isEmpty()) {
            body.put("parent_window_id", TeleportCommand.validateRequiredLabel(parentWindowId, "parentWindowId"));
        } else {
            body.put("parent_window_id", "");
        }
        return sendProxyJsonExpectAck(IpcMessageType.POPUP_SYNC, body, timeoutMs);
    }

    public Map<String, Object> checkDrmGuard(
        String windowId,
        long appPid,
        String processName,
        String title,
        boolean displayAffinityProtected,
        boolean hdcpActive,
        int consecutiveBlackFrames,
        boolean dryRun
    ) throws IOException {
        String validWinId = TeleportCommand.validateRequiredLabel(windowId, "windowId");
        if (appPid < 0L || appPid > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("appPid out of uint32 range");
        }
        if (consecutiveBlackFrames < 0) {
            throw new IllegalArgumentException("consecutiveBlackFrames must be non-negative");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("window_id", validWinId);
        body.put("app_pid", appPid);
        body.put("process_name", ProxyWindowSpec.sanitizeTitle(processName));
        body.put("title", ProxyWindowSpec.sanitizeTitle(title));
        body.put("display_affinity_protected", displayAffinityProtected);
        body.put("hdcp_active", hdcpActive);
        body.put("consecutive_black_frames", consecutiveBlackFrames);
        body.put("dry_run", dryRun);
        return sendProxyJsonExpectType(
            IpcMessageType.DRM_GUARD_CHECK_REQ,
            IpcMessageType.DRM_GUARD_CHECK_RESP,
            body,
            HANDSHAKE_TIMEOUT_MS
        );
    }

    public Map<String, Object> loadLayoutConfig(String confText, boolean dryRun) throws IOException {
        Objects.requireNonNull(confText, "confText");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("conf_text", confText);
        body.put("dry_run", dryRun);
        return sendLayoutJsonExpectAck(IpcMessageType.LAYOUT_CONFIG_LOAD, body, HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> upsertLayoutMonitor(
        String monitorId,
        String nodeId,
        int x,
        int y,
        int width,
        int height,
        int dpiScaleMilli,
        int refreshHz
    ) throws IOException {
        return upsertLayoutMonitor(monitorId, nodeId, x, y, width, height, dpiScaleMilli, refreshHz, 1);
    }

    public Map<String, Object> upsertLayoutMonitor(
        String monitorId,
        String nodeId,
        int x,
        int y,
        int width,
        int height,
        int dpiScaleMilli,
        int refreshHz,
        int activeWorkspace
    ) throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("op", "upsert");
        body.put("monitor_id", TeleportCommand.validateRequiredLabel(monitorId, "monitorId"));
        body.put("node_id", TeleportCommand.validateRequiredLabel(nodeId, "nodeId"));
        body.put("x", x);
        body.put("y", y);
        body.put("width", width);
        body.put("height", height);
        body.put("dpi_scale_milli", dpiScaleMilli);
        body.put("refresh_hz", refreshHz);
        body.put("active_workspace", activeWorkspace);
        return sendLayoutJsonExpectAck(IpcMessageType.LAYOUT_MONITOR_SET, body, HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> removeLayoutMonitor(String monitorId) throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("op", "remove");
        body.put("monitor_id", TeleportCommand.validateRequiredLabel(monitorId, "monitorId"));
        return sendLayoutJsonExpectAck(IpcMessageType.LAYOUT_MONITOR_SET, body, HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> syncLayoutWindow(String op, LayoutWindowSpec spec) throws IOException {
        Objects.requireNonNull(op, "op");
        Objects.requireNonNull(spec, "spec");
        Map<String, Object> body = new LinkedHashMap<>(spec.toMap());
        body.put("op", op);
        return sendLayoutJsonExpectAck(IpcMessageType.LAYOUT_WINDOW_SYNC, body, HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> dispatchLayout(String dispatcher, String arg, boolean dryRun) throws IOException {
        Objects.requireNonNull(dispatcher, "dispatcher");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("dispatcher", dispatcher);
        body.put("arg", arg == null ? "" : arg);
        body.put("dry_run", dryRun);
        return sendLayoutJsonExpectAck(IpcMessageType.LAYOUT_DISPATCH, body, HANDSHAKE_TIMEOUT_MS);
    }

    public Map<String, Object> getLayoutState(long timeoutMs) throws IOException {
        return sendProxyEmptyExpectType(
            IpcMessageType.LAYOUT_STATE_REQ,
            IpcMessageType.LAYOUT_STATE_RESP,
            timeoutMs
        );
    }

    public Map<String, Object> evalLayoutBezier(String curveName, double x, long timeoutMs) throws IOException {
        Objects.requireNonNull(curveName, "curveName");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("curve", curveName);
        body.put("x", x);
        return sendProxyJsonExpectType(
            IpcMessageType.LAYOUT_BEZIER_EVAL_REQ,
            IpcMessageType.LAYOUT_BEZIER_EVAL_RESP,
            body,
            timeoutMs
        );
    }

    public Map<String, Object> createVirtualFileStub(VirtualFileStubSpec spec) throws IOException {
        Objects.requireNonNull(spec, "spec");
        return sendProxyJsonExpectType(
            IpcMessageType.VFS_STUB_CREATE,
            IpcMessageType.VFS_ACK,
            spec.toMap(),
            HANDSHAKE_TIMEOUT_MS
        );
    }

    public Map<String, Object> recordVirtualFileHydrated(String stubId, long offset, long length) throws IOException {
        if (stubId == null || stubId.isBlank()) {
            throw new IllegalArgumentException("stubId cannot be blank");
        }
        if (offset < 0L || length < 0L) {
            throw new IllegalArgumentException("offset and length must be non-negative");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stub_id", stubId.trim());
        body.put("offset", offset);
        body.put("length", length);
        return sendProxyJsonExpectType(
            IpcMessageType.VFS_STUB_HYDRATE,
            IpcMessageType.VFS_ACK,
            body,
            HANDSHAKE_TIMEOUT_MS
        );
    }

    public Map<String, Object> queryMissingVirtualFileRanges(String stubId, long offset, long length) throws IOException {
        if (stubId == null || stubId.isBlank()) {
            throw new IllegalArgumentException("stubId cannot be blank");
        }
        if (offset < 0L || length < 0L) {
            throw new IllegalArgumentException("offset and length must be non-negative");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stub_id", stubId.trim());
        body.put("offset", offset);
        body.put("length", length);
        return sendProxyJsonExpectType(
            IpcMessageType.VFS_STUB_MISSING_REQ,
            IpcMessageType.VFS_ACK,
            body,
            HANDSHAKE_TIMEOUT_MS
        );
    }

    public Map<String, Object> removeVirtualFileStub(String stubId, boolean dryRun) throws IOException {
        if (stubId == null || stubId.isBlank()) {
            throw new IllegalArgumentException("stubId cannot be blank");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("stub_id", stubId.trim());
        body.put("dry_run", dryRun);
        return sendProxyJsonExpectType(
            IpcMessageType.VFS_STUB_REMOVE,
            IpcMessageType.VFS_ACK,
            body,
            HANDSHAKE_TIMEOUT_MS
        );
    }

    public Map<String, Object> listVirtualFileStubs(long timeoutMs) throws IOException {
        return sendProxyEmptyExpectType(
            IpcMessageType.VFS_LIST_REQ,
            IpcMessageType.VFS_LIST_RESP,
            timeoutMs
        );
    }

    public Map<String, Object> probeLinuxHyprland(long timeoutMs) throws IOException {
        return sendProxyEmptyExpectType(
            IpcMessageType.HYPRLAND_PROBE_REQ,
            IpcMessageType.HYPRLAND_PROBE_RESP,
            timeoutMs
        );
    }

    public Map<String, Object> dispatchHyprlandCommand(String command, boolean dryRun) throws IOException {
        if (command == null || command.isBlank()) {
            throw new IllegalArgumentException("command cannot be blank");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("command", command);
        body.put("dry_run", dryRun);
        return sendProxyJsonExpectType(
            IpcMessageType.HYPRLAND_DISPATCH_REQ,
            IpcMessageType.HYPRLAND_ACK,
            body,
            HANDSHAKE_TIMEOUT_MS
        );
    }

    public Map<String, Object> queryHyprlandMonitors(long timeoutMs) throws IOException {
        return sendProxyEmptyExpectType(
            IpcMessageType.HYPRLAND_MONITORS_REQ,
            IpcMessageType.HYPRLAND_ACK,
            timeoutMs
        );
    }

    public Map<String, Object> upsertAndroidViewport(Map<String, Object> specMap) throws IOException {
        if (specMap == null || specMap.isEmpty()) {
            throw new IllegalArgumentException("specMap cannot be empty");
        }
        return sendProxyJsonExpectType(
            IpcMessageType.ANDROID_VIEWPORT_SET,
            IpcMessageType.ANDROID_ACK,
            specMap,
            HANDSHAKE_TIMEOUT_MS
        );
    }

    public Map<String, Object> removeAndroidViewport(String deviceSerial) throws IOException {
        if (deviceSerial == null || deviceSerial.isBlank()) {
            throw new IllegalArgumentException("deviceSerial cannot be blank");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("device_serial", deviceSerial);
        return sendProxyJsonExpectType(
            IpcMessageType.ANDROID_VIEWPORT_REMOVE,
            IpcMessageType.ANDROID_ACK,
            body,
            HANDSHAKE_TIMEOUT_MS
        );
    }

    public Map<String, Object> listAndroidViewports(long timeoutMs) throws IOException {
        return sendProxyEmptyExpectType(
            IpcMessageType.ANDROID_VIEWPORT_LIST_REQ,
            IpcMessageType.ANDROID_VIEWPORT_LIST_RESP,
            timeoutMs
        );
    }

    public Map<String, Object> probeAppleUsbmux(long timeoutMs) throws IOException {
        return sendProxyEmptyExpectType(
            IpcMessageType.APPLE_USBMUX_PROBE_REQ,
            IpcMessageType.APPLE_USBMUX_PROBE_RESP,
            timeoutMs
        );
    }

    public Map<String, Object> registerAppleDeviceSession(Map<String, Object> specMap) throws IOException {
        if (specMap == null || specMap.isEmpty()) {
            throw new IllegalArgumentException("specMap cannot be empty");
        }
        return sendProxyJsonExpectType(
            IpcMessageType.APPLE_DEVICE_REGISTER,
            IpcMessageType.UNIVERSAL_CLIENTS_ACK,
            specMap,
            HANDSHAKE_TIMEOUT_MS
        );
    }

    public Map<String, Object> registerWebCodecsClient(Map<String, Object> specMap) throws IOException {
        if (specMap == null || specMap.isEmpty()) {
            throw new IllegalArgumentException("specMap cannot be empty");
        }
        return sendProxyJsonExpectType(
            IpcMessageType.WEB_CLIENT_REGISTER,
            IpcMessageType.UNIVERSAL_CLIENTS_ACK,
            specMap,
            HANDSHAKE_TIMEOUT_MS
        );
    }

    public Map<String, Object> listUniversalClients(long timeoutMs) throws IOException {
        return sendProxyEmptyExpectType(
            IpcMessageType.UNIVERSAL_CLIENTS_LIST_REQ,
            IpcMessageType.UNIVERSAL_CLIENTS_ACK,
            timeoutMs
        );
    }

    private Map<String, Object> sendLayoutJsonExpectAck(
        int msgType,
        Map<String, Object> body,
        long timeoutMs
    ) throws IOException {
        return sendProxyJsonExpectType(msgType, IpcMessageType.LAYOUT_ACK, body, timeoutMs);
    }

    private Map<String, Object> sendProxyJsonExpectAck(
        int msgType,
        Map<String, Object> body,
        long timeoutMs
    ) throws IOException {
        return sendProxyJsonExpectType(msgType, IpcMessageType.PROXY_ACK, body, timeoutMs);
    }

    private Map<String, Object> sendProxyJsonExpectType(
        int msgType,
        int expectedRespType,
        Map<String, Object> body,
        long timeoutMs
    ) throws IOException {
        long clampedTimeout = Math.max(100L, timeoutMs);
        byte[] jsonBytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);
        IpcFrame resp = exchangeFrame(
            new IpcFrame(msgType, IpcMessageType.FLAG_ACK_REQUIRED, jsonBytes),
            clampedTimeout
        );
        if (resp.type() == IpcMessageType.ERROR) {
            throw new IOException("Engine proxy error: " + new String(resp.payload(), StandardCharsets.UTF_8));
        }
        if (resp.type() != expectedRespType) {
            throw new IOException("Unexpected proxy response type=" + resp.type());
        }
        return new LinkedHashMap<>(Json.parseObject(new String(resp.payload(), StandardCharsets.UTF_8)));
    }

    private Map<String, Object> sendProxyEmptyExpectType(
        int reqType,
        int expectedRespType,
        long timeoutMs
    ) throws IOException {
        long clampedTimeout = Math.max(100L, timeoutMs);
        IpcFrame resp = exchangeFrame(new IpcFrame(reqType, 0, new byte[0]), clampedTimeout);
        if (resp.type() == IpcMessageType.ERROR) {
            throw new IOException("Engine proxy error: " + new String(resp.payload(), StandardCharsets.UTF_8));
        }
        if (resp.type() != expectedRespType) {
            throw new IOException("Unexpected proxy response type=" + resp.type());
        }
        return new LinkedHashMap<>(Json.parseObject(new String(resp.payload(), StandardCharsets.UTF_8)));
    }

    private void sendFrameNoAck(IpcFrame request, long timeoutMs) throws IOException {
        synchronized (ioLock) {
            SocketChannel ch = requireReadyChannel();
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(1L, timeoutMs));
            synchronized (writeLock) {
                request.writeTo(ch, deadline);
            }
        }
    }

    private IpcFrame exchangeFrame(IpcFrame request, long timeoutMs) throws IOException {
        synchronized (ioLock) {
            SocketChannel ch = requireReadyChannel();
            CompletableFuture<IpcFrame> future = new CompletableFuture<>();
            pendingRpcResponse.set(future);
            try {
                long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(1L, timeoutMs));
                synchronized (writeLock) {
                    request.writeTo(ch, deadline);
                }
                long remainingNanos = deadline - System.nanoTime();
                if (remainingNanos <= 0L) {
                    throw new SocketTimeoutException("Timed out waiting for IPC response");
                }
                return future.get(remainingNanos, TimeUnit.NANOSECONDS);
            } catch (TimeoutException e) {
                throw new SocketTimeoutException("Timed out waiting for IPC response");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("Interrupted waiting for IPC response", e);
            } catch (ExecutionException e) {
                Throwable cause = e.getCause();
                if (cause instanceof IOException ioe) {
                    throw ioe;
                }
                throw new IOException("IPC request failed", cause);
            } finally {
                pendingRpcResponse.compareAndSet(future, null);
            }
        }
    }

    private void startReaderLoop(SocketChannel ch) {
        ExecutorService exec = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "hive-engine-ipc-events");
            t.setDaemon(true);
            return t;
        });
        this.eventExecutor = exec;
        Thread rt = new Thread(() -> runReaderLoop(ch, exec), "hive-engine-ipc-reader");
        rt.setDaemon(true);
        this.readerThread = rt;
        rt.start();
    }

    private void runReaderLoop(SocketChannel ch, ExecutorService exec) {
        try (Selector selector = Selector.open()) {
            ch.register(selector, SelectionKey.OP_READ);
            while (!stopping && ch.isOpen() && clientChannel.get() == ch) {
                int ready = selector.select(250L);
                if (stopping || !ch.isOpen() || clientChannel.get() != ch) {
                    break;
                }
                if (ready == 0) {
                    continue;
                }
                selector.selectedKeys().clear();
                while (!stopping && ch.isOpen() && clientChannel.get() == ch) {
                    IpcFrame frame = readNextFrameOrNull(ch, selector);
                    if (frame == null) {
                        break;
                    }
                    if ((frame.flags() & IpcMessageType.FLAG_EVENT) != 0) {
                        exec.submit(() -> {
                            for (Consumer<IpcFrame> listener : eventListeners) {
                                try {
                                    listener.accept(frame);
                                } catch (RuntimeException ignored) {
                                    /* isolate listener failures from IPC reader */
                                }
                            }
                        });
                    } else {
                        CompletableFuture<IpcFrame> pending = pendingRpcResponse.getAndSet(null);
                        if (pending != null) {
                            pending.complete(frame);
                        }
                    }
                }
            }
        } catch (IOException e) {
            CompletableFuture<IpcFrame> pending = pendingRpcResponse.getAndSet(null);
            if (pending != null) {
                pending.completeExceptionally(e);
            }
        }
    }

    private static IpcFrame readNextFrameOrNull(SocketChannel ch, Selector selector) throws IOException {
        ByteBuffer headerBuf = ByteBuffer.allocate(IpcFrame.HEADER_LEN).order(ByteOrder.BIG_ENDIAN);
        int first = ch.read(headerBuf);
        if (first < 0) {
            throw new EOFException("IPC channel closed by peer");
        }
        if (first == 0) {
            return null;
        }
        long frameDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5L);
        readRemainingWithSelector(ch, selector, headerBuf, frameDeadline);
        headerBuf.flip();
        int magic = headerBuf.getInt();
        if (magic != IpcFrame.MAGIC) {
            throw new IOException("Invalid IPC magic: 0x" + Integer.toHexString(magic));
        }
        int type = headerBuf.getShort() & 0xFFFF;
        int flags = headerBuf.getShort() & 0xFFFF;
        int length = headerBuf.getInt();
        if (length < 0 || length > IpcFrame.MAX_PAYLOAD_BYTES) {
            throw new IOException("Invalid IPC payload length: " + length);
        }
        byte[] payload = new byte[length];
        if (length > 0) {
            readRemainingWithSelector(ch, selector, ByteBuffer.wrap(payload), frameDeadline);
        }
        return new IpcFrame(type, flags, payload);
    }

    private static void readRemainingWithSelector(
        SocketChannel ch,
        Selector selector,
        ByteBuffer dst,
        long deadlineNanos
    ) throws IOException {
        while (dst.hasRemaining()) {
            int n = ch.read(dst);
            if (n < 0) {
                throw new EOFException("IPC channel closed by peer");
            }
            if (!dst.hasRemaining()) {
                return;
            }
            long remNanos = deadlineNanos - System.nanoTime();
            if (remNanos <= 0L) {
                throw new SocketTimeoutException("Timed out reading IPC frame");
            }
            long waitMs = Math.max(1L, (remNanos + 999_999L) / 1_000_000L);
            int ready = selector.select(waitMs);
            if (ready > 0) {
                selector.selectedKeys().clear();
            }
        }
    }

    public static void authenticateServerChannel(SocketChannel channel, byte[] ipcSecret, long deadlineNanos)
        throws IOException {
        byte[] challenge = Security.randomBytes(32);
        new IpcFrame(IpcMessageType.AUTH_CHALLENGE, 0, challenge).writeTo(channel, deadlineNanos);
        IpcFrame resp = IpcFrame.readFrom(channel, deadlineNanos);
        if (resp.type() != IpcMessageType.AUTH_RESPONSE || resp.payload().length != 32) {
            throw new SecurityException("Invalid IPC AUTH_RESPONSE frame");
        }
        byte[] expectedMac = computeAuthMac(ipcSecret, challenge);
        if (!MessageDigest.isEqual(expectedMac, resp.payload())) {
            throw new SecurityException("IPC AUTH_RESPONSE HMAC verification failed");
        }
        new IpcFrame(IpcMessageType.AUTH_OK, 0, new byte[0]).writeTo(channel, deadlineNanos);
    }

    static byte[] computeAuthMac(byte[] ipcSecret, byte[] challenge) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(ipcSecret, "HmacSHA256"));
            mac.update(AUTH_DOMAIN);
            mac.update(challenge);
            return mac.doFinal();
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    private SocketChannel requireReadyChannel() throws IOException {
        SocketChannel ch = this.clientChannel.get();
        if (state.get() != EngineState.READY || ch == null || !ch.isOpen()) {
            throw new IOException("hive-engine IPC channel is not ready (state=" + state.get() + ")");
        }
        return ch;
    }

    private void launchAndAuthenticate() throws IOException {
        Path binary = NativeEngineLocator.find(explicitBinaryPath)
            .orElseThrow(() -> new IOException("hive-engine binary not found"));
        Path sockPath = allocateSocketPath();
        Files.deleteIfExists(sockPath);

        ServerSocketChannel server = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        Process proc = null;
        SocketChannel client = null;
        byte[] ipcSecret = Security.randomBytes(32);
        try {
            server.bind(UnixDomainSocketAddress.of(sockPath));
            SecureFiles.setOwnerOnlyPermissions(sockPath, false);
            server.configureBlocking(false);

            Path logPath = SecureFiles.prepareBoundedLog(
                runDir.resolve("logs"),
                "hive-engine",
                Security.MAX_LOG_BYTES
            );
            ProcessBuilder pb = new ProcessBuilder(
                binary.toString(),
                "--ipc-socket",
                sockPath.toString()
            );
            pb.redirectErrorStream(true);
            pb.redirectOutput(ProcessBuilder.Redirect.appendTo(logPath.toFile()));
            proc = pb.start();

            try (OutputStream stdin = proc.getOutputStream()) {
                byte[] hexLine = (Security.bytesToHex(ipcSecret) + "\n").getBytes(StandardCharsets.US_ASCII);
                stdin.write(hexLine);
                stdin.flush();
                Arrays.fill(hexLine, (byte) 0);
            }

            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(HANDSHAKE_TIMEOUT_MS);
            client = acceptWithDeadline(server, deadline);
            authenticateServerChannel(client, ipcSecret, deadline);

            synchronized (ioLock) {
                if (stopping) {
                    throw new IOException("Supervisor stopping during hive-engine launch");
                }
                this.activeSocketPath = sockPath;
                this.serverChannel = server;
                this.clientChannel.set(client);
                this.childProcess = proc;
                startReaderLoop(client);
            }
        } catch (IOException | RuntimeException e) {
            closeQuietly(client);
            closeQuietly(server);
            ProcessUtil.terminateProcess(proc, 1L);
            Files.deleteIfExists(sockPath);
            throw e;
        } finally {
            Arrays.fill(ipcSecret, (byte) 0);
        }
    }

    private static SocketChannel acceptWithDeadline(ServerSocketChannel server, long deadlineNanos)
        throws IOException {
        try (Selector selector = Selector.open()) {
            server.register(selector, SelectionKey.OP_ACCEPT);
            while (true) {
                long remNanos = deadlineNanos - System.nanoTime();
                if (remNanos <= 0L) {
                    throw new SocketTimeoutException("Timed out waiting for hive-engine AF_UNIX connection");
                }
                long waitMs = Math.max(1L, (remNanos + 999_999L) / 1_000_000L);
                int ready = selector.select(waitMs);
                if (ready == 0) {
                    continue;
                }
                selector.selectedKeys().clear();
                SocketChannel accepted = server.accept();
                if (accepted != null) {
                    accepted.configureBlocking(false);
                    return accepted;
                }
            }
        }
    }

    private void runWatchdog(CountDownLatch stopLatch) {
        while (!stopping && stopLatch.getCount() > 0L) {
            try {
                if (stopLatch.await(WATCHDOG_INTERVAL_MS, TimeUnit.MILLISECONDS)) {
                    break;
                }
                if (stopping) {
                    break;
                }

                boolean healthy = false;
                Process proc = this.childProcess;
                if (proc != null && proc.isAlive()) {
                    try {
                        ping(1000L);
                        healthy = true;
                    } catch (IOException ignored) {
                        healthy = false;
                    }
                }
                if (healthy || stopping) {
                    continue;
                }

                state.set(EngineState.DEGRADED);
                synchronized (ioLock) {
                    cleanupActiveResources();
                }

                long now = System.nanoTime();
                while (!crashTimestampsNanos.isEmpty()
                    && (now - crashTimestampsNanos.peekFirst()) > CRASH_WINDOW_NANOS) {
                    crashTimestampsNanos.removeFirst();
                }
                crashTimestampsNanos.addLast(now);

                if (crashTimestampsNanos.size() >= MAX_CRASHES_IN_WINDOW) {
                    state.set(EngineState.FAILED);
                    break;
                }

                int idx = Math.min(crashTimestampsNanos.size() - 1, restartBackoffMs.length - 1);
                long delayMs = restartBackoffMs[idx];
                if (delayMs > 0L && stopLatch.await(delayMs, TimeUnit.MILLISECONDS)) {
                    break;
                }
                if (stopping) {
                    break;
                }

                try {
                    launchAndAuthenticate();
                    if (!stopping) {
                        restartCount.incrementAndGet();
                        state.set(EngineState.READY);
                    }
                } catch (IOException | RuntimeException ignored) {
                    /* Next watchdog iteration will re-evaluate backoff / FAILED cap */
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    private void cleanupActiveResources() {
        CompletableFuture<IpcFrame> pending = this.pendingRpcResponse.getAndSet(null);
        if (pending != null) {
            pending.completeExceptionally(new IOException("IPC channel closed"));
        }
        closeQuietly(this.clientChannel.getAndSet(null));
        Thread rt = this.readerThread;
        this.readerThread = null;
        if (rt != null && rt != Thread.currentThread()) {
            rt.interrupt();
            try {
                rt.join(1000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        ExecutorService exec = this.eventExecutor;
        this.eventExecutor = null;
        if (exec != null) {
            exec.shutdownNow();
        }
        closeQuietly(this.serverChannel);
        this.serverChannel = null;
        if (this.childProcess != null) {
            ProcessUtil.terminateProcess(this.childProcess, 1L);
            this.childProcess = null;
        }
        if (this.activeSocketPath != null) {
            try {
                Files.deleteIfExists(this.activeSocketPath);
            } catch (IOException ignored) {
                /* best-effort cleanup */
            }
            this.activeSocketPath = null;
        }
    }

    private Path allocateSocketPath() throws IOException {
        Path safeDir = SecureFiles.ensureOwnerOnlyDirectory(runDir);
        String name = "eng-" + ProcessHandle.current().pid() + "-" + Security.randomHex(4) + ".sock";
        Path candidate = safeDir.resolve(name).toAbsolutePath().normalize();
        if (candidate.toString().getBytes(StandardCharsets.UTF_8).length <= MAX_UNIX_PATH_BYTES) {
            return candidate;
        }
        String userSegment = Security.sanitizeNodeName(System.getProperty("user.name", "user"), "user");
        Path tmpDir = SecureFiles.ensureOwnerOnlyDirectory(
            Path.of(System.getProperty("java.io.tmpdir"), "hive-run-" + userSegment)
        );
        Path fallback = tmpDir.resolve(name).toAbsolutePath().normalize();
        if (fallback.toString().getBytes(StandardCharsets.UTF_8).length > MAX_UNIX_PATH_BYTES) {
            throw new IOException("AF_UNIX socket path exceeds 96 UTF-8 bytes: " + fallback);
        }
        return fallback;
    }

    private static Path defaultRunDir() {
        return Path.of(System.getProperty("user.home"), ".hive", "run");
    }

    private static void closeQuietly(AutoCloseable closeable) {
        if (closeable != null) {
            try {
                closeable.close();
            } catch (Exception ignored) {
                /* best-effort close */
            }
        }
    }
}

package dev.hive.ipc;

/**
 * Wire message type identifiers for the {@code HIPC} AF_UNIX binary protocol.
 */
public final class IpcMessageType {
    public static final int AUTH_CHALLENGE = 0x0001;
    public static final int AUTH_RESPONSE = 0x0002;
    public static final int AUTH_OK = 0x0003;
    public static final int PING = 0x0010;
    public static final int PONG = 0x0011;
    public static final int SESSION_KEYS_PUSH = 0x0020;
    public static final int SESSION_KEYS_ACK = 0x0021;
    public static final int SHUTDOWN = 0x0030;
    public static final int ERROR = 0x00FF;

    public static final int FLAG_ACK_REQUIRED = 0x0001;
    public static final int FLAG_ERROR = 0x0002;

    private IpcMessageType() {}
}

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
    public static final int INPUT_EVENT = 0x0040;
    public static final int INPUT_EDGE_HIT = 0x0041;
    public static final int INPUT_TARGET_SET = 0x0042;
    public static final int INPUT_TARGET_ACK = 0x0043;
    public static final int INPUT_STATS_REQ = 0x0044;
    public static final int INPUT_STATS_RESP = 0x0045;
    public static final int INPUT_UDP_CONFIGURE = 0x0046;
    public static final int INPUT_GAME_GUARD_STATUS = 0x0047;
    public static final int STREAM_UDP_CONFIGURE = 0x0050;
    public static final int STREAM_ACK = 0x0051;
    public static final int STREAM_SEND_FRAME = 0x0052;
    public static final int STREAM_STATS_REQ = 0x0053;
    public static final int STREAM_STATS_RESP = 0x0054;
    public static final int STREAM_CAPABILITIES_REQ = 0x0055;
    public static final int STREAM_CAPABILITIES_RESP = 0x0056;
    public static final int STREAM_PIPELINE_START = 0x0057;
    public static final int STREAM_PIPELINE_STOP = 0x0058;
    public static final int AUDIO_PIPELINE_START = 0x0059;
    public static final int AUDIO_PIPELINE_STOP = 0x005A;
    public static final int AUDIO_ROUTE_SET = 0x005B;
    public static final int VDISPLAY_CREATE = 0x0060;
    public static final int VDISPLAY_DESTROY = 0x0061;
    public static final int VDISPLAY_LIST_REQ = 0x0062;
    public static final int VDISPLAY_LIST_RESP = 0x0063;
    public static final int PROXY_ACK = 0x0064;
    public static final int TELEPORT_COMMAND = 0x0065;
    public static final int TELEPORT_STATE_REQ = 0x0066;
    public static final int TELEPORT_STATE_RESP = 0x0067;
    public static final int PROXY_WINDOW_CREATE = 0x0068;
    public static final int PROXY_WINDOW_UPDATE = 0x0069;
    public static final int PROXY_WINDOW_DESTROY = 0x006A;
    public static final int PROXY_WINDOW_LIST_REQ = 0x006B;
    public static final int PROXY_WINDOW_LIST_RESP = 0x006C;
    public static final int POPUP_SYNC = 0x006D;
    public static final int DRM_GUARD_CHECK_REQ = 0x006E;
    public static final int DRM_GUARD_CHECK_RESP = 0x006F;
    public static final int LAYOUT_CONFIG_LOAD = 0x0070;
    public static final int LAYOUT_MONITOR_SET = 0x0071;
    public static final int LAYOUT_WINDOW_SYNC = 0x0072;
    public static final int LAYOUT_DISPATCH = 0x0073;
    public static final int LAYOUT_STATE_REQ = 0x0074;
    public static final int LAYOUT_STATE_RESP = 0x0075;
    public static final int LAYOUT_BEZIER_EVAL_REQ = 0x0076;
    public static final int LAYOUT_BEZIER_EVAL_RESP = 0x0077;
    public static final int LAYOUT_ACK = 0x0078;
    public static final int LAYOUT_WINDOW_EVENT = 0x0074;
    public static final int LAYOUT_HOTKEY_EVENT = 0x0075;
    public static final int WINDOW_DRAG_EDGE_EVENT = 0x005B;
    public static final int PROXY_INPUT_EVENT = 0x0079;
    public static final int PROXY_WINDOW_CLOSED = 0x007A;
    public static final int VFS_STUB_CREATE = 0x0080;
    public static final int VFS_STUB_HYDRATE = 0x0081;
    public static final int VFS_STUB_MISSING_REQ = 0x0082;
    public static final int VFS_STUB_REMOVE = 0x0083;
    public static final int VFS_LIST_REQ = 0x0084;
    public static final int VFS_LIST_RESP = 0x0085;
    public static final int VFS_ACK = 0x0086;
    public static final int HYPRLAND_PROBE_REQ = 0x0090;
    public static final int HYPRLAND_PROBE_RESP = 0x0091;
    public static final int HYPRLAND_DISPATCH_REQ = 0x0092;
    public static final int HYPRLAND_MONITORS_REQ = 0x0093;
    public static final int HYPRLAND_ACK = 0x0094;
    public static final int ANDROID_VIEWPORT_SET = 0x00A0;
    public static final int ANDROID_VIEWPORT_REMOVE = 0x00A1;
    public static final int ANDROID_VIEWPORT_LIST_REQ = 0x00A2;
    public static final int ANDROID_VIEWPORT_LIST_RESP = 0x00A3;
    public static final int ANDROID_ACK = 0x00A4;
    public static final int APPLE_USBMUX_PROBE_REQ = 0x00B0;
    public static final int APPLE_USBMUX_PROBE_RESP = 0x00B1;
    public static final int APPLE_DEVICE_REGISTER = 0x00B2;
    public static final int WEB_CLIENT_REGISTER = 0x00B3;
    public static final int UNIVERSAL_CLIENTS_LIST_REQ = 0x00B4;
    public static final int UNIVERSAL_CLIENTS_ACK = 0x00B5;
    public static final int ERROR = 0x00FF;

    public static final int FLAG_ACK_REQUIRED = 0x0001;
    public static final int FLAG_ERROR = 0x0002;
    public static final int FLAG_EVENT = 0x0004;

    private IpcMessageType() {}
}

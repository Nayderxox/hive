package dev.hive.ipc;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * Immutable 36-byte big-endian input event matching {@code hive::input::InputEvent} in C++20.
 */
public record InputEvent(
    long timestampUs,
    Type type,
    int x,
    int y,
    int dx,
    int dy,
    int code,
    int modifiers
) {
    public static final int WIRE_LEN = 36;

    public enum Type {
        MOUSE_MOVE_ABS(1),
        MOUSE_MOVE_REL(2),
        MOUSE_BUTTON_DOWN(3),
        MOUSE_BUTTON_UP(4),
        MOUSE_SCROLL(5),
        KEY_DOWN(6),
        KEY_UP(7);

        private final int wireCode;

        Type(int wireCode) {
            this.wireCode = wireCode;
        }

        public int wireCode() {
            return wireCode;
        }

        public static Type fromWireCode(int raw) {
            for (Type value : values()) {
                if (value.wireCode == raw) {
                    return value;
                }
            }
            throw new IllegalArgumentException("Unknown InputEvent wire code: " + raw);
        }
    }

    public InputEvent {
        Objects.requireNonNull(type, "type");
    }

    public byte[] encode() {
        ByteBuffer buf = ByteBuffer.allocate(WIRE_LEN).order(ByteOrder.BIG_ENDIAN);
        buf.putLong(timestampUs);
        buf.put((byte) type.wireCode());
        buf.put((byte) 0);
        buf.put((byte) 0);
        buf.put((byte) 0);
        buf.putInt(x);
        buf.putInt(y);
        buf.putInt(dx);
        buf.putInt(dy);
        buf.putInt(code);
        buf.putInt(modifiers);
        return buf.array();
    }

    public static InputEvent decode(byte[] bytes) {
        if (bytes == null || bytes.length != WIRE_LEN) {
            throw new IllegalArgumentException("InputEvent requires exactly " + WIRE_LEN + " bytes");
        }
        ByteBuffer buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN);
        long ts = buf.getLong();
        int rawType = Byte.toUnsignedInt(buf.get());
        buf.get();
        buf.get();
        buf.get();
        int x = buf.getInt();
        int y = buf.getInt();
        int dx = buf.getInt();
        int dy = buf.getInt();
        int code = buf.getInt();
        int modifiers = buf.getInt();
        return new InputEvent(ts, Type.fromWireCode(rawType), x, y, dx, dy, code, modifiers);
    }
}

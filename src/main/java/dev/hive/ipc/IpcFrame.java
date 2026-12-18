package dev.hive.ipc;

import java.io.EOFException;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.Objects;

/**
 * Immutable 12-byte big-endian framed message for the {@code HIPC} AF_UNIX IPC channel.
 */
public record IpcFrame(int type, int flags, byte[] payload) {
    public static final int MAGIC = 0x48495043;
    public static final int HEADER_LEN = 12;
    public static final int MAX_PAYLOAD_BYTES = 1024 * 1024;

    public IpcFrame {
        if (type < 0 || type > 0xFFFF) {
            throw new IllegalArgumentException("Invalid IPC message type: " + type);
        }
        if (flags < 0 || flags > 0xFFFF) {
            throw new IllegalArgumentException("Invalid IPC flags: " + flags);
        }
        Objects.requireNonNull(payload, "payload");
        if (payload.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("IPC payload exceeds max bytes: " + payload.length);
        }
        payload = payload.clone();
    }

    @Override
    public byte[] payload() {
        return payload.clone();
    }

    public byte[] encode() {
        ByteBuffer buf = ByteBuffer.allocate(HEADER_LEN + payload.length).order(ByteOrder.BIG_ENDIAN);
        buf.putInt(MAGIC);
        buf.putShort((short) type);
        buf.putShort((short) flags);
        buf.putInt(payload.length);
        buf.put(payload);
        return buf.array();
    }

    public void writeTo(SocketChannel channel, long deadlineNanos) throws IOException {
        Objects.requireNonNull(channel, "channel");
        if (channel.isBlocking()) {
            channel.configureBlocking(false);
        }
        ByteBuffer buf = ByteBuffer.wrap(encode());
        try (Selector selector = Selector.open()) {
            channel.register(selector, SelectionKey.OP_WRITE);
            while (buf.hasRemaining()) {
                long remainingMs = remainingMillis(deadlineNanos);
                if (remainingMs <= 0L) {
                    throw new SocketTimeoutException("Timed out writing IPC frame");
                }
                int ready = selector.select(remainingMs);
                if (ready == 0) {
                    if (remainingMillis(deadlineNanos) <= 0L) {
                        throw new SocketTimeoutException("Timed out writing IPC frame");
                    }
                    continue;
                }
                selector.selectedKeys().clear();
                channel.write(buf);
            }
        }
    }

    public static IpcFrame readFrom(SocketChannel channel, long deadlineNanos) throws IOException {
        Objects.requireNonNull(channel, "channel");
        if (channel.isBlocking()) {
            channel.configureBlocking(false);
        }
        ByteBuffer headerBuf = ByteBuffer.allocate(HEADER_LEN).order(ByteOrder.BIG_ENDIAN);
        readFully(channel, headerBuf, deadlineNanos);
        headerBuf.flip();

        int magic = headerBuf.getInt();
        if (magic != MAGIC) {
            throw new IOException("Invalid IPC magic: 0x" + Integer.toHexString(magic));
        }
        int type = headerBuf.getShort() & 0xFFFF;
        int flags = headerBuf.getShort() & 0xFFFF;
        int length = headerBuf.getInt();
        if (length < 0 || length > MAX_PAYLOAD_BYTES) {
            throw new IOException("Invalid IPC payload length: " + length);
        }

        byte[] payload = new byte[length];
        if (length > 0) {
            ByteBuffer payloadBuf = ByteBuffer.wrap(payload);
            readFully(channel, payloadBuf, deadlineNanos);
        }
        return new IpcFrame(type, flags, payload);
    }

    private static void readFully(SocketChannel channel, ByteBuffer dst, long deadlineNanos) throws IOException {
        try (Selector selector = Selector.open()) {
            channel.register(selector, SelectionKey.OP_READ);
            while (dst.hasRemaining()) {
                long remainingMs = remainingMillis(deadlineNanos);
                if (remainingMs <= 0L) {
                    throw new SocketTimeoutException("Timed out reading IPC frame");
                }
                int ready = selector.select(remainingMs);
                if (ready == 0) {
                    if (remainingMillis(deadlineNanos) <= 0L) {
                        throw new SocketTimeoutException("Timed out reading IPC frame");
                    }
                    continue;
                }
                selector.selectedKeys().clear();
                int n = channel.read(dst);
                if (n < 0) {
                    throw new EOFException("IPC channel closed by peer");
                }
            }
        }
    }

    private static long remainingMillis(long deadlineNanos) {
        long remNanos = deadlineNanos - System.nanoTime();
        if (remNanos <= 0L) {
            return 0L;
        }
        return Math.max(1L, (remNanos + 999_999L) / 1_000_000L);
    }
}

package dev.hive;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Lightweight in-memory {@link Process} stub for verifying subprocess lifecycle and rollback. */
public final class FakeProcess extends Process {
    private final AtomicBoolean alive;
    private final AtomicBoolean destroyed = new AtomicBoolean(false);
    private volatile int exitCode;

    public FakeProcess(boolean initiallyAlive) {
        this(initiallyAlive, 0);
    }

    public FakeProcess(boolean initiallyAlive, int exitCode) {
        this.alive = new AtomicBoolean(initiallyAlive);
        this.exitCode = exitCode;
    }

    public boolean wasDestroyed() {
        return destroyed.get();
    }

    public void simulateCrash(int code) {
        this.exitCode = code;
        this.alive.set(false);
    }

    @Override
    public OutputStream getOutputStream() {
        return new ByteArrayOutputStream();
    }

    @Override
    public InputStream getInputStream() {
        return new ByteArrayInputStream(new byte[0]);
    }

    @Override
    public InputStream getErrorStream() {
        return new ByteArrayInputStream(new byte[0]);
    }

    @Override
    public int waitFor() {
        return 0;
    }

    @Override
    public boolean waitFor(long timeout, TimeUnit unit) {
        return !alive.get();
    }

    @Override
    public int exitValue() {
        if (alive.get()) {
            throw new IllegalThreadStateException("Still alive");
        }
        return exitCode;
    }

    @Override
    public void destroy() {
        destroyed.set(true);
        alive.set(false);
    }

    @Override
    public Process destroyForcibly() {
        destroy();
        return this;
    }

    @Override
    public boolean isAlive() {
        return alive.get();
    }
}

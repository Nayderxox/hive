package dev.hive.util;

import dev.hive.security.Security;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Shared subprocess runner, deadlock-free bounded pipe capture, and process-tree termination helpers.
 */
public final class ProcessUtil {
    public static final int DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024;

    public record CommandResult(
        int exitCode,
        String stdout,
        String stderr,
        boolean timedOut,
        boolean truncated
    ) {
        public CommandResult(int exitCode, String stdout, String stderr) {
            this(exitCode, stdout, stderr, false, false);
        }
    }

    @FunctionalInterface
    public interface ProcessRunner {
        CommandResult run(List<String> cmd, String stdinText, long timeoutSeconds)
            throws IOException, InterruptedException;
    }

    private ProcessUtil() {}

    public static ProcessBuilder.Redirect nullInputRedirect() {
        return ProcessBuilder.Redirect.from(new File(Security.isWindows() ? "NUL" : "/dev/null"));
    }

    public static CommandResult runCommandCapture(List<String> cmd, String stdinText, long timeoutSeconds)
        throws IOException, InterruptedException {
        return runCommandCapture(cmd, stdinText, timeoutSeconds, DEFAULT_MAX_OUTPUT_BYTES);
    }

    /**
     * Runs a command with concurrent stdout/stderr draining started BEFORE stdin writing
     * (prevents 64 KiB pipe deadlocks) and caps buffered output per stream to prevent OOM.
     */
    public static CommandResult runCommandCapture(
        List<String> cmd,
        String stdinText,
        long timeoutSeconds,
        int maxOutputBytes
    ) throws IOException, InterruptedException {
        if (cmd == null || cmd.isEmpty()) {
            throw new IllegalArgumentException("Command cannot be empty");
        }
        if (maxOutputBytes < 0) {
            throw new IllegalArgumentException("maxOutputBytes cannot be negative");
        }
        Process proc = new ProcessBuilder(cmd).start();

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        AtomicBoolean outTrunc = new AtomicBoolean(false);
        AtomicBoolean errTrunc = new AtomicBoolean(false);

        // Start drainers immediately before writing stdin to prevent bidirectional pipe deadlocks.
        Thread tOut = Thread.ofVirtual().name("hive-proc-out")
            .start(() -> drainBounded(proc.getInputStream(), outBuf, maxOutputBytes, outTrunc));
        Thread tErr = Thread.ofVirtual().name("hive-proc-err")
            .start(() -> drainBounded(proc.getErrorStream(), errBuf, maxOutputBytes, errTrunc));
        Thread tIn = Thread.ofVirtual().name("hive-proc-in")
            .start(() -> writeStdin(proc.getOutputStream(), stdinText));

        boolean finished;
        try {
            finished = proc.waitFor(Math.max(1L, timeoutSeconds), TimeUnit.SECONDS);
            if (!finished) {
                terminateProcess(proc, 1L);
                closeQuietly(proc.getInputStream());
                closeQuietly(proc.getErrorStream());
                closeQuietly(proc.getOutputStream());
            }
        } catch (InterruptedException e) {
            terminateProcess(proc, 1L);
            closeQuietly(proc.getInputStream());
            closeQuietly(proc.getErrorStream());
            closeQuietly(proc.getOutputStream());
            Thread.currentThread().interrupt();
            throw e;
        } finally {
            joinQuietly(tIn, 1000L);
            joinQuietly(tOut, 1000L);
            joinQuietly(tErr, 1000L);
        }

        int code = finished ? proc.exitValue() : -1;
        String stdoutText;
        synchronized (outBuf) {
            stdoutText = outBuf.toString(StandardCharsets.UTF_8);
        }
        String stderrText;
        synchronized (errBuf) {
            stderrText = errBuf.toString(StandardCharsets.UTF_8);
        }
        return new CommandResult(
            code,
            stdoutText,
            stderrText,
            !finished,
            outTrunc.get() || errTrunc.get()
        );
    }

    /** Gracefully terminates a process and its descendants, escalating to forcible destruction. */
    public static void terminateProcess(Process proc) {
        terminateProcess(proc, 3L);
    }

    public static void terminateProcess(Process proc, long gracefulSeconds) {
        if (proc == null) {
            return;
        }
        List<ProcessHandle> descendants = List.of();
        try {
            descendants = proc.descendants().toList();
        } catch (UnsupportedOperationException ignored) {
            // Some custom Process implementations may not support ProcessHandle
        }
        for (ProcessHandle child : descendants) {
            child.destroy();
        }
        if (proc.isAlive()) {
            proc.destroy();
            try {
                if (!proc.waitFor(Math.max(1L, gracefulSeconds), TimeUnit.SECONDS)) {
                    for (ProcessHandle child : descendants) {
                        if (child.isAlive()) {
                            child.destroyForcibly();
                        }
                    }
                    proc.destroyForcibly();
                    proc.waitFor(1L, TimeUnit.SECONDS);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                for (ProcessHandle child : descendants) {
                    if (child.isAlive()) {
                        child.destroyForcibly();
                    }
                }
                proc.destroyForcibly();
            }
        } else {
            for (ProcessHandle child : descendants) {
                if (child.isAlive()) {
                    child.destroyForcibly();
                }
            }
        }
    }

    private static void writeStdin(OutputStream os, String stdinText) {
        try (OutputStream out = os) {
            if (stdinText != null && !stdinText.isEmpty()) {
                out.write(stdinText.getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        } catch (IOException ignored) {
            // Child exited before consuming stdin
        }
    }

    private static void drainBounded(
        InputStream in,
        ByteArrayOutputStream dst,
        int maxBytes,
        AtomicBoolean truncated
    ) {
        byte[] buf = new byte[4096];
        int stored = 0;
        try (InputStream stream = in) {
            int n;
            while ((n = stream.read(buf)) >= 0) {
                if (stored < maxBytes) {
                    int toKeep = Math.min(n, maxBytes - stored);
                    synchronized (dst) {
                        dst.write(buf, 0, toKeep);
                    }
                    stored += toKeep;
                    if (toKeep < n) {
                        truncated.set(true);
                    }
                } else {
                    truncated.set(true);
                }
            }
        } catch (IOException ignored) {
            // Stream closed on process exit
        }
    }

    private static void closeQuietly(AutoCloseable closeable) {
        if (closeable != null) {
            try {
                closeable.close();
            } catch (Exception ignored) {
                // Best-effort stream close
            }
        }
    }

    private static void joinQuietly(Thread t, long timeoutMs) {
        try {
            t.join(timeoutMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

package dev.hive.satellite;

import dev.hive.security.Security;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Instance-scoped macOS telemetry and clipboard provider (zero static mutable caches).
 * Caches audio input enumeration with a monotonic 30-second TTL.
 */
public final class MacOsTelemetry {
    private static final long AUDIO_CACHE_TTL_NANOS = 30_000_000_000L;
    private static final Pattern BATT_PCT_RE = Pattern.compile("(\\d+)%");

    private final Object audioCacheLock = new Object();
    private final ProcessUtil.ProcessRunner processRunner;
    private final LongSupplier nanoClock;
    private final Supplier<String> clipboardReader;
    private final Consumer<String> clipboardWriter;

    private boolean audioCached;
    private long audioCacheExpiresNanos;
    private List<String> cachedAudioInputs = List.of();

    public MacOsTelemetry() {
        this(
            ProcessUtil::runCommandCapture,
            System::nanoTime,
            null,
            null
        );
    }

    public MacOsTelemetry(
        ProcessUtil.ProcessRunner processRunner,
        LongSupplier nanoClock,
        Supplier<String> clipboardReader,
        Consumer<String> clipboardWriter
    ) {
        this.processRunner = Objects.requireNonNull(processRunner, "processRunner");
        this.nanoClock = Objects.requireNonNull(nanoClock, "nanoClock");
        this.clipboardReader = clipboardReader != null ? clipboardReader : this::readMacosClipboardInternal;
        this.clipboardWriter = clipboardWriter != null ? clipboardWriter : this::writeMacosClipboardInternal;
    }

    public String readClipboard() {
        String text = clipboardReader.get();
        return text != null ? text : "";
    }

    public void writeClipboard(String text) {
        clipboardWriter.accept(text != null ? text : "");
    }

    public List<String> listAudioInputs(boolean force) {
        if (!Security.isMac()) {
            return List.of();
        }
        long now = nanoClock.getAsLong();
        synchronized (audioCacheLock) {
            if (!force && audioCached && (audioCacheExpiresNanos - now) > 0L) {
                return new ArrayList<>(cachedAudioInputs);
            }
        }
        try {
            ProcessUtil.CommandResult proc = processRunner.run(
                List.of("system_profiler", "SPAudioDataType"),
                null,
                3
            );
            long expires = nanoClock.getAsLong() + AUDIO_CACHE_TTL_NANOS;
            synchronized (audioCacheLock) {
                audioCached = true;
                audioCacheExpiresNanos = expires;
                if (proc.exitCode() != 0) {
                    return new ArrayList<>(cachedAudioInputs);
                }
                List<String> devices = parseAudioInputs(proc.stdout());
                cachedAudioInputs = List.copyOf(devices);
                return new ArrayList<>(cachedAudioInputs);
            }
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            long expires = nanoClock.getAsLong() + AUDIO_CACHE_TTL_NANOS;
            synchronized (audioCacheLock) {
                audioCached = true;
                audioCacheExpiresNanos = expires;
                return new ArrayList<>(cachedAudioInputs);
            }
        }
    }

    public Map<String, Object> readBattery() {
        if (!Security.isMac()) {
            return Map.of();
        }
        try {
            ProcessUtil.CommandResult proc = processRunner.run(List.of("pmset", "-g", "batt"), null, 3);
            if (proc.exitCode() != 0) {
                return Map.of();
            }
            String out = proc.stdout();
            Matcher m = BATT_PCT_RE.matcher(out);
            Integer pct = m.find() ? Integer.parseInt(m.group(1)) : null;
            boolean charging = out.contains("AC Power") || out.contains("charging;");
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("percent", pct);
            map.put("ac_power", charging);
            return map;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return Map.of();
        }
    }

    private String readMacosClipboardInternal() {
        if (!Security.isMac()) {
            return "";
        }
        try {
            ProcessUtil.CommandResult proc = processRunner.run(List.of("pbpaste"), null, 3);
            return proc.exitCode() == 0 ? proc.stdout() : "";
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return "";
        }
    }

    private void writeMacosClipboardInternal(String text) {
        if (!Security.isMac()) {
            return;
        }
        try {
            processRunner.run(List.of("pbcopy"), text != null ? text : "", 3);
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
        }
    }

    static List<String> parseAudioInputs(String output) {
        List<String> devices = new ArrayList<>();
        if (output == null || output.isEmpty()) {
            return devices;
        }
        String currentName = null;
        for (String line : output.split("\\R")) {
            String stripped = line.trim();
            if (stripped.endsWith(":") && !stripped.startsWith("Audio:") && !stripped.startsWith("Devices:")) {
                currentName = stripped.substring(0, stripped.length() - 1);
            } else if (currentName != null && stripped.startsWith("Input Channels:")) {
                devices.add(currentName);
                currentName = null;
            }
        }
        return devices;
    }
}

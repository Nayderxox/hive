package dev.hive.protocol;

import java.util.LinkedHashMap;
import java.util.Map;

/** Measured LAN latency, jitter, and sustained throughput metrics. */
public record LanBenchmarkResult(
    String targetIp,
    double rttMinMs,
    double rttAvgMs,
    double rttMaxMs,
    double jitterMs,
    double throughputMbps,
    String verdictMic,
    String verdictKvm,
    String verdictDisplay
) {
    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }

    private static double round1(double v) {
        return Math.round(v * 10.0) / 10.0;
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("target_ip", targetIp);
        map.put("rtt_min_ms", round2(rttMinMs));
        map.put("rtt_avg_ms", round2(rttAvgMs));
        map.put("rtt_max_ms", round2(rttMaxMs));
        map.put("jitter_ms", round2(jitterMs));
        map.put("throughput_mbps", round1(throughputMbps));
        map.put("verdict_mic", verdictMic);
        map.put("verdict_kvm", verdictKvm);
        map.put("verdict_display", verdictDisplay);
        return map;
    }
}

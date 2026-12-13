package dev.hive.satellite;

import dev.hive.config.HiveConfig;
import dev.hive.transfer.FileTransferService;
import java.io.IOException;
import java.nio.file.Path;

/** Test-only factory exposing {@link HiveSatellite}'s package-private DI constructor to test suites. */
public final class SatelliteTestFactory {
    private SatelliteTestFactory() {}

    public static HiveSatellite create(
        HiveConfig config,
        MacOsTelemetry telemetry,
        SatelliteMediaController mediaController,
        FileTransferService fileTransfer,
        boolean allowLoopbackPeers
    ) {
        return new HiveSatellite(config, telemetry, mediaController, fileTransfer, allowLoopbackPeers);
    }

    public static HiveSatellite createLoopback(HiveConfig config, Path inboxDir) {
        return new HiveSatellite(config, null, null, new FileTransferService(inboxDir), true);
    }

    public static int[] startLoopbackServers(HiveSatellite sat) throws IOException {
        return sat.startLoopbackServers();
    }

    public static void setHostEndpoint(HiveSatellite sat, String ip, int rpcPort) {
        sat.setHostEndpoint(ip, rpcPort);
    }
}

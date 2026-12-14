package dev.hive.host;

import dev.hive.config.HiveConfig;
import dev.hive.transfer.FileTransferService;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/** Test-only factory exposing {@link HiveHost}'s package-private DI constructor to test suites. */
public final class HostTestFactory {
    private HostTestFactory() {}

    public static HiveHost create(
        HiveConfig config,
        Path configPath,
        Supplier<String> clipboardReader,
        Consumer<String> clipboardWriter,
        HiveHost.RpcCaller rpcCallerOverride,
        FileTransferService fileTransfer,
        HostStatusService statusService,
        ProcessUtil.ProcessRunner processRunner,
        MicUsbController.ProcessStarter processStarter,
        Supplier<String> deskflowFinder,
        Function<List<String>, Map<String, Object>> serviceChecker,
        Supplier<String> usbipFinder,
        boolean allowLoopbackPeers,
        long deskflowStartDelayMs,
        long tunnelStartDelayMs
    ) {
        return create(
            config,
            configPath,
            clipboardReader,
            clipboardWriter,
            rpcCallerOverride,
            fileTransfer,
            statusService,
            processRunner,
            processStarter,
            deskflowFinder,
            serviceChecker,
            usbipFinder,
            null,
            allowLoopbackPeers,
            deskflowStartDelayMs,
            tunnelStartDelayMs
        );
    }

    public static HiveHost create(
        HiveConfig config,
        Path configPath,
        Supplier<String> clipboardReader,
        Consumer<String> clipboardWriter,
        HiveHost.RpcCaller rpcCallerOverride,
        FileTransferService fileTransfer,
        HostStatusService statusService,
        ProcessUtil.ProcessRunner processRunner,
        MicUsbController.ProcessStarter processStarter,
        Supplier<String> deskflowFinder,
        Function<List<String>, Map<String, Object>> serviceChecker,
        Supplier<String> usbipFinder,
        Supplier<String> micbridgeFinder,
        boolean allowLoopbackPeers,
        long deskflowStartDelayMs,
        long tunnelStartDelayMs
    ) {
        return new HiveHost(
            config,
            configPath,
            clipboardReader,
            clipboardWriter,
            rpcCallerOverride,
            fileTransfer,
            statusService,
            processRunner,
            processStarter,
            deskflowFinder,
            serviceChecker,
            usbipFinder,
            micbridgeFinder,
            allowLoopbackPeers,
            deskflowStartDelayMs,
            tunnelStartDelayMs
        );
    }

    public static HiveHost createLoopback(HiveConfig config, Path configPath, Path inboxDir) {
        return create(
            config,
            configPath,
            null,
            null,
            null,
            new FileTransferService(inboxDir),
            null,
            null,
            null,
            null,
            null,
            null,
            true,
            10L,
            10L
        );
    }

    public static int[] startLoopbackServers(HiveHost host) throws IOException {
        return host.startLoopbackServers();
    }

    public static void triggerDiscovery(HiveHost host, Map<String, Object> msg, String sourceIp) {
        host.onPeerDiscovered(msg, sourceIp);
    }

    public static boolean isDiscoveryBeaconRunning(HiveHost host) {
        return host.isDiscoveryBeaconRunning();
    }
}

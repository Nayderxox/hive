package dev.hive;

import dev.hive.config.DisplayMode;
import dev.hive.config.HiveConfig;
import dev.hive.config.NodeRole;
import dev.hive.config.WorkspaceMode;
import dev.hive.host.HiveHost;
import dev.hive.host.HostTestFactory;
import dev.hive.host.WorkspaceTransitionState;
import dev.hive.satellite.SatelliteMediaController;
import dev.hive.transfer.FileTransferService;
import dev.hive.util.Json;
import dev.hive.util.ProcessUtil;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Regression tests for workspace mode transition matrix, Apollo/Moonlight health verification, cleanup, and recovery. */
class WorkspaceTransitionTest {
    private static final String TEST_TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static HiveConfig hostConfig() {
        HiveConfig cfg = new HiveConfig();
        cfg.setRole(NodeRole.HOST);
        cfg.setPairToken(TEST_TOKEN);
        cfg.setPeerIp("10.0.0.9");
        cfg.setMacSshUser("alex");
        return cfg;
    }

    @Test
    void coversAllNineSourceDestinationModeCombinationsCleanly(@TempDir Path tmp) throws IOException {
        List<FakeProcess> spawned = new ArrayList<>();
        HiveHost host = HostTestFactory.create(
            hostConfig(),
            tmp.resolve("matrix.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> Map.of("started", true, "healthy", true),
            new FileTransferService(tmp.resolve("inbox")),
            null,
            (cmd, in, t) -> new ProcessUtil.CommandResult(0, "", ""),
            (cmd, logFile) -> {
                FakeProcess fp = new FakeProcess(true);
                spawned.add(fp);
                return fp;
            },
            () -> "/usr/local/bin/deskflow-core",
            names -> Map.of("installed", true, "running", true, "service_name", "ApolloService"),
            null,
            false,
            0L,
            0L
        );

        WorkspaceMode[] modes = { WorkspaceMode.STANDALONE, WorkspaceMode.EXTEND, WorkspaceMode.KVM };
        for (WorkspaceMode src : modes) {
            for (WorkspaceMode dst : modes) {
                host.setWorkspaceMode(src.wireValue());
                Map<String, Object> res = host.setWorkspaceMode(dst.wireValue());
                assertEquals(dst.wireValue(), res.get("mode"));

                Map<String, Object> modules = Json.asMap(host.getStatus(false).get("modules"));
                assertEquals(dst.wireValue(), modules.get("workspace_mode"));
                assertEquals(
                    dst == WorkspaceMode.STANDALONE ? "idle" : "operational",
                    modules.get("workspace_transition_state")
                );
                assertEquals(dst == WorkspaceMode.EXTEND, modules.get("screen_active"));
                assertEquals(dst == WorkspaceMode.KVM, modules.get("kvm_active"));

                if (dst != WorkspaceMode.KVM) {
                    for (FakeProcess fp : spawned) {
                        assertFalse(fp.isAlive(), "No KVM subprocess may remain active when mode is " + dst);
                    }
                }
            }
        }
        host.stop();
    }

    @Test
    void verifiesApolloServiceStartupAndFailsClosedWhenApolloMissingOrUnhealthy(@TempDir Path tmp) throws IOException {
        List<String> rpcCalls = new ArrayList<>();
        AtomicBoolean apolloInstalled = new AtomicBoolean(false);
        AtomicInteger apolloPollCount = new AtomicInteger(0);
        AtomicBoolean apolloEventuallyRuns = new AtomicBoolean(false);
        AtomicInteger scStartExit = new AtomicInteger(0);

        HiveHost host = HostTestFactory.create(
            hostConfig(),
            tmp.resolve("apollo.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> {
                rpcCalls.add(method);
                return Map.of("started", true, "healthy", true);
            },
            new FileTransferService(tmp.resolve("inbox")),
            null,
            (cmd, in, t) -> new ProcessUtil.CommandResult(scStartExit.get(), "", scStartExit.get() == 0 ? "" : "denied"),
            null,
            null,
            names -> {
                int n = apolloPollCount.incrementAndGet();
                boolean running = apolloEventuallyRuns.get() && n >= 3;
                return Map.of(
                    "installed", apolloInstalled.get(),
                    "running", running,
                    "service_name", apolloInstalled.get() ? "ApolloService" : ""
                );
            },
            null,
            false,
            0L,
            0L
        );

        // 1. Apollo not installed -> FAILED, STANDALONE, screen_start not called
        assertThrows(IllegalStateException.class, host::startExtendedScreen);
        assertEquals(WorkspaceTransitionState.FAILED, host.getWorkspaceStatusSnapshot().transitionState());
        assertEquals(WorkspaceMode.STANDALONE, host.getWorkspaceStatusSnapshot().mode());
        assertFalse(rpcCalls.contains("screen_start"));

        // 2. Apollo installed, stopped, sc start exits non-zero -> FAILED
        apolloInstalled.set(true);
        scStartExit.set(5);
        assertThrows(IllegalStateException.class, host::startExtendedScreen);
        assertEquals(WorkspaceTransitionState.FAILED, host.getWorkspaceStatusSnapshot().transitionState());
        assertFalse(rpcCalls.contains("screen_start"));

        // 3. sc start exits 0, but Apollo never reaches RUNNING -> FAILED
        scStartExit.set(0);
        apolloEventuallyRuns.set(false);
        assertThrows(IllegalStateException.class, host::startExtendedScreen);
        assertEquals(WorkspaceTransitionState.FAILED, host.getWorkspaceStatusSnapshot().transitionState());
        assertFalse(rpcCalls.contains("screen_start"));

        // 4. sc start exits 0 and Apollo reaches RUNNING on poll -> OPERATIONAL
        apolloPollCount.set(0);
        apolloEventuallyRuns.set(true);
        Map<String, Object> ok = host.startExtendedScreen();
        assertEquals("extend", ok.get("mode"));
        assertEquals("operational", ok.get("transition_state"));
        assertTrue(rpcCalls.contains("screen_start"));
        Map<String, Object> modules = Json.asMap(host.getStatus(false).get("modules"));
        assertEquals(true, modules.get("screen_active"));
    }

    @Test
    void verifiesMoonlightAndDeskflowHealthAfterLaunchOnSatellite(@TempDir Path tmp) {
        // 1. Immediate crash of Moonlight (exit code 1) fails closed
        SatelliteMediaController crashedLaunch = new SatelliteMediaController(
            tmp.resolve("sat1"),
            (cmd, log) -> new FakeProcess(false, 1),
            () -> null,
            () -> "/usr/local/bin/micbridge",
            () -> "/Applications/Moonlight.app/Contents/MacOS/Moonlight",
            () -> "/Applications/Deskflow.app/Contents/MacOS/deskflow-core",
            () -> null,
            Optional::empty,
            0L
        );
        assertThrows(
            IllegalStateException.class,
            () -> crashedLaunch.startScreen("10.0.0.5", "Desktop", 60, 25000, DisplayMode.FULLSCREEN, false)
        );
        assertEquals(false, crashedLaunch.runningStatus().get("moonlight"));

        assertThrows(
            IllegalStateException.class,
            () -> crashedLaunch.startKvm(true, "MacBook")
        );
        assertEquals(false, crashedLaunch.runningStatus().get("deskflow"));

        // 2. Moonlight stays alive briefly then crashes during health check window -> terminated & throws
        FakeProcess delayedCrashProc = new FakeProcess(true);
        SatelliteMediaController delayedCrash = new SatelliteMediaController(
            tmp.resolve("sat2"),
            (cmd, log) -> {
                Thread.ofVirtual().start(() -> {
                    try {
                        Thread.sleep(20L);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    delayedCrashProc.simulateCrash(139);
                });
                return delayedCrashProc;
            },
            () -> null,
            () -> "/usr/local/bin/micbridge",
            () -> "/Applications/Moonlight.app/Contents/MacOS/Moonlight",
            () -> "/Applications/Deskflow.app/Contents/MacOS/deskflow-core",
            () -> null,
            Optional::empty,
            120L
        );
        assertThrows(
            IllegalStateException.class,
            () -> delayedCrash.startScreen("10.0.0.5", "Desktop", 60, 25000, DisplayMode.FULLSCREEN, false)
        );
        assertFalse(delayedCrashProc.isAlive());
        assertEquals(false, delayedCrash.runningStatus().get("moonlight"));
    }

    @Test
    void cleansUpBothLocalAndRemoteProcessesOnFailedCrossModeTransitionsAndRecovers(@TempDir Path tmp)
        throws IOException {
        List<FakeProcess> spawned = new ArrayList<>();
        List<String> rpcCalls = new ArrayList<>();
        AtomicBoolean failScreenStart = new AtomicBoolean(false);
        AtomicBoolean failKvmStart = new AtomicBoolean(false);

        HiveHost host = HostTestFactory.create(
            hostConfig(),
            tmp.resolve("recover.json"),
            () -> "",
            s -> { },
            (method, params, timeout) -> {
                rpcCalls.add(method);
                if ("screen_start".equals(method) && failScreenStart.get()) {
                    return Map.of("started", true, "healthy", false);
                }
                if ("kvm_start".equals(method) && failKvmStart.get()) {
                    throw new IOException("satellite kvm_start failed");
                }
                return Map.of("started", true, "healthy", true);
            },
            new FileTransferService(tmp.resolve("inbox")),
            null,
            (cmd, in, t) -> new ProcessUtil.CommandResult(0, "", ""),
            (cmd, logFile) -> {
                FakeProcess fp = new FakeProcess(true);
                spawned.add(fp);
                return fp;
            },
            () -> "/usr/local/bin/deskflow-core",
            names -> Map.of("installed", true, "running", true, "service_name", "ApolloService"),
            null,
            false,
            0L,
            0L
        );

        // 1. Start KVM operationally, then fail transition KVM -> EXTEND
        host.startKvm();
        assertEquals(WorkspaceTransitionState.OPERATIONAL, host.getWorkspaceStatusSnapshot().transitionState());
        assertEquals(2, spawned.size());

        rpcCalls.clear();
        failScreenStart.set(true);
        assertThrows(IllegalStateException.class, host::startExtendedScreen);

        // Local KVM procs destroyed, remote kvm_stop + screen_stop called, never left in KVM or EXTEND
        assertTrue(spawned.get(0).wasDestroyed());
        assertTrue(spawned.get(1).wasDestroyed());
        assertTrue(rpcCalls.contains("kvm_stop"));
        assertTrue(rpcCalls.contains("screen_stop"));
        assertEquals(WorkspaceMode.STANDALONE, host.getWorkspaceStatusSnapshot().mode());
        assertEquals(WorkspaceTransitionState.FAILED, host.getWorkspaceStatusSnapshot().transitionState());
        Map<String, Object> failedModules = Json.asMap(host.getStatus(false).get("modules"));
        assertEquals(false, failedModules.get("screen_active"));
        assertEquals(false, failedModules.get("kvm_active"));

        // 2. Recover cleanly to STANDALONE / IDLE via recoverWorkspace()
        Map<String, Object> recovered = host.recoverWorkspace();
        assertEquals("standalone", recovered.get("mode"));
        assertEquals("idle", recovered.get("transition_state"));
        assertEquals(WorkspaceTransitionState.IDLE, host.getWorkspaceStatusSnapshot().transitionState());
        assertEquals("", host.getWorkspaceStatusSnapshot().lastError());

        // 3. Start EXTEND operationally, then fail transition EXTEND -> KVM
        failScreenStart.set(false);
        host.startExtendedScreen();
        assertEquals(WorkspaceMode.EXTEND, host.getWorkspaceStatusSnapshot().mode());

        rpcCalls.clear();
        spawned.clear();
        failKvmStart.set(true);
        assertThrows(IOException.class, host::startKvm);

        assertEquals(2, spawned.size());
        assertTrue(spawned.get(0).wasDestroyed());
        assertTrue(spawned.get(1).wasDestroyed());
        assertTrue(rpcCalls.contains("screen_stop"));
        assertTrue(rpcCalls.contains("kvm_stop"));
        assertEquals(WorkspaceMode.STANDALONE, host.getWorkspaceStatusSnapshot().mode());
        assertEquals(WorkspaceTransitionState.FAILED, host.getWorkspaceStatusSnapshot().transitionState());

        // 4. Direct retry after clearing fault recovers into OPERATIONAL without getting stuck in FAILED
        failKvmStart.set(false);
        Map<String, Object> retried = host.startKvm();
        assertEquals("kvm", retried.get("mode"));
        assertEquals("operational", retried.get("transition_state"));
        assertEquals(WorkspaceTransitionState.OPERATIONAL, host.getWorkspaceStatusSnapshot().transitionState());
        host.stop();
    }
}

package dev.hive;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.hive.ipc.NativeEngineLocator;
import dev.hive.ipc.NativeEngineSupervisor;
import dev.hive.launcher.AppEntry;
import dev.hive.launcher.CrossOsAppIndex;
import dev.hive.launcher.MirroredNotification;
import dev.hive.launcher.NotificationMirrorService;
import dev.hive.launcher.UnifiedLauncherService;
import dev.hive.mesh.GlobalSceneGraph;
import dev.hive.mesh.MonitorRect;
import dev.hive.mesh.WindowTeleportCoordinator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class UnifiedLauncherAndNotificationTest {
    private static final String MAC_NODE = "aaaa1111bbbb2222";
    private static final String WIN_NODE = "cccc3333dddd4444";

    @TempDir
    Path tempDir;

    @Test
    void discoversAppsAcrossAllThreeOsesAndRanksFuzzyMatchesWithLocality() throws Exception {
        Path macDir = tempDir.resolve("mac_apps");
        Files.createDirectories(macDir.resolve("Safari.app"));
        Files.createDirectories(macDir.resolve("Visual Studio Code.app"));

        Path winDir = tempDir.resolve("win_apps");
        Files.createDirectories(winDir);
        Files.writeString(winDir.resolve("Notepad.lnk"), "shortcut");
        Files.writeString(winDir.resolve("Paint.exe"), "binary");

        Path linuxDir = tempDir.resolve("linux_apps");
        Files.createDirectories(linuxDir);
        Files.writeString(
            linuxDir.resolve("firefox.desktop"),
            "[Desktop Entry]\nName=Firefox\nExec=firefox %u\nCategories=Network;\nKeywords=browser;web;\n"
        );
        Files.writeString(
            linuxDir.resolve("hidden.desktop"),
            "[Desktop Entry]\nName=SecretHelper\nExec=secret-helper\nNoDisplay=true\n"
        );

        List<AppEntry> macApps = CrossOsAppIndex.discoverLocalApps(MAC_NODE, "Darwin", List.of(macDir));
        assertEquals(2, macApps.size());
        assertTrue(macApps.stream().anyMatch(a -> "Safari".equals(a.displayName())));
        assertTrue(macApps.stream().anyMatch(a -> "Visual Studio Code".equals(a.displayName())));

        List<AppEntry> winApps = CrossOsAppIndex.discoverLocalApps(WIN_NODE, "Windows", List.of(winDir));
        assertEquals(2, winApps.size());
        assertTrue(winApps.stream().anyMatch(a -> "Notepad".equals(a.displayName())));
        assertTrue(winApps.stream().anyMatch(a -> "Paint".equals(a.displayName())));

        List<AppEntry> linuxApps = CrossOsAppIndex.discoverLocalApps(WIN_NODE, "Linux", List.of(linuxDir));
        assertEquals(1, linuxApps.size());
        assertEquals("Firefox", linuxApps.get(0).displayName());
        assertEquals("firefox", linuxApps.get(0).launchTarget());

        CrossOsAppIndex index = new CrossOsAppIndex();
        AppEntry spoofed = new AppEntry(
            "win:spoof", WIN_NODE, "Windows", "Spoof", "C:\\spoof.exe", "app", List.of(), true
        );
        assertThrows(IllegalArgumentException.class, () -> index.replaceNodeApps(MAC_NODE, List.of(spoofed)));

        index.replaceNodeApps(MAC_NODE, List.of(
            new AppEntry("mac:code", MAC_NODE, "Darwin", "Code", "/Applications/Code.app", "dev", List.of(), true),
            new AppEntry("mac:codex", MAC_NODE, "Darwin", "Code Runner", "/Applications/CodeRunner.app", "dev", List.of(), true),
            new AppEntry("mac:vsc", MAC_NODE, "Darwin", "Visual Studio Code", "/Applications/VSC.app", "dev", List.of(), true),
            new AppEntry("mac:subseq", MAC_NODE, "Darwin", "Cloud Node", "/Applications/CloudNode.app", "app", List.of(), true)
        ));

        List<CrossOsAppIndex.SearchHit> codeHits = index.search("code", MAC_NODE, 10);
        assertFalse(codeHits.isEmpty());
        assertEquals("Code", codeHits.get(0).app().displayName());
        assertEquals("Code Runner", codeHits.get(1).app().displayName());

        List<CrossOsAppIndex.SearchHit> acronymHits = index.search("vsc", MAC_NODE, 10);
        assertEquals("Visual Studio Code", acronymHits.get(0).app().displayName());

        List<CrossOsAppIndex.SearchHit> subseqHits = index.search("cnd", MAC_NODE, 10);
        assertEquals("Cloud Node", subseqHits.get(0).app().displayName());

        // Locality tie-break: same displayName on MAC_NODE vs WIN_NODE
        CrossOsAppIndex tieIndex = new CrossOsAppIndex();
        tieIndex.replaceNodeApps(MAC_NODE, List.of(
            new AppEntry("mac:term", MAC_NODE, "Darwin", "Terminal", "/Applications/Terminal.app", "dev", List.of(), true)
        ));
        tieIndex.replaceNodeApps(WIN_NODE, List.of(
            new AppEntry("win:term", WIN_NODE, "Windows", "Terminal", "C:\\Windows\\wt.exe", "dev", List.of(), true)
        ));
        List<CrossOsAppIndex.SearchHit> winLocal = tieIndex.search("Terminal", WIN_NODE, 5);
        assertEquals(WIN_NODE, winLocal.get(0).app().nodeId());
        assertTrue(winLocal.get(0).localToCursor());
    }

    @Test
    void unifiedLauncherRoutesNativeLocalAutoProxiedHomeOnlyAndRejectsUnknown() throws Exception {
        CrossOsAppIndex index = new CrossOsAppIndex();
        index.replaceNodeApps(MAC_NODE, List.of(
            new AppEntry("mac:safari", MAC_NODE, "Darwin", "Safari", "/Applications/Safari.app", "browser", List.of(), true)
        ));
        index.replaceNodeApps(WIN_NODE, List.of(
            new AppEntry("win:notepad", WIN_NODE, "Windows", "Notepad", "C:\\Windows\\notepad.exe", "editor", List.of(), true),
            new AppEntry("win:valorant", WIN_NODE, "Windows", "Valorant", "C:\\Riot\\valorant.exe", "game", List.of("anti-cheat"), false)
        ));

        GlobalSceneGraph graph = new GlobalSceneGraph();
        graph.updateNodeMonitors(MAC_NODE, List.of(
            new MonitorRect(MAC_NODE, "mac-main", "Mac Retina", 0, 0, 2560, 1600, 0.0, 0.0, 345.0, 215.0, 2.0, 60, true, false)
        ));
        graph.updateNodeMonitors(WIN_NODE, List.of(
            new MonitorRect(WIN_NODE, "win-main", "Win 4K", 2560, 0, 3840, 2160, 345.0, 0.0, 600.0, 340.0, 1.5, 144, true, false)
        ));

        AtomicInteger localCalls = new AtomicInteger();
        AtomicInteger remoteCalls = new AtomicInteger();
        java.util.Optional<Path> engineOpt = NativeEngineLocator.findDefault();

        if (engineOpt.isPresent()) {
            Path sockDir = tempDir.resolve("sock");
            try (NativeEngineSupervisor supervisor = new NativeEngineSupervisor(engineOpt.get(), sockDir, new long[]{50L})) {
                supervisor.start();
                WindowTeleportCoordinator teleport = new WindowTeleportCoordinator(graph, supervisor, true);
                UnifiedLauncherService service = new UnifiedLauncherService(
                    MAC_NODE,
                    index,
                    graph,
                    teleport,
                    (app, dryRun) -> {
                        localCalls.incrementAndGet();
                        return 4242L;
                    },
                    (targetNodeId, appId, cursorNodeId, cursorDisplayId, dryRun) -> {
                        remoteCalls.incrementAndGet();
                        return Map.of("pid", 9001L, "ok", true);
                    }
                );

                // 1. Native local
                Map<String, Object> localResp = service.launch("mac:safari", MAC_NODE, "mac-main", true);
                assertEquals("native_local", localResp.get("route"));
                assertEquals(Boolean.FALSE, localResp.get("proxied"));
                assertEquals(Boolean.TRUE, localResp.get("zero_ms_native"));
                assertEquals(1, localCalls.get());

                // 2. Auto-proxied cross-OS launch with WindowTeleportCoordinator
                Map<String, Object> proxyResp = service.launch("win:notepad", MAC_NODE, "mac-main", true);
                assertEquals("auto_proxied", proxyResp.get("route"));
                assertEquals(Boolean.TRUE, proxyResp.get("proxied"));
                assertNotNull(proxyResp.get("teleport"));
                assertEquals(1, remoteCalls.get());

                // 3. Non-proxyable DRM/anti-cheat app stays on home node
                Map<String, Object> homeOnlyResp = service.launch("win:valorant", MAC_NODE, "mac-main", true);
                assertEquals("native_home_only", homeOnlyResp.get("route"));
                assertEquals(Boolean.FALSE, homeOnlyResp.get("launched"));
                assertTrue(String.valueOf(homeOnlyResp.get("toast_message")).contains("Windows"));

                // 4. Unknown app_id rejected
                assertThrows(IllegalArgumentException.class, () -> service.launch("unknown:evil", MAC_NODE, "mac-main", true));
            }
        } else {
            UnifiedLauncherService service = new UnifiedLauncherService(
                MAC_NODE,
                index,
                graph,
                null,
                (app, dryRun) -> {
                    localCalls.incrementAndGet();
                    return 4242L;
                },
                (targetNodeId, appId, cursorNodeId, cursorDisplayId, dryRun) -> {
                    remoteCalls.incrementAndGet();
                    return Map.of("pid", 9001L, "ok", true);
                }
            );
            Map<String, Object> localResp = service.launch("mac:safari", MAC_NODE, "mac-main", true);
            assertEquals("native_local", localResp.get("route"));
            Map<String, Object> proxyResp = service.launch("win:notepad", MAC_NODE, "mac-main", true);
            assertEquals("auto_proxied", proxyResp.get("route"));
            Map<String, Object> homeOnlyResp = service.launch("win:valorant", MAC_NODE, "mac-main", true);
            assertEquals("native_home_only", homeOnlyResp.get("route"));
            assertThrows(IllegalArgumentException.class, () -> service.launch("unknown:evil", MAC_NODE, "mac-main", true));
        }
    }

    @Test
    void notificationMirrorRedactsSecretsDeduplicatesCapsAt100AndDismisses() throws Exception {
        List<MirroredNotification> delivered = new ArrayList<>();
        NotificationMirrorService service = new NotificationMirrorService(delivered::add);

        MirroredNotification otp = new MirroredNotification(
            "n-otp",
            WIN_NODE,
            "WinPC",
            "Messages",
            "Verification Code 482910",
            "Use OTP 482910 and Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456 or ghp_1234567890abcdef and sk-proj1234567890",
            "normal",
            1000L,
            false,
            false,
            false
        );
        MirroredNotification storedOtp = service.ingest(otp, true);
        assertTrue(storedOtp.redacted());
        assertFalse(storedOtp.title().contains("482910"));
        assertFalse(storedOtp.body().contains("482910"));
        assertFalse(storedOtp.body().contains("eyJhbGci"));
        assertFalse(storedOtp.body().contains("ghp_1234567890abcdef"));
        assertFalse(storedOtp.body().contains("sk-proj1234567890"));
        assertTrue(delivered.isEmpty());

        MirroredNotification pem = new MirroredNotification(
            "n-pem",
            WIN_NODE,
            "WinPC",
            "Terminal",
            "Key alert",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
            "critical",
            1001L,
            false,
            false,
            false
        );
        MirroredNotification storedPem = service.ingest(pem, false);
        assertTrue(storedPem.redacted());
        assertFalse(storedPem.body().contains("MIIEowIBAAKCAQEA"));
        assertEquals(1, delivered.size());

        // Dedup by notificationId
        service.ingest(pem, false);
        assertEquals(1, delivered.size());
        assertEquals(2, service.listActive(false).size());

        // Dismiss
        assertTrue(service.dismiss("n-otp"));
        assertEquals(1, service.listActive(false).size());
        assertEquals(2, service.listActive(true).size());

        // Ring cap at 100
        for (int i = 0; i < 120; i++) {
            service.ingest(new MirroredNotification(
                "ring-" + i,
                MAC_NODE,
                "Mac",
                "Hive",
                "Ping " + i,
                "Hello " + i,
                "low",
                2000L + i,
                false,
                false,
                false
            ), true);
        }
        assertEquals(NotificationMirrorService.MAX_HISTORY, service.listActive(true).size());
    }

    @Test
    void task6bMicroHardeningNodePrefixedAppIdsAndWindowsLnk(@TempDir Path tmp) throws Exception {
        Path appsA = tmp.resolve("apps-a");
        Path appsB = tmp.resolve("apps-b");
        Files.createDirectories(appsA.resolve("Notes.app"));
        Files.createDirectories(appsB.resolve("Notes.app"));

        List<AppEntry> discoveredA = CrossOsAppIndex.discoverLocalApps(MAC_NODE, "Darwin", List.of(appsA));
        List<AppEntry> discoveredB = CrossOsAppIndex.discoverLocalApps(WIN_NODE, "Darwin", List.of(appsB));
        assertEquals(1, discoveredA.size());
        assertEquals(1, discoveredB.size());
        assertTrue(discoveredA.get(0).appId().startsWith(MAC_NODE.substring(0, 8) + ":mac:"));
        assertTrue(discoveredB.get(0).appId().startsWith(WIN_NODE.substring(0, 8) + ":mac:"));
        assertFalse(discoveredA.get(0).appId().equals(discoveredB.get(0).appId()));

        AppEntry winLnk = new AppEntry(
            "win:code-lnk",
            WIN_NODE,
            "Windows",
            "VS Code",
            "C:\\Users\\Public\\Desktop\\VS Code.lnk",
            "app",
            List.of(),
            true
        );
        assertEquals(
            List.of("explorer.exe", "C:\\Users\\Public\\Desktop\\VS Code.lnk"),
            UnifiedLauncherService.buildDirectLaunchCommand(winLnk)
        );
    }
}

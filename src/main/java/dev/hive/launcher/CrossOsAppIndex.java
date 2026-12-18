package dev.hive.launcher;

import dev.hive.security.Security;
import dev.hive.util.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.FileVisitOption;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Thread-safe N-node allowlisted application catalog with deterministic fuzzy search
 * and pure-Java NIO local app discovery.
 */
public final class CrossOsAppIndex {
    public static final int MAX_NODES = 64;
    public static final int MAX_APPS_PER_NODE = 512;

    private static final Pattern DESKTOP_FIELD_CODE_RE = Pattern.compile("%[fFuUdDnNickvm]");
    private static final Pattern NON_ID_CHARS_RE = Pattern.compile("[^A-Za-z0-9._:-]+");

    public record SearchHit(AppEntry app, int score, boolean localToCursor) {
        public SearchHit {
            Objects.requireNonNull(app, "app");
        }

        public Map<String, Object> toMap() {
            Map<String, Object> map = new LinkedHashMap<>();
            map.put("app", app.toMap());
            map.put("score", score);
            map.put("local_to_cursor", localToCursor);
            return map;
        }
    }

    private final Map<String, Map<String, AppEntry>> appsByNode = new LinkedHashMap<>();
    private long revision = 0L;

    public synchronized long getRevision() {
        return revision;
    }

    public synchronized long replaceNodeApps(String nodeId, List<AppEntry> apps) {
        String validNodeId = Security.validateNodeId(nodeId);
        Objects.requireNonNull(apps, "apps");
        if (!appsByNode.containsKey(validNodeId) && appsByNode.size() >= MAX_NODES) {
            throw new IllegalStateException("Maximum node catalog limit reached (" + MAX_NODES + ")");
        }
        if (apps.size() > MAX_APPS_PER_NODE) {
            throw new IllegalArgumentException("Too many apps for node (max " + MAX_APPS_PER_NODE + ")");
        }

        Map<String, AppEntry> deduped = new LinkedHashMap<>();
        for (AppEntry entry : apps) {
            Objects.requireNonNull(entry, "app");
            if (!validNodeId.equals(entry.nodeId())) {
                throw new IllegalArgumentException(
                    "AppEntry node_id mismatch: expected " + validNodeId + ", got " + entry.nodeId()
                );
            }
            deduped.put(entry.appId(), entry);
        }
        appsByNode.put(validNodeId, deduped);
        revision++;
        return revision;
    }

    public synchronized long removeNode(String nodeId) {
        String validNodeId = Security.validateNodeId(nodeId);
        if (appsByNode.remove(validNodeId) != null) {
            revision++;
        }
        return revision;
    }

    public synchronized Optional<AppEntry> findById(String appId) {
        if (appId == null || appId.isBlank()) {
            return Optional.empty();
        }
        String key = appId.trim();
        for (Map<String, AppEntry> nodeApps : appsByNode.values()) {
            AppEntry found = nodeApps.get(key);
            if (found != null) {
                return Optional.of(found);
            }
        }
        return Optional.empty();
    }

    public synchronized List<AppEntry> allAppsSnapshot() {
        List<AppEntry> out = new ArrayList<>();
        for (Map<String, AppEntry> nodeApps : appsByNode.values()) {
            out.addAll(nodeApps.values());
        }
        return List.copyOf(out);
    }

    public synchronized Map<String, Object> toMap() {
        Map<String, Object> nodesMap = new LinkedHashMap<>();
        for (var entry : appsByNode.entrySet()) {
            List<Map<String, Object>> list = new ArrayList<>(entry.getValue().size());
            for (AppEntry app : entry.getValue().values()) {
                list.add(app.toMap());
            }
            nodesMap.put(entry.getKey(), list);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("revision", revision);
        out.put("nodes", nodesMap);
        return out;
    }

    public synchronized List<SearchHit> search(String query, String cursorNodeId, int limit) {
        int effectiveLimit = Math.max(1, Math.min(limit <= 0 ? 20 : limit, 100));
        String normCursor = (cursorNodeId == null || cursorNodeId.isBlank())
            ? ""
            : cursorNodeId.trim().toLowerCase(Locale.ROOT);
        String q = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);

        List<SearchHit> hits = new ArrayList<>();
        for (Map<String, AppEntry> nodeApps : appsByNode.values()) {
            for (AppEntry app : nodeApps.values()) {
                boolean local = !normCursor.isEmpty() && app.nodeId().equals(normCursor);
                if (q.isEmpty()) {
                    int base = local ? 25 : 0;
                    hits.add(new SearchHit(app, base, local));
                    continue;
                }
                int score = scoreEntry(app, q, local);
                if (score > 0) {
                    hits.add(new SearchHit(app, score, local));
                }
            }
        }

        hits.sort(
            Comparator.comparingInt(SearchHit::score).reversed()
                .thenComparing(h -> h.app().displayName().toLowerCase(Locale.ROOT))
                .thenComparing(h -> h.app().appId())
        );

        if (hits.size() > effectiveLimit) {
            return List.copyOf(hits.subList(0, effectiveLimit));
        }
        return List.copyOf(hits);
    }

    private static int scoreEntry(AppEntry app, String q, boolean localToCursor) {
        String nameLower = app.displayName().toLowerCase(Locale.ROOT);
        int nameScore = scoreName(nameLower, q);

        boolean kwMatch = false;
        for (String kw : app.keywords()) {
            if (kw.toLowerCase(Locale.ROOT).contains(q)) {
                kwMatch = true;
                break;
            }
        }
        if (nameScore == 0 && app.appId().toLowerCase(Locale.ROOT).contains(q)) {
            nameScore = 100;
        }
        if (nameScore == 0 && !kwMatch) {
            return 0;
        }

        int total = nameScore;
        if (kwMatch) {
            total += 150;
        }
        if (localToCursor) {
            total += 25;
        }
        return total;
    }

    private static int scoreName(String nameLower, String q) {
        if (nameLower.equals(q)) {
            return 1000;
        }
        if (nameLower.startsWith(q)) {
            return 800;
        }
        if (matchesAcronymOrWordBoundary(nameLower, q)) {
            return 600;
        }
        if (nameLower.contains(q)) {
            return 400;
        }
        return scoreOrderedSubsequence(nameLower, q);
    }

    private static boolean matchesAcronymOrWordBoundary(String nameLower, String q) {
        StringBuilder acronym = new StringBuilder();
        boolean atWordStart = true;
        for (int i = 0; i < nameLower.length(); i++) {
            char ch = nameLower.charAt(i);
            if (!Character.isLetterOrDigit(ch)) {
                atWordStart = true;
                continue;
            }
            if (atWordStart) {
                acronym.append(ch);
                atWordStart = false;
            }
        }
        String acr = acronym.toString();
        if (!acr.isEmpty() && acr.startsWith(q)) {
            return true;
        }
        int idx = 0;
        while (idx < nameLower.length()) {
            boolean isBoundary = idx == 0 || !Character.isLetterOrDigit(nameLower.charAt(idx - 1));
            if (isBoundary && nameLower.startsWith(q, idx)) {
                return true;
            }
            idx++;
        }
        return false;
    }

    private static int scoreOrderedSubsequence(String nameLower, String q) {
        int qi = 0;
        int consecutive = 0;
        int maxConsecutive = 0;
        int prevMatchIdx = -2;
        boolean firstAtStart = false;

        for (int i = 0; i < nameLower.length() && qi < q.length(); i++) {
            if (nameLower.charAt(i) == q.charAt(qi)) {
                if (qi == 0 && i == 0) {
                    firstAtStart = true;
                }
                if (i == prevMatchIdx + 1) {
                    consecutive++;
                } else {
                    consecutive = 1;
                }
                if (consecutive > maxConsecutive) {
                    maxConsecutive = consecutive;
                }
                prevMatchIdx = i;
                qi++;
            }
        }
        if (qi < q.length()) {
            return 0;
        }
        int score = 100 + (maxConsecutive * 40) + (firstAtStart ? 30 : 0);
        return Math.min(350, score);
    }

    public static List<Path> defaultLocalScanDirs() {
        String home = System.getProperty("user.home", "");
        if (Security.isMac()) {
            List<Path> dirs = new ArrayList<>();
            dirs.add(FileSystems.getDefault().getPath("/", "Applications"));
            if (!home.isBlank()) {
                dirs.add(Path.of(home, "Applications"));
            }
            return List.copyOf(dirs);
        }
        if (Security.isWindows()) {
            List<Path> dirs = new ArrayList<>();
            String programData = System.getenv("ProgramData");
            if (programData != null && !programData.isBlank()) {
                dirs.add(Path.of(programData, "Microsoft", "Windows", "Start Menu", "Programs"));
            }
            String appData = System.getenv("APPDATA");
            if (appData != null && !appData.isBlank()) {
                dirs.add(Path.of(appData, "Microsoft", "Windows", "Start Menu", "Programs"));
            }
            return List.copyOf(dirs);
        }
        List<Path> dirs = new ArrayList<>();
        dirs.add(FileSystems.getDefault().getPath("/", "usr", "share", "applications"));
        if (!home.isBlank()) {
            dirs.add(Path.of(home, ".local", "share", "applications"));
        }
        return List.copyOf(dirs);
    }

    public static List<AppEntry> discoverLocalApps(String localNodeId, String osName, List<Path> scanDirs) {
        String validNodeId = Security.validateNodeId(localNodeId);
        String effectiveOs = (osName == null || osName.isBlank()) ? Security.osDisplayName() : osName.trim();
        String osLower = effectiveOs.toLowerCase(Locale.ROOT);
        boolean isMac = osLower.contains("mac") || osLower.contains("darwin");
        boolean isWin = osLower.contains("win");

        Map<String, AppEntry> discovered = new LinkedHashMap<>();
        if (scanDirs == null) {
            return List.of();
        }

        for (Path root : scanDirs) {
            if (root == null || !Files.isDirectory(root)) {
                continue;
            }
            if (discovered.size() >= MAX_APPS_PER_NODE) {
                break;
            }
            try (Stream<Path> stream = Files.walk(root, 2, new FileVisitOption[0])) {
                Iterable<Path> paths = stream::iterator;
                for (Path p : paths) {
                    if (discovered.size() >= MAX_APPS_PER_NODE) {
                        break;
                    }
                    Path fileNamePath = p.getFileName();
                    if (fileNamePath == null) {
                        continue;
                    }
                    String fileName = fileNamePath.toString();
                    String fileLower = fileName.toLowerCase(Locale.ROOT);

                    String nodePrefix = validNodeId.substring(0, 8) + ":";
                    AppEntry entry = null;
                    if (isMac) {
                        if (fileLower.endsWith(".app") && Files.isDirectory(p)) {
                            String display = fileName.substring(0, fileName.length() - 4);
                            entry = buildDiscoveredEntry(
                                nodePrefix + "mac:" + slug(display),
                                validNodeId,
                                effectiveOs,
                                display,
                                p.toAbsolutePath().toString(),
                                "app",
                                List.of("macos", display.toLowerCase(Locale.ROOT))
                            );
                        }
                    } else if (isWin) {
                        if ((fileLower.endsWith(".lnk") || fileLower.endsWith(".exe")) && Files.isRegularFile(p)) {
                            String display = fileName.substring(0, fileName.length() - 4);
                            entry = buildDiscoveredEntry(
                                nodePrefix + "win:" + slug(display),
                                validNodeId,
                                effectiveOs,
                                display,
                                p.toAbsolutePath().toString(),
                                "app",
                                List.of("windows", display.toLowerCase(Locale.ROOT))
                            );
                        }
                    } else {
                        if (fileLower.endsWith(".desktop") && Files.isRegularFile(p)) {
                            entry = parseDesktopEntry(p, validNodeId, effectiveOs);
                        }
                    }

                    if (entry != null) {
                        discovered.putIfAbsent(entry.appId(), entry);
                    }
                }
            } catch (IOException | SecurityException ignored) {
                // Unreadable directory or restricted permissions: skip gracefully
            }
        }
        return List.copyOf(discovered.values());
    }

    private static AppEntry parseDesktopEntry(Path path, String nodeId, String osName) {
        try {
            List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
            boolean inDesktopEntry = false;
            String name = null;
            String exec = null;
            String category = "app";
            List<String> keywords = new ArrayList<>();
            keywords.add("linux");

            for (String rawLine : lines) {
                String line = rawLine.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                if (line.startsWith("[") && line.endsWith("]")) {
                    inDesktopEntry = "[Desktop Entry]".equals(line);
                    continue;
                }
                if (!inDesktopEntry) {
                    continue;
                }
                int eq = line.indexOf('=');
                if (eq <= 0) {
                    continue;
                }
                String key = line.substring(0, eq).trim();
                String val = line.substring(eq + 1).trim();
                switch (key) {
                    case "NoDisplay", "Hidden" -> {
                        if ("true".equalsIgnoreCase(val)) {
                            return null;
                        }
                    }
                    case "Name" -> name = val;
                    case "Exec" -> exec = extractExecutableToken(val);
                    case "Categories" -> {
                        for (String c : val.split(";")) {
                            if (!c.isBlank()) {
                                category = c.trim();
                                break;
                            }
                        }
                    }
                    case "Keywords" -> {
                        for (String kw : val.split(";")) {
                            if (!kw.isBlank()) {
                                keywords.add(kw.trim());
                            }
                        }
                    }
                    default -> {
                    }
                }
            }
            if (name == null || name.isBlank() || exec == null || exec.isBlank()) {
                return null;
            }
            keywords.add(name.toLowerCase(Locale.ROOT));
            String nodePrefix = nodeId.substring(0, 8) + ":";
            return buildDiscoveredEntry(
                nodePrefix + "linux:" + slug(name),
                nodeId,
                osName,
                name,
                exec,
                category,
                keywords
            );
        } catch (IOException | RuntimeException ignored) {
            return null;
        }
    }

    private static AppEntry buildDiscoveredEntry(
        String rawId,
        String nodeId,
        String osName,
        String displayName,
        String launchTarget,
        String category,
        List<String> keywords
    ) {
        try {
            return new AppEntry(rawId, nodeId, osName, displayName, launchTarget, category, keywords, true);
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private static String extractExecutableToken(String rawExec) {
        String cleaned = DESKTOP_FIELD_CODE_RE.matcher(rawExec).replaceAll("").trim();
        if (cleaned.isEmpty()) {
            return "";
        }
        char first = cleaned.charAt(0);
        if (first == '"' || first == '\'') {
            int close = cleaned.indexOf(first, 1);
            if (close > 1) {
                return cleaned.substring(1, close).trim();
            }
            return cleaned.substring(1).trim();
        }
        int ws = 0;
        while (ws < cleaned.length() && !Character.isWhitespace(cleaned.charAt(ws))) {
            ws++;
        }
        return cleaned.substring(0, ws);
    }

    private static String slug(String raw) {
        String cleaned = NON_ID_CHARS_RE.matcher(raw.trim().toLowerCase(Locale.ROOT)).replaceAll("-");
        while (cleaned.startsWith("-")) {
            cleaned = cleaned.substring(1);
        }
        while (cleaned.endsWith("-")) {
            cleaned = cleaned.substring(0, cleaned.length() - 1);
        }
        if (cleaned.isEmpty()) {
            cleaned = "app";
        }
        if (cleaned.length() > 72) {
            cleaned = cleaned.substring(0, 72);
        }
        return cleaned;
    }

    public static List<AppEntry> parseEntriesList(Object raw) {
        if (!(raw instanceof List<?> list)) {
            throw new IllegalArgumentException("apps must be a JSON array");
        }
        if (list.size() > MAX_APPS_PER_NODE) {
            throw new IllegalArgumentException("Too many apps (max " + MAX_APPS_PER_NODE + ")");
        }
        List<AppEntry> entries = new ArrayList<>(list.size());
        for (Object item : list) {
            Map<String, Object> map = Json.asMap(item);
            if (map != null) {
                entries.add(AppEntry.fromMap(map));
            }
        }
        return entries;
    }
}

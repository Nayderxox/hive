package dev.hive.ipc;

import dev.hive.drivers.Drivers;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Resolves the native {@code hive-engine} executable across build, bundle, and PATH locations.
 */
public final class NativeEngineLocator {
    private NativeEngineLocator() {}

    public static Optional<Path> findDefault() {
        return find(null);
    }

    public static Optional<Path> find(Path explicitPath) {
        if (explicitPath != null && isRunnableBinary(explicitPath)) {
            return Optional.of(explicitPath.toAbsolutePath().normalize());
        }

        boolean windows = isWindows();
        String exeName = windows ? "hive-engine.exe" : "hive-engine";
        Path repoRoot = Drivers.resolveRepoRoot().toAbsolutePath().normalize();
        Path cwd = Path.of("").toAbsolutePath().normalize();

        List<Path> candidates = new ArrayList<>();
        addSearchRoots(candidates, repoRoot, exeName);
        if (!cwd.equals(repoRoot)) {
            addSearchRoots(candidates, cwd, exeName);
        }

        for (Path candidate : candidates) {
            if (isRunnableBinary(candidate)) {
                return Optional.of(candidate.toAbsolutePath().normalize());
            }
        }

        String pathEnv = System.getenv("PATH");
        if (pathEnv != null && !pathEnv.isBlank()) {
            for (String dir : pathEnv.split(File.pathSeparator)) {
                if (dir == null || dir.isBlank()) {
                    continue;
                }
                Path candidate = Path.of(dir.trim()).resolve(exeName);
                if (isRunnableBinary(candidate)) {
                    return Optional.of(candidate.toAbsolutePath().normalize());
                }
            }
        }

        return Optional.empty();
    }

    private static void addSearchRoots(List<Path> candidates, Path root, String exeName) {
        candidates.add(root.resolve("native").resolve("build").resolve(exeName));
        candidates.add(root.resolve("native").resolve("build").resolve("Release").resolve(exeName));
        candidates.add(root.resolve("native").resolve("build").resolve("Debug").resolve(exeName));
        candidates.add(root.resolve("bin").resolve(exeName));
    }

    private static boolean isRunnableBinary(Path path) {
        if (!Files.isRegularFile(path)) {
            return false;
        }
        return isWindows() || Files.isExecutable(path);
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }
}

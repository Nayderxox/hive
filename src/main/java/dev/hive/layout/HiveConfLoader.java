package dev.hive.layout;

import dev.hive.security.SecureFiles;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Safe owner-only loader and initializer for {@code ~/.hive/hive.conf}.
 */
public final class HiveConfLoader {
    public static final int MAX_CONF_BYTES = 65536;

    private HiveConfLoader() {}

    public static Path defaultConfPath() {
        return Path.of(System.getProperty("user.home", "."), ".hive", "hive.conf")
            .toAbsolutePath()
            .normalize();
    }

    public static String defaultTemplate() {
        return """
            # Project Hive layout configuration (~/.hive/hive.conf)
            $mainMod = SUPER

            general {
                layout = dwindle
                gaps_in = 5
                gaps_out = 10
                border_size = 2
                col.active_border = rgba(33ccffee)
                col.inactive_border = rgba(595959aa)
            }

            dwindle {
                pseudotile = false
                preserve_split = true
                smart_split = false
                default_split_ratio = 1.0
                force_split = 0
            }

            master {
                mfact = 0.55
                new_status = slave
                orientation = left
            }

            animations {
                enabled = true
                bezier = overshot, 0.05, 0.9, 0.1, 1.05
                animation = windows, 1, 2.5, overshot
            }

            bind = $mainMod, H, movefocus, l
            bind = $mainMod, L, movefocus, r
            bind = $mainMod, K, movefocus, u
            bind = $mainMod, J, movefocus, d
            bind = $mainMod SHIFT, H, movewindow, l
            bind = $mainMod SHIFT, L, movewindow, r
            bind = $mainMod, 1, workspace, 1
            bind = $mainMod, 2, workspace, 2
            bind = $mainMod, V, togglefloating
            bind = $mainMod, F, fullscreen
            """;
    }

    public static String load(Path path) throws IOException {
        return load(path, false);
    }

    public static String load(Path path, boolean createDefaultIfMissing) throws IOException {
        Objects.requireNonNull(path, "path");
        Path normalized = path.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(normalized)) {
            throw new SecurityException("Refusing to load hive.conf from symbolic link: " + normalized);
        }
        if (!Files.exists(normalized, LinkOption.NOFOLLOW_LINKS)) {
            if (!createDefaultIfMissing) {
                throw new IOException("hive.conf does not exist: " + normalized);
            }
            Path parent = SecureFiles.resolveParentDir(normalized);
            SecureFiles.ensureOwnerOnlyDirectory(parent);
            String template = defaultTemplate();
            SecureFiles.writeOwnerOnlyAtomic(normalized, template);
            return template;
        }
        if (!Files.isRegularFile(normalized, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("hive.conf path is not a regular file: " + normalized);
        }
        long size = Files.size(normalized);
        if (size > MAX_CONF_BYTES) {
            throw new IOException("hive.conf exceeds maximum size of " + MAX_CONF_BYTES + " bytes");
        }
        byte[] bytes = Files.readAllBytes(normalized);
        if (bytes.length > MAX_CONF_BYTES) {
            throw new IOException("hive.conf exceeds maximum size of " + MAX_CONF_BYTES + " bytes");
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }
}

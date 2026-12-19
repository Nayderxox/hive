package dev.hive.mesh;

import dev.hive.security.Security;
import java.awt.GraphicsConfiguration;
import java.awt.GraphicsDevice;
import java.awt.GraphicsEnvironment;
import java.awt.Rectangle;
import java.awt.Toolkit;
import java.awt.geom.AffineTransform;
import java.util.ArrayList;
import java.util.List;

/**
 * Discovers physical monitors via AWT {@link GraphicsEnvironment} with a safe headless fallback.
 */
public final class MonitorDiscovery {
    private static final double MM_PER_INCH = 25.4;
    private static final double DEFAULT_DPI = 96.0;

    private MonitorDiscovery() {}

    public static List<MonitorRect> discoverLocalMonitors(String nodeId, String fallbackName) {
        String validNodeId = Security.validateNodeId(nodeId);
        String safeName = Security.sanitizeNodeName(fallbackName, "Display");
        if (GraphicsEnvironment.isHeadless()) {
            return List.of(defaultFallbackMonitor(validNodeId, safeName));
        }
        try {
            GraphicsEnvironment ge = GraphicsEnvironment.getLocalGraphicsEnvironment();
            GraphicsDevice[] devices = ge.getScreenDevices();
            if (devices == null || devices.length == 0) {
                return List.of(defaultFallbackMonitor(validNodeId, safeName));
            }
            GraphicsDevice primaryDev = ge.getDefaultScreenDevice();
            int baseDpi = resolveScreenDpi();
            Rectangle primaryBounds = primaryDev != null && primaryDev.getDefaultConfiguration() != null
                ? primaryDev.getDefaultConfiguration().getBounds()
                : new Rectangle(0, 0, 1920, 1080);

            List<MonitorRect> out = new ArrayList<>(devices.length);
            for (int i = 0; i < devices.length; i++) {
                GraphicsDevice dev = devices[i];
                GraphicsConfiguration gc = dev.getDefaultConfiguration();
                Rectangle bounds = gc != null ? gc.getBounds() : new Rectangle(0, 0, 1920, 1080);
                double scale = 1.0;
                if (gc != null) {
                    AffineTransform tx = gc.getDefaultTransform();
                    if (tx != null && tx.getScaleX() > 0.1 && tx.getScaleX() <= 8.0) {
                        scale = tx.getScaleX();
                    }
                }
                int refresh = 60;
                if (dev.getDisplayMode() != null) {
                    int rate = dev.getDisplayMode().getRefreshRate();
                    if (rate > 0 && rate <= 500) {
                        refresh = rate;
                    }
                }
                double effectiveDpi = Math.max(48.0, baseDpi * scale);
                double physW = Math.max(50.0, (bounds.width / effectiveDpi) * MM_PER_INCH);
                double physH = Math.max(50.0, (bounds.height / effectiveDpi) * MM_PER_INCH);
                double originMmX = ((bounds.x - primaryBounds.x) / effectiveDpi) * MM_PER_INCH;
                double originMmY = ((bounds.y - primaryBounds.y) / effectiveDpi) * MM_PER_INCH;
                boolean isPrimary = dev == primaryDev || (primaryDev == null && i == 0);
                out.add(new MonitorRect(
                    validNodeId,
                    "display-" + (i + 1),
                    safeName + "-" + (i + 1),
                    bounds.x,
                    bounds.y,
                    Math.max(1, bounds.width),
                    Math.max(1, bounds.height),
                    originMmX,
                    originMmY,
                    physW,
                    physH,
                    scale,
                    refresh,
                    isPrimary,
                    false
                ));
            }
            return List.copyOf(out);
        } catch (Throwable ignored) {
            return List.of(defaultFallbackMonitor(validNodeId, safeName));
        }
    }

    private static int resolveScreenDpi() {
        try {
            int dpi = Toolkit.getDefaultToolkit().getScreenResolution();
            return dpi >= 48 && dpi <= 600 ? dpi : (int) DEFAULT_DPI;
        } catch (Throwable ignored) {
            return (int) DEFAULT_DPI;
        }
    }

    private static MonitorRect defaultFallbackMonitor(String nodeId, String name) {
        return new MonitorRect(
            nodeId,
            "display-1",
            name,
            0,
            0,
            1920,
            1080,
            0.0,
            0.0,
            597.0,
            336.0,
            1.0,
            60,
            true,
            false
        );
    }
}

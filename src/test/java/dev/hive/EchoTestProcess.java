package dev.hive;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/** Cross-platform subprocess helper for testing {@link dev.hive.util.ProcessUtil}. */
public final class EchoTestProcess {
    private EchoTestProcess() {}

    public static void main(String[] args) throws Exception {
        String mode = args.length > 0 ? args[0] : "echo";
        switch (mode) {
            case "echo" -> copyAll(System.in, System.out);
            case "flood" -> {
                byte[] block = "X".repeat(8192).getBytes(StandardCharsets.US_ASCII);
                for (int i = 0; i < 64; i++) {
                    System.out.write(block);
                }
                System.out.flush();
            }
            case "sleep" -> Thread.sleep(30_000L);
            default -> throw new IllegalArgumentException("Unknown mode: " + mode);
        }
    }

    private static void copyAll(InputStream in, OutputStream out) throws IOException {
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) >= 0) {
            out.write(buf, 0, n);
            out.flush();
        }
    }
}

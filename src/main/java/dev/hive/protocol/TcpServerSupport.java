package dev.hive.protocol;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Shared {@link AutoCloseable} TCP accept loop with per-IP limiting and active socket tracking
 * so shutdown tears down both the listening socket and in-flight connections cleanly.
 */
final class TcpServerSupport implements AutoCloseable {
    @FunctionalInterface
    interface ConnectionHandler {
        void handle(Socket conn, String peerIp);
    }

    private final String name;
    private final String bindHost;
    private final int backlog;
    private final PerIpLimiter limiter;
    private final ConnectionHandler connectionHandler;
    private final Set<Socket> activeSockets = ConcurrentHashMap.newKeySet();

    private volatile int port;
    private volatile boolean stopped;
    private volatile ServerSocket serverSocket;
    private volatile Thread acceptThread;

    TcpServerSupport(
        String name,
        String bindHost,
        int port,
        int backlog,
        int maxConcurrent,
        int maxPerIp,
        ConnectionHandler connectionHandler
    ) {
        this.name = Objects.requireNonNull(name, "name");
        this.bindHost = Objects.requireNonNull(bindHost, "bindHost");
        this.port = port;
        this.backlog = backlog;
        this.limiter = new PerIpLimiter(maxConcurrent, maxPerIp);
        this.connectionHandler = Objects.requireNonNull(connectionHandler, "connectionHandler");
    }

    int getPort() {
        return port;
    }

    synchronized int start() throws IOException {
        if (serverSocket != null && !serverSocket.isClosed()) {
            return port;
        }
        ServerSocket ss = new ServerSocket();
        ss.setReuseAddress(true);
        try {
            ss.bind(new InetSocketAddress(InetAddress.getByName(bindHost), port), backlog);
        } catch (IOException | RuntimeException e) {
            try {
                ss.close();
            } catch (IOException ignored) {
                // Best-effort close on bind failure
            }
            throw e;
        }
        ss.setSoTimeout(500);
        this.serverSocket = ss;
        this.port = ss.getLocalPort();
        this.stopped = false;
        this.acceptThread = Thread.ofPlatform().daemon(true).name(name).start(() -> serveLoop(ss));
        return this.port;
    }

    private void serveLoop(ServerSocket ss) {
        while (!stopped) {
            try {
                Socket conn = ss.accept();
                String peerIp = conn.getInetAddress() != null ? conn.getInetAddress().getHostAddress() : "";
                if (!limiter.acquire(peerIp)) {
                    closeQuietly(conn);
                    continue;
                }
                activeSockets.add(conn);
                Thread.ofVirtual().name(name + "-conn").start(() -> {
                    try (conn) {
                        connectionHandler.handle(conn, peerIp);
                    } catch (IOException ignored) {
                        // Connection closed
                    } finally {
                        activeSockets.remove(conn);
                        limiter.release(peerIp);
                    }
                });
            } catch (SocketTimeoutException ignored) {
                // Periodic stop check
            } catch (IOException e) {
                if (!stopped) {
                    break;
                }
            }
        }
    }

    synchronized void stop() {
        stopped = true;
        ServerSocket ss = this.serverSocket;
        this.serverSocket = null;
        if (ss != null) {
            try {
                ss.close();
            } catch (IOException ignored) {
                // Best-effort close
            }
        }
        for (Socket sock : activeSockets) {
            closeQuietly(sock);
        }
        activeSockets.clear();
        Thread t = this.acceptThread;
        this.acceptThread = null;
        if (t != null) {
            t.interrupt();
            try {
                t.join(1000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    @Override
    public void close() {
        stop();
    }

    static void closeQuietly(Socket sock) {
        if (sock != null) {
            try {
                sock.close();
            } catch (IOException ignored) {
                // Best-effort close
            }
        }
    }
}

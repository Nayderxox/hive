package dev.hive.protocol;

import dev.hive.security.Security;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Shared {@link AutoCloseable} TCP accept loop with literal bind-address validation,
 * accept-time private-LAN peer admission filtering, per-IP connection limiting, and
 * active socket tracking so shutdown tears down listening and in-flight sockets cleanly.
 */
final class TcpServerSupport implements AutoCloseable {
    private static final int INITIAL_SOCKET_READ_TIMEOUT_MS = 15_000;

    @FunctionalInterface
    interface ConnectionHandler {
        void handle(Socket conn, String peerIp);
    }

    private final String name;
    private final InetAddress bindAddress;
    private final String bindHost;
    private final int backlog;
    private final PerIpLimiter limiter;
    private final ConnectionHandler connectionHandler;
    private final boolean enforceLanPeerFilter;
    private final boolean allowLoopbackPeers;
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
        this(
            name,
            bindHost,
            port,
            backlog,
            maxConcurrent,
            maxPerIp,
            connectionHandler,
            true,
            Security.parseLiteralBindAddress(bindHost, true).isLoopbackAddress()
        );
    }

    TcpServerSupport(
        String name,
        String bindHost,
        int port,
        int backlog,
        int maxConcurrent,
        int maxPerIp,
        boolean allowLoopbackPeers,
        ConnectionHandler connectionHandler
    ) {
        this(
            name,
            bindHost,
            port,
            backlog,
            maxConcurrent,
            maxPerIp,
            connectionHandler,
            true,
            allowLoopbackPeers
        );
    }

    TcpServerSupport(
        String name,
        String bindHost,
        int port,
        int backlog,
        int maxConcurrent,
        int maxPerIp,
        ConnectionHandler connectionHandler,
        boolean enforceLanPeerFilter,
        boolean allowLoopbackPeers
    ) {
        this.name = Objects.requireNonNull(name, "name");
        this.bindAddress = Security.parseLiteralBindAddress(bindHost, true);
        this.bindHost = this.bindAddress.isAnyLocalAddress()
            ? (this.bindAddress instanceof Inet6Address ? "::" : "0.0.0.0")
            : this.bindAddress.getHostAddress();
        this.port = port;
        this.backlog = backlog;
        this.limiter = new PerIpLimiter(maxConcurrent, maxPerIp);
        this.connectionHandler = Objects.requireNonNull(connectionHandler, "connectionHandler");
        this.enforceLanPeerFilter = enforceLanPeerFilter;
        this.allowLoopbackPeers = allowLoopbackPeers;
    }

    int getPort() {
        return port;
    }

    String getBindHost() {
        return bindHost;
    }

    boolean isWildcardBind() {
        return bindAddress.isAnyLocalAddress();
    }

    boolean isPeerAllowed(String peerIp) {
        return !enforceLanPeerFilter || Security.isAllowedPeerAddress(peerIp, allowLoopbackPeers);
    }

    synchronized int start() throws IOException {
        if (serverSocket != null && !serverSocket.isClosed()) {
            return port;
        }
        ServerSocket ss = new ServerSocket();
        ss.setReuseAddress(true);
        try {
            ss.bind(new InetSocketAddress(bindAddress, port), backlog);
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
                if (!isPeerAllowed(peerIp)) {
                    closeQuietly(conn);
                    continue;
                }
                if (!limiter.acquire(peerIp)) {
                    closeQuietly(conn);
                    continue;
                }
                try {
                    conn.setSoTimeout(INITIAL_SOCKET_READ_TIMEOUT_MS);
                } catch (IOException e) {
                    limiter.release(peerIp);
                    closeQuietly(conn);
                    continue;
                }
                activeSockets.add(conn);
                try {
                    Thread.ofVirtual().name(name + "-conn").start(() -> {
                        try (conn) {
                            connectionHandler.handle(conn, peerIp);
                        } catch (IOException | RuntimeException ignored) {
                            // Connection closed or rejected
                        } finally {
                            activeSockets.remove(conn);
                            limiter.release(peerIp);
                        }
                    });
                } catch (RuntimeException e) {
                    activeSockets.remove(conn);
                    limiter.release(peerIp);
                    closeQuietly(conn);
                }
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

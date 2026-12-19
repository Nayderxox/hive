#include "unix_ipc_client.hpp"

#include <chrono>
#include <cstring>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <afunix.h>
#include <process.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace hive::ipc {

namespace {

constexpr size_t kMaxUnixPathBytes = 96;

int remaining_ms(std::chrono::steady_clock::time_point deadline) {
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    return ms <= 0 ? 1 : static_cast<int>(ms);
}

}  // namespace

UnixIpcClient::~UnixIpcClient() {
    close_socket();
}

bool UnixIpcClient::is_connected() const {
#ifdef _WIN32
    return sock_ != static_cast<uintptr_t>(INVALID_SOCKET);
#else
    return fd_ >= 0;
#endif
}

uintptr_t UnixIpcClient::native_handle() const {
#ifdef _WIN32
    return sock_;
#else
    return fd_ >= 0 ? static_cast<uintptr_t>(fd_) : ~uintptr_t{0};
#endif
}

void UnixIpcClient::close_socket() {
#ifdef _WIN32
    if (sock_ != static_cast<uintptr_t>(INVALID_SOCKET)) {
        closesocket(static_cast<SOCKET>(sock_));
        sock_ = static_cast<uintptr_t>(INVALID_SOCKET);
    }
    if (wsa_initialized_) {
        WSACleanup();
        wsa_initialized_ = false;
    }
#else
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
#endif
}

bool UnixIpcClient::connect_unix(const std::string& sock_path) {
    close_socket();
    if (sock_path.empty() || sock_path.size() > kMaxUnixPathBytes) {
        return false;
    }

#ifdef _WIN32
    WSADATA wsa_data{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        return false;
    }
    wsa_initialized_ = true;

    SOCKET s = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) {
        close_socket();
        return false;
    }

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof(addr.sun_path)) {
        closesocket(s);
        close_socket();
        return false;
    }
    std::memcpy(addr.sun_path, sock_path.data(), sock_path.size());
    addr.sun_path[sock_path.size()] = '\0';

    if (::connect(s, reinterpret_cast<const sockaddr*>(&addr), static_cast<int>(sizeof(addr))) == SOCKET_ERROR) {
        closesocket(s);
        close_socket();
        return false;
    }
    u_long non_blocking = 1;
    ioctlsocket(s, FIONBIO, &non_blocking);
    sock_ = static_cast<uintptr_t>(s);
    return true;
#else
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof(addr.sun_path)) {
        ::close(fd);
        return false;
    }
    std::memcpy(addr.sun_path, sock_path.data(), sock_path.size());
    addr.sun_path[sock_path.size()] = '\0';

    if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), static_cast<socklen_t>(sizeof(addr))) < 0) {
        ::close(fd);
        return false;
    }

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    fd_ = fd;
    return true;
#endif
}

bool UnixIpcClient::write_exact(const uint8_t* data, size_t len, int timeout_ms) {
    if (!is_connected()) {
        return false;
    }
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 1);
    size_t sent_total = 0;

    while (sent_total < len) {
#ifdef _WIN32
        WSAPOLLFD pfd{};
        pfd.fd = static_cast<SOCKET>(sock_);
        pfd.events = POLLWRNORM;
        int wait_ms = timeout_ms < 0 ? -1 : remaining_ms(deadline);
        if (wait_ms == 0) {
            return false;
        }
        int pr = WSAPoll(&pfd, 1, wait_ms);
        if (pr <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            return false;
        }
        int n = ::send(
            static_cast<SOCKET>(sock_),
            reinterpret_cast<const char*>(data + sent_total),
            static_cast<int>(len - sent_total),
            0
        );
        if (n == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK) {
                continue;
            }
            return false;
        }
        if (n <= 0) {
            return false;
        }
        sent_total += static_cast<size_t>(n);
#else
        pollfd pfd{};
        pfd.fd = fd_;
        pfd.events = POLLOUT;
        int wait_ms = timeout_ms < 0 ? -1 : remaining_ms(deadline);
        if (wait_ms == 0) {
            return false;
        }
        int pr = ::poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (pr == 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            return false;
        }
        ssize_t n = ::send(fd_, data + sent_total, len - sent_total, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        sent_total += static_cast<size_t>(n);
#endif
    }
    return true;
}

bool UnixIpcClient::read_exact(uint8_t* data, size_t len, int timeout_ms) {
    if (!is_connected()) {
        return false;
    }
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms > 0 ? timeout_ms : 1);
    size_t read_total = 0;

    while (read_total < len) {
#ifdef _WIN32
        WSAPOLLFD pfd{};
        pfd.fd = static_cast<SOCKET>(sock_);
        pfd.events = POLLRDNORM;
        int wait_ms = timeout_ms < 0 ? -1 : remaining_ms(deadline);
        if (wait_ms == 0) {
            return false;
        }
        int pr = WSAPoll(&pfd, 1, wait_ms);
        if (pr <= 0) {
            return false;
        }
        int n = ::recv(
            static_cast<SOCKET>(sock_),
            reinterpret_cast<char*>(data + read_total),
            static_cast<int>(len - read_total),
            0
        );
        if (n == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        read_total += static_cast<size_t>(n);
#else
        pollfd pfd{};
        pfd.fd = fd_;
        pfd.events = POLLIN;
        int wait_ms = timeout_ms < 0 ? -1 : remaining_ms(deadline);
        if (wait_ms == 0) {
            return false;
        }
        int pr = ::poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (pr == 0) {
            return false;
        }
        ssize_t n = ::recv(fd_, data + read_total, len - read_total, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return false;
        }
        read_total += static_cast<size_t>(n);
#endif
    }
    return true;
}

bool UnixIpcClient::send_frame(const IpcFrame& frame, int timeout_ms) {
    std::vector<uint8_t> raw;
    if (!serialize_frame(frame, raw)) {
        return false;
    }
    std::lock_guard<std::mutex> lock(send_mutex_);
    return write_exact(raw.data(), raw.size(), timeout_ms);
}

bool UnixIpcClient::recv_frame(IpcFrame& out, int timeout_ms) {
    uint8_t hdr_bytes[kHeaderLen]{};
    if (!read_exact(hdr_bytes, kHeaderLen, timeout_ms)) {
        return false;
    }
    IpcHeader hdr{};
    if (!decode_header(hdr_bytes, hdr)) {
        return false;
    }
    out.type = hdr.type;
    out.flags = hdr.flags;
    out.payload.resize(hdr.length);
    if (hdr.length > 0 && !read_exact(out.payload.data(), hdr.length, timeout_ms)) {
        return false;
    }
    return true;
}

uint32_t current_pid() {
#ifdef _WIN32
    return static_cast<uint32_t>(_getpid());
#else
    return static_cast<uint32_t>(::getpid());
#endif
}

}  // namespace hive::ipc

#pragma once

#include "ipc_frame.hpp"
#include <cstdint>
#include <mutex>
#include <string>

namespace hive::ipc {

class UnixIpcClient {
public:
    UnixIpcClient() = default;
    ~UnixIpcClient();

    UnixIpcClient(const UnixIpcClient&) = delete;
    UnixIpcClient& operator=(const UnixIpcClient&) = delete;

    bool connect_unix(const std::string& sock_path);
    bool send_frame(const IpcFrame& frame, int timeout_ms);
    bool recv_frame(IpcFrame& out, int timeout_ms);
    void close_socket();
    bool is_connected() const;
    uintptr_t native_handle() const;

private:
    bool write_exact(const uint8_t* data, size_t len, int timeout_ms);
    bool read_exact(uint8_t* data, size_t len, int timeout_ms);

    std::mutex send_mutex_;
#ifdef _WIN32
    uintptr_t sock_ = ~uintptr_t{0};
    bool wsa_initialized_ = false;
#else
    int fd_ = -1;
#endif
};

uint32_t current_pid();

}  // namespace hive::ipc

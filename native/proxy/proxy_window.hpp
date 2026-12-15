#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace hive::proxy {

inline constexpr size_t kMaxProxyWindows = 64;
inline constexpr size_t kMaxWindowTitleLen = 128;
inline constexpr uint32_t kMinProxyWindowWidth = 64;
inline constexpr uint32_t kMaxProxyWindowWidth = 7680;
inline constexpr uint32_t kMinProxyWindowHeight = 64;
inline constexpr uint32_t kMaxProxyWindowHeight = 4320;

struct ProxyWindowSpec {
    std::string window_id;
    std::string owner_node_id;
    std::string title;
    int32_t x = 0;
    int32_t y = 0;
    uint32_t width = 640;
    uint32_t height = 480;
    uint32_t dpi_scale_milli = 1000;
    bool chroma444_enabled = false;
    bool visible = true;
    bool focused = true;
    bool dry_run = true;
};

struct ProxyWindowUpdate {
    std::string window_id;
    int32_t x = 0;
    int32_t y = 0;
    uint32_t width = 640;
    uint32_t height = 480;
    bool visible = true;
    bool focused = true;
    bool present_frame = false;
    uint64_t frame_pts_us = 0;
};

struct ProxyWindowInfo {
    std::string window_id;
    std::string owner_node_id;
    std::string title;
    uint64_t native_handle_id = 0;
    int32_t x = 0;
    int32_t y = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t dpi_scale_milli = 1000;
    bool visible = true;
    bool focused = true;
    bool chroma444_enabled = false;
    bool dry_run = true;
    std::string backend;
    uint64_t frames_presented = 0;
    uint64_t last_pts_us = 0;
};

struct ProxyWindowCapabilities {
    std::string platform;
    std::string backend;
    bool gpu_compositor_available = false;
    bool chroma444_shader_ready = false;
    bool sip_safe = true;
    size_t max_proxy_windows = kMaxProxyWindows;
    std::string notes;
};

std::string sanitize_window_title(std::string_view title);
bool validate_proxy_window_spec(const ProxyWindowSpec& spec, std::string& err);
ProxyWindowCapabilities probe_proxy_window_capabilities();

namespace detail {

class ProxyWindowBackend {
public:
    virtual ~ProxyWindowBackend() = default;

    virtual ProxyWindowCapabilities probe_capabilities() const = 0;

    virtual bool create_window(
        const ProxyWindowSpec& spec,
        uint64_t& out_handle_id,
        std::string& out_backend,
        std::string& out_err
    ) = 0;

    virtual bool update_window(
        const ProxyWindowUpdate& upd,
        uint64_t native_handle_id,
        std::string& out_err
    ) = 0;

    virtual void destroy_window(std::string_view window_id, uint64_t native_handle_id) = 0;
};

std::unique_ptr<ProxyWindowBackend> create_platform_proxy_window_backend();

}  // namespace detail

class ProxyWindowManager {
public:
    ProxyWindowManager();
    explicit ProxyWindowManager(std::unique_ptr<detail::ProxyWindowBackend> backend);
    ~ProxyWindowManager();

    ProxyWindowManager(const ProxyWindowManager&) = delete;
    ProxyWindowManager& operator=(const ProxyWindowManager&) = delete;

    bool create(const ProxyWindowSpec& spec, ProxyWindowInfo& out, std::string& err);
    bool update(const ProxyWindowUpdate& upd, ProxyWindowInfo& out, std::string& err);
    bool destroy(std::string_view window_id);
    size_t destroy_by_owner(std::string_view owner_node_id);
    void destroy_all();

    std::vector<ProxyWindowInfo> list() const;
    bool find(std::string_view window_id, ProxyWindowInfo& out) const;
    ProxyWindowCapabilities probe_capabilities() const;

private:
    std::unique_ptr<detail::ProxyWindowBackend> backend_;
    mutable std::mutex mu_;
    std::vector<ProxyWindowInfo> windows_;
};

}  // namespace hive::proxy

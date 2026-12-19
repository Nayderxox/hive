#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace hive::proxy {

inline constexpr size_t kMaxVirtualDisplays = 8;
inline constexpr size_t kMaxDisplayKeyLen = 64;
inline constexpr uint32_t kMinWidthPx = 320;
inline constexpr uint32_t kMaxWidthPx = 7680;
inline constexpr uint32_t kMinHeightPx = 240;
inline constexpr uint32_t kMaxHeightPx = 4320;
inline constexpr uint32_t kMinDpiScaleMilli = 500;
inline constexpr uint32_t kMaxDpiScaleMilli = 4000;
inline constexpr uint32_t kMinRefreshHz = 24;
inline constexpr uint32_t kMaxRefreshHz = 240;

struct VirtualDisplaySpec {
    std::string display_key;
    std::string target_node_id;
    uint32_t width_px = 1920;
    uint32_t height_px = 1080;
    uint32_t dpi_scale_milli = 1000;
    uint32_t refresh_hz = 60;
    bool hidpi = false;
    bool dry_run = true;
};

struct ComputedDisplayMode {
    uint32_t pixel_width = 0;
    uint32_t pixel_height = 0;
    uint32_t logical_width = 0;
    uint32_t logical_height = 0;
    uint32_t dpi_scale_milli = 1000;
    uint32_t refresh_hz = 60;
    bool hidpi = false;
    double physical_width_mm = 0.0;
    double physical_height_mm = 0.0;
};

struct VirtualDisplayInfo {
    std::string display_key;
    std::string target_node_id;
    uint32_t os_display_id = 0;
    uint32_t pixel_width = 0;
    uint32_t pixel_height = 0;
    uint32_t logical_width = 0;
    uint32_t logical_height = 0;
    uint32_t dpi_scale_milli = 1000;
    uint32_t refresh_hz = 60;
    bool hidpi = false;
    bool dry_run = true;
    bool active = false;
    std::string backend;
};

struct VirtualDisplayCapabilities {
    std::string platform;
    std::string backend;
    bool supported = false;
    bool iddcx_available = false;
    bool direct_wgc_capture_supported = false;
    bool sip_safe = true;
    size_t max_virtual_displays = kMaxVirtualDisplays;
    std::string notes;
};

bool is_valid_proxy_label(std::string_view label, size_t max_len = kMaxDisplayKeyLen);
bool validate_virtual_display_spec(const VirtualDisplaySpec& spec);
bool compute_virtual_display_mode(const VirtualDisplaySpec& spec, ComputedDisplayMode& out);

// Non-blocking capability probe with zero OS side effects.
VirtualDisplayCapabilities probe_virtual_display_capabilities();

namespace detail {

class VirtualDisplayBackend {
public:
    virtual ~VirtualDisplayBackend() = default;

    virtual VirtualDisplayCapabilities probe_capabilities() const = 0;

    virtual bool create_display(
        const VirtualDisplaySpec& spec,
        const ComputedDisplayMode& mode,
        uint32_t& out_os_display_id,
        std::string& out_backend,
        std::string& out_err
    ) = 0;

    virtual void destroy_display(std::string_view display_key, uint32_t os_display_id) = 0;
};

std::unique_ptr<VirtualDisplayBackend> create_platform_virtual_display_backend();

}  // namespace detail

class VirtualDisplayManager {
public:
    VirtualDisplayManager();
    explicit VirtualDisplayManager(std::unique_ptr<detail::VirtualDisplayBackend> backend);
    ~VirtualDisplayManager();

    VirtualDisplayManager(const VirtualDisplayManager&) = delete;
    VirtualDisplayManager& operator=(const VirtualDisplayManager&) = delete;

    bool create(const VirtualDisplaySpec& spec, VirtualDisplayInfo& out, std::string& err);
    bool destroy(std::string_view display_key);
    void destroy_all();

    std::vector<VirtualDisplayInfo> list() const;
    bool find(std::string_view display_key, VirtualDisplayInfo& out) const;
    VirtualDisplayCapabilities probe_capabilities() const;

private:
    std::unique_ptr<detail::VirtualDisplayBackend> backend_;
    mutable std::mutex mu_;
    std::vector<VirtualDisplayInfo> displays_;
};

}  // namespace hive::proxy

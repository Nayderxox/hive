#include "virtual_display.hpp"

#include <algorithm>
#include <cctype>
#include <utility>

namespace hive::proxy {

namespace {

uint32_t round_to_even_clamped(uint32_t px, uint32_t max_px) {
    const uint32_t even = (px + 1U) & ~1U;
    return std::min(even, max_px);
}

uint32_t compute_logical_dim(uint32_t pixel_dim, uint32_t dpi_scale_milli) {
    const uint64_t scaled = (static_cast<uint64_t>(pixel_dim) * 1000ULL + (dpi_scale_milli / 2ULL)) / dpi_scale_milli;
    return static_cast<uint32_t>(std::max<uint64_t>(1ULL, scaled));
}

}  // namespace

bool is_valid_proxy_label(std::string_view label, size_t max_len) {
    if (label.empty() || label.size() > max_len) {
        return false;
    }
    for (unsigned char ch : label) {
        if (ch <= 0x20U || ch == 0x7FU || ch == '"' || ch == '\'' || ch == '\\') {
            return false;
        }
        if (std::isspace(ch) != 0) {
            return false;
        }
    }
    return true;
}

bool validate_virtual_display_spec(const VirtualDisplaySpec& spec) {
    if (!is_valid_proxy_label(spec.display_key, kMaxDisplayKeyLen)) {
        return false;
    }
    if (!is_valid_proxy_label(spec.target_node_id, kMaxDisplayKeyLen)) {
        return false;
    }
    if (spec.width_px < kMinWidthPx || spec.width_px > kMaxWidthPx) {
        return false;
    }
    if (spec.height_px < kMinHeightPx || spec.height_px > kMaxHeightPx) {
        return false;
    }
    if (spec.dpi_scale_milli < kMinDpiScaleMilli || spec.dpi_scale_milli > kMaxDpiScaleMilli) {
        return false;
    }
    if (spec.refresh_hz < kMinRefreshHz || spec.refresh_hz > kMaxRefreshHz) {
        return false;
    }
    return true;
}

bool compute_virtual_display_mode(const VirtualDisplaySpec& spec, ComputedDisplayMode& out) {
    if (!validate_virtual_display_spec(spec)) {
        return false;
    }

    const uint32_t even_w = round_to_even_clamped(spec.width_px, kMaxWidthPx);
    const uint32_t even_h = round_to_even_clamped(spec.height_px, kMaxHeightPx);
    const uint32_t logical_w = compute_logical_dim(even_w, spec.dpi_scale_milli);
    const uint32_t logical_h = compute_logical_dim(even_h, spec.dpi_scale_milli);

    const double effective_dpi = 96.0 * (static_cast<double>(spec.dpi_scale_milli) / 1000.0);
    const double phys_w_mm = std::max(1.0, (static_cast<double>(even_w) / effective_dpi) * 25.4);
    const double phys_h_mm = std::max(1.0, (static_cast<double>(even_h) / effective_dpi) * 25.4);

    out.pixel_width = even_w;
    out.pixel_height = even_h;
    out.logical_width = logical_w;
    out.logical_height = logical_h;
    out.dpi_scale_milli = spec.dpi_scale_milli;
    out.refresh_hz = spec.refresh_hz;
    out.hidpi = spec.hidpi || (spec.dpi_scale_milli >= 1500U);
    out.physical_width_mm = phys_w_mm;
    out.physical_height_mm = phys_h_mm;
    return true;
}

VirtualDisplayCapabilities probe_virtual_display_capabilities() {
    auto backend = detail::create_platform_virtual_display_backend();
    if (!backend) {
        VirtualDisplayCapabilities caps;
        caps.platform = "unknown";
        caps.backend = "unavailable";
        caps.supported = false;
        caps.sip_safe = true;
        caps.max_virtual_displays = kMaxVirtualDisplays;
        caps.notes = "No virtual display backend available";
        return caps;
    }
    return backend->probe_capabilities();
}

VirtualDisplayManager::VirtualDisplayManager()
    : backend_(detail::create_platform_virtual_display_backend()) {}

VirtualDisplayManager::VirtualDisplayManager(std::unique_ptr<detail::VirtualDisplayBackend> backend)
    : backend_(std::move(backend)) {}

VirtualDisplayManager::~VirtualDisplayManager() {
    destroy_all();
}

bool VirtualDisplayManager::create(const VirtualDisplaySpec& spec, VirtualDisplayInfo& out, std::string& err) {
    ComputedDisplayMode mode;
    if (!compute_virtual_display_mode(spec, mode)) {
        err = "Invalid VirtualDisplaySpec";
        return false;
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (!backend_) {
        err = "VirtualDisplayBackend unavailable";
        return false;
    }
    if (displays_.size() >= kMaxVirtualDisplays) {
        err = "Maximum virtual display limit reached";
        return false;
    }
    for (const auto& existing : displays_) {
        if (existing.display_key == spec.display_key) {
            err = "Duplicate active display_key";
            return false;
        }
    }

    uint32_t os_display_id = 0;
    std::string backend_name;
    if (!backend_->create_display(spec, mode, os_display_id, backend_name, err)) {
        if (err.empty()) {
            err = "Failed to create virtual display";
        }
        return false;
    }

    VirtualDisplayInfo info;
    info.display_key = spec.display_key;
    info.target_node_id = spec.target_node_id;
    info.os_display_id = os_display_id;
    info.pixel_width = mode.pixel_width;
    info.pixel_height = mode.pixel_height;
    info.logical_width = mode.logical_width;
    info.logical_height = mode.logical_height;
    info.dpi_scale_milli = mode.dpi_scale_milli;
    info.refresh_hz = mode.refresh_hz;
    info.hidpi = mode.hidpi;
    info.dry_run = spec.dry_run;
    info.active = true;
    info.backend = std::move(backend_name);

    displays_.push_back(info);
    out = std::move(info);
    err.clear();
    return true;
}

bool VirtualDisplayManager::destroy(std::string_view display_key) {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = displays_.begin(); it != displays_.end(); ++it) {
        if (it->display_key == display_key) {
            const uint32_t os_id = it->os_display_id;
            const std::string key_copy = it->display_key;
            displays_.erase(it);
            if (backend_) {
                backend_->destroy_display(key_copy, os_id);
            }
            return true;
        }
    }
    return false;
}

void VirtualDisplayManager::destroy_all() {
    std::lock_guard<std::mutex> lock(mu_);
    if (backend_) {
        for (const auto& d : displays_) {
            backend_->destroy_display(d.display_key, d.os_display_id);
        }
    }
    displays_.clear();
}

std::vector<VirtualDisplayInfo> VirtualDisplayManager::list() const {
    std::lock_guard<std::mutex> lock(mu_);
    return displays_;
}

bool VirtualDisplayManager::find(std::string_view display_key, VirtualDisplayInfo& out) const {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& d : displays_) {
        if (d.display_key == display_key) {
            out = d;
            return true;
        }
    }
    return false;
}

VirtualDisplayCapabilities VirtualDisplayManager::probe_capabilities() const {
    std::lock_guard<std::mutex> lock(mu_);
    if (!backend_) {
        return probe_virtual_display_capabilities();
    }
    return backend_->probe_capabilities();
}

}  // namespace hive::proxy

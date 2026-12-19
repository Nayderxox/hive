#include "proxy_window.hpp"
#include "teleport_state.hpp"
#include "virtual_display.hpp"

#include <algorithm>
#include <utility>

namespace hive::proxy {

namespace {

std::mutex g_proxy_cb_mu;
ProxyEventCallback g_proxy_event_cb;
UiThreadDispatcher g_win_ui_dispatcher;

bool is_valid_coords(int32_t x, int32_t y) {
    return x >= kMinWindowCoord && x <= kMaxWindowCoord && y >= kMinWindowCoord && y <= kMaxWindowCoord;
}

bool is_valid_dims(uint32_t width, uint32_t height) {
    return width >= kMinProxyWindowWidth && width <= kMaxProxyWindowWidth
        && height >= kMinProxyWindowHeight && height <= kMaxProxyWindowHeight;
}

}  // namespace

void set_proxy_event_callback(ProxyEventCallback cb) {
    std::lock_guard<std::mutex> lock(g_proxy_cb_mu);
    g_proxy_event_cb = std::move(cb);
}

void emit_proxy_event(const ProxyInputEvent& ev) {
    ProxyEventCallback cb;
    {
        std::lock_guard<std::mutex> lock(g_proxy_cb_mu);
        cb = g_proxy_event_cb;
    }
    if (cb) {
        cb(ev);
    }
}

void set_win_ui_dispatcher(UiThreadDispatcher dispatcher) {
    std::lock_guard<std::mutex> lock(g_proxy_cb_mu);
    g_win_ui_dispatcher = std::move(dispatcher);
}

void run_on_win_ui_thread(std::function<void()> fn) {
    if (!fn) {
        return;
    }
    UiThreadDispatcher dispatcher;
    {
        std::lock_guard<std::mutex> lock(g_proxy_cb_mu);
        dispatcher = g_win_ui_dispatcher;
    }
    if (dispatcher) {
        dispatcher(std::move(fn));
    } else {
        fn();
    }
}

std::string sanitize_window_title(std::string_view title) {
    std::string out;
    out.reserve(std::min(title.size(), kMaxWindowTitleLen));
    size_t i = 0;
    while (i < title.size() && out.size() < kMaxWindowTitleLen) {
        const uint8_t ch = static_cast<uint8_t>(title[i]);
        if (ch < 0x20U || ch == 0x7FU) {
            ++i;
            continue;
        }
        if (ch < 0x80U) {
            out.push_back(static_cast<char>(ch));
            ++i;
            continue;
        }
        // Determine UTF-8 sequence length so we never split a multi-byte character.
        size_t seq_len = 0;
        if ((ch & 0xE0U) == 0xC0U) {
            seq_len = 2;
        } else if ((ch & 0xF0U) == 0xE0U) {
            seq_len = 3;
        } else if ((ch & 0xF8U) == 0xF0U) {
            seq_len = 4;
        } else {
            ++i;
            continue;
        }
        if (i + seq_len > title.size() || out.size() + seq_len > kMaxWindowTitleLen) {
            break;
        }
        bool valid_cont = true;
        for (size_t j = 1; j < seq_len; ++j) {
            if ((static_cast<uint8_t>(title[i + j]) & 0xC0U) != 0x80U) {
                valid_cont = false;
                break;
            }
        }
        if (!valid_cont) {
            ++i;
            continue;
        }
        out.append(title.substr(i, seq_len));
        i += seq_len;
    }
    return out;
}

bool validate_proxy_window_spec(const ProxyWindowSpec& spec, std::string& err) {
    if (!is_valid_proxy_label(spec.window_id, kMaxDisplayKeyLen)) {
        err = "Invalid window_id";
        return false;
    }
    if (!is_valid_proxy_label(spec.owner_node_id, kMaxDisplayKeyLen)) {
        err = "Invalid owner_node_id";
        return false;
    }
    if (!is_valid_coords(spec.x, spec.y)) {
        err = "Proxy window coordinates out of bounds";
        return false;
    }
    if (!is_valid_dims(spec.width, spec.height)) {
        err = "Proxy window dimensions out of bounds";
        return false;
    }
    if (spec.dpi_scale_milli < kMinDpiScaleMilli || spec.dpi_scale_milli > kMaxDpiScaleMilli) {
        err = "Proxy window dpi_scale_milli out of bounds";
        return false;
    }
    err.clear();
    return true;
}

ProxyWindowCapabilities probe_proxy_window_capabilities() {
    auto backend = detail::create_platform_proxy_window_backend();
    return backend->probe_capabilities();
}

ProxyWindowManager::ProxyWindowManager()
    : backend_(detail::create_platform_proxy_window_backend()) {}

ProxyWindowManager::ProxyWindowManager(std::unique_ptr<detail::ProxyWindowBackend> backend)
    : backend_(backend ? std::move(backend) : detail::create_platform_proxy_window_backend()) {}

ProxyWindowManager::~ProxyWindowManager() {
    destroy_all();
}

bool ProxyWindowManager::create(const ProxyWindowSpec& spec, ProxyWindowInfo& out, std::string& err) {
    if (!validate_proxy_window_spec(spec, err)) {
        return false;
    }

    ProxyWindowSpec sanitized = spec;
    sanitized.title = sanitize_window_title(spec.title);

    std::lock_guard<std::mutex> lock(mu_);
    if (windows_.size() >= kMaxProxyWindows) {
        err = "Maximum proxy window capacity reached";
        return false;
    }
    for (const auto& existing : windows_) {
        if (existing.window_id == sanitized.window_id) {
            err = "Proxy window already exists: " + sanitized.window_id;
            return false;
        }
    }

    uint64_t handle_id = 0;
    std::string backend_name;
    if (!backend_->create_window(sanitized, handle_id, backend_name, err)) {
        if (err.empty()) {
            err = "Backend failed to create proxy window";
        }
        return false;
    }

    ProxyWindowInfo info{};
    info.window_id = sanitized.window_id;
    info.owner_node_id = sanitized.owner_node_id;
    info.title = sanitized.title;
    info.native_handle_id = handle_id;
    info.x = sanitized.x;
    info.y = sanitized.y;
    info.width = sanitized.width;
    info.height = sanitized.height;
    info.dpi_scale_milli = sanitized.dpi_scale_milli;
    info.visible = sanitized.visible;
    info.focused = sanitized.focused;
    info.chroma444_enabled = sanitized.chroma444_enabled;
    info.dry_run = sanitized.dry_run;
    info.backend = std::move(backend_name);
    info.frames_presented = 0;
    info.last_pts_us = 0;

    windows_.push_back(info);
    out = std::move(info);
    err.clear();
    return true;
}

bool ProxyWindowManager::update(const ProxyWindowUpdate& upd, ProxyWindowInfo& out, std::string& err) {
    if (!is_valid_proxy_label(upd.window_id, kMaxDisplayKeyLen)) {
        err = "Invalid window_id";
        return false;
    }
    if (!is_valid_coords(upd.x, upd.y)) {
        err = "Proxy window coordinates out of bounds";
        return false;
    }
    if (!is_valid_dims(upd.width, upd.height)) {
        err = "Proxy window dimensions out of bounds";
        return false;
    }

    std::lock_guard<std::mutex> lock(mu_);
    auto it = std::find_if(windows_.begin(), windows_.end(), [&](const ProxyWindowInfo& w) {
        return w.window_id == upd.window_id;
    });
    if (it == windows_.end()) {
        err = "Proxy window not found: " + upd.window_id;
        return false;
    }

    if (!it->dry_run) {
        if (!backend_->update_window(upd, it->native_handle_id, err)) {
            if (err.empty()) {
                err = "Backend failed to update proxy window";
            }
            return false;
        }
    }

    it->x = upd.x;
    it->y = upd.y;
    it->width = upd.width;
    it->height = upd.height;
    it->visible = upd.visible;
    it->focused = upd.focused;
    if (upd.present_frame) {
        ++it->frames_presented;
        it->last_pts_us = upd.frame_pts_us;
    }

    out = *it;
    err.clear();
    return true;
}

bool ProxyWindowManager::destroy(std::string_view window_id) {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = windows_.begin(); it != windows_.end(); ++it) {
        if (it->window_id == window_id) {
            backend_->destroy_window(it->window_id, it->native_handle_id);
            windows_.erase(it);
            return true;
        }
    }
    return false;
}

size_t ProxyWindowManager::destroy_by_owner(std::string_view owner_node_id) {
    std::lock_guard<std::mutex> lock(mu_);
    size_t count = 0;
    for (auto it = windows_.begin(); it != windows_.end();) {
        if (it->owner_node_id == owner_node_id) {
            backend_->destroy_window(it->window_id, it->native_handle_id);
            it = windows_.erase(it);
            ++count;
        } else {
            ++it;
        }
    }
    return count;
}

void ProxyWindowManager::destroy_all() {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& w : windows_) {
        backend_->destroy_window(w.window_id, w.native_handle_id);
    }
    windows_.clear();
}

std::vector<ProxyWindowInfo> ProxyWindowManager::list() const {
    std::lock_guard<std::mutex> lock(mu_);
    return windows_;
}

bool ProxyWindowManager::find(std::string_view window_id, ProxyWindowInfo& out) const {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& w : windows_) {
        if (w.window_id == window_id) {
            out = w;
            return true;
        }
    }
    return false;
}

bool ProxyWindowManager::present_surface(
    uintptr_t native_surface,
    uint32_t width,
    uint32_t height,
    uint64_t pts_us
) {
    if (native_surface == 0 || width == 0U || height == 0U) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    bool presented = false;
    for (auto& w : windows_) {
        if (!w.visible) {
            continue;
        }
        if (backend_->present_surface(w.native_handle_id, native_surface, width, height)) {
            ++w.frames_presented;
            w.last_pts_us = pts_us;
            presented = true;
        }
    }
    return presented;
}

ProxyWindowCapabilities ProxyWindowManager::probe_capabilities() const {
    return backend_->probe_capabilities();
}

}  // namespace hive::proxy

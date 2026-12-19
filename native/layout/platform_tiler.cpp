#include "platform_tiler.hpp"

#include <mutex>

namespace hive::layout {

namespace {
std::mutex g_tiler_cb_mu;
TilerWindowEventCallback g_tiler_win_cb;
TilerDragEdgeCallback g_tiler_drag_cb;
TilerHotkeyCallback g_tiler_hotkey_cb;
}  // namespace

void set_tiler_window_event_callback(TilerWindowEventCallback cb) {
    std::lock_guard<std::mutex> lock(g_tiler_cb_mu);
    g_tiler_win_cb = std::move(cb);
}

void set_tiler_drag_edge_callback(TilerDragEdgeCallback cb) {
    std::lock_guard<std::mutex> lock(g_tiler_cb_mu);
    g_tiler_drag_cb = std::move(cb);
}

void set_tiler_hotkey_callback(TilerHotkeyCallback cb) {
    std::lock_guard<std::mutex> lock(g_tiler_cb_mu);
    g_tiler_hotkey_cb = std::move(cb);
}

void emit_tiler_window_event(const TilerWindowEvent& ev) {
    TilerWindowEventCallback cb;
    {
        std::lock_guard<std::mutex> lock(g_tiler_cb_mu);
        cb = g_tiler_win_cb;
    }
    if (cb) {
        cb(ev);
    }
}

void emit_tiler_drag_edge_event(const TilerDragEdgeEvent& ev) {
    TilerDragEdgeCallback cb;
    {
        std::lock_guard<std::mutex> lock(g_tiler_cb_mu);
        cb = g_tiler_drag_cb;
    }
    if (cb) {
        cb(ev);
    }
}

void emit_tiler_hotkey_event(const TilerHotkeyEvent& ev) {
    TilerHotkeyCallback cb;
    {
        std::lock_guard<std::mutex> lock(g_tiler_cb_mu);
        cb = g_tiler_hotkey_cb;
    }
    if (cb) {
        cb(ev);
    }
}

PlatformTiler::PlatformTiler()
    : backend_(detail::create_platform_tiler_backend()) {}

PlatformTiler::PlatformTiler(std::unique_ptr<detail::PlatformTilerBackend> backend)
    : backend_(std::move(backend)) {}

PlatformTiler::~PlatformTiler() = default;

TilerCapabilities PlatformTiler::probe_capabilities() const {
    if (!backend_) {
        TilerCapabilities caps{};
        caps.platform = "unknown";
        caps.backend = "none";
        return caps;
    }
    return backend_->probe_capabilities();
}

bool PlatformTiler::apply_plan(
    const LayoutApplyPlan& plan,
    bool dry_run,
    size_t& out_applied_count,
    std::string& out_err
) {
    out_applied_count = 0U;
    if (!backend_) {
        out_err = "No platform tiler backend available";
        return false;
    }
    return backend_->apply_plan(plan, dry_run, out_applied_count, out_err);
}

void PlatformTiler::start_observer(const std::vector<KeyBind>& binds, bool dry_run) {
    if (backend_) {
        backend_->start_observer(binds, dry_run);
    }
}

void PlatformTiler::stop_observer() {
    if (backend_) {
        backend_->stop_observer();
    }
}

}  // namespace hive::layout

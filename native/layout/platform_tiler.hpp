#pragma once

#include "hive_conf.hpp"
#include "layout_engine.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace hive::layout {

struct TilerCapabilities {
    std::string platform;
    std::string backend;
    bool sip_safe = true;
    bool snap_native_windows = false;
    bool instant_virtual_workspaces = true;
    bool supports_active_border_overlay = true;
    bool accessibility_trusted = false;
    std::string notes;
};

struct TilerWindowEvent {
    std::string op;  // show, destroy, focus, movesize_start, movesize_end
    std::string window_id;
    uint64_t native_handle = 0;
    std::string title;
    std::string app_class;
    int32_t x = 0;
    int32_t y = 0;
    int32_t width = 0;
    int32_t height = 0;
    std::string monitor_id;
    bool floating = false;
};

struct TilerDragEdgeEvent {
    std::string window_id;
    uint64_t native_handle = 0;
    std::string edge;
    double normalized_pos = 0.5;
};

struct TilerHotkeyEvent {
    std::string action;
    std::string arg;
};

using TilerWindowEventCallback = std::function<void(const TilerWindowEvent&)>;
using TilerDragEdgeCallback = std::function<void(const TilerDragEdgeEvent&)>;
using TilerHotkeyCallback = std::function<void(const TilerHotkeyEvent&)>;

void set_tiler_window_event_callback(TilerWindowEventCallback cb);
void set_tiler_drag_edge_callback(TilerDragEdgeCallback cb);
void set_tiler_hotkey_callback(TilerHotkeyCallback cb);

void emit_tiler_window_event(const TilerWindowEvent& ev);
void emit_tiler_drag_edge_event(const TilerDragEdgeEvent& ev);
void emit_tiler_hotkey_event(const TilerHotkeyEvent& ev);

namespace detail {

class PlatformTilerBackend {
public:
    virtual ~PlatformTilerBackend() = default;

    virtual TilerCapabilities probe_capabilities() const = 0;

    virtual bool apply_plan(
        const LayoutApplyPlan& plan,
        bool dry_run,
        size_t& out_applied_count,
        std::string& out_err
    ) = 0;

    virtual void start_observer(const std::vector<KeyBind>& binds, bool dry_run) {
        (void)binds;
        (void)dry_run;
    }

    virtual void stop_observer() {}
};

std::unique_ptr<PlatformTilerBackend> create_platform_tiler_backend();

}  // namespace detail

class PlatformTiler {
public:
    PlatformTiler();
    explicit PlatformTiler(std::unique_ptr<detail::PlatformTilerBackend> backend);
    ~PlatformTiler();

    PlatformTiler(const PlatformTiler&) = delete;
    PlatformTiler& operator=(const PlatformTiler&) = delete;

    TilerCapabilities probe_capabilities() const;
    bool apply_plan(
        const LayoutApplyPlan& plan,
        bool dry_run,
        size_t& out_applied_count,
        std::string& out_err
    );
    void start_observer(const std::vector<KeyBind>& binds, bool dry_run);
    void stop_observer();

private:
    std::unique_ptr<detail::PlatformTilerBackend> backend_;
};

}  // namespace hive::layout

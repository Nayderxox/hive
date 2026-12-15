#pragma once

#include "layout_engine.hpp"

#include <cstddef>
#include <memory>
#include <string>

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

private:
    std::unique_ptr<detail::PlatformTilerBackend> backend_;
};

}  // namespace hive::layout

#include "platform_tiler.hpp"

namespace hive::layout {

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

}  // namespace hive::layout

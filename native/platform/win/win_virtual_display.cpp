#include "virtual_display.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cwctype>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_set>

namespace hive::proxy::detail {

namespace {

constexpr uint32_t kDryRunBaseDisplayId = 0x48560001U;
constexpr uint32_t kLiveBaseDisplayId = 0x57560001U;

bool contains_case_insensitive(std::wstring_view haystack, std::wstring_view needle) {
    if (needle.empty() || haystack.size() < needle.size()) {
        return false;
    }
    for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            if (std::towlower(haystack[i + j]) != std::towlower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

bool probe_iddcx_present(std::wstring& out_device_name) {
    DISPLAY_DEVICEW dd{};
    dd.cb = sizeof(dd);
    for (DWORD idx = 0; EnumDisplayDevicesW(nullptr, idx, &dd, 0); ++idx) {
        const std::wstring_view dev_str(dd.DeviceString);
        const std::wstring_view dev_id(dd.DeviceID);
        if (contains_case_insensitive(dev_str, L"IddCx")
            || contains_case_insensitive(dev_str, L"SudoVDA")
            || contains_case_insensitive(dev_str, L"Virtual Display")
            || contains_case_insensitive(dev_id, L"IddCx")
            || contains_case_insensitive(dev_id, L"SudoVDA")) {
            out_device_name = dd.DeviceName;
            return true;
        }
        dd = DISPLAY_DEVICEW{};
        dd.cb = sizeof(dd);
    }
    return false;
}

class WinVirtualDisplayBackend final : public VirtualDisplayBackend {
public:
    VirtualDisplayCapabilities probe_capabilities() const override {
        VirtualDisplayCapabilities caps;
        caps.platform = "Windows";
        caps.sip_safe = true;
        caps.max_virtual_displays = kMaxVirtualDisplays;
        caps.direct_wgc_capture_supported = true;

        std::wstring dev_name;
        if (probe_iddcx_present(dev_name)) {
            caps.backend = "iddcx";
            caps.supported = true;
            caps.iddcx_available = true;
            caps.notes = "Read-only EnumDisplayDevicesW detected IddCx/SudoVDA virtual display output";
        } else {
            caps.backend = "iddcx-unavailable";
            caps.supported = false;
            caps.iddcx_available = false;
            caps.notes = "No IddCx/SudoVDA virtual display driver output detected; direct WGC single-window capture supported";
        }
        return caps;
    }

    bool create_display(
        const VirtualDisplaySpec& spec,
        const ComputedDisplayMode& mode,
        uint32_t& out_os_display_id,
        std::string& out_backend,
        std::string& out_err
    ) override {
        (void)mode;
        if (spec.dry_run) {
            out_os_display_id = kDryRunBaseDisplayId + dry_run_seq_++;
            out_backend = "iddcx-dryrun";
            return true;
        }

        std::wstring dev_name;
        if (!probe_iddcx_present(dev_name)) {
            out_err = "No IddCx/SudoVDA virtual display driver installed";
            return false;
        }

        const uint32_t id = kLiveBaseDisplayId + live_seq_++;
        active_ids_.insert(id);
        out_os_display_id = id;
        out_backend = "iddcx";
        return true;
    }

    void destroy_display(std::string_view display_key, uint32_t os_display_id) override {
        (void)display_key;
        active_ids_.erase(os_display_id);
    }

private:
    uint32_t dry_run_seq_ = 0;
    uint32_t live_seq_ = 0;
    std::unordered_set<uint32_t> active_ids_;
};

}  // namespace

std::unique_ptr<VirtualDisplayBackend> create_platform_virtual_display_backend() {
    return std::make_unique<WinVirtualDisplayBackend>();
}

}  // namespace hive::proxy::detail

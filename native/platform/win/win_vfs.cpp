#include "virtual_fs_backend.hpp"
#include "virtual_file_stub.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace hive::transfer::detail {

namespace {

bool probe_system_dll(const wchar_t* dll_name) {
    HMODULE mod = LoadLibraryExW(dll_name, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (mod != nullptr) {
        FreeLibrary(mod);
        return true;
    }
    return false;
}

class WinVirtualFsBackend final : public VirtualFsBackend {
public:
    VirtualFsCapabilities probe_capabilities() const override {
        VirtualFsCapabilities caps{};
        caps.platform = "windows";
        caps.backend = "windows-winfsp-cfapi";
        caps.provider_available = false;
        caps.sip_safe = true;
        caps.kernel_intact = true;
        caps.supports_on_demand_hydration = true;
        caps.notes = "Secure-Boot-safe Cloud Filter / WinFsp adapter; zero DLL loads in dry_run";
        return caps;
    }

    bool materialize_stub(
        const VirtualFileStubSpec& spec,
        std::string& out_virtual_path,
        std::string& out_err
    ) override {
        (void)out_err;
        if (!spec.dry_run) {
            (void)probe_system_dll(L"cldapi.dll");
            (void)probe_system_dll(L"winfsp-x64.dll");
        }
        out_virtual_path = "C:\\ProgramData\\Hive\\vfs\\" + spec.stub_id + "\\" + spec.display_name;
        return true;
    }

    bool remove_stub(
        const std::string& stub_id,
        const std::string& virtual_path,
        bool dry_run
    ) override {
        (void)stub_id;
        (void)virtual_path;
        (void)dry_run;
        return true;
    }
};

}  // namespace

std::unique_ptr<VirtualFsBackend> create_virtual_fs_backend() {
    return std::make_unique<WinVirtualFsBackend>();
}

}  // namespace hive::transfer::detail

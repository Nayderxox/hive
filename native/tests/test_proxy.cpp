#include "teleport_state.hpp"
#include "virtual_display.hpp"

#include <cmath>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

#define HIVE_CHECK(cond)                                                                       \
    do {                                                                                       \
        if (!(cond)) {                                                                         \
            std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; \
            std::abort();                                                                      \
        }                                                                                      \
    } while (false)

namespace {

void test_virtual_display_dpi_math() {
    hive::proxy::VirtualDisplaySpec retina{};
    retina.display_key = "vdisp-mac-retina";
    retina.target_node_id = "0123456789abcdef";
    retina.width_px = 2560;
    retina.height_px = 1600;
    retina.dpi_scale_milli = 2000;
    retina.refresh_hz = 60;
    retina.hidpi = false;
    retina.dry_run = true;

    hive::proxy::ComputedDisplayMode mode{};
    HIVE_CHECK(hive::proxy::compute_virtual_display_mode(retina, mode));
    HIVE_CHECK(mode.pixel_width == 2560U);
    HIVE_CHECK(mode.pixel_height == 1600U);
    HIVE_CHECK(mode.logical_width == 1280U);
    HIVE_CHECK(mode.logical_height == 800U);
    HIVE_CHECK(mode.hidpi);
    HIVE_CHECK(mode.physical_width_mm > 300.0 && mode.physical_width_mm < 400.0);

    hive::proxy::VirtualDisplaySpec frac{};
    frac.display_key = "vdisp-win-125";
    frac.target_node_id = "fedcba9876543210";
    frac.width_px = 1920;
    frac.height_px = 1080;
    frac.dpi_scale_milli = 1250;
    frac.refresh_hz = 120;
    frac.hidpi = false;
    HIVE_CHECK(hive::proxy::compute_virtual_display_mode(frac, mode));
    HIVE_CHECK(mode.pixel_width == 1920U);
    HIVE_CHECK(mode.pixel_height == 1080U);
    HIVE_CHECK(mode.logical_width == 1536U);
    HIVE_CHECK(mode.logical_height == 864U);
    HIVE_CHECK(!mode.hidpi);

    // Odd pixel dimensions round up to even codec-aligned dimensions.
    hive::proxy::VirtualDisplaySpec odd{};
    odd.display_key = "vdisp-odd";
    odd.target_node_id = "0123456789abcdef";
    odd.width_px = 1365;
    odd.height_px = 767;
    odd.dpi_scale_milli = 1000;
    odd.refresh_hz = 60;
    HIVE_CHECK(hive::proxy::compute_virtual_display_mode(odd, mode));
    HIVE_CHECK(mode.pixel_width == 1366U);
    HIVE_CHECK(mode.pixel_height == 768U);
    HIVE_CHECK((mode.pixel_width % 2U) == 0U);
    HIVE_CHECK((mode.pixel_height % 2U) == 0U);

    // Invalid spec rejections
    hive::proxy::VirtualDisplaySpec bad = retina;
    bad.display_key = "bad key with space";
    HIVE_CHECK(!hive::proxy::validate_virtual_display_spec(bad));

    bad = retina;
    bad.display_key = "bad\"quote";
    HIVE_CHECK(!hive::proxy::validate_virtual_display_spec(bad));

    bad = retina;
    bad.width_px = 100;
    HIVE_CHECK(!hive::proxy::validate_virtual_display_spec(bad));

    bad = retina;
    bad.dpi_scale_milli = 4500;
    HIVE_CHECK(!hive::proxy::validate_virtual_display_spec(bad));

    bad = retina;
    bad.refresh_hz = 10;
    HIVE_CHECK(!hive::proxy::validate_virtual_display_spec(bad));

    std::cout << "[PASS] test_virtual_display_dpi_math\n";
}

void test_virtual_display_manager_lifecycle() {
    const hive::proxy::VirtualDisplayCapabilities caps = hive::proxy::probe_virtual_display_capabilities();
    HIVE_CHECK(caps.sip_safe);
    HIVE_CHECK(caps.max_virtual_displays == hive::proxy::kMaxVirtualDisplays);
    HIVE_CHECK(!caps.platform.empty());
    HIVE_CHECK(!caps.backend.empty());

    hive::proxy::VirtualDisplayManager mgr;
    std::string err;

    hive::proxy::VirtualDisplaySpec spec{};
    spec.display_key = "vdisp-0";
    spec.target_node_id = "0123456789abcdef";
    spec.width_px = 2560;
    spec.height_px = 1440;
    spec.dpi_scale_milli = 1000;
    spec.refresh_hz = 144;
    spec.dry_run = true;

    hive::proxy::VirtualDisplayInfo info{};
    HIVE_CHECK(mgr.create(spec, info, err));
    HIVE_CHECK(info.active);
    HIVE_CHECK(info.dry_run);
    HIVE_CHECK(info.os_display_id >= 0x48560001U);

    // Duplicate key rejected
    hive::proxy::VirtualDisplayInfo dup_info{};
    HIVE_CHECK(!mgr.create(spec, dup_info, err));
    HIVE_CHECK(!err.empty());

    // Fill up to kMaxVirtualDisplays
    for (size_t i = 1; i < hive::proxy::kMaxVirtualDisplays; ++i) {
        spec.display_key = "vdisp-" + std::to_string(i);
        HIVE_CHECK(mgr.create(spec, info, err));
    }
    HIVE_CHECK(mgr.list().size() == hive::proxy::kMaxVirtualDisplays);

    // Cap enforcement
    spec.display_key = "vdisp-overflow";
    HIVE_CHECK(!mgr.create(spec, info, err));

    // Destroy one and recreate
    HIVE_CHECK(mgr.destroy("vdisp-3"));
    HIVE_CHECK(!mgr.destroy("vdisp-3"));
    HIVE_CHECK(mgr.list().size() == hive::proxy::kMaxVirtualDisplays - 1U);

    hive::proxy::VirtualDisplayInfo found{};
    HIVE_CHECK(mgr.find("vdisp-0", found));
    HIVE_CHECK(found.pixel_width == 2560U);
    HIVE_CHECK(!mgr.find("vdisp-3", found));

    mgr.destroy_all();
    HIVE_CHECK(mgr.list().empty());

    std::cout << "[PASS] test_virtual_display_manager_lifecycle\n";
}

void test_teleport_state_machine() {
    hive::proxy::TeleportStateMachine sm;
    std::string err;
    hive::proxy::TeleportWindowRecord rec{};

    // Full lifecycle for win-1
    hive::proxy::TeleportCommandRequest req{};
    req.action = hive::proxy::TeleportAction::kBeginDrag;
    req.window_id = "win-1";
    req.owner_node_id = "aaaa1111bbbb2222";
    req.host_node_id = "aaaa1111bbbb2222";
    req.target_display_id = "disp-2";
    req.app_pid = 4242;
    req.x = 120;
    req.y = 80;
    req.width = 1280;
    req.height = 720;
    req.dpi_scale_milli = 2000;
    HIVE_CHECK(sm.apply(req, rec, err));
    HIVE_CHECK(rec.state == hive::proxy::TeleportWindowState::kDraggingEdge);
    HIVE_CHECK(rec.zero_ms_native);

    req.action = hive::proxy::TeleportAction::kProvision;
    req.host_node_id = "cccc3333dddd4444";
    req.vdisplay_key = "vdisp-remote-1";
    HIVE_CHECK(sm.apply(req, rec, err));
    HIVE_CHECK(rec.state == hive::proxy::TeleportWindowState::kProvisioningVDisplay);
    HIVE_CHECK(!rec.zero_ms_native);

    req.action = hive::proxy::TeleportAction::kCommitRemote;
    HIVE_CHECK(sm.apply(req, rec, err));
    HIVE_CHECK(rec.state == hive::proxy::TeleportWindowState::kActiveRemoteProxy);
    HIVE_CHECK(sm.vdisplay_refcount("vdisp-remote-1") == 1U);

    // Second window sharing the same virtual display
    hive::proxy::TeleportCommandRequest req2 = req;
    req2.window_id = "win-2";
    req2.action = hive::proxy::TeleportAction::kBeginDrag;
    req2.host_node_id = "aaaa1111bbbb2222";
    req2.vdisplay_key.clear();
    HIVE_CHECK(sm.apply(req2, rec, err));

    req2.action = hive::proxy::TeleportAction::kProvision;
    req2.host_node_id = "cccc3333dddd4444";
    req2.vdisplay_key = "vdisp-remote-1";
    HIVE_CHECK(sm.apply(req2, rec, err));

    req2.action = hive::proxy::TeleportAction::kCommitRemote;
    HIVE_CHECK(sm.apply(req2, rec, err));
    HIVE_CHECK(sm.vdisplay_refcount("vdisp-remote-1") == 2U);

    // Update geometry while active remote proxy (supports negative multi-monitor coords)
    req2.action = hive::proxy::TeleportAction::kUpdateGeometry;
    req2.x = -320;
    req2.y = 40;
    req2.width = 1440;
    req2.height = 900;
    HIVE_CHECK(sm.apply(req2, rec, err));
    HIVE_CHECK(rec.x == -320);
    HIVE_CHECK(rec.width == 1440U);

    // Return win-1 home -> refcount drops 2 -> 1, zero_ms_native == true
    hive::proxy::TeleportCommandRequest ret1{};
    ret1.action = hive::proxy::TeleportAction::kReturnHome;
    ret1.window_id = "win-1";
    ret1.owner_node_id = "aaaa1111bbbb2222";
    HIVE_CHECK(sm.apply(ret1, rec, err));
    HIVE_CHECK(rec.state == hive::proxy::TeleportWindowState::kLocalNative);
    HIVE_CHECK(rec.zero_ms_native);
    HIVE_CHECK(rec.vdisplay_key.empty());
    HIVE_CHECK(sm.vdisplay_refcount("vdisp-remote-1") == 1U);

    // Invalid transition: update_geometry while local_native
    hive::proxy::TeleportCommandRequest bad_geom{};
    bad_geom.action = hive::proxy::TeleportAction::kUpdateGeometry;
    bad_geom.window_id = "win-1";
    bad_geom.owner_node_id = "aaaa1111bbbb2222";
    bad_geom.width = 800;
    bad_geom.height = 600;
    HIVE_CHECK(!sm.apply(bad_geom, rec, err));

    // Peer disconnect releases win-2 back to local_native and reports orphaned vdisplay_key
    const hive::proxy::PeerReleaseResult rel = sm.release_peer("cccc3333dddd4444");
    HIVE_CHECK(rel.returned_windows.size() == 1U);
    HIVE_CHECK(rel.returned_windows[0].window_id == "win-2");
    HIVE_CHECK(rel.returned_windows[0].state == hive::proxy::TeleportWindowState::kLocalNative);
    HIVE_CHECK(rel.returned_windows[0].zero_ms_native);
    HIVE_CHECK(rel.orphaned_vdisplay_keys.size() == 1U);
    HIVE_CHECK(rel.orphaned_vdisplay_keys[0] == "vdisp-remote-1");
    HIVE_CHECK(sm.vdisplay_refcount("vdisp-remote-1") == 0U);

    std::cout << "[PASS] test_teleport_state_machine\n";
}

}  // namespace

int main() {
    test_virtual_display_dpi_math();
    test_virtual_display_manager_lifecycle();
    test_teleport_state_machine();
    return 0;
}

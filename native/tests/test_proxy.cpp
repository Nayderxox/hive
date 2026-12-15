#include "proxy_window.hpp"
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

    // Task 5A hardening: remote begin_drag preserves vdisplay_refcount, and cancel rolls back cleanly
    hive::proxy::TeleportCommandRequest win3{};
    win3.action = hive::proxy::TeleportAction::kBeginDrag;
    win3.window_id = "win-3";
    win3.owner_node_id = "aaaa1111bbbb2222";
    win3.host_node_id = "aaaa1111bbbb2222";
    win3.x = 10;
    win3.y = 20;
    win3.width = 1000;
    win3.height = 700;
    win3.dpi_scale_milli = 1000;
    HIVE_CHECK(sm.apply(win3, rec, err));

    win3.action = hive::proxy::TeleportAction::kProvision;
    win3.host_node_id = "cccc3333dddd4444";
    win3.vdisplay_key = "vdisp-remote-2";
    HIVE_CHECK(sm.apply(win3, rec, err));

    win3.action = hive::proxy::TeleportAction::kCommitRemote;
    HIVE_CHECK(sm.apply(win3, rec, err));
    HIVE_CHECK(sm.vdisplay_refcount("vdisp-remote-2") == 1U);

    // Atomic commit_remote: invalid dimensions must not mutate existing record
    hive::proxy::TeleportCommandRequest bad_commit = win3;
    bad_commit.width = 20000;
    bad_commit.height = 700;
    HIVE_CHECK(!sm.apply(bad_commit, rec, err));
    hive::proxy::TeleportWindowRecord check_win3{};
    HIVE_CHECK(sm.find("win-3", check_win3));
    HIVE_CHECK(check_win3.width == 1000U);
    HIVE_CHECK(check_win3.state == hive::proxy::TeleportWindowState::kActiveRemoteProxy);

    // Begin drag from active_remote_proxy -> preserves vdisplay_key and host_node_id
    hive::proxy::TeleportCommandRequest remote_drag{};
    remote_drag.action = hive::proxy::TeleportAction::kBeginDrag;
    remote_drag.window_id = "win-3";
    remote_drag.owner_node_id = "aaaa1111bbbb2222";
    remote_drag.x = 50;
    remote_drag.y = 60;
    remote_drag.width = 1000;
    remote_drag.height = 700;
    remote_drag.dpi_scale_milli = 1000;
    HIVE_CHECK(sm.apply(remote_drag, rec, err));
    HIVE_CHECK(rec.state == hive::proxy::TeleportWindowState::kDraggingEdge);
    HIVE_CHECK(rec.vdisplay_key == "vdisp-remote-2");
    HIVE_CHECK(rec.host_node_id == "cccc3333dddd4444");
    HIVE_CHECK(sm.vdisplay_refcount("vdisp-remote-2") == 1U);

    // Cancel while dragging from remote -> rolls back cleanly to local_native and drops refcount
    hive::proxy::TeleportCommandRequest cancel_req{};
    cancel_req.action = hive::proxy::TeleportAction::kCancel;
    cancel_req.window_id = "win-3";
    cancel_req.owner_node_id = "aaaa1111bbbb2222";
    HIVE_CHECK(sm.apply(cancel_req, rec, err));
    HIVE_CHECK(rec.state == hive::proxy::TeleportWindowState::kLocalNative);
    HIVE_CHECK(rec.zero_ms_native);
    HIVE_CHECK(rec.vdisplay_key.empty());
    HIVE_CHECK(sm.vdisplay_refcount("vdisp-remote-2") == 0U);

    std::cout << "[PASS] test_teleport_state_machine\n";
}

void test_proxy_window_manager_lifecycle() {
    const hive::proxy::ProxyWindowCapabilities caps = hive::proxy::probe_proxy_window_capabilities();
    HIVE_CHECK(caps.sip_safe);
    HIVE_CHECK(!caps.platform.empty());
    HIVE_CHECK(!caps.backend.empty());
    HIVE_CHECK(caps.max_proxy_windows == hive::proxy::kMaxProxyWindows);

    hive::proxy::ProxyWindowManager mgr;
    std::string err;

    hive::proxy::ProxyWindowSpec spec{};
    spec.window_id = "pw-1";
    spec.owner_node_id = "aaaa1111bbbb2222";
    spec.title = std::string("Hive\x01\x02Proxy ") + std::string(150, 'X');
    spec.x = 100;
    spec.y = 200;
    spec.width = 1280;
    spec.height = 800;
    spec.dpi_scale_milli = 2000;
    spec.chroma444_enabled = true;
    spec.visible = true;
    spec.focused = true;
    spec.dry_run = true;

    hive::proxy::ProxyWindowInfo info{};
    HIVE_CHECK(mgr.create(spec, info, err));
    HIVE_CHECK(info.native_handle_id != 0ULL);
    HIVE_CHECK(info.dry_run);
    HIVE_CHECK(info.chroma444_enabled);
    HIVE_CHECK(info.title.size() == hive::proxy::kMaxWindowTitleLen);
    HIVE_CHECK(info.title.find('\x01') == std::string::npos);

    // Duplicate window_id rejected
    hive::proxy::ProxyWindowInfo dup{};
    HIVE_CHECK(!mgr.create(spec, dup, err));
    HIVE_CHECK(!err.empty());

    // Update with negative multi-monitor coords, visibility/focus toggle, and present_frame
    hive::proxy::ProxyWindowUpdate upd{};
    upd.window_id = "pw-1";
    upd.x = -1200;
    upd.y = -40;
    upd.width = 1440;
    upd.height = 900;
    upd.visible = false;
    upd.focused = false;
    upd.present_frame = true;
    upd.frame_pts_us = 16667ULL;
    HIVE_CHECK(mgr.update(upd, info, err));
    HIVE_CHECK(info.x == -1200);
    HIVE_CHECK(info.y == -40);
    HIVE_CHECK(info.width == 1440U);
    HIVE_CHECK(info.height == 900U);
    HIVE_CHECK(!info.visible);
    HIVE_CHECK(!info.focused);
    HIVE_CHECK(info.frames_presented == 1ULL);
    HIVE_CHECK(info.last_pts_us == 16667ULL);

    upd.visible = true;
    upd.focused = true;
    upd.frame_pts_us = 33334ULL;
    HIVE_CHECK(mgr.update(upd, info, err));
    HIVE_CHECK(info.frames_presented == 2ULL);
    HIVE_CHECK(info.last_pts_us == 33334ULL);

    // Fill up to kMaxProxyWindows (with a second owner for destroy_by_owner)
    for (size_t i = 1; i < hive::proxy::kMaxProxyWindows; ++i) {
        hive::proxy::ProxyWindowSpec s = spec;
        s.window_id = "pw-" + std::to_string(i + 1U);
        s.owner_node_id = (i <= 3U) ? "cccc3333dddd4444" : "aaaa1111bbbb2222";
        s.title = "Window " + std::to_string(i + 1U);
        HIVE_CHECK(mgr.create(s, info, err));
    }
    HIVE_CHECK(mgr.list().size() == hive::proxy::kMaxProxyWindows);

    // Cap enforcement
    hive::proxy::ProxyWindowSpec overflow = spec;
    overflow.window_id = "pw-overflow";
    HIVE_CHECK(!mgr.create(overflow, info, err));

    // destroy_by_owner
    HIVE_CHECK(mgr.destroy_by_owner("cccc3333dddd4444") == 3U);
    HIVE_CHECK(mgr.list().size() == hive::proxy::kMaxProxyWindows - 3U);
    HIVE_CHECK(!mgr.find("pw-2", info));
    HIVE_CHECK(mgr.find("pw-1", info));

    // destroy_all
    mgr.destroy_all();
    HIVE_CHECK(mgr.list().empty());

    std::cout << "[PASS] test_proxy_window_manager_lifecycle\n";
}

}  // namespace

int main() {
    test_virtual_display_dpi_math();
    test_virtual_display_manager_lifecycle();
    test_teleport_state_machine();
    test_proxy_window_manager_lifecycle();
    return 0;
}

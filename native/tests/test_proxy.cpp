#include "drm_guard.hpp"
#include "popup_tree.hpp"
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

void test_popup_tree_lifecycle() {
    hive::proxy::PopupTreeManager tree;
    std::string err;
    hive::proxy::PopupWindowInfo info{};

    hive::proxy::PopupWindowSpec menu{};
    menu.popup_id = "pop-menu-1";
    menu.parent_window_id = "pw-1";
    menu.owner_node_id = "aaaa1111bbbb2222";
    menu.kind = hive::proxy::PopupKind::kContextMenu;
    menu.offset_x = 40;
    menu.offset_y = 25;
    menu.width = 220;
    menu.height = 180;
    menu.z_order = 2;
    menu.focusable = true;
    menu.visible = true;
    menu.dry_run = true;

    HIVE_CHECK(tree.upsert(menu, 200, 100, info, err));
    HIVE_CHECK(info.screen_x == 240);
    HIVE_CHECK(info.screen_y == 125);
    HIVE_CHECK(info.generation == 1ULL);

    hive::proxy::PopupWindowSpec dropdown = menu;
    dropdown.popup_id = "pop-drop-1";
    dropdown.kind = hive::proxy::PopupKind::kDropdown;
    dropdown.offset_x = -15;
    dropdown.offset_y = 60;
    dropdown.z_order = 1;
    HIVE_CHECK(tree.upsert(dropdown, 200, 100, info, err));
    HIVE_CHECK(info.screen_x == 185);
    HIVE_CHECK(info.screen_y == 160);

    hive::proxy::PopupWindowSpec tooltip = menu;
    tooltip.popup_id = "pop-tip-1";
    tooltip.kind = hive::proxy::PopupKind::kTooltip;
    tooltip.offset_x = 12;
    tooltip.offset_y = -20;
    tooltip.focusable = false;
    HIVE_CHECK(tree.upsert(tooltip, 200, 100, info, err));
    HIVE_CHECK(info.screen_x == 212);
    HIVE_CHECK(info.screen_y == 80);

    // Reposition parent pw-1 -> (500, 300) and verify children shift in lockstep
    HIVE_CHECK(tree.reposition_for_parent("pw-1", 500, 300) == 3U);
    const std::vector<hive::proxy::PopupWindowInfo> shifted = tree.list("pw-1");
    HIVE_CHECK(shifted.size() == 3U);
    HIVE_CHECK(shifted[0].screen_x == 540);
    HIVE_CHECK(shifted[0].screen_y == 325);
    HIVE_CHECK(shifted[0].generation == 2ULL);
    HIVE_CHECK(shifted[1].screen_x == 485);
    HIVE_CHECK(shifted[1].screen_y == 360);
    HIVE_CHECK(shifted[2].screen_x == 512);
    HIVE_CHECK(shifted[2].screen_y == 280);

    // Mismatched parent_window_id or owner_node_id rejected on update
    hive::proxy::PopupWindowSpec bad_parent = menu;
    bad_parent.parent_window_id = "pw-other";
    HIVE_CHECK(!tree.upsert(bad_parent, 500, 300, info, err));
    HIVE_CHECK(!err.empty());

    hive::proxy::PopupWindowSpec bad_owner = menu;
    bad_owner.owner_node_id = "cccc3333dddd4444";
    HIVE_CHECK(!tree.upsert(bad_owner, 500, 300, info, err));
    HIVE_CHECK(!err.empty());

    // Fill up to kMaxPopupsPerParent for pw-1, then verify cap rejection
    for (size_t i = 3; i < hive::proxy::kMaxPopupsPerParent; ++i) {
        hive::proxy::PopupWindowSpec extra = menu;
        extra.popup_id = "pop-extra-" + std::to_string(i);
        HIVE_CHECK(tree.upsert(extra, 500, 300, info, err));
    }
    hive::proxy::PopupWindowSpec overflow = menu;
    overflow.popup_id = "pop-overflow";
    HIVE_CHECK(!tree.upsert(overflow, 500, 300, info, err));
    HIVE_CHECK(!err.empty());

    // Add popup for another parent/owner, then test dismiss_children and dismiss_by_owner
    hive::proxy::PopupWindowSpec other = menu;
    other.popup_id = "pop-other-1";
    other.parent_window_id = "pw-2";
    other.owner_node_id = "cccc3333dddd4444";
    HIVE_CHECK(tree.upsert(other, 10, 20, info, err));

    HIVE_CHECK(tree.dismiss_children("pw-1") == hive::proxy::kMaxPopupsPerParent);
    HIVE_CHECK(tree.list("pw-1").empty());
    HIVE_CHECK(tree.list().size() == 1U);

    HIVE_CHECK(tree.dismiss_by_owner("cccc3333dddd4444") == 1U);
    HIVE_CHECK(tree.list().empty());

    std::cout << "[PASS] test_popup_tree_lifecycle\n";
}

void test_drm_guard_classification() {
    // 1. Regular IDE window allowed
    hive::proxy::DrmCheckInput ide{};
    ide.window_id = "win-ide";
    ide.app_pid = 1001;
    ide.process_name = "Code";
    ide.title = "Hive - Visual Studio Code";
    ide.dry_run = true;
    const hive::proxy::DrmGuardResult ide_res = hive::proxy::check_window_drm_guard(ide);
    HIVE_CHECK(!ide_res.protected_content);
    HIVE_CHECK(ide_res.reason == hive::proxy::DrmProtectionReason::kNone);
    HIVE_CHECK(ide_res.action == "allow");
    HIVE_CHECK(ide_res.toast_message.empty());
    HIVE_CHECK(!ide_res.platform.empty());
    HIVE_CHECK(!ide_res.popup_hook_backend.empty());
    HIVE_CHECK(ide_res.popup_hook_ready);

    // 2. Display affinity protected
    hive::proxy::DrmCheckInput affinity = ide;
    affinity.display_affinity_protected = true;
    const hive::proxy::DrmGuardResult aff_res = hive::proxy::evaluate_drm_guard(affinity);
    HIVE_CHECK(aff_res.protected_content);
    HIVE_CHECK(aff_res.reason == hive::proxy::DrmProtectionReason::kWindowDisplayAffinity);
    HIVE_CHECK(aff_res.action == "block_with_toast");
    HIVE_CHECK(!aff_res.toast_message.empty());

    // 3. HDCP active
    hive::proxy::DrmCheckInput hdcp = ide;
    hdcp.hdcp_active = true;
    const hive::proxy::DrmGuardResult hdcp_res = hive::proxy::evaluate_drm_guard(hdcp);
    HIVE_CHECK(hdcp_res.protected_content);
    HIVE_CHECK(hdcp_res.reason == hive::proxy::DrmProtectionReason::kHdcpProtected);
    HIVE_CHECK(hdcp_res.action == "block_with_toast");
    HIVE_CHECK(!hdcp_res.toast_message.empty());

    // 4. Protected streaming process / title (Netflix, Apple TV)
    hive::proxy::DrmCheckInput netflix = ide;
    netflix.title = "Netflix - Watch TV Shows Online";
    const hive::proxy::DrmGuardResult nf_res = hive::proxy::evaluate_drm_guard(netflix);
    HIVE_CHECK(nf_res.protected_content);
    HIVE_CHECK(nf_res.reason == hive::proxy::DrmProtectionReason::kProtectedContentProcess);
    HIVE_CHECK(nf_res.action == "block_with_toast");
    HIVE_CHECK(!nf_res.toast_message.empty());

    hive::proxy::DrmCheckInput appletv = ide;
    appletv.process_name = "Apple TV";
    const hive::proxy::DrmGuardResult atv_res = hive::proxy::evaluate_drm_guard(appletv);
    HIVE_CHECK(atv_res.protected_content);
    HIVE_CHECK(atv_res.reason == hive::proxy::DrmProtectionReason::kProtectedContentProcess);
    HIVE_CHECK(atv_res.action == "block_with_toast");
    HIVE_CHECK(!atv_res.toast_message.empty());

    // 5. Black-frame heuristic (>= kBlackFrameDrmThreshold)
    hive::proxy::DrmCheckInput black = ide;
    black.consecutive_black_frames = hive::proxy::kBlackFrameDrmThreshold;
    const hive::proxy::DrmGuardResult bf_res = hive::proxy::evaluate_drm_guard(black);
    HIVE_CHECK(bf_res.protected_content);
    HIVE_CHECK(bf_res.reason == hive::proxy::DrmProtectionReason::kBlackFrameHeuristic);
    HIVE_CHECK(bf_res.action == "block_with_toast");
    HIVE_CHECK(!bf_res.toast_message.empty());

    std::cout << "[PASS] test_drm_guard_classification\n";
}

}  // namespace

int main() {
    test_virtual_display_dpi_math();
    test_virtual_display_manager_lifecycle();
    test_teleport_state_machine();
    test_proxy_window_manager_lifecycle();
    test_popup_tree_lifecycle();
    test_drm_guard_classification();
    return 0;
}

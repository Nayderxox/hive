#include "bezier_curve.hpp"
#include "hive_conf.hpp"
#include "layout_engine.hpp"
#include "platform_tiler.hpp"

#include <cmath>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

void require(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        std::exit(1);
    }
}

bool rects_overlap(const hive::layout::Rect& a, const hive::layout::Rect& b) {
    const int64_t ax1 = a.x;
    const int64_t ay1 = a.y;
    const int64_t ax2 = ax1 + static_cast<int64_t>(a.width);
    const int64_t ay2 = ay1 + static_cast<int64_t>(a.height);

    const int64_t bx1 = b.x;
    const int64_t by1 = b.y;
    const int64_t bx2 = bx1 + static_cast<int64_t>(b.width);
    const int64_t by2 = by1 + static_cast<int64_t>(b.height);

    return ax1 < bx2 && ax2 > bx1 && ay1 < by2 && ay2 > by1;
}

hive::layout::Rect find_rect(const hive::layout::LayoutApplyPlan& plan, const std::string& id) {
    for (const auto& p : plan.placements) {
        if (p.window_id == id) {
            return p.target_rect;
        }
    }
    require(false, "Window not found in plan");
    return {};
}

const hive::layout::WindowPlacement* find_placement(
    const hive::layout::LayoutApplyPlan& plan,
    const std::string& id
) {
    for (const auto& p : plan.placements) {
        if (p.window_id == id) {
            return &p;
        }
    }
    return nullptr;
}

void test_bezier_curves_and_scheduler() {
    hive::layout::BezierRegistry reg;

    // Linear exact identity
    require(std::abs(reg.eval("linear", 0.0) - 0.0) < 1e-9, "linear 0");
    require(std::abs(reg.eval("linear", 0.25) - 0.25) < 1e-4, "linear 0.25");
    require(std::abs(reg.eval("linear", 0.5) - 0.5) < 1e-4, "linear 0.5");
    require(std::abs(reg.eval("linear", 1.0) - 1.0) < 1e-9, "linear 1");

    // easeOutQuint endpoints & monotonicity
    require(std::abs(reg.eval("easeOutQuint", 0.0) - 0.0) < 1e-9, "easeOutQuint 0");
    require(std::abs(reg.eval("easeOutQuint", 1.0) - 1.0) < 1e-9, "easeOutQuint 1");
    double prev = 0.0;
    for (int i = 1; i <= 20; ++i) {
        const double x = static_cast<double>(i) / 20.0;
        const double y = reg.eval("easeOutQuint", x);
        require(y >= prev - 1e-9, "easeOutQuint monotonic");
        prev = y;
    }

    // overshot (0.05, 0.9, 0.1, 1.05): y > 1.0 in middle, exact endpoints
    require(std::abs(reg.eval("overshot", 0.0) - 0.0) < 1e-9, "overshot 0");
    require(std::abs(reg.eval("overshot", 1.0) - 1.0) < 1e-9, "overshot 1");
    bool saw_overshoot = false;
    for (int i = 1; i < 20; ++i) {
        const double x = static_cast<double>(i) / 20.0;
        if (reg.eval("overshot", x) > 1.0) {
            saw_overshoot = true;
            break;
        }
    }
    require(saw_overshoot, "overshot exceeds 1.0");

    // Reject invalid x and NaN
    double out_y = 0.0;
    std::string err;
    require(!reg.try_eval("linear", -0.1, out_y, err), "reject x < 0");
    require(!reg.try_eval("linear", 1.1, out_y, err), "reject x > 1");
    require(!reg.try_eval("linear", std::numeric_limits<double>::quiet_NaN(), out_y, err), "reject NaN");

    hive::layout::CBezierCurve invalid_curve;
    require(!invalid_curve.setup(-0.1, 0.0, 1.0, 1.0, &err), "reject x1 < 0");
    require(!invalid_curve.setup(0.0, 0.0, 1.2, 1.0, &err), "reject x2 > 1");
    require(!invalid_curve.setup(std::numeric_limits<double>::quiet_NaN(), 0.0, 1.0, 1.0, &err), "reject NaN ctrl");

    // AnimationScheduler: smooth proxy interpolation vs instant native snap
    hive::layout::AnimatedRect proxy_anim{};
    proxy_anim.start_rect = hive::layout::Rect{0, 0, 100, 100};
    proxy_anim.target_rect = hive::layout::Rect{200, 100, 500, 300};
    proxy_anim.duration_ms = 200;
    proxy_anim.curve = "linear";
    proxy_anim.snap_immediately = false;
    const hive::layout::Rect mid = hive::layout::AnimationScheduler::sample(proxy_anim, 100.0, reg, true);
    require(mid.x == 100 && mid.y == 50 && mid.width == 300 && mid.height == 200, "proxy mid interpolation");

    hive::layout::AnimatedRect native_snap = proxy_anim;
    native_snap.snap_immediately = true;
    const hive::layout::Rect snapped = hive::layout::AnimationScheduler::sample(native_snap, 10.0, reg, true);
    require(snapped == native_snap.target_rect, "native snap");
}

void test_hive_conf_parser() {
    // Default template parses cleanly with 0 errors and 0 warnings
    const auto def = hive::layout::parse_hive_conf(hive::layout::default_hive_conf_text());
    require(def.ok, "default conf ok");
    require(def.warnings.empty(), "default conf zero warnings");
    require(def.config.general.layout == hive::layout::LayoutMode::Dwindle, "default dwindle");
    require(def.config.general.gaps_in == 5U, "default gaps_in");
    require(def.config.general.gaps_out == 10U, "default gaps_out");
    require(def.config.general.col_active_border == 0x33ccffeeU, "default active border");
    require(def.config.beziers.has_curve("overshot"), "default overshot");
    require(!def.config.binds.empty(), "default binds");

    // Custom config with $mainMod, comments, rgba, bezier, animation, master
    const std::string custom =
        "# comment line\n"
        "$mainMod = SUPER\n"
        "general {\n"
        "  layout = master\n"
        "  gaps_in = 8 # inline comment\n"
        "  gaps_out = 16\n"
        "  border_size = 3\n"
        "  col.active_border = rgba(ff00aaee)\n"
        "}\n"
        "master {\n"
        "  mfact = 0.65\n"
        "  orientation = right\n"
        "}\n"
        "animations {\n"
        "  enabled = true\n"
        "  bezier = myCurve, 0.1, 0.8, 0.2, 1.0\n"
        "  animation = windows, 1, 3.0, myCurve\n"
        "}\n"
        "bind = $mainMod, Q, workspace, 2\n";
    const auto parsed = hive::layout::parse_hive_conf(custom);
    require(parsed.ok, "custom conf ok");
    require(parsed.config.general.layout == hive::layout::LayoutMode::Master, "custom master");
    require(parsed.config.general.gaps_in == 8U, "custom gaps_in");
    require(parsed.config.general.gaps_out == 16U, "custom gaps_out");
    require(parsed.config.general.border_size == 3U, "custom border_size");
    require(parsed.config.general.col_active_border == 0xff00aaeeU, "custom active border");
    require(std::abs(parsed.config.master.mfact - 0.65) < 1e-9, "custom mfact");
    require(parsed.config.master.orientation == hive::layout::MasterOrientation::Right, "custom orientation");
    require(parsed.config.beziers.has_curve("myCurve"), "custom bezier");
    require(parsed.config.binds.size() == 1U, "custom bind count");
    require(parsed.config.binds[0].mods == "SUPER", "custom bind mods");
    require(parsed.config.binds[0].dispatcher == "workspace", "custom bind dispatcher");
    require(parsed.config.binds[0].arg == "2", "custom bind arg");

    // Reject cyclic variable recursion
    const auto cyclic = hive::layout::parse_hive_conf("$a = $b\n$b = $a\n");
    require(!cyclic.ok, "reject cyclic vars");

    // Reject > 64 KiB input
    const std::string huge(hive::layout::kMaxConfBytes + 1U, '#');
    const auto too_big = hive::layout::parse_hive_conf(huge);
    require(!too_big.ok, "reject >64KiB conf");

    // Reject billion-laughs exponential variable expansion
    const std::string base_chunk(1024U, 'A');
    const std::string billion_laughs =
        "$v0 = " + base_chunk + "\n"
        "$v1 = $v0$v0\n"
        "$v2 = $v1$v1\n"
        "$v3 = $v2$v2\n"
        "$v4 = $v3$v3\n"
        "$v5 = $v4$v4\n"
        "$v6 = $v5$v5\n"
        "$v7 = $v6$v6\n"
        "bind = SUPER, Q, exec, $v7\n";
    const auto expanded_overflow = hive::layout::parse_hive_conf(billion_laughs);
    require(!expanded_overflow.ok, "reject billion-laughs variable expansion");
    require(expanded_overflow.error.find("size limit") != std::string::npos, "billion-laughs error mentions size limit");
}

void test_dwindle_bsp_and_gap_safety() {
    hive::layout::LayoutEngine engine;
    std::vector<std::string> warnings;
    std::string err;
    const std::string conf =
        "general {\n"
        "  layout = dwindle\n"
        "  gaps_in = 10\n"
        "  gaps_out = 20\n"
        "  border_size = 2\n"
        "}\n";
    require(engine.load_config_text(conf, warnings, err), "load dwindle conf");

    hive::layout::MonitorArea mon{};
    mon.monitor_id = "mon-1";
    mon.node_id = "node-a";
    mon.work_area = hive::layout::Rect{0, 0, 1920, 1080};
    require(engine.upsert_monitor(mon, err), "upsert mon-1");

    auto add_win = [&](const std::string& id, bool is_proxy) {
        hive::layout::LayoutWindow w{};
        w.window_id = id;
        w.owner_node_id = "node-a";
        w.monitor_id = "mon-1";
        w.workspace_id = 1;
        w.is_proxy = is_proxy;
        require(engine.add_window(w, err), "add window");
    };

    // 1 window: 1920 - 40 = 1880, 1080 - 40 = 1040
    add_win("w1", false);
    auto plan = engine.recalculate_plan();
    const auto r1_only = find_rect(plan, "w1");
    require(r1_only.x == 20 && r1_only.y == 20 && r1_only.width == 1880 && r1_only.height == 1040, "1-win rect");

    // 2 windows: horizontal side-by-side split (width 1880 >= height 1040)
    add_win("w2", true);
    plan = engine.recalculate_plan();
    const auto r1_2 = find_rect(plan, "w1");
    const auto r2_2 = find_rect(plan, "w2");
    require(!rects_overlap(r1_2, r2_2), "2-win no overlap");
    require(r1_2.x == 20 && r1_2.width == 935, "2-win left rect");
    require(r2_2.x == 965 && r2_2.width == 935, "2-win right rect");
    require(r2_2.x - (r1_2.x + static_cast<int32_t>(r1_2.width)) == 10, "2-win gap symmetry");

    // Verify macOS native snap vs proxy animate rule
    const auto* p1 = find_placement(plan, "w1");
    const auto* p2 = find_placement(plan, "w2");
    require(p1 != nullptr && p2 != nullptr, "placements present");
#if defined(__APPLE__)
    require(!p1->animate, "macOS native snaps");
    require(p2->animate, "macOS proxy animates");
#endif

    // 3 and 4 windows: spiral split alternation & zero overlap
    add_win("w3", false);
    add_win("w4", false);
    plan = engine.recalculate_plan();
    const std::vector<std::string> ids = {"w1", "w2", "w3", "w4"};
    for (size_t i = 0; i < ids.size(); ++i) {
        const auto ri = find_rect(plan, ids[i]);
        require(ri.width > 0U && ri.height > 0U, "positive dims");
        for (size_t j = i + 1; j < ids.size(); ++j) {
            require(!rects_overlap(ri, find_rect(plan, ids[j])), "4-win no overlap");
        }
    }

    // togglesplit & splitratio clamping
    const auto split_before = find_rect(plan, "w4");
    auto d = engine.dispatch("togglesplit", "", true);
    require(d.ok, "togglesplit ok");
    const auto split_after = find_rect(d.plan, "w4");
    require(split_after != split_before, "togglesplit changed rect");

    d = engine.dispatch("splitratio", "+5.0", true);
    require(d.ok, "splitratio ok");
    const auto clamped_rect = find_rect(d.plan, "w4");
    require(clamped_rect.width > 0U && clamped_rect.height > 0U, "splitratio clamped");

    // Removal collapses parent cleanly
    require(engine.remove_window("w3"), "remove w3");
    require(engine.remove_window("w4"), "remove w4");
    plan = engine.recalculate_plan();
    require(plan.placements.size() == 2U, "2 remaining");
    require(!rects_overlap(find_rect(plan, "w1"), find_rect(plan, "w2")), "remaining no overlap");

    // Tiny 64x64 work_area zero-underflow safety
    mon.work_area = hive::layout::Rect{0, 0, 64, 64};
    require(engine.upsert_monitor(mon, err), "tiny monitor");
    plan = engine.recalculate_plan();
    for (const auto& p : plan.placements) {
        require(p.target_rect.width >= 1U && p.target_rect.height >= 1U, "tiny area >= 1");
    }
}

void test_master_layout_and_dispatchers() {
    hive::layout::LayoutEngine engine;
    std::vector<std::string> warnings;
    std::string err;
    const std::string conf =
        "general {\n"
        "  layout = master\n"
        "  gaps_in = 10\n"
        "  gaps_out = 20\n"
        "}\n"
        "master {\n"
        "  mfact = 0.6\n"
        "  orientation = left\n"
        "}\n";
    require(engine.load_config_text(conf, warnings, err), "load master conf");

    hive::layout::MonitorArea mon{};
    mon.monitor_id = "mon-1";
    mon.node_id = "node-a";
    mon.work_area = hive::layout::Rect{0, 0, 1920, 1080};
    require(engine.upsert_monitor(mon, err), "upsert mon-1");

    auto add_win = [&](const std::string& id) {
        hive::layout::LayoutWindow w{};
        w.window_id = id;
        w.owner_node_id = "node-a";
        w.monitor_id = "mon-1";
        w.workspace_id = 1;
        require(engine.add_window(w, err), "add master win");
    };

    // 1 window fills work_area - 2*gaps_out
    add_win("m1");
    auto plan = engine.recalculate_plan();
    require(find_rect(plan, "m1") == (hive::layout::Rect{20, 20, 1880, 1040}), "master 1-win");

    // 3 windows: master on left (60% of 1870 = 1122), 2 slaves on right
    add_win("m2");
    add_win("m3");
    plan = engine.recalculate_plan();
    const auto rm1 = find_rect(plan, "m1");
    const auto rm2 = find_rect(plan, "m2");
    const auto rm3 = find_rect(plan, "m3");
    require(rm1.x == 20 && rm1.width == 1122 && rm1.height == 1040, "master left rect");
    require(rm2.x == 1152 && rm3.x == 1152, "slaves right x");
    require(!rects_overlap(rm1, rm2) && !rects_overlap(rm2, rm3), "master no overlap");

    // Orientation variants: right, top, bottom, center
    for (int i = 0; i < 4; ++i) {
        auto d = engine.dispatch("layoutmsg", "orientationnext", true);
        require(d.ok, "orientationnext ok");
        const auto a = find_rect(d.plan, "m1");
        const auto b = find_rect(d.plan, "m2");
        const auto c = find_rect(d.plan, "m3");
        require(!rects_overlap(a, b) && !rects_overlap(a, c) && !rects_overlap(b, c), "orient no overlap");
    }
    auto d = engine.dispatch("layoutmsg", "orientationnext", true);
    require(d.ok, "back to left");

    // swapwithmaster (focused is m3 -> becomes master)
    d = engine.dispatch("layoutmsg", "swapwithmaster", true);
    require(d.ok, "swapwithmaster ok");
    require(find_rect(d.plan, "m3").width == 1122U, "m3 is master");

    // mfact adjustment
    d = engine.dispatch("layoutmsg", "mfact -0.1", true);
    require(d.ok, "mfact ok");
    require(find_rect(d.plan, "m3").width < 1122U, "mfact shrank master");

    // movefocus & outer-edge edge_escape_dir
    d = engine.dispatch("focuswindow", "id:m3", true);
    require(d.ok, "focuswindow ok");
    d = engine.dispatch("movefocus", "r", true);
    require(d.ok && d.edge_escape_dir.empty(), "movefocus r hit slave");
    require(d.focused_window_id == "m1" || d.focused_window_id == "m2", "focused slave");

    // Push past left edge from master
    d = engine.dispatch("focuswindow", "id:m3", true);
    require(d.ok, "focus m3");
    d = engine.dispatch("movewindow", "l", true);
    require(d.ok && d.edge_escape_dir == "left", "movewindow l edge escape");

    // Instant virtual workspace switch & movetoworkspace
    d = engine.dispatch("workspace", "2", true);
    require(d.ok && d.active_workspace == 2, "workspace 2");
    for (const auto& p : d.plan.placements) {
        require(!p.visible, "ws1 windows hidden");
    }
    d = engine.dispatch("workspace", "1", true);
    require(d.ok && d.active_workspace == 1, "workspace 1");
    d = engine.dispatch("focuswindow", "id:m3", true);
    require(d.ok, "focus m3");
    d = engine.dispatch("movetoworkspace", "2", true);
    require(d.ok && d.active_workspace == 2, "movetoworkspace 2");
    require(find_placement(d.plan, "m3")->visible, "m3 visible on ws2");
    require(!find_placement(d.plan, "m1")->visible, "m1 hidden on ws1");

    // togglefloating & fullscreen
    d = engine.dispatch("togglefloating", "", true);
    require(d.ok && find_placement(d.plan, "m3")->floating, "floating toggled");
    d = engine.dispatch("fullscreen", "", true);
    require(d.ok && find_placement(d.plan, "m3")->fullscreen, "fullscreen toggled");
    require(find_placement(d.plan, "m3")->target_rect == mon.work_area, "fullscreen fills work_area");
}

void test_platform_tiler_dry_run() {
    hive::layout::PlatformTiler tiler;
    const auto caps = tiler.probe_capabilities();
    require(!caps.platform.empty(), "caps platform");
    require(!caps.backend.empty(), "caps backend");
#if defined(__APPLE__)
    require(caps.sip_safe, "macOS sip_safe");
    require(caps.snap_native_windows, "macOS snap_native_windows");
    require(caps.instant_virtual_workspaces, "macOS instant_virtual_workspaces");
#endif

    hive::layout::LayoutApplyPlan plan{};
    hive::layout::WindowPlacement p{};
    p.window_id = "w1";
    p.target_rect = hive::layout::Rect{10, 10, 800, 600};
    plan.placements.push_back(p);

    size_t applied = 0;
    std::string err;
    require(tiler.apply_plan(plan, true, applied, err), "dry_run apply ok");
    require(applied == 1U, "dry_run applied 1");
}

void test_tiler_event_callbacks() {
    std::string got_op;
    std::string got_win;
    std::string got_action;
    hive::layout::set_tiler_window_event_callback([&](const hive::layout::TilerWindowEvent& ev) {
        got_op = ev.op;
        got_win = ev.window_id;
    });
    hive::layout::set_tiler_hotkey_callback([&](const hive::layout::TilerHotkeyEvent& ev) {
        got_action = ev.action;
    });
    hive::layout::TilerWindowEvent wev{};
    wev.op = "show";
    wev.window_id = "win-42";
    hive::layout::emit_tiler_window_event(wev);
    require(got_op == "show" && got_win == "win-42", "window event callback fired");

    hive::layout::emit_tiler_hotkey_event({"workspace", "2"});
    require(got_action == "workspace", "hotkey event callback fired");

    hive::layout::set_tiler_window_event_callback(nullptr);
    hive::layout::set_tiler_hotkey_callback(nullptr);
}

}  // namespace

int main() {
    test_bezier_curves_and_scheduler();
    test_hive_conf_parser();
    test_dwindle_bsp_and_gap_safety();
    test_master_layout_and_dispatchers();
    test_platform_tiler_dry_run();
    test_tiler_event_callbacks();
    std::cout << "hive_layout_tests: all assertions passed\n";
    return 0;
}

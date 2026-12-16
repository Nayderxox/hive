#include "android_viewport.hpp"

#include <cmath>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

namespace {

void require(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        std::exit(1);
    }
}

void test_serial_and_node_id_validation() {
    require(hive::mobile::is_valid_adb_serial("R5CT12345AB"), "valid USB serial");
    require(hive::mobile::is_valid_adb_serial("192.168.1.50:5555"), "valid TCP serial");
    require(!hive::mobile::is_valid_adb_serial(""), "reject empty serial");
    require(!hive::mobile::is_valid_adb_serial("../bad"), "reject traversal serial");
    require(!hive::mobile::is_valid_adb_serial("id;whoami"), "reject semicolon serial");
    require(!hive::mobile::is_valid_adb_serial("bad serial"), "reject space serial");
    require(!hive::mobile::is_valid_adb_serial("a/b"), "reject slash serial");
    require(!hive::mobile::is_valid_adb_serial(std::string_view("a\0b", 3)), "reject NUL serial");

    require(hive::mobile::is_valid_hex_node_id("0123456789abcdef"), "valid node id");
    require(!hive::mobile::is_valid_hex_node_id("0123456789ABCDEF"), "reject uppercase node id");
    require(!hive::mobile::is_valid_hex_node_id("012345"), "reject short node id");
}

void test_s22_ultra_safe_area_and_rotation() {
    hive::mobile::AndroidViewportSpec s22{};
    s22.device_serial = "R5CT12345AB";
    s22.node_id = "aaaa1111bbbb2222";
    s22.panel_width_px = 1440;
    s22.panel_height_px = 3088;
    s22.dpi = 500;
    s22.refresh_hz = 120;
    s22.rotation_deg = 0;
    s22.safe_area = {0, 0, 1440, 1600};

    hive::mobile::ComputedAndroidSinkGeometry geom{};
    std::string err;
    require(hive::mobile::validate_and_compute_viewport(s22, geom, err), "S22 Ultra top strip valid");
    require(geom.stream_width_px == 1440U && geom.stream_height_px == 1600U, "exact stream dims");
    require(std::abs(geom.physical_width_mm - (1440.0 * 25.4 / 500.0)) < 1e-6, "exact physical width mm");
    require(std::abs(geom.physical_height_mm - (1600.0 * 25.4 / 500.0)) < 1e-6, "exact physical height mm");
    require(std::abs(geom.usable_area_ratio - (1440.0 * 1600.0) / (1440.0 * 3088.0)) < 1e-6, "usable area ratio");

    // Odd-dimension crop + 90-degree rotation swaps and rounds down to even
    hive::mobile::AndroidViewportSpec rot = s22;
    rot.rotation_deg = 90;
    rot.safe_area = {10, 20, 1001, 1503};
    require(hive::mobile::validate_and_compute_viewport(rot, geom, err), "90 deg odd crop valid");
    require(geom.stream_width_px == 1502U && geom.stream_height_px == 1000U, "swapped & even-aligned");

    // Out-of-bounds crop rejected
    hive::mobile::AndroidViewportSpec oob = s22;
    oob.safe_area = {100, 0, 1400, 1600};
    require(!hive::mobile::validate_and_compute_viewport(oob, geom, err), "reject out-of-bounds crop");

    // Too small crop (< 128px) rejected
    hive::mobile::AndroidViewportSpec tiny = s22;
    tiny.safe_area = {0, 0, 127, 1600};
    require(!hive::mobile::validate_and_compute_viewport(tiny, geom, err), "reject <128px crop");
}

void test_touch_remapping_all_rotations() {
    hive::mobile::AndroidViewportSpec spec{};
    spec.device_serial = "R5CT12345AB";
    spec.node_id = "aaaa1111bbbb2222";
    spec.panel_width_px = 1440;
    spec.panel_height_px = 3088;
    spec.dpi = 500;
    spec.refresh_hz = 120;
    spec.safe_area = {100, 50, 1200, 1500};

    // Dead-zone touch outside safe area
    const auto dead = hive::mobile::map_panel_touch_to_safe_viewport(spec, 500U, 2500U);
    require(!dead.inside_safe_area, "dead zone touch outside safe area");

    const uint16_t rotations[4] = {0U, 90U, 180U, 270U};
    for (uint16_t deg : rotations) {
        spec.rotation_deg = deg;
        const uint32_t px = 420U;
        const uint32_t py = 780U;
        const auto norm = hive::mobile::map_panel_touch_to_safe_viewport(spec, px, py);
        require(norm.inside_safe_area, "safe touch inside");
        require(norm.norm_x >= 0.0 && norm.norm_x <= 1.0, "norm_x in [0,1]");
        require(norm.norm_y >= 0.0 && norm.norm_y <= 1.0, "norm_y in [0,1]");

        const auto back = hive::mobile::map_safe_viewport_to_panel(spec, norm.norm_x, norm.norm_y);
        const int dx = static_cast<int>(back.panel_x) - static_cast<int>(px);
        const int dy = static_cast<int>(back.panel_y) - static_cast<int>(py);
        require(std::abs(dx) <= 1 && std::abs(dy) <= 1, "touch round-trip within 1px");
    }
}

void test_registry_lifecycle_and_cap() {
    hive::mobile::AndroidViewportRegistry reg;
    hive::mobile::AndroidViewportRecord rec{};
    std::string err;

    for (size_t i = 0U; i < hive::mobile::kMaxAndroidViewports; ++i) {
        hive::mobile::AndroidViewportSpec spec{};
        spec.device_serial = "DEV-" + std::to_string(i);
        spec.node_id = "0123456789abcdef";
        require(reg.upsert(spec, rec, err), "upsert within cap");
    }

    hive::mobile::AndroidViewportSpec overflow{};
    overflow.device_serial = "DEV-OVERFLOW";
    overflow.node_id = "0123456789abcdef";
    require(!reg.upsert(overflow, rec, err), "reject 17th viewport");

    // Upserting existing serial succeeds even at cap
    hive::mobile::AndroidViewportSpec update{};
    update.device_serial = "DEV-0";
    update.node_id = "0123456789abcdef";
    update.safe_area = {0, 0, 1440, 1600};
    require(reg.upsert(update, rec, err), "upsert existing at cap");
    require(rec.geometry.stream_height_px == 1600U, "updated geometry");

    hive::mobile::AndroidViewportRecord found{};
    require(reg.find("DEV-0", found) && found.geometry.stream_height_px == 1600U, "find DEV-0");

    const auto listed = reg.list();
    require(listed.size() == hive::mobile::kMaxAndroidViewports, "list size 16");
    require(listed.front().spec.device_serial == "DEV-0", "sorted list");

    require(reg.remove("DEV-0"), "remove DEV-0");
    require(!reg.find("DEV-0", found), "DEV-0 removed");
    reg.clear();
    require(reg.list().empty(), "cleared registry");
}

}  // namespace

int main() {
    test_serial_and_node_id_validation();
    test_s22_ultra_safe_area_and_rotation();
    test_touch_remapping_all_rotations();
    test_registry_lifecycle_and_cap();
    std::cout << "hive_mobile_tests: ALL PASSED\n";
    return 0;
}

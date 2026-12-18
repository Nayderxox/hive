#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace hive::mobile {

inline constexpr size_t kMaxAndroidViewports = 16U;
inline constexpr uint32_t kMinViewportPx = 128U;
inline constexpr uint32_t kMinPanelPx = 320U;
inline constexpr uint32_t kMaxPanelPx = 7680U;
inline constexpr uint32_t kMinDpi = 120U;
inline constexpr uint32_t kMaxDpi = 800U;
inline constexpr uint32_t kMinRefreshHz = 24U;
inline constexpr uint32_t kMaxRefreshHz = 240U;

struct SafeAreaCrop {
    uint32_t x = 0;
    uint32_t y = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    bool operator==(const SafeAreaCrop&) const = default;
};

struct AndroidViewportSpec {
    std::string device_serial;
    std::string node_id;
    uint32_t panel_width_px = 1440;
    uint32_t panel_height_px = 3088;
    uint32_t dpi = 500;
    uint32_t refresh_hz = 120;
    uint16_t rotation_deg = 0;
    SafeAreaCrop safe_area{};
    bool dry_run = true;
};

struct ComputedAndroidSinkGeometry {
    SafeAreaCrop normalized_crop{};
    uint32_t stream_width_px = 0;
    uint32_t stream_height_px = 0;
    double physical_width_mm = 0.0;
    double physical_height_mm = 0.0;
    double usable_area_ratio = 0.0;
};

struct NormalizedTouchPoint {
    double norm_x = 0.0;
    double norm_y = 0.0;
    bool inside_safe_area = false;
};

struct PanelTouchPoint {
    uint32_t panel_x = 0;
    uint32_t panel_y = 0;
};

struct AndroidViewportRecord {
    AndroidViewportSpec spec{};
    ComputedAndroidSinkGeometry geometry{};
};

bool is_valid_adb_serial(std::string_view serial);

bool is_valid_hex_node_id(std::string_view node_id);

bool validate_and_compute_viewport(
    const AndroidViewportSpec& spec,
    ComputedAndroidSinkGeometry& out,
    std::string& out_err
);

NormalizedTouchPoint map_panel_touch_to_safe_viewport(
    const AndroidViewportSpec& spec,
    uint32_t raw_panel_x,
    uint32_t raw_panel_y
);

PanelTouchPoint map_safe_viewport_to_panel(
    const AndroidViewportSpec& spec,
    double norm_x,
    double norm_y
);

class AndroidViewportRegistry {
public:
    bool upsert(
        const AndroidViewportSpec& spec,
        AndroidViewportRecord& out_record,
        std::string& out_err
    );

    bool remove(std::string_view device_serial);

    bool find(std::string_view device_serial, AndroidViewportRecord& out_record) const;

    std::vector<AndroidViewportRecord> list() const;

    void clear();

private:
    mutable std::mutex mu_;
    std::vector<AndroidViewportRecord> records_;
};

}  // namespace hive::mobile

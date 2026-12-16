#include "android_viewport.hpp"

#include <algorithm>
#include <cmath>

namespace hive::mobile {

namespace {

SafeAreaCrop normalize_crop(const AndroidViewportSpec& spec) {
    if (spec.safe_area.x == 0U
        && spec.safe_area.y == 0U
        && spec.safe_area.width == 0U
        && spec.safe_area.height == 0U) {
        return SafeAreaCrop{0U, 0U, spec.panel_width_px, spec.panel_height_px};
    }
    return spec.safe_area;
}

double clamp01(double v) {
    if (!std::isfinite(v)) {
        return 0.0;
    }
    return std::max(0.0, std::min(1.0, v));
}

}  // namespace

bool is_valid_adb_serial(std::string_view serial) {
    if (serial.empty() || serial.size() > 64U) {
        return false;
    }
    if (serial.find("..") != std::string_view::npos) {
        return false;
    }
    for (char ch : serial) {
        const unsigned char uch = static_cast<unsigned char>(ch);
        const bool ok = (uch >= 'A' && uch <= 'Z')
            || (uch >= 'a' && uch <= 'z')
            || (uch >= '0' && uch <= '9')
            || ch == '.' || ch == '_' || ch == ':' || ch == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool is_valid_hex_node_id(std::string_view node_id) {
    if (node_id.size() != 16U) {
        return false;
    }
    for (char ch : node_id) {
        const unsigned char uch = static_cast<unsigned char>(ch);
        const bool is_hex = (uch >= '0' && uch <= '9') || (uch >= 'a' && uch <= 'f');
        if (!is_hex) {
            return false;
        }
    }
    return true;
}

bool validate_and_compute_viewport(
    const AndroidViewportSpec& spec,
    ComputedAndroidSinkGeometry& out,
    std::string& out_err
) {
    out_err.clear();
    if (!is_valid_adb_serial(spec.device_serial)) {
        out_err = "Invalid ADB device serial";
        return false;
    }
    if (!is_valid_hex_node_id(spec.node_id)) {
        out_err = "Invalid 16-char lowercase hex node_id";
        return false;
    }
    if (spec.panel_width_px < kMinPanelPx || spec.panel_width_px > kMaxPanelPx
        || spec.panel_height_px < kMinPanelPx || spec.panel_height_px > kMaxPanelPx) {
        out_err = "Panel dimensions out of bounds";
        return false;
    }
    if (spec.dpi < kMinDpi || spec.dpi > kMaxDpi) {
        out_err = "DPI out of bounds";
        return false;
    }
    if (spec.refresh_hz < kMinRefreshHz || spec.refresh_hz > kMaxRefreshHz) {
        out_err = "Refresh rate out of bounds";
        return false;
    }
    if (spec.rotation_deg != 0U && spec.rotation_deg != 90U
        && spec.rotation_deg != 180U && spec.rotation_deg != 270U) {
        out_err = "Rotation must be 0, 90, 180, or 270";
        return false;
    }

    const SafeAreaCrop crop = normalize_crop(spec);
    if (crop.x > spec.panel_width_px || crop.width > spec.panel_width_px - crop.x
        || crop.y > spec.panel_height_px || crop.height > spec.panel_height_px - crop.y) {
        out_err = "Safe-area crop exceeds panel bounds";
        return false;
    }
    if (crop.width < kMinViewportPx || crop.height < kMinViewportPx) {
        out_err = "Safe-area crop below minimum viewport size";
        return false;
    }

    const bool swapped = (spec.rotation_deg == 90U || spec.rotation_deg == 270U);
    const uint32_t oriented_w = swapped ? crop.height : crop.width;
    const uint32_t oriented_h = swapped ? crop.width : crop.height;

    out.normalized_crop = crop;
    out.stream_width_px = oriented_w & ~1U;
    out.stream_height_px = oriented_h & ~1U;
    out.physical_width_mm = (static_cast<double>(out.stream_width_px) * 25.4)
        / static_cast<double>(spec.dpi);
    out.physical_height_mm = (static_cast<double>(out.stream_height_px) * 25.4)
        / static_cast<double>(spec.dpi);
    out.usable_area_ratio =
        (static_cast<double>(crop.width) * static_cast<double>(crop.height))
        / (static_cast<double>(spec.panel_width_px) * static_cast<double>(spec.panel_height_px));
    return true;
}

NormalizedTouchPoint map_panel_touch_to_safe_viewport(
    const AndroidViewportSpec& spec,
    uint32_t raw_panel_x,
    uint32_t raw_panel_y
) {
    const SafeAreaCrop crop = normalize_crop(spec);
    if (crop.width == 0U || crop.height == 0U) {
        return NormalizedTouchPoint{};
    }
    if (raw_panel_x < crop.x || (raw_panel_x - crop.x) >= crop.width
        || raw_panel_y < crop.y || (raw_panel_y - crop.y) >= crop.height) {
        return NormalizedTouchPoint{};
    }

    const double u = (static_cast<double>(raw_panel_x - crop.x) + 0.5)
        / static_cast<double>(crop.width);
    const double v = (static_cast<double>(raw_panel_y - crop.y) + 0.5)
        / static_cast<double>(crop.height);

    NormalizedTouchPoint out{};
    out.inside_safe_area = true;
    switch (spec.rotation_deg) {
        case 90U:
            out.norm_x = clamp01(v);
            out.norm_y = clamp01(1.0 - u);
            break;
        case 180U:
            out.norm_x = clamp01(1.0 - u);
            out.norm_y = clamp01(1.0 - v);
            break;
        case 270U:
            out.norm_x = clamp01(1.0 - v);
            out.norm_y = clamp01(u);
            break;
        case 0U:
        default:
            out.norm_x = clamp01(u);
            out.norm_y = clamp01(v);
            break;
    }
    return out;
}

PanelTouchPoint map_safe_viewport_to_panel(
    const AndroidViewportSpec& spec,
    double norm_x,
    double norm_y
) {
    const SafeAreaCrop crop = normalize_crop(spec);
    if (crop.width == 0U || crop.height == 0U) {
        return PanelTouchPoint{crop.x, crop.y};
    }

    const double nx = clamp01(norm_x);
    const double ny = clamp01(norm_y);
    double u = nx;
    double v = ny;
    switch (spec.rotation_deg) {
        case 90U:
            u = 1.0 - ny;
            v = nx;
            break;
        case 180U:
            u = 1.0 - nx;
            v = 1.0 - ny;
            break;
        case 270U:
            u = ny;
            v = 1.0 - nx;
            break;
        case 0U:
        default:
            break;
    }

    const uint32_t dx = std::min<uint32_t>(
        crop.width - 1U,
        static_cast<uint32_t>(std::floor(clamp01(u) * static_cast<double>(crop.width)))
    );
    const uint32_t dy = std::min<uint32_t>(
        crop.height - 1U,
        static_cast<uint32_t>(std::floor(clamp01(v) * static_cast<double>(crop.height)))
    );
    return PanelTouchPoint{crop.x + dx, crop.y + dy};
}

bool AndroidViewportRegistry::upsert(
    const AndroidViewportSpec& spec,
    AndroidViewportRecord& out_record,
    std::string& out_err
) {
    ComputedAndroidSinkGeometry geom{};
    if (!validate_and_compute_viewport(spec, geom, out_err)) {
        return false;
    }

    AndroidViewportSpec normalized_spec = spec;
    normalized_spec.safe_area = geom.normalized_crop;
    AndroidViewportRecord rec{std::move(normalized_spec), geom};

    std::lock_guard<std::mutex> lock(mu_);
    for (auto& existing : records_) {
        if (existing.spec.device_serial == rec.spec.device_serial) {
            existing = rec;
            out_record = rec;
            return true;
        }
    }
    if (records_.size() >= kMaxAndroidViewports) {
        out_err = "Maximum Android viewports reached";
        return false;
    }
    records_.push_back(rec);
    out_record = rec;
    return true;
}

bool AndroidViewportRegistry::remove(std::string_view device_serial) {
    std::lock_guard<std::mutex> lock(mu_);
    for (size_t i = 0U; i < records_.size(); ++i) {
        if (records_[i].spec.device_serial == device_serial) {
            records_.erase(records_.begin() + static_cast<std::ptrdiff_t>(i));
            return true;
        }
    }
    return false;
}

bool AndroidViewportRegistry::find(
    std::string_view device_serial,
    AndroidViewportRecord& out_record
) const {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& rec : records_) {
        if (rec.spec.device_serial == device_serial) {
            out_record = rec;
            return true;
        }
    }
    return false;
}

std::vector<AndroidViewportRecord> AndroidViewportRegistry::list() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<AndroidViewportRecord> copy = records_;
    std::sort(
        copy.begin(),
        copy.end(),
        [](const AndroidViewportRecord& a, const AndroidViewportRecord& b) {
            return a.spec.device_serial < b.spec.device_serial;
        }
    );
    return copy;
}

void AndroidViewportRegistry::clear() {
    std::lock_guard<std::mutex> lock(mu_);
    records_.clear();
}

}  // namespace hive::mobile

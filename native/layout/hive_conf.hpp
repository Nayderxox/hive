#pragma once

#include "bezier_curve.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace hive::layout {

inline constexpr size_t kMaxConfBytes = 65536;
inline constexpr size_t kMaxConfLines = 512;
inline constexpr size_t kMaxConfVars = 64;
inline constexpr size_t kMaxConfVarDepth = 8;
inline constexpr size_t kMaxConfBinds = 256;
inline constexpr size_t kMaxConfWindowRules = 128;

enum class LayoutMode {
    Dwindle = 0,
    Master = 1
};

enum class MasterOrientation {
    Left = 0,
    Right = 1,
    Top = 2,
    Bottom = 3,
    Center = 4
};

enum class MasterNewStatus {
    Master = 0,
    Slave = 1
};

struct GeneralConfig {
    LayoutMode layout = LayoutMode::Dwindle;
    uint32_t gaps_in = 5;
    uint32_t gaps_out = 10;
    uint32_t border_size = 2;
    uint32_t col_active_border = 0x33ccffeeU;
    uint32_t col_inactive_border = 0x595959aaU;
};

struct DwindleConfig {
    bool pseudotile = false;
    bool preserve_split = true;
    bool smart_split = false;
    double default_split_ratio = 1.0;
    int force_split = 0;  // 0 = auto, 1 = left/top, 2 = right/bottom
};

struct MasterConfig {
    double mfact = 0.55;
    MasterNewStatus new_status = MasterNewStatus::Slave;
    MasterOrientation orientation = MasterOrientation::Left;
};

struct AnimationRule {
    std::string kind;
    bool enabled = true;
    uint32_t duration_ms = 250;
    std::string curve = "default";
};

struct AnimationsConfig {
    bool enabled = true;
    std::vector<AnimationRule> rules;
};

struct DecorationConfig {
    uint32_t rounding = 8;
    double active_opacity = 1.0;
    double inactive_opacity = 1.0;
};

struct KeyBind {
    std::string mods;
    std::string key;
    std::string dispatcher;
    std::string arg;
};

struct WindowRule {
    std::string rule;
    std::string match;
};

struct HiveConf {
    GeneralConfig general;
    DwindleConfig dwindle;
    MasterConfig master;
    AnimationsConfig animations;
    DecorationConfig decoration;
    BezierRegistry beziers;
    std::unordered_map<std::string, std::string> variables;
    std::vector<KeyBind> binds;
    std::vector<WindowRule> window_rules;

    uint32_t animation_duration_for(std::string_view kind, std::string& out_curve) const;
};

struct HiveConfParseResult {
    bool ok = false;
    HiveConf config;
    std::vector<std::string> warnings;
    std::string error;
};

HiveConfParseResult parse_hive_conf(std::string_view text);
std::string default_hive_conf_text();

bool parse_color_rgba(std::string_view text, uint32_t& out_rgba);
std::string_view layout_mode_to_string(LayoutMode mode);
std::string_view master_orientation_to_string(MasterOrientation orient);

}  // namespace hive::layout

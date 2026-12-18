#include "hive_conf.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <unordered_set>

namespace hive::layout {

namespace {

std::string_view trim_view(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return sv;
}

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    for (char& ch : out) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

std::string strip_comment_outside_quotes(std::string_view line) {
    bool in_single = false;
    bool in_double = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char ch = line[i];
        if (ch == '\'' && !in_double) {
            in_single = !in_single;
        } else if (ch == '"' && !in_single) {
            in_double = !in_double;
        } else if (ch == '#' && !in_single && !in_double) {
            return std::string(line.substr(0, i));
        }
    }
    return std::string(line);
}

bool is_var_start(char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_';
}

bool is_var_char(char ch) {
    return is_var_start(ch) || (ch >= '0' && ch <= '9');
}

bool expand_vars_recursive(
    std::string_view input,
    const std::unordered_map<std::string, std::string>& vars,
    std::unordered_set<std::string>& visiting,
    size_t depth,
    std::string& out,
    std::string& err
) {
    if (depth > kMaxConfVarDepth) {
        err = "Variable expansion depth limit exceeded";
        return false;
    }
    out.clear();
    out.reserve(input.size());
    size_t i = 0;
    while (i < input.size()) {
        if (input[i] == '$' && i + 1 < input.size() && is_var_start(input[i + 1])) {
            size_t j = i + 1;
            while (j < input.size() && is_var_char(input[j])) {
                ++j;
            }
            const std::string var_name(input.substr(i + 1, j - (i + 1)));
            const auto it = vars.find(var_name);
            if (it != vars.end()) {
                if (visiting.find(var_name) != visiting.end()) {
                    err = "Cyclic variable reference: $" + var_name;
                    return false;
                }
                visiting.insert(var_name);
                std::string expanded;
                const bool ok = expand_vars_recursive(it->second, vars, visiting, depth + 1, expanded, err);
                visiting.erase(var_name);
                if (!ok) {
                    return false;
                }
                if (out.size() + expanded.size() > kMaxConfBytes) {
                    err = "Variable expansion size limit exceeded";
                    return false;
                }
                out += expanded;
                i = j;
                continue;
            }
        }
        if (out.size() >= kMaxConfBytes) {
            err = "Variable expansion size limit exceeded";
            return false;
        }
        out.push_back(input[i]);
        ++i;
    }
    return true;
}

bool parse_bool_value(std::string_view val, bool& out) {
    const std::string lower = to_lower_ascii(trim_view(val));
    if (lower == "true" || lower == "yes" || lower == "on" || lower == "1") {
        out = true;
        return true;
    }
    if (lower == "false" || lower == "no" || lower == "off" || lower == "0") {
        out = false;
        return true;
    }
    return false;
}

bool parse_double_value(std::string_view val, double& out) {
    const std::string s(trim_view(val));
    if (s.empty()) {
        return false;
    }
    char* end_ptr = nullptr;
    const double parsed = std::strtod(s.c_str(), &end_ptr);
    if (end_ptr == s.c_str() || *end_ptr != '\0' || !std::isfinite(parsed)) {
        return false;
    }
    out = parsed;
    return true;
}

bool parse_int_value(std::string_view val, int64_t& out) {
    const std::string_view trimmed = trim_view(val);
    if (trimmed.empty()) {
        return false;
    }
    int64_t parsed = 0;
    const auto [ptr, ec] = std::from_chars(trimmed.data(), trimmed.data() + trimmed.size(), parsed);
    if (ec != std::errc{} || ptr != trimmed.data() + trimmed.size()) {
        return false;
    }
    out = parsed;
    return true;
}

std::vector<std::string> split_csv(std::string_view text, size_t max_parts) {
    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= text.size()) {
        if (max_parts > 0 && parts.size() + 1 >= max_parts) {
            parts.emplace_back(trim_view(text.substr(start)));
            break;
        }
        const size_t comma = text.find(',', start);
        if (comma == std::string_view::npos) {
            parts.emplace_back(trim_view(text.substr(start)));
            break;
        }
        parts.emplace_back(trim_view(text.substr(start, comma - start)));
        start = comma + 1;
    }
    return parts;
}

}  // namespace

uint32_t HiveConf::animation_duration_for(std::string_view kind, std::string& out_curve) const {
    if (!animations.enabled) {
        out_curve = "linear";
        return 0U;
    }
    for (const auto& rule : animations.rules) {
        if (rule.kind == kind) {
            if (!rule.enabled) {
                out_curve = "linear";
                return 0U;
            }
            out_curve = rule.curve;
            return rule.duration_ms;
        }
    }
    for (const auto& rule : animations.rules) {
        if (rule.kind == "windows" || rule.kind == "global") {
            if (!rule.enabled) {
                out_curve = "linear";
                return 0U;
            }
            out_curve = rule.curve;
            return rule.duration_ms;
        }
    }
    out_curve = "default";
    return 250U;
}

bool parse_color_rgba(std::string_view text, uint32_t& out_rgba) {
    const std::string lower = to_lower_ascii(trim_view(text));
    if (lower.rfind("rgba(", 0) == 0 && lower.back() == ')') {
        const std::string hex = lower.substr(5, lower.size() - 6);
        if (hex.size() != 8U) {
            return false;
        }
        uint32_t val = 0;
        const auto [ptr, ec] = std::from_chars(hex.data(), hex.data() + hex.size(), val, 16);
        if (ec != std::errc{} || ptr != hex.data() + hex.size()) {
            return false;
        }
        out_rgba = val;
        return true;
    }
    if (lower.rfind("rgb(", 0) == 0 && lower.back() == ')') {
        const std::string hex = lower.substr(4, lower.size() - 5);
        if (hex.size() != 6U) {
            return false;
        }
        uint32_t rgb = 0;
        const auto [ptr, ec] = std::from_chars(hex.data(), hex.data() + hex.size(), rgb, 16);
        if (ec != std::errc{} || ptr != hex.data() + hex.size()) {
            return false;
        }
        out_rgba = (rgb << 8U) | 0xFFU;
        return true;
    }
    if (lower.rfind("0x", 0) == 0 && lower.size() == 10U) {
        uint32_t val = 0;
        const auto [ptr, ec] = std::from_chars(lower.data() + 2, lower.data() + lower.size(), val, 16);
        if (ec != std::errc{} || ptr != lower.data() + lower.size()) {
            return false;
        }
        out_rgba = val;
        return true;
    }
    return false;
}

std::string_view layout_mode_to_string(LayoutMode mode) {
    return mode == LayoutMode::Master ? "master" : "dwindle";
}

std::string_view master_orientation_to_string(MasterOrientation orient) {
    switch (orient) {
        case MasterOrientation::Left: return "left";
        case MasterOrientation::Right: return "right";
        case MasterOrientation::Top: return "top";
        case MasterOrientation::Bottom: return "bottom";
        case MasterOrientation::Center: return "center";
    }
    return "left";
}

HiveConfParseResult parse_hive_conf(std::string_view text) {
    HiveConfParseResult res{};
    if (text.size() > kMaxConfBytes) {
        res.ok = false;
        res.error = "hive.conf exceeds 64 KiB limit";
        return res;
    }

    std::vector<std::string_view> lines;
    size_t pos = 0;
    while (pos <= text.size()) {
        const size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            lines.push_back(text.substr(pos));
            break;
        }
        lines.push_back(text.substr(pos, nl - pos));
        pos = nl + 1;
        if (lines.size() > kMaxConfLines) {
            res.ok = false;
            res.error = "hive.conf exceeds 512 line limit";
            return res;
        }
    }

    std::vector<std::string> section_stack;
    for (size_t line_idx = 0; line_idx < lines.size(); ++line_idx) {
        const std::string no_comment = strip_comment_outside_quotes(lines[line_idx]);
        const std::string_view raw_line = trim_view(no_comment);
        if (raw_line.empty()) {
            continue;
        }

        if (raw_line == "}") {
            if (section_stack.empty()) {
                res.ok = false;
                res.error = "Unexpected '}' at line " + std::to_string(line_idx + 1);
                return res;
            }
            section_stack.pop_back();
            continue;
        }

        if (raw_line.back() == '{') {
            if (section_stack.size() >= 4U) {
                res.ok = false;
                res.error = "Section nesting too deep at line " + std::to_string(line_idx + 1);
                return res;
            }
            const std::string sec_name = to_lower_ascii(trim_view(raw_line.substr(0, raw_line.size() - 1)));
            if (sec_name.empty()) {
                res.ok = false;
                res.error = "Empty section name at line " + std::to_string(line_idx + 1);
                return res;
            }
            section_stack.push_back(sec_name);
            continue;
        }

        const size_t eq_pos = raw_line.find('=');
        if (eq_pos == std::string_view::npos) {
            res.warnings.push_back("Line " + std::to_string(line_idx + 1) + ": missing '='");
            continue;
        }

        const std::string_view key_sv = trim_view(raw_line.substr(0, eq_pos));
        const std::string_view val_sv = trim_view(raw_line.substr(eq_pos + 1));

        // Variable definition: $name = value
        if (!key_sv.empty() && key_sv.front() == '$') {
            const std::string_view var_name = key_sv.substr(1);
            if (var_name.empty() || !is_var_start(var_name.front())) {
                res.ok = false;
                res.error = "Invalid variable name at line " + std::to_string(line_idx + 1);
                return res;
            }
            for (const char ch : var_name) {
                if (!is_var_char(ch)) {
                    res.ok = false;
                    res.error = "Invalid variable name at line " + std::to_string(line_idx + 1);
                    return res;
                }
            }
            const std::string var_key(var_name);
            if (res.config.variables.find(var_key) == res.config.variables.end()
                && res.config.variables.size() >= kMaxConfVars) {
                res.ok = false;
                res.error = "Too many variable definitions in hive.conf";
                return res;
            }
            res.config.variables[var_key] = std::string(val_sv);
            continue;
        }

        std::string expanded_val;
        std::unordered_set<std::string> visiting;
        std::string var_err;
        if (!expand_vars_recursive(val_sv, res.config.variables, visiting, 0U, expanded_val, var_err)) {
            res.ok = false;
            res.error = "Line " + std::to_string(line_idx + 1) + ": " + var_err;
            return res;
        }

        const std::string key = to_lower_ascii(key_sv);
        const std::string_view val = trim_view(expanded_val);
        const std::string section = section_stack.empty() ? std::string() : section_stack.back();

        if (section.empty()) {
            if (key == "bind") {
                if (res.config.binds.size() >= kMaxConfBinds) {
                    res.ok = false;
                    res.error = "Too many bind rules in hive.conf";
                    return res;
                }
                const auto parts = split_csv(val, 4);
                if (parts.size() < 3) {
                    res.warnings.push_back("Line " + std::to_string(line_idx + 1) + ": bind requires mods, key, dispatcher");
                    continue;
                }
                KeyBind bind{};
                bind.mods = parts[0];
                bind.key = parts[1];
                bind.dispatcher = to_lower_ascii(parts[2]);
                bind.arg = parts.size() >= 4 ? parts[3] : std::string();
                res.config.binds.push_back(std::move(bind));
            } else if (key == "windowrule") {
                if (res.config.window_rules.size() >= kMaxConfWindowRules) {
                    res.ok = false;
                    res.error = "Too many windowrule entries in hive.conf";
                    return res;
                }
                const auto parts = split_csv(val, 2);
                if (parts.size() < 2) {
                    res.warnings.push_back("Line " + std::to_string(line_idx + 1) + ": windowrule requires rule, match");
                    continue;
                }
                res.config.window_rules.push_back(WindowRule{parts[0], parts[1]});
            } else {
                res.warnings.push_back("Line " + std::to_string(line_idx + 1) + ": unknown top-level key '" + key + "'");
            }
            continue;
        }

        if (section == "general") {
            if (key == "layout") {
                const std::string lv = to_lower_ascii(val);
                if (lv == "dwindle") {
                    res.config.general.layout = LayoutMode::Dwindle;
                } else if (lv == "master") {
                    res.config.general.layout = LayoutMode::Master;
                } else {
                    res.warnings.push_back("Unknown general.layout '" + std::string(val) + "'");
                }
            } else if (key == "gaps_in") {
                int64_t v = 0;
                if (parse_int_value(val, v)) {
                    res.config.general.gaps_in = static_cast<uint32_t>(std::clamp<int64_t>(v, 0, 64));
                }
            } else if (key == "gaps_out") {
                int64_t v = 0;
                if (parse_int_value(val, v)) {
                    res.config.general.gaps_out = static_cast<uint32_t>(std::clamp<int64_t>(v, 0, 128));
                }
            } else if (key == "border_size") {
                int64_t v = 0;
                if (parse_int_value(val, v)) {
                    res.config.general.border_size = static_cast<uint32_t>(std::clamp<int64_t>(v, 0, 16));
                }
            } else if (key == "col.active_border") {
                uint32_t rgba = 0;
                if (parse_color_rgba(val, rgba)) {
                    res.config.general.col_active_border = rgba;
                } else {
                    res.warnings.push_back("Invalid col.active_border color");
                }
            } else if (key == "col.inactive_border") {
                uint32_t rgba = 0;
                if (parse_color_rgba(val, rgba)) {
                    res.config.general.col_inactive_border = rgba;
                } else {
                    res.warnings.push_back("Invalid col.inactive_border color");
                }
            } else {
                res.warnings.push_back("Unknown general key '" + key + "'");
            }
        } else if (section == "dwindle") {
            if (key == "pseudotile") {
                bool b = false;
                if (parse_bool_value(val, b)) {
                    res.config.dwindle.pseudotile = b;
                }
            } else if (key == "preserve_split") {
                bool b = true;
                if (parse_bool_value(val, b)) {
                    res.config.dwindle.preserve_split = b;
                }
            } else if (key == "smart_split") {
                bool b = false;
                if (parse_bool_value(val, b)) {
                    res.config.dwindle.smart_split = b;
                }
            } else if (key == "default_split_ratio") {
                double d = 1.0;
                if (parse_double_value(val, d)) {
                    res.config.dwindle.default_split_ratio = std::clamp(d, 0.1, 1.9);
                }
            } else if (key == "force_split") {
                int64_t v = 0;
                if (parse_int_value(val, v)) {
                    res.config.dwindle.force_split = static_cast<int>(std::clamp<int64_t>(v, 0, 2));
                }
            } else {
                res.warnings.push_back("Unknown dwindle key '" + key + "'");
            }
        } else if (section == "master") {
            if (key == "mfact") {
                double d = 0.55;
                if (parse_double_value(val, d)) {
                    res.config.master.mfact = std::clamp(d, 0.05, 0.95);
                }
            } else if (key == "new_status") {
                const std::string lv = to_lower_ascii(val);
                if (lv == "master") {
                    res.config.master.new_status = MasterNewStatus::Master;
                } else if (lv == "slave") {
                    res.config.master.new_status = MasterNewStatus::Slave;
                } else {
                    res.warnings.push_back("Unknown master.new_status '" + std::string(val) + "'");
                }
            } else if (key == "orientation") {
                const std::string lv = to_lower_ascii(val);
                if (lv == "left") {
                    res.config.master.orientation = MasterOrientation::Left;
                } else if (lv == "right") {
                    res.config.master.orientation = MasterOrientation::Right;
                } else if (lv == "top") {
                    res.config.master.orientation = MasterOrientation::Top;
                } else if (lv == "bottom") {
                    res.config.master.orientation = MasterOrientation::Bottom;
                } else if (lv == "center") {
                    res.config.master.orientation = MasterOrientation::Center;
                } else {
                    res.warnings.push_back("Unknown master.orientation '" + std::string(val) + "'");
                }
            } else {
                res.warnings.push_back("Unknown master key '" + key + "'");
            }
        } else if (section == "animations") {
            if (key == "enabled") {
                bool b = true;
                if (parse_bool_value(val, b)) {
                    res.config.animations.enabled = b;
                }
            } else if (key == "bezier") {
                const auto parts = split_csv(val, 5);
                double x1 = 0.0;
                double y1 = 0.0;
                double x2 = 0.0;
                double y2 = 0.0;
                if (parts.size() == 5
                    && parse_double_value(parts[1], x1)
                    && parse_double_value(parts[2], y1)
                    && parse_double_value(parts[3], x2)
                    && parse_double_value(parts[4], y2)) {
                    std::string b_err;
                    if (!res.config.beziers.register_curve(parts[0], x1, y1, x2, y2, b_err)) {
                        res.warnings.push_back("bezier '" + parts[0] + "': " + b_err);
                    }
                } else {
                    res.warnings.push_back("Invalid bezier syntax at line " + std::to_string(line_idx + 1));
                }
            } else if (key == "animation") {
                const auto parts = split_csv(val, 5);
                if (parts.size() >= 4) {
                    bool onoff = true;
                    double speed_ds = 2.5;
                    if (parse_bool_value(parts[1], onoff) && parse_double_value(parts[2], speed_ds)) {
                        const double ms_raw = std::clamp(speed_ds * 100.0, 0.0, 2000.0);
                        AnimationRule rule{};
                        rule.kind = to_lower_ascii(parts[0]);
                        rule.enabled = onoff;
                        rule.duration_ms = static_cast<uint32_t>(std::llround(ms_raw));
                        rule.curve = parts[3];
                        res.config.animations.rules.push_back(std::move(rule));
                    } else {
                        res.warnings.push_back("Invalid animation values at line " + std::to_string(line_idx + 1));
                    }
                } else {
                    res.warnings.push_back("Invalid animation syntax at line " + std::to_string(line_idx + 1));
                }
            } else {
                res.warnings.push_back("Unknown animations key '" + key + "'");
            }
        } else if (section == "decoration") {
            if (key == "rounding") {
                int64_t v = 8;
                if (parse_int_value(val, v)) {
                    res.config.decoration.rounding = static_cast<uint32_t>(std::clamp<int64_t>(v, 0, 64));
                }
            } else if (key == "active_opacity") {
                double d = 1.0;
                if (parse_double_value(val, d)) {
                    res.config.decoration.active_opacity = std::clamp(d, 0.1, 1.0);
                }
            } else if (key == "inactive_opacity") {
                double d = 1.0;
                if (parse_double_value(val, d)) {
                    res.config.decoration.inactive_opacity = std::clamp(d, 0.1, 1.0);
                }
            }
        } else {
            res.warnings.push_back("Unknown section '" + section + "'");
        }
    }

    if (!section_stack.empty()) {
        res.ok = false;
        res.error = "Unclosed section '" + section_stack.back() + "'";
        return res;
    }

    // Validate all defined variables for cycles even if never referenced.
    for (const auto& [var_name, var_val] : res.config.variables) {
        std::unordered_set<std::string> visiting;
        visiting.insert(var_name);
        std::string expanded;
        std::string var_err;
        if (!expand_vars_recursive(var_val, res.config.variables, visiting, 0U, expanded, var_err)) {
            res.ok = false;
            res.error = var_err;
            return res;
        }
    }

    res.ok = true;
    return res;
}

std::string default_hive_conf_text() {
    return
        "# Project Hive layout configuration (~/.hive/hive.conf)\n"
        "$mainMod = SUPER\n"
        "\n"
        "general {\n"
        "    layout = dwindle\n"
        "    gaps_in = 5\n"
        "    gaps_out = 10\n"
        "    border_size = 2\n"
        "    col.active_border = rgba(33ccffee)\n"
        "    col.inactive_border = rgba(595959aa)\n"
        "}\n"
        "\n"
        "dwindle {\n"
        "    pseudotile = false\n"
        "    preserve_split = true\n"
        "    smart_split = false\n"
        "    default_split_ratio = 1.0\n"
        "    force_split = 0\n"
        "}\n"
        "\n"
        "master {\n"
        "    mfact = 0.55\n"
        "    new_status = slave\n"
        "    orientation = left\n"
        "}\n"
        "\n"
        "animations {\n"
        "    enabled = true\n"
        "    bezier = overshot, 0.05, 0.9, 0.1, 1.05\n"
        "    animation = windows, 1, 2.5, overshot\n"
        "}\n"
        "\n"
        "bind = $mainMod, H, movefocus, l\n"
        "bind = $mainMod, L, movefocus, r\n"
        "bind = $mainMod, K, movefocus, u\n"
        "bind = $mainMod, J, movefocus, d\n"
        "bind = $mainMod SHIFT, H, movewindow, l\n"
        "bind = $mainMod SHIFT, L, movewindow, r\n"
        "bind = $mainMod, 1, workspace, 1\n"
        "bind = $mainMod, 2, workspace, 2\n"
        "bind = $mainMod, V, togglefloating\n"
        "bind = $mainMod, F, fullscreen\n";
}

}  // namespace hive::layout

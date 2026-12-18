#include "layout_engine.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <limits>

namespace hive::layout {

namespace {

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    for (char& ch : out) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

std::string_view trim_sv(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
        sv.remove_suffix(1);
    }
    return sv;
}

std::string normalize_direction(std::string_view dir) {
    const std::string d = to_lower_ascii(trim_sv(dir));
    if (d == "l" || d == "left") {
        return "left";
    }
    if (d == "r" || d == "right") {
        return "right";
    }
    if (d == "u" || d == "up") {
        return "up";
    }
    if (d == "d" || d == "down") {
        return "down";
    }
    return {};
}

bool parse_double_str(std::string_view sv, double& out) {
    const std::string s(trim_sv(sv));
    if (s.empty()) {
        return false;
    }
    char* end = nullptr;
    const double v = std::strtod(s.c_str(), &end);
    if (end == s.c_str() || *end != '\0' || !std::isfinite(v)) {
        return false;
    }
    out = v;
    return true;
}

bool parse_int_str(std::string_view sv, int32_t& out) {
    const std::string s(trim_sv(sv));
    if (s.empty()) {
        return false;
    }
    char* end = nullptr;
    const long v = std::strtol(s.c_str(), &end, 10);
    if (end == s.c_str() || *end != '\0'
        || v < std::numeric_limits<int32_t>::min()
        || v > std::numeric_limits<int32_t>::max()) {
        return false;
    }
    out = static_cast<int32_t>(v);
    return true;
}

DwindleNode* find_leaf(DwindleNode* node, std::string_view window_id) {
    if (node == nullptr) {
        return nullptr;
    }
    if (node->is_leaf()) {
        return node->window_id == window_id ? node : nullptr;
    }
    if (DwindleNode* found = find_leaf(node->left.get(), window_id)) {
        return found;
    }
    return find_leaf(node->right.get(), window_id);
}

DwindleNode* find_first_leaf(DwindleNode* node) {
    if (node == nullptr) {
        return nullptr;
    }
    if (node->is_leaf()) {
        return node;
    }
    if (DwindleNode* left = find_first_leaf(node->left.get())) {
        return left;
    }
    return find_first_leaf(node->right.get());
}

DwindleNode* find_parent_of_leaf(DwindleNode* node, std::string_view window_id) {
    if (node == nullptr || node->is_leaf()) {
        return nullptr;
    }
    if ((node->left && node->left->is_leaf() && node->left->window_id == window_id)
        || (node->right && node->right->is_leaf() && node->right->window_id == window_id)) {
        return node;
    }
    if (DwindleNode* found = find_parent_of_leaf(node->left.get(), window_id)) {
        return found;
    }
    return find_parent_of_leaf(node->right.get(), window_id);
}

bool remove_leaf_from_tree(std::unique_ptr<DwindleNode>& node, std::string_view window_id) {
    if (!node) {
        return false;
    }
    if (node->is_leaf()) {
        if (node->window_id == window_id) {
            node.reset();
            return true;
        }
        return false;
    }
    if (node->left && node->left->is_leaf() && node->left->window_id == window_id) {
        node = std::move(node->right);
        return true;
    }
    if (node->right && node->right->is_leaf() && node->right->window_id == window_id) {
        node = std::move(node->left);
        return true;
    }
    if (remove_leaf_from_tree(node->left, window_id)) {
        return true;
    }
    return remove_leaf_from_tree(node->right, window_id);
}

bool should_animate_window(const LayoutWindow& win, bool animations_enabled, uint32_t duration_ms) {
    if (!animations_enabled || duration_ms == 0U) {
        return false;
    }
#if defined(__APPLE__)
    // Native macOS windows snap cleanly; only foreign proxy windows animate smoothly.
    return win.is_proxy;
#else
    (void)win;
    return true;
#endif
}

}  // namespace

bool is_valid_layout_label(std::string_view label) {
    if (label.empty() || label.size() > 96U) {
        return false;
    }
    for (const char ch : label) {
        const bool ok = (ch >= 'a' && ch <= 'z')
            || (ch >= 'A' && ch <= 'Z')
            || (ch >= '0' && ch <= '9')
            || ch == '.' || ch == '_' || ch == ':' || ch == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

size_t LayoutEngine::WorkspaceKeyHash::operator()(const WorkspaceKey& k) const {
    const size_t h1 = std::hash<std::string>{}(k.monitor_id);
    const size_t h2 = std::hash<int32_t>{}(k.workspace_id);
    return h1 ^ (h2 + 0x9e3779b9U + (h1 << 6U) + (h1 >> 2U));
}

LayoutEngine::LayoutEngine() {
    const auto parsed = parse_hive_conf(default_hive_conf_text());
    if (parsed.ok) {
        conf_ = parsed.config;
    }
}

bool LayoutEngine::load_config_text(
    std::string_view text,
    std::vector<std::string>& out_warnings,
    std::string& out_err
) {
    HiveConfParseResult parsed = parse_hive_conf(text);
    if (!parsed.ok) {
        out_err = parsed.error;
        return false;
    }
    out_warnings = std::move(parsed.warnings);
    conf_ = std::move(parsed.config);
    recalculate_all_rects();
    return true;
}

void LayoutEngine::set_config(HiveConf conf) {
    conf_ = std::move(conf);
    recalculate_all_rects();
}

bool LayoutEngine::upsert_monitor(const MonitorArea& monitor, std::string& out_err) {
    if (!is_valid_layout_label(monitor.monitor_id) || !is_valid_layout_label(monitor.node_id)) {
        out_err = "Invalid monitor_id or node_id";
        return false;
    }
    if (monitor.work_area.width == 0U || monitor.work_area.height == 0U) {
        out_err = "Monitor work_area width and height must be positive";
        return false;
    }
    for (auto& existing : monitors_) {
        if (existing.monitor_id == monitor.monitor_id) {
            const int32_t prev_ws = existing.active_workspace;
            existing = monitor;
            existing.active_workspace = std::clamp(
                monitor.active_workspace >= kMinWorkspaceId ? monitor.active_workspace : prev_ws,
                kMinWorkspaceId,
                kMaxWorkspaceId
            );
            if (active_monitor_id_.empty()) {
                active_monitor_id_ = existing.monitor_id;
            }
            recalculate_all_rects();
            return true;
        }
    }
    if (monitors_.size() >= kMaxMonitors) {
        out_err = "Maximum monitor count reached";
        return false;
    }
    MonitorArea copy = monitor;
    copy.active_workspace = std::clamp(copy.active_workspace, kMinWorkspaceId, kMaxWorkspaceId);
    monitors_.push_back(copy);
    if (active_monitor_id_.empty()) {
        active_monitor_id_ = copy.monitor_id;
    }
    recalculate_all_rects();
    return true;
}

bool LayoutEngine::remove_monitor(std::string_view monitor_id) {
    const auto it = std::find_if(monitors_.begin(), monitors_.end(), [&](const MonitorArea& m) {
        return m.monitor_id == monitor_id;
    });
    if (it == monitors_.end()) {
        return false;
    }
    monitors_.erase(it);
    if (active_monitor_id_ == monitor_id) {
        active_monitor_id_ = monitors_.empty() ? std::string() : monitors_.front().monitor_id;
    }
    recalculate_all_rects();
    return true;
}

bool LayoutEngine::add_window(const LayoutWindow& window, std::string& out_err) {
    if (!is_valid_layout_label(window.window_id)
        || !is_valid_layout_label(window.owner_node_id)
        || !is_valid_layout_label(window.monitor_id)) {
        out_err = "Invalid window_id, owner_node_id, or monitor_id";
        return false;
    }
    if (window.workspace_id < kMinWorkspaceId || window.workspace_id > kMaxWorkspaceId) {
        out_err = "workspace_id must be in 1..99";
        return false;
    }
    if (windows_.find(window.window_id) != windows_.end()) {
        return update_window(window, out_err);
    }
    if (windows_.size() >= kMaxLayoutWindows) {
        out_err = "Maximum tracked layout windows reached";
        return false;
    }
    LayoutWindow copy = window;
    if (copy.floating_rect.width == 0U || copy.floating_rect.height == 0U) {
        copy.floating_rect = Rect{100, 100, 640, 480};
    }
    windows_[copy.window_id] = copy;
    if (!copy.floating) {
        insert_into_workspace(copy);
    }
    focused_window_id_ = copy.window_id;
    active_monitor_id_ = copy.monitor_id;
    recalculate_all_rects();
    return true;
}

bool LayoutEngine::update_window(const LayoutWindow& window, std::string& out_err) {
    if (!is_valid_layout_label(window.window_id)
        || !is_valid_layout_label(window.owner_node_id)
        || !is_valid_layout_label(window.monitor_id)) {
        out_err = "Invalid window_id, owner_node_id, or monitor_id";
        return false;
    }
    if (window.workspace_id < kMinWorkspaceId || window.workspace_id > kMaxWorkspaceId) {
        out_err = "workspace_id must be in 1..99";
        return false;
    }
    const auto it = windows_.find(window.window_id);
    if (it == windows_.end()) {
        return add_window(window, out_err);
    }
    LayoutWindow& existing = it->second;
    const bool loc_changed = existing.monitor_id != window.monitor_id
        || existing.workspace_id != window.workspace_id
        || existing.floating != window.floating;
    if (loc_changed) {
        if (!existing.floating) {
            remove_from_workspace(existing.window_id, existing.monitor_id, existing.workspace_id);
        }
        existing.owner_node_id = window.owner_node_id;
        existing.monitor_id = window.monitor_id;
        existing.workspace_id = window.workspace_id;
        existing.is_proxy = window.is_proxy;
        existing.floating = window.floating;
        existing.fullscreen = window.fullscreen;
        existing.native_handle = window.native_handle;
        if (window.floating_rect.width > 0U && window.floating_rect.height > 0U) {
            existing.floating_rect = window.floating_rect;
        }
        if (!existing.floating) {
            insert_into_workspace(existing);
        }
    } else {
        existing.owner_node_id = window.owner_node_id;
        existing.is_proxy = window.is_proxy;
        existing.fullscreen = window.fullscreen;
        existing.native_handle = window.native_handle;
        if (window.floating_rect.width > 0U && window.floating_rect.height > 0U) {
            existing.floating_rect = window.floating_rect;
        }
    }
    recalculate_all_rects();
    return true;
}

bool LayoutEngine::remove_window(std::string_view window_id) {
    const auto it = windows_.find(std::string(window_id));
    if (it == windows_.end()) {
        return false;
    }
    const std::string mon = it->second.monitor_id;
    const int32_t ws = it->second.workspace_id;
    const bool was_floating = it->second.floating;
    windows_.erase(it);
    if (!was_floating) {
        remove_from_workspace(std::string(window_id), mon, ws);
    }
    if (focused_window_id_ == window_id) {
        focused_window_id_.clear();
        focus_first_on_active_workspace();
    }
    recalculate_all_rects();
    return true;
}

void LayoutEngine::insert_into_workspace(const LayoutWindow& win) {
    recalculate_all_rects();
    WorkspaceState& ws = workspaces_[WorkspaceKey{win.monitor_id, win.workspace_id}];

    if (conf_.master.new_status == MasterNewStatus::Master) {
        ws.master_order.insert(ws.master_order.begin(), win.window_id);
    } else {
        ws.master_order.push_back(win.window_id);
    }

    if (!ws.dwindle_root) {
        auto root = std::make_unique<DwindleNode>();
        root->window_id = win.window_id;
        ws.dwindle_root = std::move(root);
        return;
    }

    DwindleNode* target_leaf = nullptr;
    if (!focused_window_id_.empty()) {
        target_leaf = find_leaf(ws.dwindle_root.get(), focused_window_id_);
    }
    if (target_leaf == nullptr) {
        target_leaf = find_first_leaf(ws.dwindle_root.get());
    }
    if (target_leaf == nullptr) {
        return;
    }

    Rect target_rect{0, 0, 1920, 1080};
    const auto win_it = windows_.find(target_leaf->window_id);
    if (win_it != windows_.end() && win_it->second.computed_rect.width > 0U && win_it->second.computed_rect.height > 0U) {
        target_rect = win_it->second.computed_rect;
    }

    const std::string existing_id = target_leaf->window_id;
    target_leaf->window_id.clear();
    target_leaf->split_top = target_rect.height > target_rect.width;
    target_leaf->split_ratio = std::clamp(conf_.dwindle.default_split_ratio, 0.1, 1.9);

    auto existing_child = std::make_unique<DwindleNode>();
    existing_child->window_id = existing_id;

    auto new_child = std::make_unique<DwindleNode>();
    new_child->window_id = win.window_id;

    if (conf_.dwindle.force_split == 1) {
        target_leaf->left = std::move(new_child);
        target_leaf->right = std::move(existing_child);
    } else {
        target_leaf->left = std::move(existing_child);
        target_leaf->right = std::move(new_child);
    }
}

void LayoutEngine::remove_from_workspace(const std::string& window_id, const std::string& monitor_id, int32_t workspace_id) {
    const auto it = workspaces_.find(WorkspaceKey{monitor_id, workspace_id});
    if (it == workspaces_.end()) {
        return;
    }
    WorkspaceState& ws = it->second;
    remove_leaf_from_tree(ws.dwindle_root, window_id);
    ws.master_order.erase(
        std::remove(ws.master_order.begin(), ws.master_order.end(), window_id),
        ws.master_order.end()
    );
}

Rect LayoutEngine::inner_work_area(const Rect& work_area) const {
    const int64_t g_out = static_cast<int64_t>(conf_.general.gaps_out);
    const int64_t x = static_cast<int64_t>(work_area.x) + g_out;
    const int64_t y = static_cast<int64_t>(work_area.y) + g_out;
    const int64_t w = std::max<int64_t>(1LL, static_cast<int64_t>(work_area.width) - 2LL * g_out);
    const int64_t h = std::max<int64_t>(1LL, static_cast<int64_t>(work_area.height) - 2LL * g_out);
    return Rect{
        static_cast<int32_t>(std::clamp<int64_t>(x, std::numeric_limits<int32_t>::min(), std::numeric_limits<int32_t>::max())),
        static_cast<int32_t>(std::clamp<int64_t>(y, std::numeric_limits<int32_t>::min(), std::numeric_limits<int32_t>::max())),
        static_cast<uint32_t>(w),
        static_cast<uint32_t>(h)
    };
}

void LayoutEngine::compute_dwindle_node(const DwindleNode* node, const Rect& area) {
    if (node == nullptr) {
        return;
    }
    if (node->is_leaf()) {
        auto it = windows_.find(node->window_id);
        if (it != windows_.end()) {
            it->second.computed_rect = area;
        }
        return;
    }

    const double ratio = std::clamp(node->split_ratio, 0.1, 1.9);
    const double left_frac = std::clamp(ratio / 2.0, 0.05, 0.95);
    const int64_t g_in = static_cast<int64_t>(conf_.general.gaps_in);

    if (!node->split_top) {
        const int64_t total_w = static_cast<int64_t>(area.width);
        const int64_t gap = std::min<int64_t>(g_in, std::max<int64_t>(0LL, total_w - 2LL));
        const int64_t avail_w = std::max<int64_t>(1LL, total_w - gap);
        int64_t left_w = std::max<int64_t>(1LL, std::llround(static_cast<double>(avail_w) * left_frac));
        if (avail_w >= 2LL) {
            left_w = std::min<int64_t>(left_w, avail_w - 1LL);
        }
        const int64_t right_w = std::max<int64_t>(1LL, avail_w - left_w);
        const Rect left_rect{area.x, area.y, static_cast<uint32_t>(left_w), area.height};
        const Rect right_rect{
            static_cast<int32_t>(static_cast<int64_t>(area.x) + left_w + gap),
            area.y,
            static_cast<uint32_t>(right_w),
            area.height
        };
        compute_dwindle_node(node->left.get(), left_rect);
        compute_dwindle_node(node->right.get(), right_rect);
    } else {
        const int64_t total_h = static_cast<int64_t>(area.height);
        const int64_t gap = std::min<int64_t>(g_in, std::max<int64_t>(0LL, total_h - 2LL));
        const int64_t avail_h = std::max<int64_t>(1LL, total_h - gap);
        int64_t top_h = std::max<int64_t>(1LL, std::llround(static_cast<double>(avail_h) * left_frac));
        if (avail_h >= 2LL) {
            top_h = std::min<int64_t>(top_h, avail_h - 1LL);
        }
        const int64_t bottom_h = std::max<int64_t>(1LL, avail_h - top_h);
        const Rect top_rect{area.x, area.y, area.width, static_cast<uint32_t>(top_h)};
        const Rect bottom_rect{
            area.x,
            static_cast<int32_t>(static_cast<int64_t>(area.y) + top_h + gap),
            area.width,
            static_cast<uint32_t>(bottom_h)
        };
        compute_dwindle_node(node->left.get(), top_rect);
        compute_dwindle_node(node->right.get(), bottom_rect);
    }
}

void LayoutEngine::compute_master_workspace(const WorkspaceState& ws, const Rect& area) {
    if (ws.master_order.empty()) {
        return;
    }
    if (ws.master_order.size() == 1U) {
        auto it = windows_.find(ws.master_order.front());
        if (it != windows_.end()) {
            it->second.computed_rect = area;
        }
        return;
    }

    const double mfact = std::clamp(conf_.master.mfact, 0.05, 0.95);
    const int64_t g_in = static_cast<int64_t>(conf_.general.gaps_in);
    const size_t n_slaves = ws.master_order.size() - 1U;

    auto assign_vertical_stack = [&](const std::vector<std::string>& ids, int32_t x, uint32_t w) {
        if (ids.empty()) {
            return;
        }
        const int64_t total_h = static_cast<int64_t>(area.height);
        const int64_t n = static_cast<int64_t>(ids.size());
        const int64_t total_gaps = g_in * (n - 1LL);
        const int64_t gap = (total_h > total_gaps + n) ? g_in : 0LL;
        const int64_t avail_h = std::max<int64_t>(n, total_h - gap * (n - 1LL));
        const int64_t base_h = avail_h / n;
        const int64_t rem = avail_h % n;
        int64_t cur_y = area.y;
        for (size_t i = 0; i < ids.size(); ++i) {
            const int64_t h_i = std::max<int64_t>(1LL, base_h + (static_cast<int64_t>(i) < rem ? 1LL : 0LL));
            auto it = windows_.find(ids[i]);
            if (it != windows_.end()) {
                it->second.computed_rect = Rect{x, static_cast<int32_t>(cur_y), w, static_cast<uint32_t>(h_i)};
            }
            cur_y += h_i + gap;
        }
    };

    auto assign_horizontal_stack = [&](const std::vector<std::string>& ids, int32_t y, uint32_t h) {
        if (ids.empty()) {
            return;
        }
        const int64_t total_w = static_cast<int64_t>(area.width);
        const int64_t n = static_cast<int64_t>(ids.size());
        const int64_t total_gaps = g_in * (n - 1LL);
        const int64_t gap = (total_w > total_gaps + n) ? g_in : 0LL;
        const int64_t avail_w = std::max<int64_t>(n, total_w - gap * (n - 1LL));
        const int64_t base_w = avail_w / n;
        const int64_t rem = avail_w % n;
        int64_t cur_x = area.x;
        for (size_t i = 0; i < ids.size(); ++i) {
            const int64_t w_i = std::max<int64_t>(1LL, base_w + (static_cast<int64_t>(i) < rem ? 1LL : 0LL));
            auto it = windows_.find(ids[i]);
            if (it != windows_.end()) {
                it->second.computed_rect = Rect{static_cast<int32_t>(cur_x), y, static_cast<uint32_t>(w_i), h};
            }
            cur_x += w_i + gap;
        }
    };

    const std::vector<std::string> slaves(ws.master_order.begin() + 1, ws.master_order.end());
    auto master_it = windows_.find(ws.master_order.front());

    if (conf_.master.orientation == MasterOrientation::Center && n_slaves >= 2U) {
        const int64_t total_w = static_cast<int64_t>(area.width);
        const int64_t gap = std::min<int64_t>(g_in, std::max<int64_t>(0LL, (total_w - 3LL) / 2LL));
        const int64_t avail_w = std::max<int64_t>(3LL, total_w - 2LL * gap);
        int64_t master_w = std::max<int64_t>(1LL, std::llround(static_cast<double>(avail_w) * mfact));
        master_w = std::min<int64_t>(master_w, std::max<int64_t>(1LL, avail_w - 2LL));
        const int64_t side_w = avail_w - master_w;
        const int64_t left_w = std::max<int64_t>(1LL, side_w / 2LL);
        const int64_t right_w = std::max<int64_t>(1LL, side_w - left_w);

        std::vector<std::string> left_slaves;
        std::vector<std::string> right_slaves;
        for (size_t i = 0; i < slaves.size(); ++i) {
            if (i % 2U == 0U) {
                right_slaves.push_back(slaves[i]);
            } else {
                left_slaves.push_back(slaves[i]);
            }
        }
        assign_vertical_stack(left_slaves, area.x, static_cast<uint32_t>(left_w));
        if (master_it != windows_.end()) {
            master_it->second.computed_rect = Rect{
                static_cast<int32_t>(static_cast<int64_t>(area.x) + left_w + gap),
                area.y,
                static_cast<uint32_t>(master_w),
                area.height
            };
        }
        assign_vertical_stack(
            right_slaves,
            static_cast<int32_t>(static_cast<int64_t>(area.x) + left_w + gap + master_w + gap),
            static_cast<uint32_t>(right_w)
        );
        return;
    }

    if (conf_.master.orientation == MasterOrientation::Top || conf_.master.orientation == MasterOrientation::Bottom) {
        const int64_t total_h = static_cast<int64_t>(area.height);
        const int64_t gap = std::min<int64_t>(g_in, std::max<int64_t>(0LL, total_h - 2LL));
        const int64_t avail_h = std::max<int64_t>(1LL, total_h - gap);
        int64_t master_h = std::max<int64_t>(1LL, std::llround(static_cast<double>(avail_h) * mfact));
        if (avail_h >= 2LL) {
            master_h = std::min<int64_t>(master_h, avail_h - 1LL);
        }
        const int64_t slave_h = std::max<int64_t>(1LL, avail_h - master_h);
        if (conf_.master.orientation == MasterOrientation::Top) {
            if (master_it != windows_.end()) {
                master_it->second.computed_rect = Rect{area.x, area.y, area.width, static_cast<uint32_t>(master_h)};
            }
            assign_horizontal_stack(
                slaves,
                static_cast<int32_t>(static_cast<int64_t>(area.y) + master_h + gap),
                static_cast<uint32_t>(slave_h)
            );
        } else {
            assign_horizontal_stack(slaves, area.y, static_cast<uint32_t>(slave_h));
            if (master_it != windows_.end()) {
                master_it->second.computed_rect = Rect{
                    area.x,
                    static_cast<int32_t>(static_cast<int64_t>(area.y) + slave_h + gap),
                    area.width,
                    static_cast<uint32_t>(master_h)
                };
            }
        }
        return;
    }

    // Left (or Center with 1 slave) or Right
    const int64_t total_w = static_cast<int64_t>(area.width);
    const int64_t gap = std::min<int64_t>(g_in, std::max<int64_t>(0LL, total_w - 2LL));
    const int64_t avail_w = std::max<int64_t>(1LL, total_w - gap);
    int64_t master_w = std::max<int64_t>(1LL, std::llround(static_cast<double>(avail_w) * mfact));
    if (avail_w >= 2LL) {
        master_w = std::min<int64_t>(master_w, avail_w - 1LL);
    }
    const int64_t slave_w = std::max<int64_t>(1LL, avail_w - master_w);

    if (conf_.master.orientation == MasterOrientation::Right) {
        assign_vertical_stack(slaves, area.x, static_cast<uint32_t>(slave_w));
        if (master_it != windows_.end()) {
            master_it->second.computed_rect = Rect{
                static_cast<int32_t>(static_cast<int64_t>(area.x) + slave_w + gap),
                area.y,
                static_cast<uint32_t>(master_w),
                area.height
            };
        }
    } else {
        if (master_it != windows_.end()) {
            master_it->second.computed_rect = Rect{area.x, area.y, static_cast<uint32_t>(master_w), area.height};
        }
        assign_vertical_stack(
            slaves,
            static_cast<int32_t>(static_cast<int64_t>(area.x) + master_w + gap),
            static_cast<uint32_t>(slave_w)
        );
    }
}

void LayoutEngine::recalculate_all_rects() {
    for (const auto& mon : monitors_) {
        const Rect inner = inner_work_area(mon.work_area);
        for (const auto& [key, ws] : workspaces_) {
            if (key.monitor_id != mon.monitor_id) {
                continue;
            }
            if (conf_.general.layout == LayoutMode::Master) {
                compute_master_workspace(ws, inner);
            } else {
                compute_dwindle_node(ws.dwindle_root.get(), inner);
            }
        }
    }
    for (auto& [id, win] : windows_) {
        if (win.fullscreen) {
            for (const auto& mon : monitors_) {
                if (mon.monitor_id == win.monitor_id) {
                    win.computed_rect = mon.work_area;
                    break;
                }
            }
        } else if (win.floating) {
            win.computed_rect = win.floating_rect;
        }
    }
}

LayoutApplyPlan LayoutEngine::recalculate_plan() const {
    LayoutApplyPlan plan{};
    std::string curve;
    const uint32_t dur_ms = conf_.animation_duration_for("windows", curve);

    std::vector<std::string> ids;
    ids.reserve(windows_.size());
    for (const auto& [id, win] : windows_) {
        ids.push_back(id);
    }
    std::sort(ids.begin(), ids.end());

    for (const auto& id : ids) {
        const auto& win = windows_.at(id);
        int32_t mon_active_ws = 1;
        for (const auto& mon : monitors_) {
            if (mon.monitor_id == win.monitor_id) {
                mon_active_ws = mon.active_workspace;
                break;
            }
        }
        const bool is_visible = win.workspace_id == mon_active_ws;
        const bool is_focused = (win.window_id == focused_window_id_) && is_visible;

        WindowPlacement p{};
        p.window_id = win.window_id;
        p.owner_node_id = win.owner_node_id;
        p.monitor_id = win.monitor_id;
        p.workspace_id = win.workspace_id;
        p.native_handle = win.native_handle;
        p.target_rect = win.computed_rect;
        p.visible = is_visible;
        p.focused = is_focused;
        p.is_proxy = win.is_proxy;
        p.floating = win.floating;
        p.fullscreen = win.fullscreen;
        p.animate = should_animate_window(win, conf_.animations.enabled, dur_ms);
        p.anim_duration_ms = p.animate ? dur_ms : 0U;
        p.anim_curve = p.animate ? curve : "linear";
        p.border_size = win.fullscreen ? 0U : conf_.general.border_size;
        p.border_color_rgba = is_focused ? conf_.general.col_active_border : conf_.general.col_inactive_border;
        plan.placements.push_back(p);

        if (is_focused) {
            plan.active_border.visible = !win.fullscreen && conf_.general.border_size > 0U;
            plan.active_border.window_id = win.window_id;
            plan.active_border.rect = win.computed_rect;
            plan.active_border.border_size = p.border_size;
            plan.active_border.color_rgba = conf_.general.col_active_border;
        }
    }
    return plan;
}

std::string LayoutEngine::find_neighbor_in_direction(std::string_view dir) const {
    const auto cur_it = windows_.find(focused_window_id_);
    if (cur_it == windows_.end()) {
        return {};
    }
    const LayoutWindow& cur = cur_it->second;
    const double cur_cx = static_cast<double>(cur.computed_rect.x) + static_cast<double>(cur.computed_rect.width) * 0.5;
    const double cur_cy = static_cast<double>(cur.computed_rect.y) + static_cast<double>(cur.computed_rect.height) * 0.5;

    std::string best_id;
    double best_score = std::numeric_limits<double>::max();

    for (const auto& [id, cand] : windows_) {
        if (id == cur.window_id || cand.monitor_id != cur.monitor_id || cand.workspace_id != cur.workspace_id) {
            continue;
        }
        const double cx = static_cast<double>(cand.computed_rect.x) + static_cast<double>(cand.computed_rect.width) * 0.5;
        const double cy = static_cast<double>(cand.computed_rect.y) + static_cast<double>(cand.computed_rect.height) * 0.5;
        const double dx = cx - cur_cx;
        const double dy = cy - cur_cy;

        double primary = 0.0;
        double secondary = 0.0;
        if (dir == "left" && dx < -1.0) {
            primary = -dx;
            secondary = std::abs(dy);
        } else if (dir == "right" && dx > 1.0) {
            primary = dx;
            secondary = std::abs(dy);
        } else if (dir == "up" && dy < -1.0) {
            primary = -dy;
            secondary = std::abs(dx);
        } else if (dir == "down" && dy > 1.0) {
            primary = dy;
            secondary = std::abs(dx);
        } else {
            continue;
        }
        const double score = primary + secondary * 2.0;
        if (score < best_score) {
            best_score = score;
            best_id = id;
        }
    }
    return best_id;
}

void LayoutEngine::focus_first_on_active_workspace() {
    const int32_t ws_id = active_workspace();
    const auto ws_it = workspaces_.find(WorkspaceKey{active_monitor_id_, ws_id});
    if (ws_it != workspaces_.end() && !ws_it->second.master_order.empty()) {
        focused_window_id_ = ws_it->second.master_order.front();
        return;
    }
    for (const auto& [id, win] : windows_) {
        if (win.monitor_id == active_monitor_id_ && win.workspace_id == ws_id) {
            focused_window_id_ = id;
            return;
        }
    }
}

int32_t LayoutEngine::active_workspace() const {
    for (const auto& mon : monitors_) {
        if (mon.monitor_id == active_monitor_id_) {
            return mon.active_workspace;
        }
    }
    return 1;
}

DispatchResult LayoutEngine::dispatch(std::string_view dispatcher, std::string_view arg, bool dry_run) {
    (void)dry_run;
    DispatchResult res{};
    const std::string disp = to_lower_ascii(trim_sv(dispatcher));
    const std::string_view arg_sv = trim_sv(arg);

    if (disp == "movefocus") {
        const std::string dir = normalize_direction(arg_sv);
        if (dir.empty()) {
            res.error = "Invalid movefocus direction";
            return res;
        }
        const std::string neighbor = find_neighbor_in_direction(dir);
        if (!neighbor.empty()) {
            focused_window_id_ = neighbor;
        } else {
            res.edge_escape_dir = dir;
        }
    } else if (disp == "movewindow" || disp == "swapwindow") {
        const std::string dir = normalize_direction(arg_sv);
        if (dir.empty()) {
            res.error = "Invalid movewindow direction";
            return res;
        }
        const std::string neighbor = find_neighbor_in_direction(dir);
        if (!neighbor.empty()) {
            const auto cur_it = windows_.find(focused_window_id_);
            if (cur_it != windows_.end()) {
                auto ws_it = workspaces_.find(WorkspaceKey{cur_it->second.monitor_id, cur_it->second.workspace_id});
                if (ws_it != workspaces_.end()) {
                    WorkspaceState& ws = ws_it->second;
                    DwindleNode* leaf_a = find_leaf(ws.dwindle_root.get(), focused_window_id_);
                    DwindleNode* leaf_b = find_leaf(ws.dwindle_root.get(), neighbor);
                    if (leaf_a != nullptr && leaf_b != nullptr) {
                        std::swap(leaf_a->window_id, leaf_b->window_id);
                    }
                    auto it_a = std::find(ws.master_order.begin(), ws.master_order.end(), focused_window_id_);
                    auto it_b = std::find(ws.master_order.begin(), ws.master_order.end(), neighbor);
                    if (it_a != ws.master_order.end() && it_b != ws.master_order.end()) {
                        std::iter_swap(it_a, it_b);
                    }
                }
            }
        } else if (!focused_window_id_.empty()) {
            res.edge_escape_dir = dir;
        }
    } else if (disp == "workspace") {
        MonitorArea* active_mon = nullptr;
        for (auto& mon : monitors_) {
            if (mon.monitor_id == active_monitor_id_) {
                active_mon = &mon;
                break;
            }
        }
        if (active_mon != nullptr) {
            const std::string low_arg = to_lower_ascii(arg_sv);
            int32_t target_ws = active_mon->active_workspace;
            if (low_arg == "next" || low_arg == "+1") {
                target_ws = (active_mon->active_workspace >= kMaxWorkspaceId) ? kMinWorkspaceId : active_mon->active_workspace + 1;
            } else if (low_arg == "prev" || low_arg == "-1") {
                target_ws = (active_mon->active_workspace <= kMinWorkspaceId) ? kMaxWorkspaceId : active_mon->active_workspace - 1;
            } else {
                int32_t parsed_ws = 0;
                if (!parse_int_str(arg_sv, parsed_ws) || parsed_ws < kMinWorkspaceId || parsed_ws > kMaxWorkspaceId) {
                    res.error = "Workspace must be 1..99, next, or prev";
                    return res;
                }
                target_ws = parsed_ws;
            }
            active_mon->active_workspace = target_ws;
            focused_window_id_.clear();
            focus_first_on_active_workspace();
        }
    } else if (disp == "movetoworkspace" || disp == "movetoworkspacesilent") {
        int32_t target_ws = 0;
        if (!parse_int_str(arg_sv, target_ws) || target_ws < kMinWorkspaceId || target_ws > kMaxWorkspaceId) {
            res.error = "Target workspace must be 1..99";
            return res;
        }
        auto cur_it = windows_.find(focused_window_id_);
        if (cur_it != windows_.end() && cur_it->second.workspace_id != target_ws) {
            LayoutWindow moved = cur_it->second;
            if (!moved.floating) {
                remove_from_workspace(moved.window_id, moved.monitor_id, moved.workspace_id);
            }
            cur_it->second.workspace_id = target_ws;
            if (!moved.floating) {
                insert_into_workspace(cur_it->second);
            }
            if (disp == "movetoworkspace") {
                for (auto& mon : monitors_) {
                    if (mon.monitor_id == moved.monitor_id) {
                        mon.active_workspace = target_ws;
                        break;
                    }
                }
            } else {
                focused_window_id_.clear();
                focus_first_on_active_workspace();
            }
        }
    } else if (disp == "togglesplit") {
        const auto cur_it = windows_.find(focused_window_id_);
        if (cur_it != windows_.end()) {
            auto ws_it = workspaces_.find(WorkspaceKey{cur_it->second.monitor_id, cur_it->second.workspace_id});
            if (ws_it != workspaces_.end()) {
                DwindleNode* parent = find_parent_of_leaf(ws_it->second.dwindle_root.get(), focused_window_id_);
                if (parent != nullptr) {
                    parent->split_top = !parent->split_top;
                }
            }
        }
    } else if (disp == "splitratio") {
        const auto cur_it = windows_.find(focused_window_id_);
        if (cur_it != windows_.end()) {
            auto ws_it = workspaces_.find(WorkspaceKey{cur_it->second.monitor_id, cur_it->second.workspace_id});
            if (ws_it != workspaces_.end()) {
                DwindleNode* parent = find_parent_of_leaf(ws_it->second.dwindle_root.get(), focused_window_id_);
                if (parent != nullptr) {
                    double val = 0.0;
                    if (!parse_double_str(arg_sv, val)) {
                        res.error = "Invalid splitratio argument";
                        return res;
                    }
                    const bool relative = !arg_sv.empty() && (arg_sv.front() == '+' || arg_sv.front() == '-');
                    const double next = relative ? (parent->split_ratio + val) : val;
                    parent->split_ratio = std::clamp(next, 0.1, 1.9);
                }
            }
        }
    } else if (disp == "togglefloating") {
        auto cur_it = windows_.find(focused_window_id_);
        if (cur_it != windows_.end()) {
            if (!cur_it->second.floating) {
                if (cur_it->second.computed_rect.width > 0U && cur_it->second.computed_rect.height > 0U) {
                    cur_it->second.floating_rect = cur_it->second.computed_rect;
                }
                remove_from_workspace(cur_it->second.window_id, cur_it->second.monitor_id, cur_it->second.workspace_id);
                cur_it->second.floating = true;
            } else {
                cur_it->second.floating = false;
                insert_into_workspace(cur_it->second);
            }
        }
    } else if (disp == "fullscreen") {
        auto cur_it = windows_.find(focused_window_id_);
        if (cur_it != windows_.end()) {
            cur_it->second.fullscreen = !cur_it->second.fullscreen;
        }
    } else if (disp == "focuswindow") {
        std::string_view target = arg_sv;
        if (target.rfind("id:", 0) == 0) {
            target.remove_prefix(3);
        }
        const auto it = windows_.find(std::string(target));
        if (it == windows_.end()) {
            res.error = "Window not found";
            return res;
        }
        focused_window_id_ = it->second.window_id;
        active_monitor_id_ = it->second.monitor_id;
        for (auto& mon : monitors_) {
            if (mon.monitor_id == active_monitor_id_) {
                mon.active_workspace = it->second.workspace_id;
                break;
            }
        }
    } else if (disp == "layoutmsg") {
        const std::string low = to_lower_ascii(arg_sv);
        if (low == "swapwithmaster") {
            const auto cur_it = windows_.find(focused_window_id_);
            if (cur_it != windows_.end()) {
                auto ws_it = workspaces_.find(WorkspaceKey{cur_it->second.monitor_id, cur_it->second.workspace_id});
                if (ws_it != workspaces_.end() && ws_it->second.master_order.size() >= 2U) {
                    auto& order = ws_it->second.master_order;
                    auto pos = std::find(order.begin(), order.end(), focused_window_id_);
                    if (pos == order.begin()) {
                        std::iter_swap(order.begin(), order.begin() + 1);
                    } else if (pos != order.end()) {
                        std::iter_swap(order.begin(), pos);
                    }
                }
            }
        } else if (low == "focusmaster") {
            const auto ws_it = workspaces_.find(WorkspaceKey{active_monitor_id_, active_workspace()});
            if (ws_it != workspaces_.end() && !ws_it->second.master_order.empty()) {
                focused_window_id_ = ws_it->second.master_order.front();
            }
        } else if (low.rfind("mfact ", 0) == 0) {
            const std::string_view val_sv = trim_sv(std::string_view(low).substr(6));
            double val = 0.0;
            if (!parse_double_str(val_sv, val)) {
                res.error = "Invalid layoutmsg mfact value";
                return res;
            }
            const bool relative = !val_sv.empty() && (val_sv.front() == '+' || val_sv.front() == '-');
            conf_.master.mfact = std::clamp(relative ? (conf_.master.mfact + val) : val, 0.05, 0.95);
        } else if (low == "orientationnext") {
            const int next = (static_cast<int>(conf_.master.orientation) + 1) % 5;
            conf_.master.orientation = static_cast<MasterOrientation>(next);
        } else if (low == "mode dwindle") {
            conf_.general.layout = LayoutMode::Dwindle;
        } else if (low == "mode master") {
            conf_.general.layout = LayoutMode::Master;
        } else {
            res.error = "Unknown layoutmsg";
            return res;
        }
    } else {
        res.error = "Unknown dispatcher";
        return res;
    }

    recalculate_all_rects();
    res.ok = true;
    res.focused_window_id = focused_window_id_;
    res.active_monitor_id = active_monitor_id_;
    res.active_workspace = active_workspace();
    res.plan = recalculate_plan();
    return res;
}

std::vector<MonitorArea> LayoutEngine::monitors() const {
    return monitors_;
}

std::vector<LayoutWindow> LayoutEngine::windows() const {
    std::vector<LayoutWindow> out;
    out.reserve(windows_.size());
    for (const auto& [id, w] : windows_) {
        out.push_back(w);
    }
    std::sort(out.begin(), out.end(), [](const LayoutWindow& a, const LayoutWindow& b) {
        return a.window_id < b.window_id;
    });
    return out;
}

bool LayoutEngine::find_window(std::string_view window_id, LayoutWindow& out) const {
    const auto it = windows_.find(std::string(window_id));
    if (it == windows_.end()) {
        return false;
    }
    out = it->second;
    return true;
}

}  // namespace hive::layout

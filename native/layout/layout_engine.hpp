#pragma once

#include "bezier_curve.hpp"
#include "hive_conf.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace hive::layout {

inline constexpr size_t kMaxMonitors = 64;
inline constexpr size_t kMaxLayoutWindows = 256;
inline constexpr int32_t kMinWorkspaceId = 1;
inline constexpr int32_t kMaxWorkspaceId = 99;

bool is_valid_layout_label(std::string_view label);

struct MonitorArea {
    std::string monitor_id;
    std::string node_id;
    Rect work_area;
    uint32_t dpi_scale_milli = 1000;
    uint32_t refresh_hz = 60;
    int32_t active_workspace = 1;
};

struct LayoutWindow {
    std::string window_id;
    std::string owner_node_id;
    std::string monitor_id;
    int32_t workspace_id = 1;
    bool is_proxy = false;
    bool floating = false;
    bool fullscreen = false;
    uint64_t native_handle = 0;
    Rect floating_rect;
    Rect computed_rect;
};

struct WindowPlacement {
    std::string window_id;
    std::string owner_node_id;
    std::string monitor_id;
    int32_t workspace_id = 1;
    uint64_t native_handle = 0;
    Rect target_rect;
    bool visible = true;
    bool focused = false;
    bool is_proxy = false;
    bool floating = false;
    bool fullscreen = false;
    bool animate = false;
    uint32_t anim_duration_ms = 0;
    std::string anim_curve = "linear";
    uint32_t border_size = 2;
    uint32_t border_color_rgba = 0x595959aaU;
};

struct ActiveBorderSpec {
    bool visible = false;
    std::string window_id;
    Rect rect;
    uint32_t border_size = 0;
    uint32_t color_rgba = 0x33ccffeeU;
};

struct LayoutApplyPlan {
    std::vector<WindowPlacement> placements;
    ActiveBorderSpec active_border;
};

struct DispatchResult {
    bool ok = false;
    std::string error;
    std::string focused_window_id;
    std::string active_monitor_id;
    int32_t active_workspace = 1;
    std::string edge_escape_dir;
    LayoutApplyPlan plan;
};

struct DwindleNode {
    bool split_top = false;
    double split_ratio = 1.0;
    std::string window_id;
    std::unique_ptr<DwindleNode> left;
    std::unique_ptr<DwindleNode> right;

    bool is_leaf() const { return !left && !right; }
};

class LayoutEngine {
public:
    LayoutEngine();

    bool load_config_text(std::string_view text, std::vector<std::string>& out_warnings, std::string& out_err);
    void set_config(HiveConf conf);
    const HiveConf& config() const { return conf_; }

    bool upsert_monitor(const MonitorArea& monitor, std::string& out_err);
    bool remove_monitor(std::string_view monitor_id);

    bool add_window(const LayoutWindow& window, std::string& out_err);
    bool update_window(const LayoutWindow& window, std::string& out_err);
    bool remove_window(std::string_view window_id);

    DispatchResult dispatch(std::string_view dispatcher, std::string_view arg, bool dry_run = true);
    LayoutApplyPlan recalculate_plan() const;

    std::string focused_window_id() const { return focused_window_id_; }
    std::string active_monitor_id() const { return active_monitor_id_; }
    int32_t active_workspace() const;
    std::vector<MonitorArea> monitors() const;
    std::vector<LayoutWindow> windows() const;
    bool find_window(std::string_view window_id, LayoutWindow& out) const;

private:
    struct WorkspaceKey {
        std::string monitor_id;
        int32_t workspace_id = 1;

        bool operator==(const WorkspaceKey& other) const {
            return workspace_id == other.workspace_id && monitor_id == other.monitor_id;
        }
    };

    struct WorkspaceKeyHash {
        size_t operator()(const WorkspaceKey& k) const;
    };

    struct WorkspaceState {
        std::unique_ptr<DwindleNode> dwindle_root;
        std::vector<std::string> master_order;
    };

    void insert_into_workspace(const LayoutWindow& win);
    void remove_from_workspace(const std::string& window_id, const std::string& monitor_id, int32_t workspace_id);
    void recalculate_all_rects();
    void compute_dwindle_node(const DwindleNode* node, const Rect& area);
    void compute_master_workspace(const WorkspaceState& ws, const Rect& area);
    Rect inner_work_area(const Rect& work_area) const;

    std::string find_neighbor_in_direction(std::string_view dir) const;
    void focus_first_on_active_workspace();

    HiveConf conf_;
    std::vector<MonitorArea> monitors_;
    std::unordered_map<std::string, LayoutWindow> windows_;
    std::unordered_map<WorkspaceKey, WorkspaceState, WorkspaceKeyHash> workspaces_;
    std::string active_monitor_id_;
    std::string focused_window_id_;
};

}  // namespace hive::layout

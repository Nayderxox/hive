#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace hive::proxy {

inline constexpr size_t kMaxPopups = 128;
inline constexpr size_t kMaxPopupsPerParent = 16;
inline constexpr uint32_t kMinPopupDim = 16;
inline constexpr uint32_t kMaxPopupDim = 4096;

enum class PopupKind {
    kContextMenu,
    kDropdown,
    kTooltip,
    kDialog,
};

bool parse_popup_kind(std::string_view s, PopupKind& out);
std::string_view popup_kind_name(PopupKind kind);

struct PopupWindowSpec {
    std::string popup_id;
    std::string parent_window_id;
    std::string owner_node_id;
    PopupKind kind = PopupKind::kContextMenu;
    int32_t offset_x = 0;
    int32_t offset_y = 0;
    uint32_t width = 160;
    uint32_t height = 120;
    uint16_t z_order = 1;
    bool focusable = true;
    bool visible = true;
    bool dry_run = true;
};

struct PopupWindowInfo {
    std::string popup_id;
    std::string parent_window_id;
    std::string owner_node_id;
    PopupKind kind = PopupKind::kContextMenu;
    int32_t offset_x = 0;
    int32_t offset_y = 0;
    int32_t screen_x = 0;
    int32_t screen_y = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint16_t z_order = 1;
    bool focusable = true;
    bool visible = true;
    uint64_t generation = 1;
};

class PopupTreeManager {
public:
    PopupTreeManager() = default;
    ~PopupTreeManager() = default;

    PopupTreeManager(const PopupTreeManager&) = delete;
    PopupTreeManager& operator=(const PopupTreeManager&) = delete;

    bool upsert(
        const PopupWindowSpec& spec,
        int32_t parent_x,
        int32_t parent_y,
        PopupWindowInfo& out,
        std::string& err
    );

    size_t reposition_for_parent(std::string_view parent_window_id, int32_t parent_x, int32_t parent_y);
    bool dismiss(std::string_view popup_id);
    size_t dismiss_children(std::string_view parent_window_id);
    size_t dismiss_by_owner(std::string_view owner_node_id);

    std::vector<PopupWindowInfo> list(std::string_view parent_window_id = {}) const;
    void clear();

private:
    mutable std::mutex mu_;
    std::vector<PopupWindowInfo> popups_;
};

}  // namespace hive::proxy

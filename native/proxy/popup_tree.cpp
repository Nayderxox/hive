#include "popup_tree.hpp"
#include "teleport_state.hpp"
#include "virtual_display.hpp"

#include <algorithm>

namespace hive::proxy {

namespace {

int32_t clamp_screen_coord(int64_t val) {
    if (val < static_cast<int64_t>(kMinWindowCoord)) {
        return kMinWindowCoord;
    }
    if (val > static_cast<int64_t>(kMaxWindowCoord)) {
        return kMaxWindowCoord;
    }
    return static_cast<int32_t>(val);
}

bool validate_popup_spec(const PopupWindowSpec& spec, std::string& err) {
    if (!is_valid_proxy_label(spec.popup_id, kMaxDisplayKeyLen)) {
        err = "Invalid popup_id";
        return false;
    }
    if (!is_valid_proxy_label(spec.parent_window_id, kMaxDisplayKeyLen)) {
        err = "Invalid parent_window_id";
        return false;
    }
    if (!is_valid_proxy_label(spec.owner_node_id, kMaxDisplayKeyLen)) {
        err = "Invalid owner_node_id";
        return false;
    }
    if (spec.offset_x < kMinWindowCoord || spec.offset_x > kMaxWindowCoord
        || spec.offset_y < kMinWindowCoord || spec.offset_y > kMaxWindowCoord) {
        err = "Popup offset out of bounds";
        return false;
    }
    if (spec.width < kMinPopupDim || spec.width > kMaxPopupDim
        || spec.height < kMinPopupDim || spec.height > kMaxPopupDim) {
        err = "Popup dimensions out of bounds";
        return false;
    }
    err.clear();
    return true;
}

}  // namespace

bool parse_popup_kind(std::string_view s, PopupKind& out) {
    if (s == "context_menu") {
        out = PopupKind::kContextMenu;
        return true;
    }
    if (s == "dropdown") {
        out = PopupKind::kDropdown;
        return true;
    }
    if (s == "tooltip") {
        out = PopupKind::kTooltip;
        return true;
    }
    if (s == "dialog") {
        out = PopupKind::kDialog;
        return true;
    }
    return false;
}

std::string_view popup_kind_name(PopupKind kind) {
    switch (kind) {
        case PopupKind::kContextMenu: return "context_menu";
        case PopupKind::kDropdown: return "dropdown";
        case PopupKind::kTooltip: return "tooltip";
        case PopupKind::kDialog: return "dialog";
    }
    return "unknown";
}

bool PopupTreeManager::upsert(
    const PopupWindowSpec& spec,
    int32_t parent_x,
    int32_t parent_y,
    PopupWindowInfo& out,
    std::string& err
) {
    if (!validate_popup_spec(spec, err)) {
        return false;
    }

    const int32_t screen_x = clamp_screen_coord(static_cast<int64_t>(parent_x) + spec.offset_x);
    const int32_t screen_y = clamp_screen_coord(static_cast<int64_t>(parent_y) + spec.offset_y);

    std::lock_guard<std::mutex> lock(mu_);
    auto it = std::find_if(popups_.begin(), popups_.end(), [&](const PopupWindowInfo& p) {
        return p.popup_id == spec.popup_id;
    });

    if (it != popups_.end()) {
        if (it->parent_window_id != spec.parent_window_id) {
            err = "parent_window_id mismatch for existing popup";
            return false;
        }
        if (it->owner_node_id != spec.owner_node_id) {
            err = "owner_node_id mismatch for existing popup";
            return false;
        }
        it->kind = spec.kind;
        it->offset_x = spec.offset_x;
        it->offset_y = spec.offset_y;
        it->screen_x = screen_x;
        it->screen_y = screen_y;
        it->width = spec.width;
        it->height = spec.height;
        it->z_order = spec.z_order;
        it->focusable = spec.focusable;
        it->visible = spec.visible;
        ++it->generation;
        out = *it;
        err.clear();
        return true;
    }

    if (popups_.size() >= kMaxPopups) {
        err = "Popup capacity exceeded";
        return false;
    }

    size_t parent_count = 0;
    for (const PopupWindowInfo& p : popups_) {
        if (p.parent_window_id == spec.parent_window_id) {
            ++parent_count;
        }
    }
    if (parent_count >= kMaxPopupsPerParent) {
        err = "Per-parent popup capacity exceeded";
        return false;
    }

    PopupWindowInfo info{};
    info.popup_id = spec.popup_id;
    info.parent_window_id = spec.parent_window_id;
    info.owner_node_id = spec.owner_node_id;
    info.kind = spec.kind;
    info.offset_x = spec.offset_x;
    info.offset_y = spec.offset_y;
    info.screen_x = screen_x;
    info.screen_y = screen_y;
    info.width = spec.width;
    info.height = spec.height;
    info.z_order = spec.z_order;
    info.focusable = spec.focusable;
    info.visible = spec.visible;
    info.generation = 1;

    popups_.push_back(info);
    out = info;
    err.clear();
    return true;
}

size_t PopupTreeManager::reposition_for_parent(std::string_view parent_window_id, int32_t parent_x, int32_t parent_y) {
    std::lock_guard<std::mutex> lock(mu_);
    size_t updated = 0;
    for (PopupWindowInfo& p : popups_) {
        if (p.parent_window_id == parent_window_id) {
            p.screen_x = clamp_screen_coord(static_cast<int64_t>(parent_x) + p.offset_x);
            p.screen_y = clamp_screen_coord(static_cast<int64_t>(parent_y) + p.offset_y);
            ++p.generation;
            ++updated;
        }
    }
    return updated;
}

bool PopupTreeManager::dismiss(std::string_view popup_id) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = std::find_if(popups_.begin(), popups_.end(), [&](const PopupWindowInfo& p) {
        return p.popup_id == popup_id;
    });
    if (it == popups_.end()) {
        return false;
    }
    popups_.erase(it);
    return true;
}

size_t PopupTreeManager::dismiss_children(std::string_view parent_window_id) {
    std::lock_guard<std::mutex> lock(mu_);
    const size_t before = popups_.size();
    popups_.erase(
        std::remove_if(popups_.begin(), popups_.end(), [&](const PopupWindowInfo& p) {
            return p.parent_window_id == parent_window_id;
        }),
        popups_.end()
    );
    return before - popups_.size();
}

size_t PopupTreeManager::dismiss_by_owner(std::string_view owner_node_id) {
    std::lock_guard<std::mutex> lock(mu_);
    const size_t before = popups_.size();
    popups_.erase(
        std::remove_if(popups_.begin(), popups_.end(), [&](const PopupWindowInfo& p) {
            return p.owner_node_id == owner_node_id;
        }),
        popups_.end()
    );
    return before - popups_.size();
}

std::vector<PopupWindowInfo> PopupTreeManager::list(std::string_view parent_window_id) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (parent_window_id.empty()) {
        return popups_;
    }
    std::vector<PopupWindowInfo> filtered;
    for (const PopupWindowInfo& p : popups_) {
        if (p.parent_window_id == parent_window_id) {
            filtered.push_back(p);
        }
    }
    return filtered;
}

void PopupTreeManager::clear() {
    std::lock_guard<std::mutex> lock(mu_);
    popups_.clear();
}

}  // namespace hive::proxy

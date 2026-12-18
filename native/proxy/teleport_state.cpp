#include "teleport_state.hpp"
#include "virtual_display.hpp"

#include <algorithm>
#include <unordered_set>

namespace hive::proxy {

namespace {

bool is_valid_coords(int32_t x, int32_t y) {
    return x >= kMinWindowCoord && x <= kMaxWindowCoord && y >= kMinWindowCoord && y <= kMaxWindowCoord;
}

bool is_valid_dims(uint32_t width, uint32_t height) {
    return width >= 1U && width <= kMaxWindowDim && height >= 1U && height <= kMaxWindowDim;
}

bool is_valid_dpi(uint32_t dpi_scale_milli) {
    return dpi_scale_milli >= kMinDpiScaleMilli && dpi_scale_milli <= kMaxDpiScaleMilli;
}

void transition_to_local_native(TeleportWindowRecord& rec) {
    rec.state = TeleportWindowState::kLocalNative;
    rec.host_node_id = rec.owner_node_id;
    rec.target_display_id.clear();
    rec.vdisplay_key.clear();
    rec.zero_ms_native = true;
    ++rec.generation;
}

}  // namespace

bool parse_teleport_action(std::string_view s, TeleportAction& out) {
    if (s == "begin_drag") {
        out = TeleportAction::kBeginDrag;
        return true;
    }
    if (s == "provision") {
        out = TeleportAction::kProvision;
        return true;
    }
    if (s == "commit_remote") {
        out = TeleportAction::kCommitRemote;
        return true;
    }
    if (s == "update_geometry") {
        out = TeleportAction::kUpdateGeometry;
        return true;
    }
    if (s == "return_home") {
        out = TeleportAction::kReturnHome;
        return true;
    }
    if (s == "cancel") {
        out = TeleportAction::kCancel;
        return true;
    }
    return false;
}

std::string_view teleport_action_name(TeleportAction action) {
    switch (action) {
        case TeleportAction::kBeginDrag: return "begin_drag";
        case TeleportAction::kProvision: return "provision";
        case TeleportAction::kCommitRemote: return "commit_remote";
        case TeleportAction::kUpdateGeometry: return "update_geometry";
        case TeleportAction::kReturnHome: return "return_home";
        case TeleportAction::kCancel: return "cancel";
    }
    return "unknown";
}

std::string_view teleport_state_name(TeleportWindowState state) {
    switch (state) {
        case TeleportWindowState::kLocalNative: return "local_native";
        case TeleportWindowState::kDraggingEdge: return "dragging_edge";
        case TeleportWindowState::kProvisioningVDisplay: return "provisioning_vdisplay";
        case TeleportWindowState::kActiveRemoteProxy: return "active_remote_proxy";
        case TeleportWindowState::kReturningHome: return "returning_home";
    }
    return "unknown";
}

bool TeleportStateMachine::apply(const TeleportCommandRequest& req, TeleportWindowRecord& out, std::string& err) {
    if (!is_valid_proxy_label(req.window_id, kMaxDisplayKeyLen)) {
        err = "Invalid window_id";
        return false;
    }
    if (!is_valid_proxy_label(req.owner_node_id, kMaxDisplayKeyLen)) {
        err = "Invalid owner_node_id";
        return false;
    }
    if (!req.host_node_id.empty() && !is_valid_proxy_label(req.host_node_id, kMaxDisplayKeyLen)) {
        err = "Invalid host_node_id";
        return false;
    }
    if (!req.target_display_id.empty() && !is_valid_proxy_label(req.target_display_id, kMaxDisplayKeyLen)) {
        err = "Invalid target_display_id";
        return false;
    }
    if (!req.vdisplay_key.empty() && !is_valid_proxy_label(req.vdisplay_key, kMaxDisplayKeyLen)) {
        err = "Invalid vdisplay_key";
        return false;
    }
    if (!is_valid_coords(req.x, req.y)) {
        err = "Window coordinates out of bounds";
        return false;
    }
    if (req.dpi_scale_milli != 0U && !is_valid_dpi(req.dpi_scale_milli)) {
        err = "dpi_scale_milli out of bounds";
        return false;
    }

    std::lock_guard<std::mutex> lock(mu_);
    auto it = std::find_if(windows_.begin(), windows_.end(), [&](const TeleportWindowRecord& rec) {
        return rec.window_id == req.window_id;
    });

    const bool exists = (it != windows_.end());
    if (!exists && windows_.size() >= kMaxTeleportedWindows) {
        err = "Teleport window capacity exceeded";
        return false;
    }
    if (exists && it->owner_node_id != req.owner_node_id) {
        err = "owner_node_id mismatch for existing window";
        return false;
    }

    const bool has_req_dims = (req.width != 0U || req.height != 0U);
    if (has_req_dims && !is_valid_dims(req.width, req.height)) {
        err = "Window dimensions out of bounds";
        return false;
    }

    auto apply_geometry = [&](TeleportWindowRecord& rec, bool require_positive) -> bool {
        if (has_req_dims) {
            rec.width = req.width;
            rec.height = req.height;
        } else if (require_positive && !is_valid_dims(rec.width, rec.height)) {
            err = "Window dimensions must be positive";
            return false;
        }
        rec.x = req.x;
        rec.y = req.y;
        if (req.dpi_scale_milli != 0U) {
            rec.dpi_scale_milli = req.dpi_scale_milli;
        }
        if (req.app_pid != 0U) {
            rec.app_pid = req.app_pid;
        }
        return true;
    };

    switch (req.action) {
        case TeleportAction::kBeginDrag: {
            if (exists && it->state != TeleportWindowState::kLocalNative
                && it->state != TeleportWindowState::kDraggingEdge
                && it->state != TeleportWindowState::kActiveRemoteProxy) {
                err = "begin_drag only allowed from local_native, dragging_edge, or active_remote_proxy";
                return false;
            }
            TeleportWindowRecord next = exists ? *it : TeleportWindowRecord{};
            next.window_id = req.window_id;
            next.owner_node_id = req.owner_node_id;
            const bool preserve_remote = exists
                && (it->state == TeleportWindowState::kActiveRemoteProxy
                    || (it->state == TeleportWindowState::kDraggingEdge && !it->vdisplay_key.empty()));
            if (preserve_remote) {
                if (!req.target_display_id.empty()) {
                    next.target_display_id = req.target_display_id;
                }
            } else {
                next.host_node_id = req.host_node_id.empty() ? req.owner_node_id : req.host_node_id;
                next.target_display_id = req.target_display_id;
                next.vdisplay_key.clear();
            }
            if (!apply_geometry(next, true)) {
                return false;
            }
            next.state = TeleportWindowState::kDraggingEdge;
            next.zero_ms_native = (next.host_node_id == next.owner_node_id);
            ++next.generation;

            if (exists) {
                *it = next;
            } else {
                windows_.push_back(next);
            }
            out = next;
            err.clear();
            return true;
        }

        case TeleportAction::kProvision: {
            if (exists && it->state != TeleportWindowState::kLocalNative
                && it->state != TeleportWindowState::kDraggingEdge) {
                err = "provision only allowed from local_native or dragging_edge";
                return false;
            }
            if (req.host_node_id.empty() || req.host_node_id == req.owner_node_id) {
                err = "provision requires remote host_node_id";
                return false;
            }
            if (req.vdisplay_key.empty()) {
                err = "provision requires non-empty vdisplay_key";
                return false;
            }
            TeleportWindowRecord next = exists ? *it : TeleportWindowRecord{};
            next.window_id = req.window_id;
            next.owner_node_id = req.owner_node_id;
            next.host_node_id = req.host_node_id;
            next.target_display_id = req.target_display_id;
            next.vdisplay_key = req.vdisplay_key;
            if (!apply_geometry(next, true)) {
                return false;
            }
            next.state = TeleportWindowState::kProvisioningVDisplay;
            next.zero_ms_native = false;
            ++next.generation;

            if (exists) {
                *it = next;
            } else {
                windows_.push_back(next);
            }
            out = next;
            err.clear();
            return true;
        }

        case TeleportAction::kCommitRemote: {
            const bool returning_home =
                (!req.host_node_id.empty() && req.host_node_id == req.owner_node_id);
            if (returning_home) {
                if (!exists) {
                    err = "Window not found for home commit";
                    return false;
                }
                TeleportWindowRecord next = *it;
                if (has_req_dims) {
                    next.width = req.width;
                    next.height = req.height;
                }
                next.x = req.x;
                next.y = req.y;
                if (req.dpi_scale_milli != 0U) {
                    next.dpi_scale_milli = req.dpi_scale_milli;
                }
                transition_to_local_native(next);
                *it = next;
                out = *it;
                err.clear();
                return true;
            }

            if (!exists || (it->state != TeleportWindowState::kProvisioningVDisplay
                            && it->state != TeleportWindowState::kDraggingEdge
                            && it->state != TeleportWindowState::kActiveRemoteProxy)) {
                err = "commit_remote requires provisioning_vdisplay, dragging_edge, or active_remote_proxy";
                return false;
            }
            const std::string effective_host = req.host_node_id.empty() ? it->host_node_id : req.host_node_id;
            const std::string effective_vdisplay = req.vdisplay_key.empty() ? it->vdisplay_key : req.vdisplay_key;
            if (effective_host.empty() || effective_host == it->owner_node_id) {
                err = "commit_remote requires remote host_node_id";
                return false;
            }
            if (effective_vdisplay.empty()) {
                err = "commit_remote requires non-empty vdisplay_key";
                return false;
            }

            TeleportWindowRecord next = *it;
            next.host_node_id = effective_host;
            next.vdisplay_key = effective_vdisplay;
            if (!req.target_display_id.empty()) {
                next.target_display_id = req.target_display_id;
            }
            if (!apply_geometry(next, true)) {
                return false;
            }
            next.state = TeleportWindowState::kActiveRemoteProxy;
            next.zero_ms_native = false;
            ++next.generation;
            *it = next;
            out = *it;
            err.clear();
            return true;
        }

        case TeleportAction::kUpdateGeometry: {
            if (!exists || (it->state != TeleportWindowState::kDraggingEdge
                            && it->state != TeleportWindowState::kActiveRemoteProxy)) {
                err = "update_geometry only allowed in dragging_edge or active_remote_proxy";
                return false;
            }
            if (!has_req_dims) {
                err = "update_geometry requires positive width and height";
                return false;
            }
            if (!apply_geometry(*it, true)) {
                return false;
            }
            ++it->generation;
            out = *it;
            err.clear();
            return true;
        }

        case TeleportAction::kReturnHome: {
            if (!exists) {
                err = "Window not found for return_home";
                return false;
            }
            if (has_req_dims) {
                it->width = req.width;
                it->height = req.height;
            }
            if (req.x != 0 || req.y != 0) {
                it->x = req.x;
                it->y = req.y;
            }
            if (req.dpi_scale_milli != 0U) {
                it->dpi_scale_milli = req.dpi_scale_milli;
            }
            transition_to_local_native(*it);
            out = *it;
            err.clear();
            return true;
        }

        case TeleportAction::kCancel: {
            if (!exists) {
                err = "Window not found for cancel";
                return false;
            }
            transition_to_local_native(*it);
            out = *it;
            err.clear();
            return true;
        }
    }

    err = "Unsupported teleport action";
    return false;
}

bool TeleportStateMachine::find(std::string_view window_id, TeleportWindowRecord& out) const {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& rec : windows_) {
        if (rec.window_id == window_id) {
            out = rec;
            return true;
        }
    }
    return false;
}

std::vector<TeleportWindowRecord> TeleportStateMachine::list() const {
    std::lock_guard<std::mutex> lock(mu_);
    return windows_;
}

size_t TeleportStateMachine::vdisplay_refcount_locked(std::string_view vdisplay_key) const {
    if (vdisplay_key.empty()) {
        return 0;
    }
    size_t count = 0;
    for (const auto& rec : windows_) {
        if (rec.state != TeleportWindowState::kLocalNative && rec.vdisplay_key == vdisplay_key) {
            ++count;
        }
    }
    return count;
}

size_t TeleportStateMachine::vdisplay_refcount(std::string_view vdisplay_key) const {
    std::lock_guard<std::mutex> lock(mu_);
    return vdisplay_refcount_locked(vdisplay_key);
}

PeerReleaseResult TeleportStateMachine::release_peer(std::string_view peer_node_id) {
    std::lock_guard<std::mutex> lock(mu_);
    PeerReleaseResult result;
    std::unordered_set<std::string> candidate_vdisplays;

    for (auto& rec : windows_) {
        if (rec.state != TeleportWindowState::kLocalNative && rec.host_node_id == peer_node_id) {
            if (!rec.vdisplay_key.empty()) {
                candidate_vdisplays.insert(rec.vdisplay_key);
            }
            transition_to_local_native(rec);
            result.returned_windows.push_back(rec);
        }
    }

    for (const auto& key : candidate_vdisplays) {
        if (vdisplay_refcount_locked(key) == 0U) {
            result.orphaned_vdisplay_keys.push_back(key);
        }
    }
    return result;
}

void TeleportStateMachine::clear() {
    std::lock_guard<std::mutex> lock(mu_);
    windows_.clear();
}

}  // namespace hive::proxy

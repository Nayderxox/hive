#pragma once

#include "input_event.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace hive::input {

enum class InputMode : uint8_t {
    kIdle = 0,
    kCapture = 1,
    kSink = 2
};

struct InputStats {
    uint64_t events_injected = 0;
    uint64_t events_dropped = 0;
    std::string active_target;
    std::string display_id;
    InputMode mode = InputMode::kIdle;
    bool dry_run = true;
    bool game_guard_suspended = false;
    std::string game_guard_reason = "none";
    InputEvent last_event{};
};

std::string_view input_mode_name(InputMode mode);

bool parse_input_mode(std::string_view value, InputMode& out);

class InputSink {
public:
    using EdgeCallback = std::function<void(std::string_view edge, double normalized_pos)>;

    void set_target(
        std::string target_node_id,
        std::string display_id,
        InputMode mode,
        bool dry_run
    );

    void set_game_guard(bool suspended, std::string reason);
    void set_edge_callback(EdgeCallback cb);
    void set_edge_dwell_ms(uint32_t dwell_ms);
    void set_virtual_bounds(int32_t x, int32_t y, int32_t width, int32_t height);

    bool inject(const InputEvent& ev);

    InputStats stats() const;

private:
    bool platform_inject(const InputEvent& ev);
    void update_input_state(const InputEvent& ev);
    void check_return_edge(const InputEvent& ev);

    InputStats stats_{};
    uint32_t held_buttons_mask_ = 0;
    uint16_t modifier_mask_ = 0;
    EdgeCallback edge_callback_;
    uint32_t edge_dwell_ms_ = 80;
    int32_t override_vx_ = 0;
    int32_t override_vy_ = 0;
    int32_t override_vw_ = 0;
    int32_t override_vh_ = 0;
    int32_t cursor_x_ = 0;
    int32_t cursor_y_ = 0;
    bool cursor_initialized_ = false;
    std::string active_edge_;
    uint64_t edge_enter_us_ = 0;
    bool edge_fired_ = false;
};

}  // namespace hive::input

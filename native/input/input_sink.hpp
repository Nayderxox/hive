#pragma once

#include "input_event.hpp"

#include <cstdint>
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
    void set_target(
        std::string target_node_id,
        std::string display_id,
        InputMode mode,
        bool dry_run
    );

    void set_game_guard(bool suspended, std::string reason);

    bool inject(const InputEvent& ev);

    InputStats stats() const;

private:
    bool platform_inject(const InputEvent& ev) const;

    InputStats stats_{};
};

}  // namespace hive::input

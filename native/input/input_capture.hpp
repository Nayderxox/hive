#pragma once

#include "input_event.hpp"

#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace hive::input {

struct GameGuardStatus {
    std::string platform;
    bool accessibility_granted = true;
    bool game_guard_suspended = false;
    std::string reason = "none";
    std::string foreground_process;
};

// Cross-platform case-insensitive match against known protected / anti-cheat game executables.
bool is_protected_game_process(std::string_view process_basename);

// Read-only OS probe for accessibility trust, display capture, and protected foreground games.
GameGuardStatus probe_platform_game_guard();

class PlatformInputCapture {
public:
    using EventCallback = std::function<void(const InputEvent&)>;
    using EdgeCallback = std::function<void(std::string_view edge, double normalized_pos)>;
    using EscapeCallback = std::function<void()>;

    PlatformInputCapture();
    ~PlatformInputCapture();

    PlatformInputCapture(const PlatformInputCapture&) = delete;
    PlatformInputCapture& operator=(const PlatformInputCapture&) = delete;

    // Starts OS-level input capture. Returns false safely if permissions are missing
    // or capture is unsupported in the current environment (never prompts UI dialogs).
    bool start(bool swap_cmd_ctrl, EventCallback cb);

    void stop();

    bool is_running() const;

    void set_swap_cmd_ctrl(bool enabled);

    void set_suppress_local(bool suppress);

    void set_edge_dwell_ms(uint32_t dwell_ms);

    void set_edge_callback(EdgeCallback cb);

    void set_escape_callback(EscapeCallback cb);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace hive::input

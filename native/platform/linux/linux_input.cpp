#include "input_capture.hpp"

namespace hive::input {

GameGuardStatus probe_platform_game_guard() {
    GameGuardStatus st;
    st.platform = "linux";
    st.accessibility_granted = true;
    st.game_guard_suspended = false;
    st.reason = "none";
    return st;
}

struct PlatformInputCapture::Impl {};

PlatformInputCapture::PlatformInputCapture() : impl_(std::make_unique<Impl>()) {}

PlatformInputCapture::~PlatformInputCapture() = default;

bool PlatformInputCapture::start(bool /*swap_cmd_ctrl*/, EventCallback /*cb*/) {
    return false;
}

void PlatformInputCapture::stop() {}

bool PlatformInputCapture::is_running() const {
    return false;
}

void PlatformInputCapture::set_swap_cmd_ctrl(bool /*enabled*/) {}

}  // namespace hive::input

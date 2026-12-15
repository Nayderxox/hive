#pragma once

#include <cstdint>

namespace hive::input {

// Translates a canonical USB HID Usage ID (Page 0x07) to a Windows Virtual-Key code.
// Returns 0 if the usage ID has no mapping.
uint16_t hid_usage_to_win_vk(uint32_t usage);

// Translates a canonical USB HID Usage ID (Page 0x07) to a macOS CGKeyCode.
// Returns -1 if the usage ID has no mapping (note: 0 is valid kVK_ANSI_A on macOS).
int32_t hid_usage_to_mac_keycode(uint32_t usage);

}  // namespace hive::input

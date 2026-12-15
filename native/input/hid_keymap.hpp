#pragma once

#include <cstdint>

namespace hive::input {

// Translates a canonical USB HID Usage ID (Page 0x07) to a Windows Virtual-Key code.
// Returns 0 if the usage ID has no mapping.
uint16_t hid_usage_to_win_vk(uint32_t usage);

// Translates a canonical USB HID Usage ID (Page 0x07) to a macOS CGKeyCode.
// Returns -1 if the usage ID has no mapping (note: 0 is valid kVK_ANSI_A on macOS).
int32_t hid_usage_to_mac_keycode(uint32_t usage);

// Reverse translation: Windows Virtual-Key code -> USB HID Usage ID (Page 0x07).
// Returns 0 if unmapped.
uint32_t win_vk_to_hid_usage(uint16_t vk);

// Reverse translation: macOS CGKeyCode -> USB HID Usage ID (Page 0x07).
// Returns 0 if unmapped.
uint32_t mac_keycode_to_hid_usage(int32_t keycode);

// Swaps Left/Right Control (0xE0/0xE4) <-> Left/Right GUI/Cmd (0xE3/0xE7) when swap_enabled is true.
uint32_t maybe_swap_cmd_ctrl(uint32_t hid_usage, bool swap_enabled);

}  // namespace hive::input

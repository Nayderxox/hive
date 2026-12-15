#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace hive::input {

inline constexpr size_t kInputEventWireLen = 36;

enum class InputEventType : uint8_t {
    kMouseMoveAbs = 1,
    kMouseMoveRel = 2,
    kMouseButtonDown = 3,
    kMouseButtonUp = 4,
    kMouseScroll = 5,
    kKeyDown = 6,
    kKeyUp = 7
};

struct InputEvent {
    uint64_t timestamp_us = 0;
    InputEventType type = InputEventType::kMouseMoveAbs;
    int32_t x = 0;
    int32_t y = 0;
    int32_t dx = 0;
    int32_t dy = 0;
    uint32_t code = 0;
    uint32_t modifiers = 0;
};

bool is_valid_input_event_type(uint8_t raw);

bool serialize_input_event(const InputEvent& ev, std::vector<uint8_t>& out);

bool deserialize_input_event(const uint8_t* data, size_t len, InputEvent& out);

}  // namespace hive::input

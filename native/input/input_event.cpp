#include "input_event.hpp"

namespace hive::input {
namespace {

void put_u32_be(uint8_t* dst, uint32_t v) {
    dst[0] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
    dst[1] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    dst[2] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    dst[3] = static_cast<uint8_t>(v & 0xFFU);
}

void put_u64_be(uint8_t* dst, uint64_t v) {
    put_u32_be(dst, static_cast<uint32_t>((v >> 32U) & 0xFFFFFFFFULL));
    put_u32_be(dst + 4, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
}

uint32_t get_u32_be(const uint8_t* src) {
    return (static_cast<uint32_t>(src[0]) << 24U)
        | (static_cast<uint32_t>(src[1]) << 16U)
        | (static_cast<uint32_t>(src[2]) << 8U)
        | static_cast<uint32_t>(src[3]);
}

uint64_t get_u64_be(const uint8_t* src) {
    return (static_cast<uint64_t>(get_u32_be(src)) << 32U)
        | static_cast<uint64_t>(get_u32_be(src + 4));
}

}  // namespace

bool is_valid_input_event_type(uint8_t raw) {
    return raw >= static_cast<uint8_t>(InputEventType::kMouseMoveAbs)
        && raw <= static_cast<uint8_t>(InputEventType::kKeyUp);
}

bool serialize_input_event(const InputEvent& ev, std::vector<uint8_t>& out) {
    const uint8_t raw_type = static_cast<uint8_t>(ev.type);
    if (!is_valid_input_event_type(raw_type)) {
        return false;
    }
    out.resize(kInputEventWireLen);
    put_u64_be(out.data(), ev.timestamp_us);
    out[8] = raw_type;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    put_u32_be(out.data() + 12, static_cast<uint32_t>(ev.x));
    put_u32_be(out.data() + 16, static_cast<uint32_t>(ev.y));
    put_u32_be(out.data() + 20, static_cast<uint32_t>(ev.dx));
    put_u32_be(out.data() + 24, static_cast<uint32_t>(ev.dy));
    put_u32_be(out.data() + 28, ev.code);
    put_u32_be(out.data() + 32, ev.modifiers);
    return true;
}

bool deserialize_input_event(const uint8_t* data, size_t len, InputEvent& out) {
    if (data == nullptr || len != kInputEventWireLen) {
        return false;
    }
    if (!is_valid_input_event_type(data[8])) {
        return false;
    }
    out.timestamp_us = get_u64_be(data);
    out.type = static_cast<InputEventType>(data[8]);
    out.x = static_cast<int32_t>(get_u32_be(data + 12));
    out.y = static_cast<int32_t>(get_u32_be(data + 16));
    out.dx = static_cast<int32_t>(get_u32_be(data + 20));
    out.dy = static_cast<int32_t>(get_u32_be(data + 24));
    out.code = get_u32_be(data + 28);
    out.modifiers = get_u32_be(data + 32);
    return true;
}

}  // namespace hive::input

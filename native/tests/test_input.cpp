#include "input_event.hpp"
#include "input_sink.hpp"

#include <iostream>
#include <vector>

namespace {

int failures = 0;

void expect(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        ++failures;
    }
}

void test_input_event_roundtrip() {
    hive::input::InputEvent ev;
    ev.timestamp_us = 0x0102030405060708ULL;
    ev.type = hive::input::InputEventType::kMouseScroll;
    ev.x = 1920;
    ev.y = 1080;
    ev.dx = -12;
    ev.dy = 24;
    ev.code = 3U;
    ev.modifiers = 0x11U;

    std::vector<uint8_t> raw;
    expect(hive::input::serialize_input_event(ev, raw), "serialize_input_event");
    expect(raw.size() == hive::input::kInputEventWireLen, "wire length == 36");

    hive::input::InputEvent decoded;
    expect(hive::input::deserialize_input_event(raw.data(), raw.size(), decoded), "deserialize_input_event");
    expect(decoded.timestamp_us == ev.timestamp_us, "timestamp_us roundtrip");
    expect(decoded.type == ev.type, "type roundtrip");
    expect(decoded.x == ev.x && decoded.y == ev.y, "xy roundtrip");
    expect(decoded.dx == ev.dx && decoded.dy == ev.dy, "dx/dy roundtrip");
    expect(decoded.code == ev.code && decoded.modifiers == ev.modifiers, "code/modifiers roundtrip");

    // Bad type rejection
    raw[8] = 99U;
    expect(!hive::input::deserialize_input_event(raw.data(), raw.size(), decoded), "reject invalid event type");

    // Bad length rejection
    expect(!hive::input::deserialize_input_event(raw.data(), raw.size() - 1, decoded), "reject truncated input");
}

void test_input_sink_modes() {
    hive::input::InputSink sink;
    hive::input::InputEvent ev;
    ev.type = hive::input::InputEventType::kMouseMoveAbs;
    ev.x = 500;
    ev.y = 300;

    // Idle mode drops events
    expect(!sink.inject(ev), "idle mode drops inject");
    expect(sink.stats().events_dropped == 1, "dropped count == 1");
    expect(sink.stats().events_injected == 0, "injected count == 0");

    // Capture mode drops inject
    sink.set_target("0000000000000002", "disp-1", hive::input::InputMode::kCapture, true);
    expect(!sink.inject(ev), "capture mode drops inject");
    expect(sink.stats().events_dropped == 2, "dropped count == 2");

    // Sink mode (dry-run) injects cleanly
    sink.set_target("0000000000000001", "disp-0", hive::input::InputMode::kSink, true);
    expect(sink.inject(ev), "sink dry-run injects");
    expect(sink.stats().events_injected == 1, "injected count == 1");
    expect(sink.stats().last_event.x == 500 && sink.stats().last_event.y == 300, "last_event recorded");
}

}  // namespace

int main() {
    test_input_event_roundtrip();
    test_input_sink_modes();
    if (failures != 0) {
        std::cerr << failures << " test(s) failed.\n";
        return 1;
    }
    std::cout << "All hive_input_tests passed.\n";
    return 0;
}

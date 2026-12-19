#include "hid_keymap.hpp"
#include "input_capture.hpp"
#include "input_event.hpp"
#include "input_sink.hpp"
#include "udp_input_channel.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <iostream>
#include <thread>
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

void test_hid_keymap() {
    expect(hive::input::hid_usage_to_win_vk(0x04U) == 0x41U, "HID A -> VK_A");
    expect(hive::input::hid_usage_to_win_vk(0x1DU) == 0x5AU, "HID Z -> VK_Z");
    expect(hive::input::hid_usage_to_win_vk(0x1EU) == 0x31U, "HID 1 -> VK_1");
    expect(hive::input::hid_usage_to_win_vk(0x27U) == 0x30U, "HID 0 -> VK_0");
    expect(hive::input::hid_usage_to_win_vk(0x28U) == 0x0DU, "HID Enter -> VK_RETURN");
    expect(hive::input::hid_usage_to_win_vk(0x29U) == 0x1BU, "HID Esc -> VK_ESCAPE");
    expect(hive::input::hid_usage_to_win_vk(0x2AU) == 0x08U, "HID Backspace -> VK_BACK");
    expect(hive::input::hid_usage_to_win_vk(0x2BU) == 0x09U, "HID Tab -> VK_TAB");
    expect(hive::input::hid_usage_to_win_vk(0x2CU) == 0x20U, "HID Space -> VK_SPACE");
    expect(hive::input::hid_usage_to_win_vk(0x4FU) == 0x27U, "HID Right -> VK_RIGHT");
    expect(hive::input::hid_usage_to_win_vk(0xE0U) == 0xA2U, "HID LCtrl -> VK_LCONTROL");
    expect(hive::input::hid_usage_to_win_vk(0xE3U) == 0x5BU, "HID LWin -> VK_LWIN");
    expect(hive::input::hid_usage_to_win_vk(0xFFFFU) == 0U, "HID unmapped win -> 0");

    expect(hive::input::hid_usage_to_mac_keycode(0x04U) == 0x00, "HID A -> mac 0x00");
    expect(hive::input::hid_usage_to_mac_keycode(0x28U) == 0x24, "HID Enter -> mac 0x24");
    expect(hive::input::hid_usage_to_mac_keycode(0x29U) == 0x35, "HID Esc -> mac 0x35");
    expect(hive::input::hid_usage_to_mac_keycode(0x2CU) == 0x31, "HID Space -> mac 0x31");
    expect(hive::input::hid_usage_to_mac_keycode(0x52U) == 0x7E, "HID Up -> mac 0x7E");
    expect(hive::input::hid_usage_to_mac_keycode(0xE3U) == 0x37, "HID LGui -> mac 0x37");
    expect(hive::input::hid_usage_to_mac_keycode(0xFFFFU) == -1, "HID unmapped mac -> -1");
}

void test_udp_input_channel_security_and_loopback() {
    // Peer IP validation
    expect(hive::input::is_allowed_peer_ip("10.0.0.5", false), "10.x allowed");
    expect(hive::input::is_allowed_peer_ip("172.16.4.2", false), "172.16.x allowed");
    expect(hive::input::is_allowed_peer_ip("192.168.1.42", false), "192.168.x allowed");
    expect(hive::input::is_allowed_peer_ip("fd00::1", false), "ULA IPv6 allowed");
    expect(!hive::input::is_allowed_peer_ip("127.0.0.1", false), "loopback rejected by default");
    expect(hive::input::is_allowed_peer_ip("127.0.0.1", true), "loopback allowed with flag");
    expect(!hive::input::is_allowed_peer_ip("::1", false), "::1 rejected by default");
    expect(hive::input::is_allowed_peer_ip("::1", true), "::1 allowed with flag");
    expect(!hive::input::is_allowed_peer_ip("0.0.0.0", true), "0.0.0.0 rejected");
    expect(!hive::input::is_allowed_peer_ip("224.0.0.1", true), "multicast rejected");
    expect(!hive::input::is_allowed_peer_ip("255.255.255.255", true), "broadcast rejected");
    expect(!hive::input::is_allowed_peer_ip("169.254.1.1", true), "link-local v4 rejected");
    expect(!hive::input::is_allowed_peer_ip("fe80::1", true), "link-local v6 rejected");
    expect(!hive::input::is_allowed_peer_ip("8.8.8.8", true), "public v4 rejected");
    expect(!hive::input::is_allowed_peer_ip("2001:4860:4860::8888", true), "public v6 rejected");

    const uint8_t key[32] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
    };

    // Loopback UDP socket round-trip
    hive::input::UdpInputChannel rx;
    hive::input::UdpInputChannel tx;
    uint16_t rx_port = 0;
    expect(rx.bind_local("127.0.0.1", 0, true, &rx_port), "rx bind loopback");
    expect(rx_port > 0, "rx bound port > 0");
    rx.configure_keys(key, 7U);

    expect(tx.bind_local("127.0.0.1", 0, true), "tx bind loopback");
    expect(!tx.set_peer("8.8.8.8", rx_port, true), "tx rejects public peer");
    expect(tx.set_peer("127.0.0.1", rx_port, true), "tx sets loopback peer");
    tx.configure_keys(key, 7U);

    hive::input::InputEvent ev;
    ev.timestamp_us = 424242ULL;
    ev.type = hive::input::InputEventType::kKeyDown;
    ev.code = 0x04U;
    ev.modifiers = 0x02U;
    expect(tx.send_event(ev), "tx send_event");

    hive::input::InputEvent got;
    bool received = false;
    for (int i = 0; i < 50; ++i) {
        if (rx.recv_event(got)) {
            received = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    expect(received, "rx received encrypted UDP event");
    expect(got.timestamp_us == ev.timestamp_us && got.type == ev.type && got.code == ev.code,
           "loopback UDP event fields match");

    // Packet-level tamper, replay, and 64-packet out-of-order window
    hive::input::UdpInputChannel sealer;
    hive::input::UdpInputChannel opener;
    sealer.configure_keys(key, 9U);
    opener.configure_keys(key, 9U);

    std::vector<std::array<uint8_t, hive::input::kUdpInputPacketLen>> pkts(72);
    for (size_t i = 0; i < pkts.size(); ++i) {
        hive::input::InputEvent e;
        e.timestamp_us = 1000ULL + i;
        e.type = hive::input::InputEventType::kMouseMoveRel;
        e.dx = static_cast<int32_t>(i + 1U);
        expect(sealer.seal_event_packet(e, pkts[i].data()), "seal packet");
    }

    // Tamper packet 0 -> rejected (and must NOT advance replay window)
    auto tampered = pkts[0];
    tampered[20] ^= 0x55U;
    expect(!opener.open_event_packet(tampered.data(), got), "reject tampered ciphertext");

    // Wrong epoch -> rejected
    auto wrong_epoch = pkts[0];
    wrong_epoch[7] ^= 0x01U;
    expect(!opener.open_event_packet(wrong_epoch.data(), got), "reject wrong session_epoch");

    // Out-of-order within 64-packet window: receive seq 4 (idx 3), then seq 2 (idx 1), seq 1 (idx 0), seq 3 (idx 2)
    expect(opener.open_event_packet(pkts[3].data(), got) && got.dx == 4, "accept seq 4");
    expect(opener.open_event_packet(pkts[1].data(), got) && got.dx == 2, "accept out-of-order seq 2");
    expect(opener.open_event_packet(pkts[0].data(), got) && got.dx == 1, "accept out-of-order seq 1");
    expect(opener.open_event_packet(pkts[2].data(), got) && got.dx == 3, "accept out-of-order seq 3");

    // Replay seq 2 -> rejected
    expect(!opener.open_event_packet(pkts[1].data(), got), "reject replayed seq 2");

    // Advance to seq 70 (idx 69) -> seq 5 (idx 4, diff=65 >= 64) must be rejected, seq 7 (idx 6, diff=63) accepted
    expect(opener.open_event_packet(pkts[69].data(), got) && got.dx == 70, "accept seq 70");
    expect(!opener.open_event_packet(pkts[4].data(), got), "reject seq 5 outside 64-packet window");
    expect(opener.open_event_packet(pkts[6].data(), got) && got.dx == 7, "accept seq 7 at edge of 64-packet window");
}

void test_reverse_hid_and_cmd_ctrl_swap() {
    expect(hive::input::win_vk_to_hid_usage('A') == 0x04U, "win VK 'A' -> 0x04");
    expect(hive::input::win_vk_to_hid_usage(0x0DU) == 0x28U, "win VK_RETURN -> 0x28");
    expect(hive::input::win_vk_to_hid_usage(0xFFFFU) == 0U, "unmapped win VK -> 0");

    expect(hive::input::mac_keycode_to_hid_usage(0x00) == 0x04U, "mac kVK_ANSI_A -> 0x04");
    expect(hive::input::mac_keycode_to_hid_usage(0x24) == 0x28U, "mac Return -> 0x28");
    expect(hive::input::mac_keycode_to_hid_usage(-1) == 0U, "unmapped mac keycode -> 0");

    // Roundtrip check
    for (uint32_t usage = 0x04U; usage <= 0x52U; ++usage) {
        const uint16_t vk = hive::input::hid_usage_to_win_vk(usage);
        if (vk != 0U) {
            expect(hive::input::win_vk_to_hid_usage(vk) == usage, "win VK roundtrip");
        }
        const int32_t kc = hive::input::hid_usage_to_mac_keycode(usage);
        if (kc >= 0) {
            expect(hive::input::mac_keycode_to_hid_usage(kc) == usage, "mac keycode roundtrip");
        }
    }

    expect(hive::input::maybe_swap_cmd_ctrl(0xE0U, false) == 0xE0U, "no swap LCtrl");
    expect(hive::input::maybe_swap_cmd_ctrl(0xE0U, true) == 0xE3U, "swap LCtrl -> LGui");
    expect(hive::input::maybe_swap_cmd_ctrl(0xE3U, true) == 0xE0U, "swap LGui -> LCtrl");
    expect(hive::input::maybe_swap_cmd_ctrl(0xE4U, true) == 0xE7U, "swap RCtrl -> RGui");
    expect(hive::input::maybe_swap_cmd_ctrl(0xE7U, true) == 0xE4U, "swap RGui -> RCtrl");
    expect(hive::input::maybe_swap_cmd_ctrl(0x04U, true) == 0x04U, "swap leaves non-modifier unchanged");
}

void test_game_guard_and_sink_suppression() {
    expect(hive::input::is_protected_game_process("VALORANT-Win64-Shipping.exe"), "valorant protected");
    expect(hive::input::is_protected_game_process("cs2.exe"), "cs2 protected");
    expect(hive::input::is_protected_game_process("EasyAntiCheat_EOS.exe"), "eac protected");
    expect(!hive::input::is_protected_game_process("notepad.exe"), "notepad not protected");
    expect(!hive::input::is_protected_game_process("hive-engine.exe"), "hive-engine not protected");

    hive::input::InputSink sink;
    sink.set_target("peer-1", "display-1", hive::input::InputMode::kSink, true);
    hive::input::InputEvent ev;
    ev.type = hive::input::InputEventType::kKeyDown;
    ev.code = 0x04U;

    sink.set_game_guard(true, "protected_game");
    expect(!sink.inject(ev), "game guard suspends injection");
    expect(sink.stats().events_dropped == 1ULL, "game guard increments dropped");
    expect(sink.stats().game_guard_suspended, "stats reflects game_guard_suspended");
    expect(sink.stats().game_guard_reason == "protected_game", "stats reflects game_guard_reason");

    sink.set_game_guard(false, "none");
    expect(sink.inject(ev), "resumes injection after game guard cleared");
    expect(sink.stats().events_injected == 1ULL, "injected count increments after resume");
}

void test_udp_reconfigure_epoch_and_tailscale_cgnat() {
    expect(hive::input::is_allowed_peer_ip("100.64.0.1", false), "Tailscale CGNAT 100.64.0.1 allowed");
    expect(!hive::input::is_allowed_peer_ip("100.128.0.1", false), "100.128.0.1 outside CGNAT rejected");
    expect(hive::input::UdpInputChannel::can_bind_and_peer("127.0.0.1", "127.0.0.1", 5555, true), "valid loopback pair");
    expect(!hive::input::UdpInputChannel::can_bind_and_peer("127.0.0.1", "127.0.0.1", 0, true), "reject peer_ip with port 0");
    expect(!hive::input::UdpInputChannel::can_bind_and_peer("::", "127.0.0.1", 5555, true), "reject IPv6/IPv4 mismatch");

    uint8_t key[32];
    for (size_t i = 0; i < 32; ++i) {
        key[i] = static_cast<uint8_t>(i + 1U);
    }

    hive::input::UdpInputChannel ch;
    uint16_t bound_port = 0;
    expect(ch.bind_local("127.0.0.1", 0, true, &bound_port), "bind_local succeeds");
    expect(!ch.bind_local("8.8.8.8", 0, true), "rejected public bind_ip fails");
    expect(ch.is_bound() && ch.bound_port() == bound_port, "live input socket preserved after failed bind_local");
    expect(ch.configure_keys(key, 5U), "initial configure_keys succeeds");

    hive::input::InputEvent ev;
    ev.type = hive::input::InputEventType::kMouseMoveAbs;
    ev.x = 10;
    ev.y = 20;

    uint8_t pkt1[hive::input::kUdpInputPacketLen]{};
    uint8_t pkt2[hive::input::kUdpInputPacketLen]{};
    expect(ch.seal_event_packet(ev, pkt1), "seal pkt1");
    expect(ch.seal_event_packet(ev, pkt2), "seal pkt2");

    // Reconfigure with same key + same epoch=5 must preserve send_seq_ (next packet seq == 3, not 1!)
    expect(ch.configure_keys(key, 5U), "same key + same epoch succeeds");
    uint8_t pkt3[hive::input::kUdpInputPacketLen]{};
    expect(ch.seal_event_packet(ev, pkt3), "seal pkt3");
    const uint64_t seq3 = (static_cast<uint64_t>(pkt3[8]) << 56U)
        | (static_cast<uint64_t>(pkt3[9]) << 48U)
        | (static_cast<uint64_t>(pkt3[10]) << 40U)
        | (static_cast<uint64_t>(pkt3[11]) << 32U)
        | (static_cast<uint64_t>(pkt3[12]) << 24U)
        | (static_cast<uint64_t>(pkt3[13]) << 16U)
        | (static_cast<uint64_t>(pkt3[14]) << 8U)
        | static_cast<uint64_t>(pkt3[15]);
    expect(seq3 == 3ULL, "same key + same epoch preserves send_seq_ (seq == 3)");

    // Lower epoch with same key must be rejected (both pre-check and configure)
    expect(!ch.can_configure_keys(key, 4U), "can_configure_keys rejects lower epoch");
    expect(ch.can_configure_keys(key, 5U), "can_configure_keys allows same epoch");
    expect(!ch.configure_keys(key, 4U), "same key + lower epoch rejected");

    // Higher epoch resets send_seq_ to 0 (next sealed packet seq == 1)
    expect(ch.configure_keys(key, 6U), "same key + higher epoch succeeds");
    uint8_t pkt_new_epoch[hive::input::kUdpInputPacketLen]{};
    expect(ch.seal_event_packet(ev, pkt_new_epoch), "seal pkt in new epoch");
    const uint64_t seq_new = (static_cast<uint64_t>(pkt_new_epoch[8]) << 56U)
        | (static_cast<uint64_t>(pkt_new_epoch[9]) << 48U)
        | (static_cast<uint64_t>(pkt_new_epoch[10]) << 40U)
        | (static_cast<uint64_t>(pkt_new_epoch[11]) << 32U)
        | (static_cast<uint64_t>(pkt_new_epoch[12]) << 24U)
        | (static_cast<uint64_t>(pkt_new_epoch[13]) << 16U)
        | (static_cast<uint64_t>(pkt_new_epoch[14]) << 8U)
        | static_cast<uint64_t>(pkt_new_epoch[15]);
    expect(seq_new == 1ULL, "higher epoch resets send_seq_ (seq == 1)");
}

void test_udp_concurrent_thread_safety() {
    uint8_t key[32];
    for (size_t i = 0; i < 32; ++i) {
        key[i] = static_cast<uint8_t>(0xA0U + i);
    }

    hive::input::UdpInputChannel ch;
    expect(ch.configure_keys(key, 7U), "concurrent test configure_keys");

    constexpr size_t kPerThread = 100;
    std::vector<std::array<uint8_t, hive::input::kUdpInputPacketLen>> out_a(kPerThread);
    std::vector<std::array<uint8_t, hive::input::kUdpInputPacketLen>> out_b(kPerThread);

    auto worker = [&ch](std::vector<std::array<uint8_t, hive::input::kUdpInputPacketLen>>& dst, int32_t tag) {
        for (size_t i = 0; i < kPerThread; ++i) {
            hive::input::InputEvent ev;
            ev.type = hive::input::InputEventType::kMouseMoveRel;
            ev.dx = tag;
            ev.dy = static_cast<int32_t>(i);
            ch.seal_event_packet(ev, dst[i].data());
        }
    };

    std::thread t1(worker, std::ref(out_a), 1);
    std::thread t2(worker, std::ref(out_b), 2);
    t1.join();
    t2.join();

    std::vector<uint64_t> seqs;
    seqs.reserve(kPerThread * 2U);
    auto extract_seq = [](const std::array<uint8_t, hive::input::kUdpInputPacketLen>& p) -> uint64_t {
        return (static_cast<uint64_t>(p[8]) << 56U)
            | (static_cast<uint64_t>(p[9]) << 48U)
            | (static_cast<uint64_t>(p[10]) << 40U)
            | (static_cast<uint64_t>(p[11]) << 32U)
            | (static_cast<uint64_t>(p[12]) << 24U)
            | (static_cast<uint64_t>(p[13]) << 16U)
            | (static_cast<uint64_t>(p[14]) << 8U)
            | static_cast<uint64_t>(p[15]);
    };

    for (const auto& p : out_a) {
        seqs.push_back(extract_seq(p));
    }
    for (const auto& p : out_b) {
        seqs.push_back(extract_seq(p));
    }
    std::sort(seqs.begin(), seqs.end());
    bool all_unique = (seqs.size() == kPerThread * 2U);
    for (size_t i = 0; i < seqs.size(); ++i) {
        if (seqs[i] != static_cast<uint64_t>(i + 1U)) {
            all_unique = false;
            break;
        }
    }
    expect(all_unique, "concurrent seal_event_packet produces unique strictly sequential nonces 1..200");
}

void test_input_sink_return_edge_dwell() {
    hive::input::InputSink sink;
    sink.set_virtual_bounds(0, 0, 1920, 1080);
    sink.set_edge_dwell_ms(50);
    sink.set_target("win-host", "display-1", hive::input::InputMode::kSink, true);

    std::string hit_edge;
    double hit_norm = -1.0;
    int hit_count = 0;
    sink.set_edge_callback([&](std::string_view edge, double norm) {
        hit_edge = std::string(edge);
        hit_norm = norm;
        ++hit_count;
    });

    hive::input::InputEvent ev;
    ev.type = hive::input::InputEventType::kMouseMoveRel;
    ev.dx = -2000;
    ev.dy = 0;
    ev.timestamp_us = 1000000ULL;
    expect(sink.inject(ev), "first edge move injected");
    expect(hit_count == 0, "dwell not fired immediately on edge entry");

    ev.dx = -1;
    ev.timestamp_us = 1060000ULL;  // +60 ms >= 50 ms
    expect(sink.inject(ev), "second edge move injected");
    expect(hit_count == 1, "return edge dwell fires after 60 ms");
    expect(hit_edge == "left", "return edge is left");
    expect(hit_norm >= 0.0 && hit_norm <= 1.0, "normalized pos in [0,1]");
}

}  // namespace

int main() {
    test_input_event_roundtrip();
    test_input_sink_modes();
    test_hid_keymap();
    test_udp_input_channel_security_and_loopback();
    test_reverse_hid_and_cmd_ctrl_swap();
    test_game_guard_and_sink_suppression();
    test_udp_reconfigure_epoch_and_tailscale_cgnat();
    test_udp_concurrent_thread_safety();
    test_input_sink_return_edge_dwell();
    if (failures != 0) {
        std::cerr << failures << " test(s) failed.\n";
        return 1;
    }
    std::cout << "All hive_input_tests passed.\n";
    return 0;
}

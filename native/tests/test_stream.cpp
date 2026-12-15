#include "media_packet.hpp"
#include "rs_fec.hpp"
#include "udp_media_channel.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <iostream>
#include <set>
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

uint64_t load64_be(const uint8_t* p) {
    uint64_t v = 0;
    for (size_t i = 0; i < 8U; ++i) {
        v = (v << 8U) | static_cast<uint64_t>(p[i]);
    }
    return v;
}

std::vector<uint8_t> make_pattern(size_t len, uint8_t seed) {
    std::vector<uint8_t> out(len, 0U);
    for (size_t i = 0; i < len; ++i) {
        out[i] = static_cast<uint8_t>((i * 37U + seed * 17U + (i >> 3U)) & 0xFFU);
    }
    return out;
}

void run_rs_case(uint8_t k, uint8_t m, size_t shard_len, const char* label) {
    const size_t total = static_cast<size_t>(k) + static_cast<size_t>(m);
    std::vector<std::vector<uint8_t>> orig_data(k);
    std::vector<const uint8_t*> data_ptrs(k);
    for (uint8_t j = 0; j < k; ++j) {
        orig_data[j] = make_pattern(shard_len, static_cast<uint8_t>(j + 1U));
        data_ptrs[j] = orig_data[j].data();
    }

    std::vector<std::vector<uint8_t>> parity(m, std::vector<uint8_t>(shard_len, 0U));
    std::vector<uint8_t*> parity_ptrs(m);
    for (uint8_t i = 0; i < m; ++i) {
        parity_ptrs[i] = parity[i].data();
    }

    expect(hive::stream::encode_parity(data_ptrs.data(), k, m, shard_len, parity_ptrs.data()), label);

    // Case A: drop m data shards (or min(k, m) data shards)
    {
        std::vector<std::vector<uint8_t>> buf(total, std::vector<uint8_t>(shard_len, 0U));
        std::vector<uint8_t*> ptrs(total);
        std::array<bool, hive::stream::kMaxDataShards + hive::stream::kMaxParityShards> present{};
        for (uint8_t j = 0; j < k; ++j) {
            buf[j] = orig_data[j];
            present[j] = true;
        }
        for (uint8_t i = 0; i < m; ++i) {
            buf[k + i] = parity[i];
            present[k + i] = true;
        }
        const uint8_t to_drop = std::min(k, m);
        for (uint8_t d = 0; d < to_drop; ++d) {
            std::fill(buf[d].begin(), buf[d].end(), 0xAAU);
            present[d] = false;
        }
        for (size_t i = 0; i < total; ++i) {
            ptrs[i] = buf[i].data();
        }
        expect(hive::stream::reconstruct_data(ptrs.data(), present.data(), k, m, shard_len), "rs drop m data");
        for (uint8_t j = 0; j < k; ++j) {
            expect(buf[j] == orig_data[j], "rs drop m data exact match");
        }
    }

    // Case B: drop mixed data + parity shards (total m drops)
    {
        std::vector<std::vector<uint8_t>> buf(total, std::vector<uint8_t>(shard_len, 0U));
        std::vector<uint8_t*> ptrs(total);
        std::array<bool, hive::stream::kMaxDataShards + hive::stream::kMaxParityShards> present{};
        for (uint8_t j = 0; j < k; ++j) {
            buf[j] = orig_data[j];
            present[j] = true;
        }
        for (uint8_t i = 0; i < m; ++i) {
            buf[k + i] = parity[i];
            present[k + i] = true;
        }
        const uint8_t drop_data = std::min<uint8_t>(k, static_cast<uint8_t>((m + 1U) / 2U));
        const uint8_t drop_parity = static_cast<uint8_t>(m - drop_data);
        for (uint8_t d = 0; d < drop_data; ++d) {
            const uint8_t idx = static_cast<uint8_t>(k - 1U - d);
            std::fill(buf[idx].begin(), buf[idx].end(), 0x55U);
            present[idx] = false;
        }
        for (uint8_t d = 0; d < drop_parity; ++d) {
            std::fill(buf[k + d].begin(), buf[k + d].end(), 0x55U);
            present[k + d] = false;
        }
        for (size_t i = 0; i < total; ++i) {
            ptrs[i] = buf[i].data();
        }
        expect(hive::stream::reconstruct_data(ptrs.data(), present.data(), k, m, shard_len), "rs mixed drop");
        for (uint8_t j = 0; j < k; ++j) {
            expect(buf[j] == orig_data[j], "rs mixed drop exact match");
        }
    }

    // Case C: drop m + 1 shards -> must return false
    {
        std::vector<std::vector<uint8_t>> buf(total, std::vector<uint8_t>(shard_len, 0U));
        std::vector<uint8_t*> ptrs(total);
        std::array<bool, hive::stream::kMaxDataShards + hive::stream::kMaxParityShards> present{};
        for (size_t i = 0; i < total; ++i) {
            ptrs[i] = buf[i].data();
            present[i] = true;
        }
        for (size_t d = 0; d < static_cast<size_t>(m) + 1U; ++d) {
            present[d] = false;
        }
        expect(!hive::stream::reconstruct_data(ptrs.data(), present.data(), k, m, shard_len), "rs drop m+1 fails");
    }
}

void test_rs_fec() {
    run_rs_case(1, 1, 128, "rs (1,1)");
    run_rs_case(4, 2, 512, "rs (4,2)");
    run_rs_case(16, 4, 1200, "rs (16,4)");
    run_rs_case(32, 8, 256, "rs (32,8)");
}

void test_mtu_and_loopback() {
    std::array<uint8_t, 32> key{};
    for (size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<uint8_t>(0x30U + i);
    }

    auto run_mtu_loopback = [&](uint16_t mtu, size_t payload_size, const char* label) {
        hive::stream::UdpMediaChannel rx;
        hive::stream::UdpMediaChannel tx;
        uint16_t rx_port = 0;
        expect(rx.bind_local("127.0.0.1", 0, true, &rx_port), label);
        expect(rx_port > 0, "rx_port > 0");
        expect(rx.configure_keys(key.data(), 1U), "rx configure_keys");
        rx.set_stream_params(mtu, 2);

        expect(tx.bind_local("127.0.0.1", 0, true), "tx bind_local");
        expect(tx.set_peer("127.0.0.1", rx_port, true), "tx set_peer");
        expect(tx.configure_keys(key.data(), 1U), "tx configure_keys");
        tx.set_stream_params(mtu, 2);

        const std::vector<uint8_t> payload = make_pattern(payload_size, 7U);
        uint32_t frame_id = 0;
        uint32_t shards_sent = 0;
        expect(
            tx.send_frame(
                hive::stream::StreamKind::kVideoMain,
                hive::stream::kFrameFlagKeyframe,
                payload.data(),
                payload.size(),
                &frame_id,
                &shards_sent
            ),
            "tx send_frame"
        );
        expect(frame_id == 1U, "frame_id == 1");
        expect(shards_sent >= 3U, "shards_sent >= 3");

        bool got_frame = false;
        hive::stream::AssembledFrame assembled;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!got_frame && std::chrono::steady_clock::now() < deadline) {
            bool ready = false;
            if (rx.recv_packet(ready, assembled)) {
                if (ready) {
                    got_frame = true;
                }
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
        }
        expect(got_frame, "rx received full frame over loopback");
        expect(assembled.frame_id == frame_id, "assembled frame_id match");
        expect(assembled.kind == hive::stream::StreamKind::kVideoMain, "assembled kind match");
        expect(assembled.flags == hive::stream::kFrameFlagKeyframe, "assembled flags match");
        expect(assembled.payload == payload, "assembled payload bit-exact");
    };

    run_mtu_loopback(1200U, 16384U, "loopback 1200B MTU 16KiB");
    run_mtu_loopback(8600U, 16384U, "loopback 8600B jumbo MTU 16KiB");
}

void test_fec_recovery_tamper_replay_and_epoch() {
    std::array<uint8_t, 32> key{};
    for (size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<uint8_t>(0x70U + i);
    }

    hive::stream::UdpMediaChannel tx;
    hive::stream::UdpMediaChannel rx;
    expect(tx.configure_keys(key.data(), 2U), "tx configure_keys epoch 2");
    expect(rx.configure_keys(key.data(), 2U), "rx configure_keys epoch 2");
    tx.set_stream_params(1200U, 2U);

    // 11996 bytes + 4-byte length prefix = 12000 bytes -> k=10, m=2
    const std::vector<uint8_t> payload = make_pattern(11996U, 13U);
    uint32_t frame_id = 0;
    std::vector<std::vector<uint8_t>> packets;
    expect(
        tx.seal_frame(
            hive::stream::StreamKind::kVideoChroma444,
            hive::stream::kFrameFlagKeyframe | hive::stream::kFrameFlagEndOfAccessUnit,
            payload.data(),
            payload.size(),
            2U,
            &frame_id,
            packets
        ),
        "seal_frame k=10 m=2"
    );
    expect(packets.size() == 12U, "12 total packets (10 data + 2 parity)");

    // Tampered ciphertext, tag, and header must be rejected before committing replay window
    {
        bool ready = false;
        hive::stream::AssembledFrame dummy;

        auto bad_ct = packets[0];
        bad_ct[hive::stream::kMediaHeaderLen] ^= 0x01U;
        expect(!rx.ingest_packet(bad_ct.data(), bad_ct.size(), ready, dummy), "reject tampered ciphertext");

        auto bad_tag = packets[0];
        bad_tag.back() ^= 0x80U;
        expect(!rx.ingest_packet(bad_tag.data(), bad_tag.size(), ready, dummy), "reject tampered tag");

        auto bad_hdr = packets[0];
        bad_hdr[25] ^= 0x01U;
        expect(!rx.ingest_packet(bad_hdr.data(), bad_hdr.size(), ready, dummy), "reject tampered header AAD");
    }

    // Drop 2 data shards (indices 2 and 7) -> 20% data loss, recover via parity shards 10 & 11
    bool recovered_ready = false;
    hive::stream::AssembledFrame recovered;
    for (size_t i = 0; i < packets.size(); ++i) {
        if (i == 2U || i == 7U) {
            continue;
        }
        bool ready = false;
        expect(rx.ingest_packet(packets[i].data(), packets[i].size(), ready, recovered), "ingest valid shard");
        if (ready) {
            recovered_ready = true;
        }
    }
    expect(recovered_ready, "frame recovered via FEC");
    expect(recovered.recovered_via_fec, "recovered_via_fec == true");
    expect(recovered.payload == payload, "FEC recovered payload bit-exact");
    expect(rx.stats().frames_fec_recovered == 1U, "frames_fec_recovered == 1");
    expect(rx.stats().frames_completed == 1U, "frames_completed == 1");

    // Duplicate replay of already-ingested packet must be rejected
    {
        bool ready = false;
        hive::stream::AssembledFrame dummy;
        expect(!rx.ingest_packet(packets[0].data(), packets[0].size(), ready, dummy), "reject duplicate replay");
    }

    // 256-packet out-of-order burst: seal 256 single-shard frames and ingest in reverse order
    {
        hive::stream::UdpMediaChannel burst_tx;
        hive::stream::UdpMediaChannel burst_rx;
        expect(burst_tx.configure_keys(key.data(), 1U), "burst_tx configure");
        expect(burst_rx.configure_keys(key.data(), 1U), "burst_rx configure");
        burst_tx.set_stream_params(1200U, 0U);

        std::vector<std::vector<uint8_t>> burst_pkts;
        burst_pkts.reserve(256U);
        const std::vector<uint8_t> small_frame = make_pattern(64U, 9U);
        for (int i = 0; i < 256; ++i) {
            std::vector<std::vector<uint8_t>> pkts;
            expect(
                burst_tx.seal_frame(
                    hive::stream::StreamKind::kAudioOpus,
                    0U,
                    small_frame.data(),
                    small_frame.size(),
                    0U,
                    nullptr,
                    pkts
                ),
                "seal burst frame"
            );
            expect(pkts.size() == 1U, "single-shard burst frame");
            burst_pkts.push_back(std::move(pkts[0]));
        }

        // Ingest newest first (seq=256), then 255 down to 1: all 256 must be accepted
        for (int i = 255; i >= 0; --i) {
            bool ready = false;
            hive::stream::AssembledFrame out;
            expect(
                burst_rx.ingest_packet(burst_pkts[static_cast<size_t>(i)].data(),
                    burst_pkts[static_cast<size_t>(i)].size(), ready, out),
                "256-packet out-of-order accepted"
            );
        }
        expect(burst_rx.stats().packets_recv == 256U, "all 256 out-of-order packets received");

        // Replaying any packet in the window must fail
        bool ready = false;
        hive::stream::AssembledFrame out;
        expect(
            !burst_rx.ingest_packet(burst_pkts[0].data(), burst_pkts[0].size(), ready, out),
            "replay seq=1 rejected"
        );
        expect(
            !burst_rx.ingest_packet(burst_pkts[255].data(), burst_pkts[255].size(), ready, out),
            "replay seq=256 rejected"
        );
    }

    // Same key + same epoch preserves send_seq_; lower epoch rejected
    {
        const std::vector<uint8_t> tiny = make_pattern(32U, 3U);
        std::vector<std::vector<uint8_t>> p1;
        expect(tx.seal_frame(hive::stream::StreamKind::kCursorSprite, 0U, tiny.data(), tiny.size(), 0U, nullptr, p1), "seal before reconfig");
        const uint64_t seq1 = load64_be(p1[0].data() + 8);

        expect(tx.can_configure_keys(key.data(), 2U), "can_configure_keys same epoch");
        expect(tx.configure_keys(key.data(), 2U), "configure_keys same epoch");
        std::vector<std::vector<uint8_t>> p2;
        expect(tx.seal_frame(hive::stream::StreamKind::kCursorSprite, 0U, tiny.data(), tiny.size(), 0U, nullptr, p2), "seal after same epoch");
        const uint64_t seq2 = load64_be(p2[0].data() + 8);
        expect(seq2 == seq1 + 1ULL, "same key + same epoch preserves send_seq_");

        expect(!tx.can_configure_keys(key.data(), 1U), "can_configure_keys rejects lower epoch");
        expect(!tx.configure_keys(key.data(), 1U), "configure_keys rejects lower epoch");
    }
}

void test_multithread_seal_unique_nonces() {
    std::array<uint8_t, 32> key{};
    key.fill(0x42U);

    hive::stream::UdpMediaChannel tx;
    expect(tx.configure_keys(key.data(), 1U), "mt configure_keys");
    tx.set_stream_params(1200U, 1U);

    constexpr int kThreads = 4;
    constexpr int kFramesPerThread = 50;
    std::array<std::vector<uint64_t>, kThreads> thread_seqs;
    const std::vector<uint8_t> frame = make_pattern(2000U, 5U);

    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            for (int i = 0; i < kFramesPerThread; ++i) {
                std::vector<std::vector<uint8_t>> pkts;
                if (tx.seal_frame(hive::stream::StreamKind::kDirtyTileQoi, 0U, frame.data(), frame.size(), 1U, nullptr, pkts)) {
                    for (const auto& pkt : pkts) {
                        thread_seqs[static_cast<size_t>(t)].push_back(load64_be(pkt.data() + 8));
                    }
                }
            }
        });
    }
    for (auto& w : workers) {
        w.join();
    }

    std::set<uint64_t> unique_seqs;
    size_t total_count = 0;
    for (int t = 0; t < kThreads; ++t) {
        for (uint64_t s : thread_seqs[static_cast<size_t>(t)]) {
            unique_seqs.insert(s);
            ++total_count;
        }
    }
    // Each 2000B frame at 1200B MTU => k=2, m=1 => 3 packets per frame
    const size_t expected = static_cast<size_t>(kThreads * kFramesPerThread * 3);
    expect(total_count == expected, "mt total packet count matches");
    expect(unique_seqs.size() == expected, "mt all packet_seq nonces unique");
    expect(*unique_seqs.begin() == 1ULL && *unique_seqs.rbegin() == static_cast<uint64_t>(expected), "mt monotonic 1..N");
}

void test_endpoint_precheck_and_interleaved_streams() {
    using hive::stream::UdpMediaChannel;
    expect(UdpMediaChannel::can_bind_and_peer("127.0.0.1", "127.0.0.1", 5000, true), "loopback pair allowed");
    expect(UdpMediaChannel::can_bind_and_peer("0.0.0.0", "", 0, false), "receive-only wildcard allowed");
    expect(!UdpMediaChannel::can_bind_and_peer("127.0.0.1", "127.0.0.1", 0, true), "reject peer_ip with port 0");
    expect(!UdpMediaChannel::can_bind_and_peer("127.0.0.1", "", 5000, true), "reject empty peer_ip with port");
    expect(!UdpMediaChannel::can_bind_and_peer("127.0.0.1", "8.8.8.8", 5000, true), "reject public peer_ip");
    expect(!UdpMediaChannel::can_bind_and_peer("::", "127.0.0.1", 5000, true), "reject IPv6/IPv4 family mismatch");

    // Failed bind_local must not tear down an active socket or reset keys/send_seq_
    std::array<uint8_t, 32> key{};
    key.fill(0x5AU);
    UdpMediaChannel tx;
    uint16_t orig_port = 0;
    expect(tx.bind_local("127.0.0.1", 0, true, &orig_port), "initial bind_local");
    expect(tx.configure_keys(key.data(), 3U), "initial configure_keys");
    tx.set_stream_params(1200U, 2U);

    const std::vector<uint8_t> small = make_pattern(64U, 1U);
    std::vector<std::vector<uint8_t>> p1;
    expect(tx.seal_frame(hive::stream::StreamKind::kAudioOpus, 0U, small.data(), small.size(), 0U, nullptr, p1), "seal p1");
    const uint64_t seq1 = load64_be(p1[0].data() + 8);

    expect(!tx.bind_local("8.8.8.8", 0, true), "disallowed public bind_ip rejected");
    expect(tx.is_bound() && tx.bound_port() == orig_port, "live socket intact after failed bind_local");
    std::vector<std::vector<uint8_t>> p2;
    expect(tx.seal_frame(hive::stream::StreamKind::kAudioOpus, 0U, small.data(), small.size(), 0U, nullptr, p2), "seal p2");
    expect(load64_be(p2[0].data() + 8) == seq1 + 1ULL, "send_seq_ preserved after failed bind_local");

    // 12 interleaved single-shard audio/cursor frames must not evict an in-flight multi-shard video frame
    UdpMediaChannel rx;
    expect(rx.configure_keys(key.data(), 3U), "rx configure_keys");
    const std::vector<uint8_t> video = make_pattern(4800U, 11U);  // k=5, m=2 at 1200B MTU
    std::vector<std::vector<uint8_t>> video_pkts;
    expect(
        tx.seal_frame(hive::stream::StreamKind::kVideoMain, hive::stream::kFrameFlagKeyframe, video.data(), video.size(), 2U, nullptr, video_pkts),
        "seal multi-shard video frame"
    );
    expect(video_pkts.size() == 7U, "video frame has 5 data + 2 parity shards");

    // Deliver first 3 data shards of video frame
    for (size_t i = 0; i < 3U; ++i) {
        bool ready = false;
        hive::stream::AssembledFrame out;
        expect(rx.ingest_packet(video_pkts[i].data(), video_pkts[i].size(), ready, out), "ingest initial video shard");
        expect(!ready, "video frame not yet complete");
    }

    // Interleave 12 complete single-shard audio/cursor frames ahead of remaining video shards
    for (int i = 0; i < 12; ++i) {
        std::vector<std::vector<uint8_t>> tiny_pkts;
        const auto kind = (i % 2 == 0) ? hive::stream::StreamKind::kAudioOpus : hive::stream::StreamKind::kCursorSprite;
        expect(tx.seal_frame(kind, 0U, small.data(), small.size(), 0U, nullptr, tiny_pkts), "seal interleaved frame");
        bool ready = false;
        hive::stream::AssembledFrame out;
        expect(rx.ingest_packet(tiny_pkts[0].data(), tiny_pkts[0].size(), ready, out), "ingest interleaved frame");
        expect(ready && out.payload == small, "interleaved frame completed cleanly");
    }

    // Deliver 2 parity shards (dropping data shards 3 and 4) -> video frame must survive & FEC-recover!
    bool video_ready = false;
    hive::stream::AssembledFrame video_out;
    for (size_t i = 5U; i < 7U; ++i) {
        bool ready = false;
        expect(rx.ingest_packet(video_pkts[i].data(), video_pkts[i].size(), ready, video_out), "ingest parity video shard");
        if (ready) {
            video_ready = true;
        }
    }
    expect(video_ready, "in-flight video frame survived 12 interleaved audio/cursor frames");
    expect(video_out.recovered_via_fec && video_out.payload == video, "interleaved video FEC payload bit-exact");
}

}  // namespace

int main() {
    test_rs_fec();
    test_mtu_and_loopback();
    test_fec_recovery_tamper_replay_and_epoch();
    test_multithread_seal_unique_nonces();
    test_endpoint_precheck_and_interleaved_streams();

    if (failures > 0) {
        std::cerr << "hive_stream_tests FAILED (" << failures << " failures)\n";
        return 1;
    }
    std::cout << "hive_stream_tests PASSED\n";
    return 0;
}

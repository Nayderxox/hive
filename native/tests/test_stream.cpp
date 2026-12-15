#include "audio_codec.hpp"
#include "audio_pipeline.hpp"
#include "chroma444.hpp"
#include "dirty_tile_snap.hpp"
#include "media_packet.hpp"
#include "nal_format.hpp"
#include "qoi_codec.hpp"
#include "rs_fec.hpp"
#include "udp_media_channel.hpp"
#include "video_pipeline.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdlib>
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

void test_nal_format_and_chunking() {
    // 1. H.264 AVCC <-> Annex-B round-trip (4-byte and 3-byte start codes)
    const std::vector<uint8_t> h264_sps = {0x67U, 0x64U, 0x00U, 0x1FU, 0xACU, 0xD9U};
    const std::vector<uint8_t> h264_pps = {0x68U, 0xEEU, 0x3CU, 0x80U};
    const std::vector<uint8_t> h264_idr = {0x65U, 0x88U, 0x84U, 0x21U, 0xA0U, 0x11U, 0x22U};
    std::vector<uint8_t> h264_avcc;
    h264_avcc.push_back(0x00U);
    h264_avcc.push_back(0x00U);
    h264_avcc.push_back(0x00U);
    h264_avcc.push_back(static_cast<uint8_t>(h264_idr.size()));
    h264_avcc.insert(h264_avcc.end(), h264_idr.begin(), h264_idr.end());

    std::vector<uint8_t> annexb;
    expect(
        hive::stream::avcc_to_annexb(
            h264_avcc.data(),
            h264_avcc.size(),
            {h264_sps, h264_pps},
            true,
            annexb
        ),
        "H.264 avcc_to_annexb succeeds"
    );

    std::vector<std::vector<uint8_t>> parsed_ps;
    std::vector<uint8_t> parsed_avcc;
    expect(
        hive::stream::annexb_to_avcc(annexb.data(), annexb.size(), false, parsed_ps, parsed_avcc),
        "H.264 annexb_to_avcc succeeds"
    );
    expect(parsed_ps.size() == 2U && parsed_ps[0] == h264_sps && parsed_ps[1] == h264_pps, "H.264 SPS/PPS extracted");
    expect(parsed_avcc == h264_avcc, "H.264 AVCC round-trip exact");

    // 3-byte start codes mixed with 4-byte start codes
    std::vector<uint8_t> annexb_3b = {0x00U, 0x00U, 0x01U};
    annexb_3b.insert(annexb_3b.end(), h264_sps.begin(), h264_sps.end());
    annexb_3b.insert(annexb_3b.end(), {0x00U, 0x00U, 0x01U});
    annexb_3b.insert(annexb_3b.end(), h264_pps.begin(), h264_pps.end());
    annexb_3b.insert(annexb_3b.end(), {0x00U, 0x00U, 0x00U, 0x01U});
    annexb_3b.insert(annexb_3b.end(), h264_idr.begin(), h264_idr.end());
    expect(
        hive::stream::annexb_to_avcc(annexb_3b.data(), annexb_3b.size(), false, parsed_ps, parsed_avcc),
        "H.264 3-byte start code annexb_to_avcc succeeds"
    );
    expect(parsed_ps.size() == 2U && parsed_avcc == h264_avcc, "H.264 3-byte start code round-trip exact");

    // 2. HEVC HVCC <-> Annex-B round-trip
    const std::vector<uint8_t> hevc_vps = {0x40U, 0x01U, 0x0CU, 0x01U, 0xFFU};
    const std::vector<uint8_t> hevc_sps = {0x42U, 0x01U, 0x01U, 0x01U, 0x60U};
    const std::vector<uint8_t> hevc_pps = {0x44U, 0x01U, 0xC1U, 0x73U};
    const std::vector<uint8_t> hevc_idr = {0x26U, 0x01U, 0xAFU, 0x10U, 0x20U, 0x30U};
    std::vector<uint8_t> hevc_hvcc = {0x00U, 0x00U, 0x00U, static_cast<uint8_t>(hevc_idr.size())};
    hevc_hvcc.insert(hevc_hvcc.end(), hevc_idr.begin(), hevc_idr.end());

    std::vector<uint8_t> hevc_annexb;
    expect(
        hive::stream::avcc_to_annexb(
            hevc_hvcc.data(),
            hevc_hvcc.size(),
            {hevc_vps, hevc_sps, hevc_pps},
            true,
            hevc_annexb
        ),
        "HEVC avcc_to_annexb succeeds"
    );
    expect(
        hive::stream::annexb_to_avcc(hevc_annexb.data(), hevc_annexb.size(), true, parsed_ps, parsed_avcc),
        "HEVC annexb_to_avcc succeeds"
    );
    expect(
        parsed_ps.size() == 3U && parsed_ps[0] == hevc_vps && parsed_ps[1] == hevc_sps && parsed_ps[2] == hevc_pps,
        "HEVC VPS/SPS/PPS extracted"
    );
    expect(parsed_avcc == hevc_hvcc, "HEVC HVCC round-trip exact");

    // 3. Malformed / truncated inputs rejected
    const std::vector<uint8_t> truncated_avcc = {0x00U, 0x00U, 0x00U, 0x10U, 0x65U, 0x88U};
    expect(!hive::stream::avcc_to_annexb(truncated_avcc.data(), truncated_avcc.size(), {}, false, annexb), "reject truncated AVCC");
    const std::vector<uint8_t> zero_len_avcc = {0x00U, 0x00U, 0x00U, 0x00U};
    expect(!hive::stream::avcc_to_annexb(zero_len_avcc.data(), zero_len_avcc.size(), {}, false, annexb), "reject zero-len AVCC NAL");
    const std::vector<uint8_t> garbage = {0x11U, 0x22U, 0x33U, 0x44U, 0x55U};
    expect(!hive::stream::annexb_to_avcc(garbage.data(), garbage.size(), false, parsed_ps, parsed_avcc), "reject non-Annex-B garbage");
    const std::vector<uint8_t> empty_nal_annexb = {0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x01U, 0x65U};
    expect(!hive::stream::annexb_to_avcc(empty_nal_annexb.data(), empty_nal_annexb.size(), false, parsed_ps, parsed_avcc), "reject empty NAL");

    // 4. Multi-chunk VideoAccessUnitChunker + VideoAccessUnitAssembler for 150 KiB keyframe at 1200B MTU
    const std::vector<uint8_t> big_kf = make_pattern(150U * 1024U, 0x5AU);
    std::vector<hive::stream::VideoChunkFrame> chunks;
    expect(
        hive::stream::VideoAccessUnitChunker::chunk_access_unit(
            hive::stream::kWireCodecHevc,
            1920U,
            1080U,
            123456789ULL,
            true,
            big_kf.data(),
            big_kf.size(),
            1200U,
            chunks
        ),
        "chunk 150 KiB keyframe at 1200B MTU"
    );
    expect(chunks.size() == 3U, "150 KiB splits into 3 chunks at 1200B MTU (76780 B max each)");
    expect((chunks[0].frame_flags & hive::stream::kFrameFlagKeyframe) != 0U, "chunk 0 has keyframe flag");
    expect((chunks[0].frame_flags & hive::stream::kFrameFlagEndOfAccessUnit) == 0U, "chunk 0 lacks EOA flag");
    expect((chunks[1].frame_flags & hive::stream::kFrameFlagKeyframe) != 0U, "chunk 1 has keyframe flag");
    expect((chunks[1].frame_flags & hive::stream::kFrameFlagEndOfAccessUnit) == 0U, "chunk 1 lacks EOA flag");
    expect((chunks[2].frame_flags & hive::stream::kFrameFlagKeyframe) != 0U, "chunk 2 has keyframe flag");
    expect((chunks[2].frame_flags & hive::stream::kFrameFlagEndOfAccessUnit) != 0U, "final chunk has EOA flag");

    hive::stream::VideoAccessUnitAssembler assembler;
    bool au_ready = false;
    hive::stream::ReassembledAccessUnit out_au;
    for (size_t i = 0; i < chunks.size(); ++i) {
        hive::stream::AssembledFrame af;
        af.frame_id = static_cast<uint32_t>(i + 1U);
        af.kind = hive::stream::StreamKind::kVideoMain;
        af.flags = chunks[i].frame_flags;
        af.payload = chunks[i].payload;
        expect(assembler.ingest_frame(af, au_ready, out_au), "ingest chunk into AU assembler");
        if (i + 1U < chunks.size()) {
            expect(!au_ready, "AU not ready before final chunk");
        }
    }
    expect(au_ready, "AU ready after final chunk");
    expect(
        out_au.codec == hive::stream::kWireCodecHevc
            && out_au.width == 1920U
            && out_au.height == 1080U
            && out_au.pts_us == 123456789ULL
            && out_au.is_keyframe
            && out_au.annexb_bytes == big_kf,
        "150 KiB reassembled AU bit-exact"
    );
}

void test_platform_stream_capabilities_and_dry_run_codec() {
    const hive::stream::StreamCapabilities caps = hive::stream::probe_platform_stream_capabilities();
    expect(!caps.platform.empty(), "capabilities platform non-empty");
    expect(!caps.capture_backend.empty(), "capabilities capture_backend non-empty");
    expect(!caps.encoder_backend.empty(), "capabilities encoder_backend non-empty");
    expect(!caps.decoder_backend.empty(), "capabilities decoder_backend non-empty");

    uint8_t key[32];
    for (size_t i = 0; i < 32U; ++i) {
        key[i] = static_cast<uint8_t>(0x33U + i);
    }

    hive::stream::UdpMediaChannel tx_ch;
    hive::stream::UdpMediaChannel rx_ch;
    expect(tx_ch.configure_keys(key, 1U), "tx_ch configure_keys");
    expect(rx_ch.configure_keys(key, 1U), "rx_ch configure_keys");
    tx_ch.set_stream_params(1200U, 2U);
    rx_ch.set_stream_params(1200U, 2U);

    hive::stream::PlatformVideoPipeline rx_pipe;
    hive::stream::VideoPipelineConfig rx_cfg;
    rx_cfg.role = hive::stream::StreamRole::kReceiver;
    rx_cfg.codec = hive::stream::VideoCodec::kH264;
    rx_cfg.width = 320U;
    rx_cfg.height = 180U;
    rx_cfg.fps = 30U;
    rx_cfg.bitrate_kbps = 1000U;
    rx_cfg.dry_run = true;
    expect(rx_pipe.start(rx_cfg, nullptr, nullptr), "rx_pipe start");

    hive::stream::PlatformVideoPipeline tx_pipe;
    hive::stream::VideoPipelineConfig tx_cfg = rx_cfg;
    tx_cfg.role = hive::stream::StreamRole::kSender;

    auto on_encoded = [&](const hive::stream::EncodedAccessUnit& au) {
        std::vector<hive::stream::VideoChunkFrame> chunks;
        const uint8_t wire_codec = (au.codec == hive::stream::VideoCodec::kHevc)
            ? hive::stream::kWireCodecHevc
            : hive::stream::kWireCodecH264;
        if (!hive::stream::VideoAccessUnitChunker::chunk_access_unit(
                wire_codec,
                static_cast<uint16_t>(au.width),
                static_cast<uint16_t>(au.height),
                au.pts_us,
                au.is_keyframe,
                au.annexb_bytes.data(),
                au.annexb_bytes.size(),
                tx_ch.max_shard_bytes(),
                chunks)) {
            return;
        }
        for (const auto& chunk : chunks) {
            uint32_t fid = 0;
            std::vector<std::vector<uint8_t>> pkts;
            if (!tx_ch.seal_frame(
                    hive::stream::StreamKind::kVideoMain,
                    chunk.frame_flags,
                    chunk.payload.data(),
                    chunk.payload.size(),
                    2U,
                    &fid,
                    pkts)) {
                continue;
            }
            for (const auto& pkt : pkts) {
                bool ready = false;
                hive::stream::AssembledFrame af;
                if (rx_ch.ingest_packet(pkt.data(), pkt.size(), ready, af) && ready) {
                    (void)rx_pipe.on_network_frame(af);
                }
            }
        }
    };

    expect(tx_pipe.start(tx_cfg, on_encoded, nullptr), "tx_pipe dry_run start");

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
        if (rx_pipe.stats().frames_decoded >= 3ULL && tx_pipe.stats().frames_encoded >= 3ULL) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
    }

    tx_pipe.stop();
    rx_pipe.stop();

    const hive::stream::PipelineStats tx_st = tx_pipe.stats();
    const hive::stream::PipelineStats rx_st = rx_pipe.stats();
    expect(tx_st.frames_encoded >= 3ULL, "dry_run encoded >= 3 frames");
    expect(rx_st.frames_decoded >= 3ULL, "dry_run decoded >= 3 frames");
    expect(rx_st.last_decoded_width == 320U, "last_decoded_width == 320");
    expect(rx_st.last_decoded_height == 180U, "last_decoded_height == 180");
    expect(tx_st.encode_errors == 0ULL, "zero encode errors");
    expect(rx_st.decode_errors == 0ULL, "zero decode errors");
    expect(!tx_st.capturing && !rx_st.decoding, "pipelines cleanly stopped");
}

void test_qoi_codec() {
    using namespace hive::stream;

    // 1. Flat run (exercises QOI_OP_RUN including >62 pixel runs)
    {
        constexpr uint32_t w = 32U;
        constexpr uint32_t h = 16U;
        std::vector<uint8_t> flat(w * h * 4U);
        for (size_t i = 0; i < flat.size(); i += 4U) {
            flat[i + 0U] = 0x1EU;
            flat[i + 1U] = 0x1EU;
            flat[i + 2U] = 0x2EU;
            flat[i + 3U] = 0xFFU;
        }
        std::vector<uint8_t> encoded;
        expect(qoi_encode(flat.data(), w, h, 4U, 0U, encoded), "qoi encode flat");
        expect(encoded.size() < 64U, "qoi flat compresses tightly with QOI_OP_RUN");

        QoiImageDesc desc;
        std::vector<uint8_t> decoded;
        expect(qoi_decode(encoded.data(), encoded.size(), desc, decoded, 4U), "qoi decode flat");
        expect(desc.width == w && desc.height == h && desc.channels == 4U, "qoi flat desc matches");
        expect(decoded == flat, "qoi flat bit-exact");
    }

    // 2. Smooth gradient (exercises QOI_OP_DIFF and QOI_OP_LUMA)
    {
        constexpr uint32_t w = 64U;
        constexpr uint32_t h = 64U;
        std::vector<uint8_t> grad(w * h * 4U);
        for (uint32_t y = 0; y < h; ++y) {
            for (uint32_t x = 0; x < w; ++x) {
                const size_t off = (static_cast<size_t>(y) * w + x) * 4U;
                grad[off + 0U] = static_cast<uint8_t>(x * 4U);
                grad[off + 1U] = static_cast<uint8_t>(y * 4U);
                grad[off + 2U] = static_cast<uint8_t>((x + y) * 2U);
                grad[off + 3U] = 0xFFU;
            }
        }
        std::vector<uint8_t> encoded;
        expect(qoi_encode(grad.data(), w, h, 4U, 0U, encoded), "qoi encode gradient");
        QoiImageDesc desc;
        std::vector<uint8_t> decoded;
        expect(qoi_decode(encoded.data(), encoded.size(), desc, decoded, 4U), "qoi decode gradient");
        expect(decoded == grad, "qoi gradient bit-exact");
    }

    // 3. Noisy RGBA & RGB (exercises QOI_OP_RGB, QOI_OP_RGBA, QOI_OP_INDEX)
    {
        constexpr uint32_t w = 47U;
        constexpr uint32_t h = 29U;
        const std::vector<uint8_t> noisy_rgba = make_pattern(w * h * 4U, 0xA5U);
        std::vector<uint8_t> encoded;
        expect(qoi_encode(noisy_rgba.data(), w, h, 4U, 1U, encoded), "qoi encode noisy RGBA");
        QoiImageDesc desc;
        std::vector<uint8_t> decoded;
        expect(qoi_decode(encoded.data(), encoded.size(), desc, decoded, 4U), "qoi decode noisy RGBA");
        expect(desc.colorspace == 1U && decoded == noisy_rgba, "qoi noisy RGBA bit-exact");

        const std::vector<uint8_t> noisy_rgb = make_pattern(w * h * 3U, 0x3CU);
        expect(qoi_encode(noisy_rgb.data(), w, h, 3U, 0U, encoded), "qoi encode noisy RGB");
        expect(qoi_decode(encoded.data(), encoded.size(), desc, decoded, 3U), "qoi decode noisy RGB");
        expect(desc.channels == 3U && decoded == noisy_rgb, "qoi noisy RGB bit-exact");
    }

    // 4. 1x1 edge case
    {
        const std::array<uint8_t, 4> px = {0xDE, 0xAD, 0xBE, 0x7F};
        std::vector<uint8_t> encoded;
        expect(qoi_encode(px.data(), 1U, 1U, 4U, 0U, encoded), "qoi encode 1x1");
        QoiImageDesc desc;
        std::vector<uint8_t> decoded;
        expect(qoi_decode(encoded.data(), encoded.size(), desc, decoded, 4U), "qoi decode 1x1");
        expect(desc.width == 1U && desc.height == 1U && decoded.size() == 4U, "qoi 1x1 desc");
        expect(std::memcmp(decoded.data(), px.data(), 4U) == 0, "qoi 1x1 bit-exact");

        // 5. Reject bad magic, truncated, bad end marker, and oversized dimensions
        auto bad_magic = encoded;
        bad_magic[0] = 'X';
        expect(!qoi_decode(bad_magic.data(), bad_magic.size(), desc, decoded, 4U), "qoi reject bad magic");

        expect(!qoi_decode(encoded.data(), encoded.size() - 1U, desc, decoded, 4U), "qoi reject truncated");

        auto bad_end = encoded;
        bad_end.back() = 0x02U;
        expect(!qoi_decode(bad_end.data(), bad_end.size(), desc, decoded, 4U), "qoi reject bad end marker");

        auto oversized = encoded;
        oversized[4] = 0x00U;
        oversized[5] = 0x00U;
        oversized[6] = 0x10U;
        oversized[7] = 0x01U;  // width = 4097 > 4096
        expect(!qoi_decode(oversized.data(), oversized.size(), desc, decoded, 4U), "qoi reject oversized width");

        // 23-byte 4096x4096 payload (1 chunk byte can produce at most 62 pixels; must reject before allocating 64 MiB)
        const std::array<uint8_t, 23> tiny_4096 = {
            'q', 'o', 'i', 'f',
            0x00U, 0x00U, 0x10U, 0x00U,  // width = 4096
            0x00U, 0x00U, 0x10U, 0x00U,  // height = 4096
            0x04U, 0x00U,                // channels = 4, colorspace = 0
            0xFDU,                       // single QOI_OP_RUN(62)
            0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U
        };
        expect(!qoi_decode(tiny_4096.data(), tiny_4096.size(), desc, decoded, 4U), "qoi reject impossible 4096x4096 tiny stream");

        std::vector<uint8_t> dummy(16U, 0U);
        expect(!qoi_encode(dummy.data(), 0U, 1U, 4U, 0U, encoded), "qoi reject zero width");
        expect(!qoi_encode(dummy.data(), 4097U, 1U, 4U, 0U, encoded), "qoi reject width > 4096");
    }
}

void test_dirty_tile_32ms_snap() {
    using namespace hive::stream;

    constexpr uint32_t w = 128U;
    constexpr uint32_t h = 128U;
    constexpr uint32_t stride = w * 4U;

    std::vector<uint8_t> src_frame(static_cast<size_t>(stride) * h, 0x20U);
    for (size_t i = 3U; i < src_frame.size(); i += 4U) {
        src_frame[i] = 0xFFU;
    }

    DirtyTileSnapper snapper(32U);
    std::vector<EncodedDirtyTile> tiles;

    // Prime baseline & settle initial tiles so we isolate a single modified tile
    expect(snapper.process_frame(src_frame.data(), w, h, stride, 0ULL, tiles), "prime frame");
    expect(tiles.empty(), "no tiles emitted on initial frame");
    expect(snapper.process_frame(src_frame.data(), w, h, stride, 40000ULL, tiles), "settle baseline");
    expect(tiles.size() == 4U, "all 4 initial 64x64 tiles settled after 40ms");

    // Start receiver framebuffer with baseline pixels
    std::vector<uint8_t> rx_frame = src_frame;

    // Modify only tile (1, 0) => x=64..127, y=0..63 at t = 100ms
    for (uint32_t y = 4U; y < 60U; ++y) {
        for (uint32_t x = 68U; x < 124U; ++x) {
            const size_t off = (static_cast<size_t>(y) * w + x) * 4U;
            src_frame[off + 0U] = static_cast<uint8_t>((x * 3U) & 0xFFU);
            src_frame[off + 1U] = static_cast<uint8_t>((y * 5U) & 0xFFU);
            src_frame[off + 2U] = 0xEEU;
            src_frame[off + 3U] = 0xFFU;
        }
    }

    const uint64_t t0 = 100000ULL;
    expect(snapper.process_frame(src_frame.data(), w, h, stride, t0, tiles), "modified frame at t=0");
    expect(tiles.empty(), "no snap immediately on modification");

    // Identical frame at t + 16ms -> still below 32ms dwell threshold
    expect(snapper.process_frame(src_frame.data(), w, h, stride, t0 + 16000ULL, tiles), "identical at t+16ms");
    expect(tiles.empty(), "no snap at 16ms (< 32ms)");

    // Identical frame at t + 35ms -> emits lossless QOI tile for (64, 0, 64x64)
    expect(snapper.process_frame(src_frame.data(), w, h, stride, t0 + 35000ULL, tiles), "identical at t+35ms");
    expect(tiles.size() == 1U, "exactly 1 modified tile emitted at 35ms");
    expect(tiles[0].x == 64U && tiles[0].y == 0U && tiles[0].width == 64U && tiles[0].height == 64U, "tile coords match");

    // Subsequent static frame must not re-emit the already-snapped tile
    std::vector<EncodedDirtyTile> tiles_again;
    expect(snapper.process_frame(src_frame.data(), w, h, stride, t0 + 80000ULL, tiles_again), "static again");
    expect(tiles_again.empty(), "already-snapped static tile not re-emitted");

    // Decode wire packet and blit into receiver buffer -> bit-exact match with sender
    DecodedDirtyTile decoded;
    expect(decode_dirty_tile_packet(tiles[0].packet.data(), tiles[0].packet.size(), decoded), "decode dirty tile packet");
    expect(decoded.x == 64U && decoded.y == 0U && decoded.width == 64U && decoded.height == 64U, "decoded tile header matches");
    expect(decoded.pts_us == t0 + 35000ULL, "decoded pts_us matches");
    expect(blit_dirty_tile(decoded, rx_frame.data(), w, h, stride), "blit dirty tile");
    expect(rx_frame == src_frame, "receiver framebuffer bit-exact after QOI tile snap");
}

void test_dual_stream_444_text_fidelity() {
    using namespace hive::stream;

    constexpr uint32_t w = 64U;
    constexpr uint32_t h = 64U;
    constexpr uint32_t stride = w * 4U;

    // Dark IDE background (#1E1E24) with 1px bright-red (#FF2020) and 1px bright-blue (#2080FF) stripes
    std::vector<uint8_t> src(static_cast<size_t>(stride) * h);
    for (uint32_t y = 0; y < h; ++y) {
        for (uint32_t x = 0; x < w; ++x) {
            const size_t off = (static_cast<size_t>(y) * w + x) * 4U;
            uint8_t r = 0x1EU;
            uint8_t g = 0x1EU;
            uint8_t b = 0x24U;
            if ((x % 4U) == 1U && y >= 8U && y < 56U) {
                // 1px vertical bright-red text stroke on odd column (worst case for 4:2:0)
                r = 0xFFU;
                g = 0x20U;
                b = 0x20U;
            } else if ((y % 4U) == 3U && x >= 8U && x < 56U) {
                // 1px horizontal bright-blue text stroke on odd row (worst case for 4:2:0)
                r = 0x20U;
                g = 0x80U;
                b = 0xFFU;
            }
            src[off + 0U] = r;
            src[off + 1U] = g;
            src[off + 2U] = b;
            src[off + 3U] = 0xFFU;
        }
    }

    DualStream420Frame dual;
    expect(pack_rgb_to_dual_420(src.data(), w, h, stride, 4U, dual), "pack_rgb_to_dual_420 succeeds");

    std::vector<uint8_t> recon_444;
    std::vector<uint8_t> recon_420;
    expect(reconstruct_dual_420_to_rgb(dual, 4U, recon_444), "reconstruct_dual_420_to_rgb succeeds");
    expect(reconstruct_single_420_to_rgb(dual.main_420, 4U, recon_420), "reconstruct_single_420_to_rgb succeeds");

    int max_err_444 = 0;
    int max_err_420 = 0;
    double sum_err_444 = 0.0;
    double sum_err_420 = 0.0;
    const size_t pixel_count = static_cast<size_t>(w) * h;

    for (size_t i = 0; i < pixel_count; ++i) {
        for (size_t c = 0; c < 3U; ++c) {
            const int orig = static_cast<int>(src[i * 4U + c]);
            const int e444 = std::abs(orig - static_cast<int>(recon_444[i * 4U + c]));
            const int e420 = std::abs(orig - static_cast<int>(recon_420[i * 4U + c]));
            max_err_444 = std::max(max_err_444, e444);
            max_err_420 = std::max(max_err_420, e420);
            sum_err_444 += static_cast<double>(e444);
            sum_err_420 += static_cast<double>(e420);
        }
    }

    const double mean_err_444 = sum_err_444 / static_cast<double>(pixel_count * 3U);
    const double mean_err_420 = sum_err_420 / static_cast<double>(pixel_count * 3U);

    // Dual-stream 4:4:4 has near-lossless per-pixel accuracy (<= 2 LSB rounding error)
    expect(max_err_444 <= 2, "dual-stream 4:4:4 max channel error <= 2");
    expect(mean_err_444 < 1.0, "dual-stream 4:4:4 mean channel error < 1.0");
    // Naive 4:2:0 suffers severe color bleed on 1px colored text stripes
    expect(max_err_420 > 80, "naive 4:2:0 shows severe 1px chroma bleed");
    expect(mean_err_444 * 10.0 < mean_err_420, "dual-stream 4:4:4 mean error >10x better than 4:2:0");
}

void test_audio_ima_adpcm_and_jitter_buffer() {
    using namespace hive::stream;

    // 1. 10 ms 48 kHz stereo 440 Hz sine round-trip via IMA-ADPCM (~4:1 compression, <= 512 B)
    std::vector<int16_t> sine_pcm;
    detail::fill_dry_run_sine_pcm16(48000U, 2U, 480U, 0ULL, sine_pcm);
    expect(sine_pcm.size() == 960U, "10 ms stereo 48 kHz = 960 int16 samples");

    AudioFrameHeader hdr;
    hdr.codec_id = kAudioWireCodecImaAdpcm;
    hdr.channels = 2U;
    hdr.sample_rate_hz = 48000U;
    hdr.frame_samples = 480U;
    hdr.flags = kAudioFlagDryRun;
    hdr.pts_us = 10000ULL;

    ImaAdpcmState enc_state;
    std::vector<uint8_t> wire_pkt;
    expect(
        encode_audio_frame(hdr, sine_pcm.data(), sine_pcm.size(), wire_pkt, &enc_state),
        "IMA-ADPCM encode 10ms stereo sine"
    );
    expect(wire_pkt.size() == kAudioFrameHeaderLen + 488U, "IMA-ADPCM 480 stereo payload is 488 B (+16 B header = 504 B)");
    expect(wire_pkt.size() <= 512U, "IMA-ADPCM packet fits <= 512 B single UDP shard");

    DecodedAudioFrame decoded;
    expect(decode_audio_frame(wire_pkt.data(), wire_pkt.size(), decoded), "IMA-ADPCM decode succeeds");
    expect(
        decoded.header.codec_id == kAudioWireCodecImaAdpcm
            && decoded.header.channels == 2U
            && decoded.header.sample_rate_hz == 48000U
            && decoded.header.frame_samples == 480U
            && decoded.header.pts_us == 10000ULL
            && decoded.pcm.size() == 960U,
        "IMA-ADPCM decoded header & sample count match"
    );

    double sig_pow = 0.0;
    double err_pow = 0.0;
    int max_abs_err = 0;
    for (size_t i = 0; i < sine_pcm.size(); ++i) {
        const double s = static_cast<double>(sine_pcm[i]);
        const double e = s - static_cast<double>(decoded.pcm[i]);
        sig_pow += s * s;
        err_pow += e * e;
        max_abs_err = std::max(max_abs_err, std::abs(static_cast<int>(sine_pcm[i]) - static_cast<int>(decoded.pcm[i])));
    }
    const double snr_db = 10.0 * std::log10(sig_pow / std::max(err_pow, 1.0));
    expect(snr_db > 25.0, "IMA-ADPCM 440 Hz sine SNR > 25 dB");
    expect(max_abs_err < 2500, "IMA-ADPCM max sample error bounded");

    // 2. PCM16 passthrough & DTX silence
    AudioFrameHeader pcm_hdr = hdr;
    pcm_hdr.codec_id = kAudioWireCodecPcm16;
    std::vector<uint8_t> pcm_pkt;
    expect(encode_audio_frame(pcm_hdr, sine_pcm.data(), sine_pcm.size(), pcm_pkt), "PCM16 encode succeeds");
    DecodedAudioFrame pcm_dec;
    expect(decode_audio_frame(pcm_pkt.data(), pcm_pkt.size(), pcm_dec), "PCM16 decode succeeds");
    expect(pcm_dec.pcm == sine_pcm, "PCM16 round-trip bit-exact");

    AudioFrameHeader dtx_hdr = hdr;
    dtx_hdr.flags = kAudioFlagSilenceDtx;
    std::vector<uint8_t> dtx_pkt;
    expect(encode_audio_frame(dtx_hdr, nullptr, 0U, dtx_pkt), "DTX silence encode succeeds");
    expect(dtx_pkt.size() == kAudioFrameHeaderLen, "DTX silence packet is 16 B header only");
    DecodedAudioFrame dtx_dec;
    expect(decode_audio_frame(dtx_pkt.data(), dtx_pkt.size(), dtx_dec), "DTX silence decode succeeds");
    expect(dtx_dec.pcm.size() == 960U && dtx_dec.pcm[0] == 0 && dtx_dec.pcm[959] == 0, "DTX decodes to silence");

    // 3. Malformed / truncated packet rejection
    expect(!decode_audio_frame(wire_pkt.data(), 10U, decoded), "reject truncated audio header");
    expect(!decode_audio_frame(wire_pkt.data(), wire_pkt.size() - 1U, decoded), "reject truncated ADPCM payload");
    auto bad_codec = wire_pkt;
    bad_codec[0] = 99U;
    expect(!decode_audio_frame(bad_codec.data(), bad_codec.size(), decoded), "reject unknown codec_id");
    auto bad_step = wire_pkt;
    bad_step[kAudioFrameHeaderLen + 2U] = 95U;  // > 88
    expect(!decode_audio_frame(bad_step.data(), bad_step.size(), decoded), "reject out-of-range ADPCM step_index");

    // 4. AudioJitterBuffer: reorder, late drop, overflow drop, underrun fade-to-zero
    AudioJitterBuffer jb(2U, 4U, 2U, 480U);
    auto make_frame = [](uint64_t pts, int16_t val) {
        DecodedAudioFrame f;
        f.header.codec_id = kAudioWireCodecPcm16;
        f.header.channels = 2U;
        f.header.sample_rate_hz = 48000U;
        f.header.frame_samples = 480U;
        f.header.pts_us = pts;
        f.pcm.assign(960U, val);
        return f;
    };

    expect(jb.push(make_frame(20000ULL, 2000)), "jb push pts=20000");
    expect(jb.push(make_frame(10000ULL, 1000)), "jb push out-of-order pts=10000");
    expect(jb.push(make_frame(30000ULL, 3000)), "jb push pts=30000");

    std::vector<int16_t> popped;
    uint64_t popped_pts = 0ULL;
    expect(jb.pop(popped, &popped_pts) && popped_pts == 10000ULL && popped[0] == 1000, "jb pops 10000 first");
    expect(jb.pop(popped, &popped_pts) && popped_pts == 20000ULL && popped[0] == 2000, "jb pops 20000 second");

    // Late frame (pts <= last popped 20000) must be dropped
    expect(!jb.push(make_frame(15000ULL, 1500)), "jb drops late frame");
    expect(jb.jitter_drops() == 1ULL, "jb jitter_drops == 1 after late frame");

    expect(jb.pop(popped, &popped_pts) && popped_pts == 30000ULL && popped[0] == 3000, "jb pops 30000 third");

    // Underrun produces smooth fade-to-zero concealment (starts below 3000, ends at 0)
    expect(!jb.pop(popped, &popped_pts), "jb underrun returns false");
    expect(popped.size() == 960U, "jb concealment frame has 960 samples");
    expect(popped[0] > 0 && popped[0] < 3000, "jb concealment starts smoothly below last sample");
    expect(popped.back() == 0, "jb concealment fades to zero");
    expect(!jb.pop(popped, &popped_pts), "jb second underrun returns false");
    expect(popped[0] == 0 && popped.back() == 0, "jb subsequent underrun is pure silence");

    // Overflow drops oldest frame when exceeding max_capacity (4)
    const uint64_t drops_before = jb.jitter_drops();
    for (uint64_t i = 4U; i <= 9U; ++i) {
        (void)jb.push(make_frame(i * 10000ULL, static_cast<int16_t>(i * 100)));
    }
    expect(jb.size() == 4U, "jb capped at max_capacity 4");
    expect(jb.jitter_drops() == drops_before + 2ULL, "jb overflow incremented jitter_drops by 2");
}

void test_audio_pipeline_dry_run_loopback() {
    using namespace hive::stream;

    uint8_t key[32];
    for (size_t i = 0; i < 32U; ++i) {
        key[i] = static_cast<uint8_t>(0x61U + i);
    }

    UdpMediaChannel rx_ch;
    UdpMediaChannel tx_ch;
    uint16_t rx_port = 0U;
    expect(rx_ch.bind_local("127.0.0.1", 0U, true, &rx_port) && rx_port > 0U, "audio rx_ch bind loopback");
    expect(rx_ch.configure_keys(key, 1U), "audio rx_ch configure_keys");
    expect(tx_ch.bind_local("127.0.0.1", 0U, true), "audio tx_ch bind loopback");
    expect(tx_ch.set_peer("127.0.0.1", rx_port, true), "audio tx_ch set_peer");
    expect(tx_ch.configure_keys(key, 1U), "audio tx_ch configure_keys");

    PlatformAudioPipeline rx_audio;
    PlatformAudioPipeline tx_audio;

    rx_audio.set_route(AudioRouteMode::kFollowFocus, "mac-studio", false);

    AudioPipelineConfig rx_cfg;
    rx_cfg.role = AudioRole::kPlayback;
    rx_cfg.codec = AudioCodecId::kImaAdpcm;
    rx_cfg.sample_rate = 48000U;
    rx_cfg.channels = 2U;
    rx_cfg.frame_ms = 10U;
    rx_cfg.dry_run = true;
    expect(rx_audio.start(rx_cfg, nullptr), "rx_audio start playback dry_run");

    AudioPipelineConfig tx_cfg = rx_cfg;
    tx_cfg.role = AudioRole::kCapture;
    expect(tx_audio.start(tx_cfg, &tx_ch), "tx_audio start capture dry_run");

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline) {
        bool ready = false;
        AssembledFrame af;
        while (rx_ch.recv_packet(ready, af)) {
            if (ready && af.kind == StreamKind::kAudioOpus) {
                (void)rx_audio.on_network_frame(af);
            }
            ready = false;
        }
        if (rx_audio.stats().frames_decoded >= 5ULL && tx_audio.stats().frames_sent >= 5ULL) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    const AudioPipelineStats rx_mid = rx_audio.stats();
    expect(rx_mid.route_mode == AudioRouteMode::kFollowFocus, "rx route_mode is follow_focus");
    expect(rx_mid.active_node_id == "mac-studio", "rx active_node_id is mac-studio");
    expect(!rx_mid.muted, "rx not muted initially");

    rx_audio.set_route(AudioRouteMode::kPinned, "win-rig", true);
    const AudioPipelineStats rx_switched = rx_audio.stats();
    expect(rx_switched.route_mode == AudioRouteMode::kPinned, "rx route switched to pinned");
    expect(rx_switched.active_node_id == "win-rig", "rx active_node_id switched to win-rig");
    expect(rx_switched.muted, "rx muted after route switch");

    tx_audio.stop();
    rx_audio.stop();

    const AudioPipelineStats tx_st = tx_audio.stats();
    const AudioPipelineStats rx_st = rx_audio.stats();
    expect(tx_st.frames_sent >= 5ULL, "audio tx sent >= 5 encrypted 10ms frames");
    expect(rx_st.frames_decoded >= 5ULL, "audio rx decoded >= 5 encrypted 10ms frames");
    expect(rx_st.decode_errors == 0ULL, "audio rx zero decode errors");
    expect(!tx_st.capturing && !rx_st.playing, "audio pipelines cleanly stopped");
    expect(!tx_st.backend.empty() && !rx_st.backend.empty(), "audio backend names reported");
}

}  // namespace

int main() {
    test_rs_fec();
    test_mtu_and_loopback();
    test_fec_recovery_tamper_replay_and_epoch();
    test_multithread_seal_unique_nonces();
    test_endpoint_precheck_and_interleaved_streams();
    test_nal_format_and_chunking();
    test_platform_stream_capabilities_and_dry_run_codec();
    test_qoi_codec();
    test_dirty_tile_32ms_snap();
    test_dual_stream_444_text_fidelity();
    test_audio_ima_adpcm_and_jitter_buffer();
    test_audio_pipeline_dry_run_loopback();

    if (failures > 0) {
        std::cerr << "hive_stream_tests FAILED (" << failures << " failures)\n";
        return 1;
    }
    std::cout << "hive_stream_tests PASSED\n";
    return 0;
}

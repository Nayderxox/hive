#include "media_packet.hpp"

#include <algorithm>
#include <cstring>

namespace hive::stream {

namespace {

inline void store16_be(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[1] = static_cast<uint8_t>(v & 0xFFU);
}

inline uint16_t load16_be(const uint8_t* p) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(p[0]) << 8U) | static_cast<uint16_t>(p[1])
    );
}

inline void store32_be(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
}

inline uint32_t load32_be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24U)
        | (static_cast<uint32_t>(p[1]) << 16U)
        | (static_cast<uint32_t>(p[2]) << 8U)
        | static_cast<uint32_t>(p[3]);
}

inline void store64_be(uint8_t* p, uint64_t v) {
    for (size_t i = 0; i < 8U; ++i) {
        p[i] = static_cast<uint8_t>((v >> ((7U - i) * 8U)) & 0xFFU);
    }
}

inline uint64_t load64_be(const uint8_t* p) {
    uint64_t v = 0;
    for (size_t i = 0; i < 8U; ++i) {
        v = (v << 8U) | static_cast<uint64_t>(p[i]);
    }
    return v;
}

}  // namespace

void encode_media_header(const MediaPacketHeader& hdr, uint8_t out[kMediaHeaderLen]) {
    store32_be(out + 0, kUdpMediaMagic);
    store32_be(out + 4, hdr.session_epoch);
    store64_be(out + 8, hdr.packet_seq);
    store32_be(out + 16, hdr.frame_id);
    store16_be(out + 20, hdr.shard_idx);
    out[22] = hdr.data_shards;
    out[23] = hdr.parity_shards;
    out[24] = static_cast<uint8_t>(hdr.stream_kind);
    out[25] = hdr.frame_flags;
    store16_be(out + 26, hdr.shard_len);
}

bool decode_media_header(const uint8_t in[kMediaHeaderLen], MediaPacketHeader& out) {
    if (in == nullptr) {
        return false;
    }
    if (load32_be(in + 0) != kUdpMediaMagic) {
        return false;
    }
    const uint8_t k = in[22];
    const uint8_t m = in[23];
    if (k < 1U || k > kMaxDataShards || m > kMaxParityShards) {
        return false;
    }
    const uint16_t shard_idx = load16_be(in + 20);
    if (shard_idx >= static_cast<uint16_t>(k) + static_cast<uint16_t>(m)) {
        return false;
    }
    const uint8_t kind_raw = in[24];
    if (!is_valid_stream_kind(kind_raw)) {
        return false;
    }
    const uint16_t shard_len = load16_be(in + 26);
    if (shard_len < 1U || shard_len > kMaxShardBytes) {
        return false;
    }

    out.session_epoch = load32_be(in + 4);
    out.packet_seq = load64_be(in + 8);
    out.frame_id = load32_be(in + 16);
    out.shard_idx = shard_idx;
    out.data_shards = k;
    out.parity_shards = m;
    out.stream_kind = static_cast<StreamKind>(kind_raw);
    out.frame_flags = in[25];
    out.shard_len = shard_len;
    return true;
}

void FrameReassembler::reset() {
    slots_.clear();
    completed_ids_.fill(0U);
    completed_count_ = 0;
    completed_head_ = 0;
    has_highest_frame_id_ = false;
    highest_frame_id_ = 0;
}

bool FrameReassembler::is_completed(uint32_t frame_id) const {
    for (size_t i = 0; i < completed_count_; ++i) {
        if (completed_ids_[i] == frame_id) {
            return true;
        }
    }
    return false;
}

void FrameReassembler::mark_completed(uint32_t frame_id) {
    completed_ids_[completed_head_] = frame_id;
    completed_head_ = (completed_head_ + 1U) % kCompletedWindowSize;
    if (completed_count_ < kCompletedWindowSize) {
        ++completed_count_;
    }
}

bool FrameReassembler::ingest_shard(
    const MediaPacketHeader& hdr,
    const uint8_t* shard_data,
    size_t shard_data_len,
    bool& out_frame_ready,
    AssembledFrame& out_frame
) {
    out_frame_ready = false;

    if (shard_data == nullptr || shard_data_len != hdr.shard_len) {
        return false;
    }
    if (hdr.data_shards < 1U || hdr.data_shards > kMaxDataShards
        || hdr.parity_shards > kMaxParityShards
        || hdr.shard_idx >= static_cast<uint16_t>(hdr.data_shards) + static_cast<uint16_t>(hdr.parity_shards)
        || hdr.shard_len < 1U || hdr.shard_len > kMaxShardBytes
        || !is_valid_stream_kind(static_cast<uint8_t>(hdr.stream_kind))) {
        return false;
    }

    if (is_completed(hdr.frame_id)) {
        return true;
    }

    if (has_highest_frame_id_
        && highest_frame_id_ > kMaxFrameAdvance
        && hdr.frame_id < highest_frame_id_ - kMaxFrameAdvance) {
        return true;
    }

    if (!has_highest_frame_id_ || hdr.frame_id > highest_frame_id_) {
        highest_frame_id_ = hdr.frame_id;
        has_highest_frame_id_ = true;
        if (highest_frame_id_ > kMaxFrameAdvance) {
            const uint32_t min_keep = highest_frame_id_ - kMaxFrameAdvance;
            auto it = slots_.begin();
            while (it != slots_.end()) {
                if (it->frame_id < min_keep) {
                    ++frames_dropped_incomplete_;
                    it = slots_.erase(it);
                } else {
                    ++it;
                }
            }
        }
    }

    auto slot_it = std::find_if(slots_.begin(), slots_.end(), [&](const FrameSlot& s) {
        return s.frame_id == hdr.frame_id;
    });

    if (slot_it == slots_.end()) {
        if (slots_.size() >= kMaxInFlightFrames) {
            auto oldest_it = std::min_element(slots_.begin(), slots_.end(), [](const FrameSlot& a, const FrameSlot& b) {
                return a.frame_id < b.frame_id;
            });
            if (oldest_it != slots_.end()) {
                slots_.erase(oldest_it);
                ++frames_dropped_incomplete_;
            }
        }

        FrameSlot slot;
        slot.frame_id = hdr.frame_id;
        slot.data_shards = hdr.data_shards;
        slot.parity_shards = hdr.parity_shards;
        slot.shard_len = hdr.shard_len;
        slot.stream_kind = hdr.stream_kind;
        slot.frame_flags = hdr.frame_flags;
        slot.received_count = 0;
        const size_t total_shards = static_cast<size_t>(hdr.data_shards) + static_cast<size_t>(hdr.parity_shards);
        slot.shards.resize(total_shards);
        for (size_t i = 0; i < total_shards; ++i) {
            slot.shards[i].resize(hdr.shard_len, 0U);
        }
        slots_.push_back(std::move(slot));
        slot_it = std::prev(slots_.end());
    } else {
        if (slot_it->data_shards != hdr.data_shards
            || slot_it->parity_shards != hdr.parity_shards
            || slot_it->shard_len != hdr.shard_len
            || slot_it->stream_kind != hdr.stream_kind) {
            return false;
        }
    }

    if (slot_it->present[hdr.shard_idx]) {
        return true;
    }

    std::memcpy(slot_it->shards[hdr.shard_idx].data(), shard_data, hdr.shard_len);
    slot_it->present[hdr.shard_idx] = true;
    slot_it->frame_flags = static_cast<uint8_t>(slot_it->frame_flags | hdr.frame_flags);
    ++slot_it->received_count;

    if (slot_it->received_count < slot_it->data_shards) {
        return true;
    }

    // Frame has enough shards to reconstruct.
    FrameSlot completed = std::move(*slot_it);
    slots_.erase(slot_it);

    bool recovered_via_fec = false;
    for (uint8_t j = 0; j < completed.data_shards; ++j) {
        if (!completed.present[j]) {
            recovered_via_fec = true;
            break;
        }
    }

    const size_t total_shards = static_cast<size_t>(completed.data_shards) + static_cast<size_t>(completed.parity_shards);
    std::array<uint8_t*, kMaxDataShards + kMaxParityShards> shard_ptrs{};
    for (size_t i = 0; i < total_shards; ++i) {
        shard_ptrs[i] = completed.shards[i].data();
    }

    if (!reconstruct_data(
            shard_ptrs.data(),
            completed.present.data(),
            completed.data_shards,
            completed.parity_shards,
            completed.shard_len)) {
        ++frames_dropped_incomplete_;
        return false;
    }

    const size_t capacity = static_cast<size_t>(completed.data_shards) * static_cast<size_t>(completed.shard_len);
    if (capacity < 4U) {
        ++frames_dropped_incomplete_;
        return false;
    }

    uint8_t len_bytes[4]{};
    for (size_t i = 0; i < 4U; ++i) {
        const size_t s_idx = i / completed.shard_len;
        const size_t s_off = i % completed.shard_len;
        len_bytes[i] = completed.shards[s_idx][s_off];
    }
    const uint32_t orig_frame_len = load32_be(len_bytes);
    if (orig_frame_len == 0U || orig_frame_len > capacity - 4U || orig_frame_len > kMaxFrameBytes) {
        ++frames_dropped_incomplete_;
        return false;
    }

    out_frame.frame_id = completed.frame_id;
    out_frame.kind = completed.stream_kind;
    out_frame.flags = completed.frame_flags;
    out_frame.recovered_via_fec = recovered_via_fec;
    out_frame.payload.resize(orig_frame_len);

    size_t remaining = orig_frame_len;
    size_t logical_pos = 4U;
    size_t dst_pos = 0U;
    while (remaining > 0U) {
        const size_t s_idx = logical_pos / completed.shard_len;
        const size_t s_off = logical_pos % completed.shard_len;
        const size_t chunk = std::min(remaining, static_cast<size_t>(completed.shard_len) - s_off);
        std::memcpy(out_frame.payload.data() + dst_pos, completed.shards[s_idx].data() + s_off, chunk);
        dst_pos += chunk;
        logical_pos += chunk;
        remaining -= chunk;
    }

    mark_completed(completed.frame_id);
    out_frame_ready = true;
    return true;
}

}  // namespace hive::stream

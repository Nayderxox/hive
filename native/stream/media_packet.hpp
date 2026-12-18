#pragma once

#include "rs_fec.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace hive::stream {

inline constexpr uint32_t kUdpMediaMagic = 0x484D4544U;  // "HMED"
inline constexpr size_t kMediaHeaderLen = 28;
inline constexpr size_t kMediaTagLen = 16;
inline constexpr size_t kMaxFrameBytes = 256U * 1024U;

inline constexpr uint8_t kFrameFlagKeyframe = 0x01U;
inline constexpr uint8_t kFrameFlagEndOfAccessUnit = 0x02U;

enum class StreamKind : uint8_t {
    kVideoMain = 1,
    kVideoChroma444 = 2,
    kDirtyTileQoi = 3,
    kCursorSprite = 4,
    kAudioOpus = 5,
};

inline bool is_valid_stream_kind(uint8_t kind) {
    return kind >= static_cast<uint8_t>(StreamKind::kVideoMain)
        && kind <= static_cast<uint8_t>(StreamKind::kAudioOpus);
}

struct MediaPacketHeader {
    uint32_t session_epoch = 0;
    uint64_t packet_seq = 0;
    uint32_t frame_id = 0;
    uint16_t shard_idx = 0;
    uint8_t data_shards = 0;
    uint8_t parity_shards = 0;
    StreamKind stream_kind = StreamKind::kVideoMain;
    uint8_t frame_flags = 0;
    uint16_t shard_len = 0;
};

struct AssembledFrame {
    uint32_t frame_id = 0;
    StreamKind kind = StreamKind::kVideoMain;
    uint8_t flags = 0;
    bool recovered_via_fec = false;
    std::vector<uint8_t> payload;
};

void encode_media_header(const MediaPacketHeader& hdr, uint8_t out[kMediaHeaderLen]);
bool decode_media_header(const uint8_t in[kMediaHeaderLen], MediaPacketHeader& out);

class FrameReassembler {
public:
    static constexpr size_t kMaxInFlightFrames = 8;
    static constexpr size_t kCompletedWindowSize = 32;
    static constexpr uint32_t kMaxFrameAdvance = 32;

    void reset();

    // Ingests a decrypted shard.
    // Returns false if the shard is malformed or inconsistent with existing frame metadata.
    // Returns true if accepted (or silently ignored as duplicate/already-completed);
    // sets out_frame_ready = true and populates out_frame when a frame completes.
    bool ingest_shard(
        const MediaPacketHeader& hdr,
        const uint8_t* shard_data,
        size_t shard_data_len,
        bool& out_frame_ready,
        AssembledFrame& out_frame
    );

    uint64_t frames_dropped_incomplete() const {
        return frames_dropped_incomplete_;
    }

private:
    struct FrameSlot {
        uint32_t frame_id = 0;
        uint8_t data_shards = 0;
        uint8_t parity_shards = 0;
        uint16_t shard_len = 0;
        StreamKind stream_kind = StreamKind::kVideoMain;
        uint8_t frame_flags = 0;
        uint16_t received_count = 0;
        std::vector<std::vector<uint8_t>> shards;
        std::array<bool, kMaxDataShards + kMaxParityShards> present{};
    };

    bool is_completed(uint32_t frame_id) const;
    void mark_completed(uint32_t frame_id);

    std::vector<FrameSlot> slots_;
    std::array<uint32_t, kCompletedWindowSize> completed_ids_{};
    size_t completed_count_ = 0;
    size_t completed_head_ = 0;
    bool has_highest_frame_id_ = false;
    uint32_t highest_frame_id_ = 0;
    uint64_t frames_dropped_incomplete_ = 0;
};

}  // namespace hive::stream

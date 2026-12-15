#pragma once

#include "media_packet.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace hive::stream {

inline constexpr size_t kVideoChunkHeaderLen = 16;
inline constexpr size_t kMaxAccessUnitBytes = 2U * 1024U * 1024U;
inline constexpr uint8_t kWireCodecH264 = 1U;
inline constexpr uint8_t kWireCodecHevc = 2U;

struct VideoChunkHeader {
    uint8_t codec = kWireCodecH264;
    uint8_t reserved_flags = 0;
    uint16_t width = 0;
    uint16_t height = 0;
    uint16_t chunk_idx = 0;
    uint64_t pts_us = 0;
};

struct VideoChunkFrame {
    uint8_t frame_flags = 0;
    std::vector<uint8_t> payload;
};

struct ReassembledAccessUnit {
    uint8_t codec = kWireCodecH264;
    uint16_t width = 0;
    uint16_t height = 0;
    uint64_t pts_us = 0;
    bool is_keyframe = false;
    std::vector<uint8_t> annexb_bytes;
};

// Converts 4-byte big-endian length-prefixed AVCC/HVCC NAL units into an Annex-B
// (00 00 00 01) byte stream, optionally prepending parameter sets (SPS/PPS or VPS/SPS/PPS).
bool avcc_to_annexb(
    const uint8_t* data,
    size_t len,
    const std::vector<std::vector<uint8_t>>& param_sets,
    bool prepend_param_sets,
    std::vector<uint8_t>& out
);

// Parses 3-byte (00 00 01) and 4-byte (00 00 00 01) Annex-B byte streams, extracting
// parameter-set NALs (H.264 types 7/8; HEVC types 32/33/34) and emitting 4-byte BE
// length-prefixed VCL NALs into out_avcc.
bool annexb_to_avcc(
    const uint8_t* data,
    size_t len,
    bool is_hevc,
    std::vector<std::vector<uint8_t>>& out_vps_sps_pps,
    std::vector<uint8_t>& out_avcc
);

void encode_video_chunk_header(const VideoChunkHeader& hdr, uint8_t out[kVideoChunkHeaderLen]);
bool decode_video_chunk_header(const uint8_t in[kVideoChunkHeaderLen], VideoChunkHeader& out);

class VideoAccessUnitChunker {
public:
    static size_t max_chunk_payload_bytes(uint16_t max_shard_bytes);

    static bool chunk_access_unit(
        uint8_t codec,
        uint16_t width,
        uint16_t height,
        uint64_t pts_us,
        bool is_keyframe,
        const uint8_t* annexb_data,
        size_t annexb_len,
        uint16_t max_shard_bytes,
        std::vector<VideoChunkFrame>& out_chunks
    );
};

class VideoAccessUnitAssembler {
public:
    void reset();

    bool ingest_frame(
        const AssembledFrame& frame,
        bool& out_au_ready,
        ReassembledAccessUnit& out_au
    );

private:
    bool active_ = false;
    uint8_t codec_ = kWireCodecH264;
    uint16_t width_ = 0;
    uint16_t height_ = 0;
    uint64_t pts_us_ = 0;
    uint16_t expected_chunk_idx_ = 0;
    bool is_keyframe_ = false;
    std::vector<uint8_t> buffer_;
};

}  // namespace hive::stream

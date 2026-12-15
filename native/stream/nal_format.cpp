#include "nal_format.hpp"
#include "rs_fec.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

namespace hive::stream {

namespace {

inline void store16_be(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[1] = static_cast<uint8_t>(v & 0xFFU);
}

inline void store32_be(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
}

inline void store64_be(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[7 - i] = static_cast<uint8_t>((v >> static_cast<unsigned>(i * 8)) & 0xFFU);
    }
}

inline uint16_t load16_be(const uint8_t* p) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(p[0]) << 8U) | static_cast<uint16_t>(p[1])
    );
}

inline uint32_t load32_be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24U)
        | (static_cast<uint32_t>(p[1]) << 16U)
        | (static_cast<uint32_t>(p[2]) << 8U)
        | static_cast<uint32_t>(p[3]);
}

inline uint64_t load64_be(const uint8_t* p) {
    uint64_t v = 0;
    for (size_t i = 0; i < 8U; ++i) {
        v = (v << 8U) | static_cast<uint64_t>(p[i]);
    }
    return v;
}

inline bool is_valid_wire_codec(uint8_t codec) {
    return codec == kWireCodecH264 || codec == kWireCodecHevc;
}

inline void append_start_code_4(std::vector<uint8_t>& out) {
    out.push_back(0x00U);
    out.push_back(0x00U);
    out.push_back(0x00U);
    out.push_back(0x01U);
}

size_t start_code_len_at(const uint8_t* data, size_t len, size_t pos) {
    if (pos + 4U <= len
        && data[pos] == 0x00U
        && data[pos + 1U] == 0x00U
        && data[pos + 2U] == 0x00U
        && data[pos + 3U] == 0x01U) {
        return 4U;
    }
    if (pos + 3U <= len
        && data[pos] == 0x00U
        && data[pos + 1U] == 0x00U
        && data[pos + 2U] == 0x01U) {
        return 3U;
    }
    return 0U;
}

bool is_param_set_nal(const uint8_t* nal, size_t nal_len, bool is_hevc) {
    if (is_hevc) {
        if (nal_len < 2U) {
            return false;
        }
        const uint8_t nal_type = static_cast<uint8_t>((nal[0] >> 1U) & 0x3FU);
        return nal_type == 32U || nal_type == 33U || nal_type == 34U;
    }
    if (nal_len < 1U) {
        return false;
    }
    const uint8_t nal_type = static_cast<uint8_t>(nal[0] & 0x1FU);
    return nal_type == 7U || nal_type == 8U;
}

}  // namespace

bool avcc_to_annexb(
    const uint8_t* data,
    size_t len,
    const std::vector<std::vector<uint8_t>>& param_sets,
    bool prepend_param_sets,
    std::vector<uint8_t>& out
) {
    out.clear();
    if (data == nullptr || len < 4U) {
        return false;
    }

    // Pass 1: strictly validate all 4-byte BE length-prefixed NAL units.
    size_t pos = 0U;
    size_t nal_count = 0U;
    size_t total_out_bytes = 0U;
    while (pos < len) {
        if (len - pos < 4U) {
            return false;
        }
        const uint32_t nal_len = load32_be(data + pos);
        pos += 4U;
        if (nal_len == 0U || static_cast<size_t>(nal_len) > len - pos) {
            return false;
        }
        pos += static_cast<size_t>(nal_len);
        total_out_bytes += 4U + static_cast<size_t>(nal_len);
        ++nal_count;
    }
    if (nal_count == 0U) {
        return false;
    }

    if (prepend_param_sets) {
        for (const auto& ps : param_sets) {
            if (!ps.empty()) {
                total_out_bytes += 4U + ps.size();
            }
        }
    }

    out.reserve(total_out_bytes);
    if (prepend_param_sets) {
        for (const auto& ps : param_sets) {
            if (!ps.empty()) {
                append_start_code_4(out);
                out.insert(out.end(), ps.begin(), ps.end());
            }
        }
    }

    // Pass 2: emit Annex-B NAL units.
    pos = 0U;
    while (pos < len) {
        const uint32_t nal_len = load32_be(data + pos);
        pos += 4U;
        append_start_code_4(out);
        out.insert(out.end(), data + pos, data + pos + nal_len);
        pos += static_cast<size_t>(nal_len);
    }
    return !out.empty();
}

bool annexb_to_avcc(
    const uint8_t* data,
    size_t len,
    bool is_hevc,
    std::vector<std::vector<uint8_t>>& out_vps_sps_pps,
    std::vector<uint8_t>& out_avcc
) {
    out_vps_sps_pps.clear();
    out_avcc.clear();
    if (data == nullptr || len < 4U) {
        return false;
    }

    const size_t first_sc = start_code_len_at(data, len, 0U);
    if (first_sc == 0U) {
        return false;
    }

    size_t nal_start = first_sc;
    size_t pos = nal_start;

    auto emit_nal = [&](size_t start, size_t end) -> bool {
        if (end <= start) {
            return false;
        }
        const size_t nal_len = end - start;
        if (nal_len > static_cast<size_t>(std::numeric_limits<uint32_t>::max())) {
            return false;
        }
        if (is_hevc && nal_len < 2U) {
            return false;
        }
        const uint8_t* nal_ptr = data + start;
        if (is_param_set_nal(nal_ptr, nal_len, is_hevc)) {
            out_vps_sps_pps.emplace_back(nal_ptr, nal_ptr + nal_len);
            return true;
        }
        uint8_t len_be[4]{};
        store32_be(len_be, static_cast<uint32_t>(nal_len));
        out_avcc.insert(out_avcc.end(), len_be, len_be + 4U);
        out_avcc.insert(out_avcc.end(), nal_ptr, nal_ptr + nal_len);
        return true;
    };

    while (pos < len) {
        const size_t sc_len = start_code_len_at(data, len, pos);
        if (sc_len > 0U) {
            if (!emit_nal(nal_start, pos)) {
                out_vps_sps_pps.clear();
                out_avcc.clear();
                return false;
            }
            pos += sc_len;
            nal_start = pos;
            continue;
        }
        ++pos;
    }

    if (!emit_nal(nal_start, len)) {
        out_vps_sps_pps.clear();
        out_avcc.clear();
        return false;
    }

    if (out_avcc.empty()) {
        out_vps_sps_pps.clear();
        return false;
    }
    return true;
}

void encode_video_chunk_header(const VideoChunkHeader& hdr, uint8_t out[kVideoChunkHeaderLen]) {
    out[0] = hdr.codec;
    out[1] = hdr.reserved_flags;
    store16_be(out + 2, hdr.width);
    store16_be(out + 4, hdr.height);
    store16_be(out + 6, hdr.chunk_idx);
    store64_be(out + 8, hdr.pts_us);
}

bool decode_video_chunk_header(const uint8_t in[kVideoChunkHeaderLen], VideoChunkHeader& out) {
    if (in == nullptr) {
        return false;
    }
    const uint8_t codec = in[0];
    const uint16_t width = load16_be(in + 2);
    const uint16_t height = load16_be(in + 4);
    if (!is_valid_wire_codec(codec) || width == 0U || height == 0U) {
        return false;
    }
    out.codec = codec;
    out.reserved_flags = in[1];
    out.width = width;
    out.height = height;
    out.chunk_idx = load16_be(in + 6);
    out.pts_us = load64_be(in + 8);
    return true;
}

size_t VideoAccessUnitChunker::max_chunk_payload_bytes(uint16_t max_shard_bytes) {
    if (max_shard_bytes < 256U || max_shard_bytes > kMaxShardBytes) {
        return 0U;
    }
    const size_t fec_block_bytes =
        static_cast<size_t>(max_shard_bytes) * static_cast<size_t>(kMaxDataShards);
    if (fec_block_bytes <= 4U + kVideoChunkHeaderLen) {
        return 0U;
    }
    const size_t from_fec = fec_block_bytes - 4U - kVideoChunkHeaderLen;
    const size_t from_frame_cap = kMaxFrameBytes - kVideoChunkHeaderLen;
    return std::min(from_fec, from_frame_cap);
}

bool VideoAccessUnitChunker::chunk_access_unit(
    uint8_t codec,
    uint16_t width,
    uint16_t height,
    uint64_t pts_us,
    bool is_keyframe,
    const uint8_t* annexb_data,
    size_t annexb_len,
    uint16_t max_shard_bytes,
    std::vector<VideoChunkFrame>& out_chunks
) {
    out_chunks.clear();
    if (!is_valid_wire_codec(codec)
        || width == 0U
        || height == 0U
        || annexb_data == nullptr
        || annexb_len == 0U
        || annexb_len > kMaxAccessUnitBytes) {
        return false;
    }
    const size_t max_payload = max_chunk_payload_bytes(max_shard_bytes);
    if (max_payload == 0U) {
        return false;
    }

    const size_t total_chunks = (annexb_len + max_payload - 1U) / max_payload;
    if (total_chunks == 0U || total_chunks > 65535U) {
        return false;
    }

    out_chunks.reserve(total_chunks);
    size_t offset = 0U;
    for (size_t idx = 0U; idx < total_chunks; ++idx) {
        const size_t slice_len = std::min(max_payload, annexb_len - offset);
        VideoChunkFrame chunk;
        chunk.frame_flags = 0U;
        if (is_keyframe) {
            chunk.frame_flags |= kFrameFlagKeyframe;
        }
        if (idx + 1U == total_chunks) {
            chunk.frame_flags |= kFrameFlagEndOfAccessUnit;
        }

        VideoChunkHeader hdr;
        hdr.codec = codec;
        hdr.reserved_flags = 0U;
        hdr.width = width;
        hdr.height = height;
        hdr.chunk_idx = static_cast<uint16_t>(idx);
        hdr.pts_us = pts_us;

        chunk.payload.resize(kVideoChunkHeaderLen + slice_len);
        encode_video_chunk_header(hdr, chunk.payload.data());
        std::memcpy(chunk.payload.data() + kVideoChunkHeaderLen, annexb_data + offset, slice_len);
        out_chunks.push_back(std::move(chunk));
        offset += slice_len;
    }
    return true;
}

void VideoAccessUnitAssembler::reset() {
    active_ = false;
    codec_ = kWireCodecH264;
    width_ = 0U;
    height_ = 0U;
    pts_us_ = 0U;
    expected_chunk_idx_ = 0U;
    is_keyframe_ = false;
    buffer_.clear();
}

bool VideoAccessUnitAssembler::ingest_frame(
    const AssembledFrame& frame,
    bool& out_au_ready,
    ReassembledAccessUnit& out_au
) {
    out_au_ready = false;
    if (frame.kind != StreamKind::kVideoMain || frame.payload.size() <= kVideoChunkHeaderLen) {
        return false;
    }

    VideoChunkHeader hdr;
    if (!decode_video_chunk_header(frame.payload.data(), hdr)) {
        return false;
    }

    const uint8_t* slice_ptr = frame.payload.data() + kVideoChunkHeaderLen;
    const size_t slice_len = frame.payload.size() - kVideoChunkHeaderLen;

    if (hdr.chunk_idx == 0U) {
        reset();
        if (slice_len > kMaxAccessUnitBytes) {
            return false;
        }
        active_ = true;
        codec_ = hdr.codec;
        width_ = hdr.width;
        height_ = hdr.height;
        pts_us_ = hdr.pts_us;
        expected_chunk_idx_ = 1U;
        is_keyframe_ = (frame.flags & kFrameFlagKeyframe) != 0U;
        buffer_.assign(slice_ptr, slice_ptr + slice_len);
    } else {
        if (!active_
            || hdr.pts_us != pts_us_
            || hdr.codec != codec_
            || hdr.width != width_
            || hdr.height != height_
            || hdr.chunk_idx != expected_chunk_idx_) {
            reset();
            return false;
        }
        if (buffer_.size() + slice_len > kMaxAccessUnitBytes) {
            reset();
            return false;
        }
        buffer_.insert(buffer_.end(), slice_ptr, slice_ptr + slice_len);
        ++expected_chunk_idx_;
        if ((frame.flags & kFrameFlagKeyframe) != 0U) {
            is_keyframe_ = true;
        }
    }

    if ((frame.flags & kFrameFlagEndOfAccessUnit) != 0U) {
        out_au.codec = codec_;
        out_au.width = width_;
        out_au.height = height_;
        out_au.pts_us = pts_us_;
        out_au.is_keyframe = is_keyframe_;
        out_au.annexb_bytes = std::move(buffer_);
        out_au_ready = true;
        reset();
    }
    return true;
}

}  // namespace hive::stream

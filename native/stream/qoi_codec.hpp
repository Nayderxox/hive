#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace hive::stream {

inline constexpr uint32_t kQoiMagic = 0x716F6966U;  // "qoif"
inline constexpr size_t kQoiHeaderSize = 14U;
inline constexpr size_t kQoiEndMarkerSize = 8U;
inline constexpr uint32_t kQoiMaxDimension = 4096U;

struct QoiImageDesc {
    uint32_t width = 0;
    uint32_t height = 0;
    uint8_t channels = 4;    // 3 (RGB) or 4 (RGBA/BGRA)
    uint8_t colorspace = 0;  // 0 = sRGB with linear alpha, 1 = all channels linear
};

// Encodes a tightly packed 3- or 4-channel pixel buffer (RGBA/BGRA/RGB) into standard QOI format.
// Rejects zero/oversized dimensions (> 4096) and invalid channel/colorspace metadata.
bool qoi_encode(
    const uint8_t* pixels,
    uint32_t width,
    uint32_t height,
    uint8_t channels,
    uint8_t colorspace,
    std::vector<uint8_t>& out_bytes
);

// Decodes a standard QOI stream into a tightly packed pixel buffer.
// desired_channels: 0 preserves header channels, or 3 / 4 forces output channel count.
// Strictly bounds-checks all reads and rejects truncated, oversized, or corrupted streams.
bool qoi_decode(
    const uint8_t* data,
    size_t len,
    QoiImageDesc& out_desc,
    std::vector<uint8_t>& out_pixels,
    uint8_t desired_channels = 4U
);

}  // namespace hive::stream

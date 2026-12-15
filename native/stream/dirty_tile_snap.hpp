#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace hive::stream {

inline constexpr uint32_t kTileSize = 64U;
inline constexpr size_t kDirtyTileHeaderLen = 16U;
inline constexpr uint32_t kDefaultSettleMs = 32U;

struct EncodedDirtyTile {
    uint16_t x = 0;
    uint16_t y = 0;
    uint16_t width = 0;
    uint16_t height = 0;
    uint64_t pts_us = 0;
    std::vector<uint8_t> packet;  // [u16 x BE][u16 y BE][u16 w BE][u16 h BE][u64 pts_us BE][qoi_bytes]
};

struct DecodedDirtyTile {
    uint16_t x = 0;
    uint16_t y = 0;
    uint16_t width = 0;
    uint16_t height = 0;
    uint64_t pts_us = 0;
    std::vector<uint8_t> pixels;  // Tightly packed 4-channel RGBA/BGRA
};

// Tracks a 64x64 tile grid of RGBA/BGRA frames using FNV-1a 64-bit hashes.
// When a modified tile remains unchanged for >= settle_ms (default 32 ms), emits a
// lossless QOI wire tile packet ready for StreamKind::kDirtyTileQoi.
class DirtyTileSnapper {
public:
    explicit DirtyTileSnapper(uint32_t settle_ms = kDefaultSettleMs);

    void reset();
    void set_settle_ms(uint32_t settle_ms);
    uint32_t settle_ms() const { return settle_ms_; }

    // Processes an RGBA/BGRA frame at timestamp now_us and appends any newly settled tiles to out_tiles.
    bool process_frame(
        const uint8_t* pixels,
        uint32_t width,
        uint32_t height,
        uint32_t stride_bytes,
        uint64_t now_us,
        std::vector<EncodedDirtyTile>& out_tiles
    );

private:
    struct TileState {
        uint64_t hash = 0;
        uint64_t last_change_us = 0;
        bool initialized = false;
        bool dirty = false;
    };

    uint32_t settle_ms_ = kDefaultSettleMs;
    uint32_t width_ = 0;
    uint32_t height_ = 0;
    uint32_t tiles_x_ = 0;
    uint32_t tiles_y_ = 0;
    std::vector<TileState> tiles_;
};

// Packs a 16-byte big-endian tile header + QOI payload into wire format.
bool pack_dirty_tile_packet(
    uint16_t x,
    uint16_t y,
    uint16_t tile_w,
    uint16_t tile_h,
    uint64_t pts_us,
    const uint8_t* qoi_data,
    size_t qoi_len,
    std::vector<uint8_t>& out_packet
);

// Validates the 16-byte wire header and decodes the embedded QOI tile into 4-channel RGBA/BGRA pixels.
bool decode_dirty_tile_packet(const uint8_t* data, size_t len, DecodedDirtyTile& out);

// Blits a decoded 4-channel dirty tile into a destination RGBA/BGRA framebuffer with bounds checks.
bool blit_dirty_tile(
    const DecodedDirtyTile& tile,
    uint8_t* dst_pixels,
    uint32_t dst_width,
    uint32_t dst_height,
    uint32_t dst_stride_bytes
);

}  // namespace hive::stream

#include "dirty_tile_snap.hpp"
#include "qoi_codec.hpp"

#include <algorithm>
#include <cstring>

namespace hive::stream {

namespace {

constexpr uint64_t kFnvOffsetBasis64 = 14695981039346656037ULL;
constexpr uint64_t kFnvPrime64 = 1099511628211ULL;

inline void store16_be(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[1] = static_cast<uint8_t>(v & 0xFFU);
}

inline void store64_be(uint8_t* p, uint64_t v) {
    for (size_t i = 0; i < 8U; ++i) {
        p[i] = static_cast<uint8_t>((v >> (56U - i * 8U)) & 0xFFU);
    }
}

inline uint16_t load16_be(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8U) | static_cast<uint16_t>(p[1]));
}

inline uint64_t load64_be(const uint8_t* p) {
    uint64_t v = 0;
    for (size_t i = 0; i < 8U; ++i) {
        v = (v << 8U) | static_cast<uint64_t>(p[i]);
    }
    return v;
}

uint64_t hash_tile_fnv1a(
    const uint8_t* pixels,
    uint32_t stride_bytes,
    uint32_t tile_x,
    uint32_t tile_y,
    uint32_t tile_w,
    uint32_t tile_h
) {
    uint64_t h = kFnvOffsetBasis64;
    const size_t row_bytes = static_cast<size_t>(tile_w) * 4U;
    for (uint32_t row = 0; row < tile_h; ++row) {
        const uint8_t* src = pixels
            + static_cast<size_t>(tile_y + row) * static_cast<size_t>(stride_bytes)
            + static_cast<size_t>(tile_x) * 4U;
        for (size_t i = 0; i < row_bytes; ++i) {
            h ^= static_cast<uint64_t>(src[i]);
            h *= kFnvPrime64;
        }
    }
    return h;
}

}  // namespace

DirtyTileSnapper::DirtyTileSnapper(uint32_t settle_ms) : settle_ms_(settle_ms) {}

void DirtyTileSnapper::reset() {
    width_ = 0;
    height_ = 0;
    tiles_x_ = 0;
    tiles_y_ = 0;
    tiles_.clear();
}

void DirtyTileSnapper::set_settle_ms(uint32_t settle_ms) {
    settle_ms_ = settle_ms;
}

bool DirtyTileSnapper::process_frame(
    const uint8_t* pixels,
    uint32_t width,
    uint32_t height,
    uint32_t stride_bytes,
    uint64_t now_us,
    std::vector<EncodedDirtyTile>& out_tiles
) {
    out_tiles.clear();
    if (pixels == nullptr || width == 0U || height == 0U
        || width > kQoiMaxDimension || height > kQoiMaxDimension) {
        return false;
    }
    if (static_cast<size_t>(stride_bytes) < static_cast<size_t>(width) * 4U) {
        return false;
    }

    if (width != width_ || height != height_) {
        width_ = width;
        height_ = height;
        tiles_x_ = (width + kTileSize - 1U) / kTileSize;
        tiles_y_ = (height + kTileSize - 1U) / kTileSize;
        tiles_.assign(static_cast<size_t>(tiles_x_) * static_cast<size_t>(tiles_y_), TileState{});
    }

    const uint64_t settle_us = static_cast<uint64_t>(settle_ms_) * 1000ULL;
    std::vector<uint8_t> tile_rgba;
    std::vector<uint8_t> qoi_bytes;

    for (uint32_t ty = 0; ty < tiles_y_; ++ty) {
        const uint32_t tile_y = ty * kTileSize;
        const uint32_t tile_h = std::min(kTileSize, height - tile_y);
        for (uint32_t tx = 0; tx < tiles_x_; ++tx) {
            const uint32_t tile_x = tx * kTileSize;
            const uint32_t tile_w = std::min(kTileSize, width - tile_x);

            const uint64_t h = hash_tile_fnv1a(pixels, stride_bytes, tile_x, tile_y, tile_w, tile_h);
            TileState& st = tiles_[static_cast<size_t>(ty) * static_cast<size_t>(tiles_x_) + static_cast<size_t>(tx)];

            if (!st.initialized || h != st.hash) {
                st.initialized = true;
                st.hash = h;
                st.last_change_us = now_us;
                st.dirty = true;
                continue;
            }

            if (st.dirty && now_us >= st.last_change_us && (now_us - st.last_change_us) >= settle_us) {
                const size_t row_bytes = static_cast<size_t>(tile_w) * 4U;
                tile_rgba.resize(row_bytes * static_cast<size_t>(tile_h));
                for (uint32_t row = 0; row < tile_h; ++row) {
                    const uint8_t* src = pixels
                        + static_cast<size_t>(tile_y + row) * static_cast<size_t>(stride_bytes)
                        + static_cast<size_t>(tile_x) * 4U;
                    std::memcpy(tile_rgba.data() + static_cast<size_t>(row) * row_bytes, src, row_bytes);
                }

                if (!qoi_encode(tile_rgba.data(), tile_w, tile_h, 4U, 0U, qoi_bytes)) {
                    return false;
                }

                EncodedDirtyTile encoded;
                encoded.x = static_cast<uint16_t>(tile_x);
                encoded.y = static_cast<uint16_t>(tile_y);
                encoded.width = static_cast<uint16_t>(tile_w);
                encoded.height = static_cast<uint16_t>(tile_h);
                encoded.pts_us = now_us;
                if (!pack_dirty_tile_packet(
                        encoded.x,
                        encoded.y,
                        encoded.width,
                        encoded.height,
                        encoded.pts_us,
                        qoi_bytes.data(),
                        qoi_bytes.size(),
                        encoded.packet)) {
                    return false;
                }

                st.dirty = false;
                out_tiles.push_back(std::move(encoded));
            }
        }
    }

    return true;
}

bool pack_dirty_tile_packet(
    uint16_t x,
    uint16_t y,
    uint16_t tile_w,
    uint16_t tile_h,
    uint64_t pts_us,
    const uint8_t* qoi_data,
    size_t qoi_len,
    std::vector<uint8_t>& out_packet
) {
    out_packet.clear();
    if (tile_w == 0U || tile_h == 0U || qoi_data == nullptr || qoi_len == 0U) {
        return false;
    }
    out_packet.resize(kDirtyTileHeaderLen + qoi_len);
    store16_be(out_packet.data() + 0U, x);
    store16_be(out_packet.data() + 2U, y);
    store16_be(out_packet.data() + 4U, tile_w);
    store16_be(out_packet.data() + 6U, tile_h);
    store64_be(out_packet.data() + 8U, pts_us);
    std::memcpy(out_packet.data() + kDirtyTileHeaderLen, qoi_data, qoi_len);
    return true;
}

bool decode_dirty_tile_packet(const uint8_t* data, size_t len, DecodedDirtyTile& out) {
    out = DecodedDirtyTile{};
    if (data == nullptr || len <= kDirtyTileHeaderLen) {
        return false;
    }

    const uint16_t x = load16_be(data + 0U);
    const uint16_t y = load16_be(data + 2U);
    const uint16_t tile_w = load16_be(data + 4U);
    const uint16_t tile_h = load16_be(data + 6U);
    const uint64_t pts_us = load64_be(data + 8U);

    if (tile_w == 0U || tile_h == 0U || tile_w > kQoiMaxDimension || tile_h > kQoiMaxDimension) {
        return false;
    }

    QoiImageDesc desc;
    std::vector<uint8_t> decoded_pixels;
    if (!qoi_decode(data + kDirtyTileHeaderLen, len - kDirtyTileHeaderLen, desc, decoded_pixels, 4U)) {
        return false;
    }
    if (desc.width != static_cast<uint32_t>(tile_w) || desc.height != static_cast<uint32_t>(tile_h)) {
        return false;
    }

    out.x = x;
    out.y = y;
    out.width = tile_w;
    out.height = tile_h;
    out.pts_us = pts_us;
    out.pixels = std::move(decoded_pixels);
    return true;
}

bool blit_dirty_tile(
    const DecodedDirtyTile& tile,
    uint8_t* dst_pixels,
    uint32_t dst_width,
    uint32_t dst_height,
    uint32_t dst_stride_bytes
) {
    if (dst_pixels == nullptr || tile.width == 0U || tile.height == 0U) {
        return false;
    }
    if (static_cast<uint32_t>(tile.x) + static_cast<uint32_t>(tile.width) > dst_width
        || static_cast<uint32_t>(tile.y) + static_cast<uint32_t>(tile.height) > dst_height) {
        return false;
    }
    if (static_cast<size_t>(dst_stride_bytes) < static_cast<size_t>(dst_width) * 4U) {
        return false;
    }
    const size_t row_bytes = static_cast<size_t>(tile.width) * 4U;
    if (tile.pixels.size() != row_bytes * static_cast<size_t>(tile.height)) {
        return false;
    }

    for (uint32_t row = 0; row < static_cast<uint32_t>(tile.height); ++row) {
        uint8_t* dst = dst_pixels
            + static_cast<size_t>(tile.y + row) * static_cast<size_t>(dst_stride_bytes)
            + static_cast<size_t>(tile.x) * 4U;
        const uint8_t* src = tile.pixels.data() + static_cast<size_t>(row) * row_bytes;
        std::memcpy(dst, src, row_bytes);
    }
    return true;
}

}  // namespace hive::stream

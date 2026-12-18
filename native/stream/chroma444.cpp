#include "chroma444.hpp"

#include <algorithm>
#include <limits>

namespace hive::stream {

namespace {

inline int32_t round_shift16(int32_t v) {
    return (v >= 0) ? ((v + 32768) >> 16) : -((-v + 32768) >> 16);
}

inline uint8_t clamp_u8(int32_t v) {
    return static_cast<uint8_t>(std::clamp(v, 0, 255));
}

// BT.709 full-range RGB -> YCbCr (16-bit fixed point):
//   Y  =  0.2126 R + 0.7152 G + 0.0722 B
//   Cb = -0.1146 R - 0.3854 G + 0.5000 B + 128
//   Cr =  0.5000 R - 0.4542 G - 0.0458 B + 128
inline void rgb_to_ycbcr709(uint8_t r, uint8_t g, uint8_t b, uint8_t& y, uint8_t& cb, uint8_t& cr) {
    const int32_t ri = static_cast<int32_t>(r);
    const int32_t gi = static_cast<int32_t>(g);
    const int32_t bi = static_cast<int32_t>(b);

    y = clamp_u8(round_shift16(13933 * ri + 46871 * gi + 4732 * bi));
    cb = clamp_u8(round_shift16(-7509 * ri - 25259 * gi + 32768 * bi) + 128);
    cr = clamp_u8(round_shift16(32768 * ri - 29763 * gi - 3005 * bi) + 128);
}

// BT.709 full-range YCbCr -> RGB (16-bit fixed point):
//   R = Y + 1.574800 * (Cr - 128)
//   G = Y - 0.187324 * (Cb - 128) - 0.468124 * (Cr - 128)
//   B = Y + 1.855600 * (Cb - 128)
inline void ycbcr709_to_rgb(uint8_t y, uint8_t cb, uint8_t cr, uint8_t& r, uint8_t& g, uint8_t& b) {
    const int32_t yi = static_cast<int32_t>(y);
    const int32_t cbi = static_cast<int32_t>(cb) - 128;
    const int32_t cri = static_cast<int32_t>(cr) - 128;

    r = clamp_u8(yi + round_shift16(103206 * cri));
    g = clamp_u8(yi + round_shift16(-12276 * cbi - 30679 * cri));
    b = clamp_u8(yi + round_shift16(121609 * cbi));
}

bool validate_even_dims(uint32_t width, uint32_t height, uint8_t channels) {
    if (width < 2U || height < 2U
        || (width & 1U) != 0U || (height & 1U) != 0U
        || width > kChroma444MaxDimension || height > kChroma444MaxDimension) {
        return false;
    }
    if (channels != 3U && channels != 4U) {
        return false;
    }
    const uint64_t pixels = static_cast<uint64_t>(width) * static_cast<uint64_t>(height);
    if (pixels > (std::numeric_limits<size_t>::max() / 4U)) {
        return false;
    }
    return true;
}

bool validate_plane_set(const Yuv420PlaneSet& p) {
    if (!validate_even_dims(p.width, p.height, 4U)) {
        return false;
    }
    const size_t y_size = static_cast<size_t>(p.width) * static_cast<size_t>(p.height);
    const size_t uv_size = static_cast<size_t>(p.width / 2U) * static_cast<size_t>(p.height / 2U);
    return p.y.size() == y_size && p.cb.size() == uv_size && p.cr.size() == uv_size;
}

}  // namespace

bool pack_rgb_to_dual_420(
    const uint8_t* rgb_or_rgba,
    uint32_t width,
    uint32_t height,
    uint32_t stride_bytes,
    uint8_t channels,
    DualStream420Frame& out_dual
) {
    if (rgb_or_rgba == nullptr || !validate_even_dims(width, height, channels)) {
        return false;
    }
    if (static_cast<size_t>(stride_bytes) < static_cast<size_t>(width) * static_cast<size_t>(channels)) {
        return false;
    }

    const size_t w = static_cast<size_t>(width);
    const size_t h = static_cast<size_t>(height);
    const size_t cw = w / 2U;
    const size_t ch = h / 2U;
    const size_t y_size = w * h;
    const size_t uv_size = cw * ch;

    out_dual.main_420.width = width;
    out_dual.main_420.height = height;
    out_dual.main_420.y.resize(y_size);
    out_dual.main_420.cb.resize(uv_size);
    out_dual.main_420.cr.resize(uv_size);

    out_dual.aux_420.width = width;
    out_dual.aux_420.height = height;
    out_dual.aux_420.y.resize(y_size);
    out_dual.aux_420.cb.resize(uv_size);
    out_dual.aux_420.cr.resize(uv_size);

    const size_t step = static_cast<size_t>(channels);
    for (size_t by = 0; by < ch; ++by) {
        const size_t y0 = by * 2U;
        const size_t y1 = y0 + 1U;
        const uint8_t* row0 = rgb_or_rgba + y0 * static_cast<size_t>(stride_bytes);
        const uint8_t* row1 = rgb_or_rgba + y1 * static_cast<size_t>(stride_bytes);

        for (size_t bx = 0; bx < cw; ++bx) {
            const size_t x0 = bx * 2U;
            const size_t x1 = x0 + 1U;
            const size_t uv_idx = by * cw + bx;

            uint8_t y00 = 0;
            uint8_t cb00 = 0;
            uint8_t cr00 = 0;
            uint8_t y10 = 0;
            uint8_t cb10 = 0;
            uint8_t cr10 = 0;
            uint8_t y01 = 0;
            uint8_t cb01 = 0;
            uint8_t cr01 = 0;
            uint8_t y11 = 0;
            uint8_t cb11 = 0;
            uint8_t cr11 = 0;

            rgb_to_ycbcr709(row0[x0 * step + 0U], row0[x0 * step + 1U], row0[x0 * step + 2U], y00, cb00, cr00);
            rgb_to_ycbcr709(row0[x1 * step + 0U], row0[x1 * step + 1U], row0[x1 * step + 2U], y10, cb10, cr10);
            rgb_to_ycbcr709(row1[x0 * step + 0U], row1[x0 * step + 1U], row1[x0 * step + 2U], y01, cb01, cr01);
            rgb_to_ycbcr709(row1[x1 * step + 0U], row1[x1 * step + 1U], row1[x1 * step + 2U], y11, cb11, cr11);

            // Main 4:2:0: full-res luma + top-left chroma
            out_dual.main_420.y[y0 * w + x0] = y00;
            out_dual.main_420.y[y0 * w + x1] = y10;
            out_dual.main_420.y[y1 * w + x0] = y01;
            out_dual.main_420.y[y1 * w + x1] = y11;
            out_dual.main_420.cb[uv_idx] = cb00;
            out_dual.main_420.cr[uv_idx] = cr00;

            // Aux 4:2:0: top-right & bottom-left chroma in Y plane, bottom-right chroma in Cb/Cr planes
            out_dual.aux_420.y[y0 * w + x0] = cb10;
            out_dual.aux_420.y[y0 * w + x1] = cr10;
            out_dual.aux_420.y[y1 * w + x0] = cb01;
            out_dual.aux_420.y[y1 * w + x1] = cr01;
            out_dual.aux_420.cb[uv_idx] = cb11;
            out_dual.aux_420.cr[uv_idx] = cr11;
        }
    }

    return true;
}

bool reconstruct_dual_420_to_rgb(
    const DualStream420Frame& dual,
    uint8_t out_channels,
    std::vector<uint8_t>& out_pixels
) {
    out_pixels.clear();
    if ((out_channels != 3U && out_channels != 4U)
        || !validate_plane_set(dual.main_420)
        || !validate_plane_set(dual.aux_420)
        || dual.main_420.width != dual.aux_420.width
        || dual.main_420.height != dual.aux_420.height) {
        return false;
    }

    const size_t w = static_cast<size_t>(dual.main_420.width);
    const size_t h = static_cast<size_t>(dual.main_420.height);
    const size_t cw = w / 2U;
    const size_t ch = h / 2U;
    const size_t step = static_cast<size_t>(out_channels);

    out_pixels.resize(w * h * step);

    for (size_t by = 0; by < ch; ++by) {
        const size_t y0 = by * 2U;
        const size_t y1 = y0 + 1U;
        for (size_t bx = 0; bx < cw; ++bx) {
            const size_t x0 = bx * 2U;
            const size_t x1 = x0 + 1U;
            const size_t uv_idx = by * cw + bx;

            const uint8_t y00 = dual.main_420.y[y0 * w + x0];
            const uint8_t y10 = dual.main_420.y[y0 * w + x1];
            const uint8_t y01 = dual.main_420.y[y1 * w + x0];
            const uint8_t y11 = dual.main_420.y[y1 * w + x1];

            const uint8_t cb00 = dual.main_420.cb[uv_idx];
            const uint8_t cr00 = dual.main_420.cr[uv_idx];
            const uint8_t cb10 = dual.aux_420.y[y0 * w + x0];
            const uint8_t cr10 = dual.aux_420.y[y0 * w + x1];
            const uint8_t cb01 = dual.aux_420.y[y1 * w + x0];
            const uint8_t cr01 = dual.aux_420.y[y1 * w + x1];
            const uint8_t cb11 = dual.aux_420.cb[uv_idx];
            const uint8_t cr11 = dual.aux_420.cr[uv_idx];

            auto write_px = [&](size_t px_x, size_t px_y, uint8_t yv, uint8_t cbv, uint8_t crv) {
                uint8_t r = 0;
                uint8_t g = 0;
                uint8_t b = 0;
                ycbcr709_to_rgb(yv, cbv, crv, r, g, b);
                const size_t off = (px_y * w + px_x) * step;
                out_pixels[off + 0U] = r;
                out_pixels[off + 1U] = g;
                out_pixels[off + 2U] = b;
                if (out_channels == 4U) {
                    out_pixels[off + 3U] = 255U;
                }
            };

            write_px(x0, y0, y00, cb00, cr00);
            write_px(x1, y0, y10, cb10, cr10);
            write_px(x0, y1, y01, cb01, cr01);
            write_px(x1, y1, y11, cb11, cr11);
        }
    }

    return true;
}

bool reconstruct_single_420_to_rgb(
    const Yuv420PlaneSet& main_420,
    uint8_t out_channels,
    std::vector<uint8_t>& out_pixels
) {
    out_pixels.clear();
    if ((out_channels != 3U && out_channels != 4U) || !validate_plane_set(main_420)) {
        return false;
    }

    const size_t w = static_cast<size_t>(main_420.width);
    const size_t h = static_cast<size_t>(main_420.height);
    const size_t cw = w / 2U;
    const size_t step = static_cast<size_t>(out_channels);

    out_pixels.resize(w * h * step);

    for (size_t py = 0; py < h; ++py) {
        const size_t by = py >> 1U;
        for (size_t px = 0; px < w; ++px) {
            const size_t bx = px >> 1U;
            const size_t uv_idx = by * cw + bx;
            uint8_t r = 0;
            uint8_t g = 0;
            uint8_t b = 0;
            ycbcr709_to_rgb(main_420.y[py * w + px], main_420.cb[uv_idx], main_420.cr[uv_idx], r, g, b);
            const size_t off = (py * w + px) * step;
            out_pixels[off + 0U] = r;
            out_pixels[off + 1U] = g;
            out_pixels[off + 2U] = b;
            if (out_channels == 4U) {
                out_pixels[off + 3U] = 255U;
            }
        }
    }

    return true;
}

}  // namespace hive::stream

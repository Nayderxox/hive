#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace hive::stream {

inline constexpr uint32_t kChroma444MaxDimension = 7680U;

// Standard planar 4:2:0 frame (compatible with NV12 / I420 HW encoders/decoders).
struct Yuv420PlaneSet {
    uint32_t width = 0;
    uint32_t height = 0;
    std::vector<uint8_t> y;   // width * height
    std::vector<uint8_t> cb;  // (width / 2) * (height / 2)
    std::vector<uint8_t> cr;  // (width / 2) * (height / 2)
};

// Dual-stream 4:2:0 transport container for full-resolution 4:4:4 chroma over standard
// 4:2:0 HW video codecs (Apple M1/M2/M3 VideoToolbox, NVENC, AMF, QSV):
// - main: full-resolution luma Y + top-left (0,0) chroma (Cb00, Cr00) per 2x2 block
// - aux:  remaining 3 chroma pairs per 2x2 block packed into standard 4:2:0 planes:
//     aux.y[2*by,     2*bx    ] = Cb10 (top-right Cb)
//     aux.y[2*by,     2*bx + 1] = Cr10 (top-right Cr)
//     aux.y[2*by + 1, 2*bx    ] = Cb01 (bottom-left Cb)
//     aux.y[2*by + 1, 2*bx + 1] = Cr01 (bottom-left Cr)
//     aux.cb[by, bx]            = Cb11 (bottom-right Cb)
//     aux.cr[by, bx]            = Cr11 (bottom-right Cr)
struct DualStream420Frame {
    Yuv420PlaneSet main_420;
    Yuv420PlaneSet aux_420;
};

// Packs an even-dimension RGB (channels == 3) or RGBA (channels == 4) frame into
// main + aux 4:2:0 plane sets using BT.709 full-range integer math.
bool pack_rgb_to_dual_420(
    const uint8_t* rgb_or_rgba,
    uint32_t width,
    uint32_t height,
    uint32_t stride_bytes,
    uint8_t channels,
    DualStream420Frame& out_dual
);

// Reconstructs a full 4:4:4 RGB (out_channels == 3) or RGBA (out_channels == 4, A = 255)
// frame from main + aux 4:2:0 plane sets using BT.709 full-range integer math.
bool reconstruct_dual_420_to_rgb(
    const DualStream420Frame& dual,
    uint8_t out_channels,
    std::vector<uint8_t>& out_pixels
);

// Reference single-stream 4:2:0 fallback (uses main_420 only, repeating (Cb00, Cr00) across 2x2).
bool reconstruct_single_420_to_rgb(
    const Yuv420PlaneSet& main_420,
    uint8_t out_channels,
    std::vector<uint8_t>& out_pixels
);

}  // namespace hive::stream

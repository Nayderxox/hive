// Project Hive v3 — Single-Pass Dual-Stream 4:4:4 Chroma Reconstruction (Metal)
// Matches native/stream/chroma444.cpp BT.709 full-range packing & reconstruction.
//
// Input NV12 textures:
//   main_y  (r8unorm,  W x H)     : full-resolution luma Y
//   main_uv (rg8unorm, W/2 x H/2) : top-left (0,0) block chroma (Cb00, Cr00)
//   aux_y   (r8unorm,  W x H)     : packed top-right (Cb10, Cr10) & bottom-left (Cb01, Cr01)
//   aux_uv  (rg8unorm, W/2 x H/2) : bottom-right (1,1) block chroma (Cb11, Cr11)
// Output texture:
//   out_rgba (rgba8unorm or bgra8unorm, W x H)

#include <metal_stdlib>
using namespace metal;

kernel void reconstruct_chroma444(
    texture2d<float, access::read> main_y   [[texture(0)]],
    texture2d<float, access::read> main_uv  [[texture(1)]],
    texture2d<float, access::read> aux_y    [[texture(2)]],
    texture2d<float, access::read> aux_uv   [[texture(3)]],
    texture2d<float, access::write> out_rgba [[texture(4)]],
    uint2 gid [[thread_position_in_grid]]
) {
    const uint width = out_rgba.get_width();
    const uint height = out_rgba.get_height();
    if (gid.x >= width || gid.y >= height) {
        return;
    }

    const uint2 block = gid >> 1u;
    const uint2 base = block << 1u;
    const uint qx = gid.x & 1u;
    const uint qy = gid.y & 1u;

    const float y_val = main_y.read(gid).r;
    float2 cbcr;
    if (qx == 0u && qy == 0u) {
        cbcr = main_uv.read(block).rg;
    } else if (qx == 1u && qy == 0u) {
        cbcr = float2(
            aux_y.read(uint2(base.x, base.y)).r,
            aux_y.read(uint2(base.x + 1u, base.y)).r
        );
    } else if (qx == 0u && qy == 1u) {
        cbcr = float2(
            aux_y.read(uint2(base.x, base.y + 1u)).r,
            aux_y.read(uint2(base.x + 1u, base.y + 1u)).r
        );
    } else {
        cbcr = aux_uv.read(block).rg;
    }

    constexpr float kChromaCenter = 128.0f / 255.0f;
    const float cb = cbcr.x - kChromaCenter;
    const float cr = cbcr.y - kChromaCenter;

    const float r = clamp(y_val + 1.574800f * cr, 0.0f, 1.0f);
    const float g = clamp(y_val - 0.187324f * cb - 0.468124f * cr, 0.0f, 1.0f);
    const float b = clamp(y_val + 1.855600f * cb, 0.0f, 1.0f);

    out_rgba.write(float4(r, g, b, 1.0f), gid);
}

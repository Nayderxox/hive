// Project Hive v3 — Single-Pass Dual-Stream 4:4:4 Chroma Reconstruction (HLSL / D3D11)
// Matches native/stream/chroma444.cpp BT.709 full-range packing & reconstruction.
//
// Input NV12 SRVs:
//   main_y  (DXGI_FORMAT_R8_UNORM,     W x H)     : full-resolution luma Y
//   main_uv (DXGI_FORMAT_R8G8_UNORM,   W/2 x H/2) : top-left (0,0) block chroma (Cb00, Cr00)
//   aux_y   (DXGI_FORMAT_R8_UNORM,     W x H)     : packed top-right (Cb10, Cr10) & bottom-left (Cb01, Cr01)
//   aux_uv  (DXGI_FORMAT_R8G8_UNORM,   W/2 x H/2) : bottom-right (1,1) block chroma (Cb11, Cr11)
// Output UAV:
//   out_rgba (DXGI_FORMAT_R8G8B8A8_UNORM or B8G8R8A8_UNORM, W x H)

Texture2D<float> main_y   : register(t0);
Texture2D<float2> main_uv : register(t1);
Texture2D<float> aux_y    : register(t2);
Texture2D<float2> aux_uv  : register(t3);
RWTexture2D<unorm float4> out_rgba : register(u0);

[numthreads(8, 8, 1)]
void CSMain(uint3 dispatch_tid : SV_DispatchThreadID) {
    uint width = 0;
    uint height = 0;
    out_rgba.GetDimensions(width, height);
    if (dispatch_tid.x >= width || dispatch_tid.y >= height) {
        return;
    }

    uint2 gid = dispatch_tid.xy;
    uint2 block = gid >> 1u;
    uint2 base = block << 1u;
    uint qx = gid.x & 1u;
    uint qy = gid.y & 1u;

    float y_val = main_y.Load(int3(gid, 0));
    float2 cbcr;
    if (qx == 0u && qy == 0u) {
        cbcr = main_uv.Load(int3(block, 0));
    } else if (qx == 1u && qy == 0u) {
        cbcr = float2(
            aux_y.Load(int3(base.x, base.y, 0)),
            aux_y.Load(int3(base.x + 1u, base.y, 0))
        );
    } else if (qx == 0u && qy == 1u) {
        cbcr = float2(
            aux_y.Load(int3(base.x, base.y + 1u, 0)),
            aux_y.Load(int3(base.x + 1u, base.y + 1u, 0))
        );
    } else {
        cbcr = aux_uv.Load(int3(block, 0));
    }

    static const float kChromaCenter = 128.0f / 255.0f;
    float cb = cbcr.x - kChromaCenter;
    float cr = cbcr.y - kChromaCenter;

    float r = saturate(y_val + 1.574800f * cr);
    float g = saturate(y_val - 0.187324f * cb - 0.468124f * cr);
    float b = saturate(y_val + 1.855600f * cb);

    out_rgba[gid] = float4(r, g, b, 1.0f);
}

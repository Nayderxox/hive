#include "qoi_codec.hpp"

#include <array>
#include <limits>

namespace hive::stream {

namespace {

constexpr uint8_t kQoiOpIndex = 0x00U;
constexpr uint8_t kQoiOpDiff = 0x40U;
constexpr uint8_t kQoiOpLuma = 0x80U;
constexpr uint8_t kQoiOpRun = 0xC0U;
constexpr uint8_t kQoiOpRgb = 0xFEU;
constexpr uint8_t kQoiOpRgba = 0xFFU;
constexpr uint8_t kQoiMask2 = 0xC0U;

constexpr std::array<uint8_t, kQoiEndMarkerSize> kQoiEndMarker = {
    0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U
};

struct QoiRgba {
    uint8_t r = 0;
    uint8_t g = 0;
    uint8_t b = 0;
    uint8_t a = 0;

    bool operator==(const QoiRgba& other) const = default;
};

inline uint8_t qoi_color_hash(const QoiRgba& c) {
    return static_cast<uint8_t>(
        (static_cast<unsigned>(c.r) * 3U
            + static_cast<unsigned>(c.g) * 5U
            + static_cast<unsigned>(c.b) * 7U
            + static_cast<unsigned>(c.a) * 11U)
        & 63U
    );
}

inline void store32_be(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
}

inline uint32_t load32_be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24U)
        | (static_cast<uint32_t>(p[1]) << 16U)
        | (static_cast<uint32_t>(p[2]) << 8U)
        | static_cast<uint32_t>(p[3]);
}

inline bool validate_dimensions_and_size(
    uint32_t width,
    uint32_t height,
    uint8_t channels,
    size_t& out_pixel_count,
    size_t& out_byte_size
) {
    if (width == 0U || height == 0U || width > kQoiMaxDimension || height > kQoiMaxDimension) {
        return false;
    }
    if (channels != 3U && channels != 4U) {
        return false;
    }
    const uint64_t pixels64 = static_cast<uint64_t>(width) * static_cast<uint64_t>(height);
    if (pixels64 == 0ULL || pixels64 > (std::numeric_limits<size_t>::max() / 4U)) {
        return false;
    }
    const uint64_t bytes64 = pixels64 * static_cast<uint64_t>(channels);
    if (bytes64 > std::numeric_limits<size_t>::max()) {
        return false;
    }
    out_pixel_count = static_cast<size_t>(pixels64);
    out_byte_size = static_cast<size_t>(bytes64);
    return true;
}

}  // namespace

bool qoi_encode(
    const uint8_t* pixels,
    uint32_t width,
    uint32_t height,
    uint8_t channels,
    uint8_t colorspace,
    std::vector<uint8_t>& out_bytes
) {
    out_bytes.clear();
    if (pixels == nullptr || colorspace > 1U) {
        return false;
    }

    size_t pixel_count = 0;
    size_t byte_size = 0;
    if (!validate_dimensions_and_size(width, height, channels, pixel_count, byte_size)) {
        return false;
    }

    // Worst-case size: 14-byte header + pixel_count * (channels + 1) + 8-byte end marker.
    out_bytes.reserve(kQoiHeaderSize + byte_size / 2U + kQoiEndMarkerSize);

    store32_be(out_bytes, kQoiMagic);
    store32_be(out_bytes, width);
    store32_be(out_bytes, height);
    out_bytes.push_back(channels);
    out_bytes.push_back(colorspace);

    std::array<QoiRgba, 64> index{};
    QoiRgba prev{0U, 0U, 0U, 255U};
    uint8_t run = 0U;

    const size_t last_pixel = pixel_count - 1U;
    for (size_t i = 0; i < pixel_count; ++i) {
        const size_t off = i * static_cast<size_t>(channels);
        const QoiRgba cur{
            pixels[off + 0U],
            pixels[off + 1U],
            pixels[off + 2U],
            (channels == 4U) ? pixels[off + 3U] : static_cast<uint8_t>(255U)
        };

        if (cur == prev) {
            ++run;
            if (run == 62U || i == last_pixel) {
                out_bytes.push_back(static_cast<uint8_t>(kQoiOpRun | (run - 1U)));
                run = 0U;
            }
        } else {
            if (run > 0U) {
                out_bytes.push_back(static_cast<uint8_t>(kQoiOpRun | (run - 1U)));
                run = 0U;
            }

            const uint8_t idx = qoi_color_hash(cur);
            if (index[idx] == cur) {
                out_bytes.push_back(static_cast<uint8_t>(kQoiOpIndex | idx));
            } else {
                index[idx] = cur;
                if (cur.a == prev.a) {
                    const int8_t vr = static_cast<int8_t>(static_cast<uint8_t>(cur.r - prev.r));
                    const int8_t vg = static_cast<int8_t>(static_cast<uint8_t>(cur.g - prev.g));
                    const int8_t vb = static_cast<int8_t>(static_cast<uint8_t>(cur.b - prev.b));
                    const int8_t vg_r = static_cast<int8_t>(static_cast<uint8_t>(vr - vg));
                    const int8_t vg_b = static_cast<int8_t>(static_cast<uint8_t>(vb - vg));

                    if (vr > -3 && vr < 2 && vg > -3 && vg < 2 && vb > -3 && vb < 2) {
                        out_bytes.push_back(static_cast<uint8_t>(
                            kQoiOpDiff
                            | static_cast<uint8_t>((vr + 2) << 4)
                            | static_cast<uint8_t>((vg + 2) << 2)
                            | static_cast<uint8_t>(vb + 2)
                        ));
                    } else if (vg_r > -9 && vg_r < 8 && vg > -33 && vg < 32 && vg_b > -9 && vg_b < 8) {
                        out_bytes.push_back(static_cast<uint8_t>(kQoiOpLuma | static_cast<uint8_t>(vg + 32)));
                        out_bytes.push_back(static_cast<uint8_t>(
                            static_cast<uint8_t>((vg_r + 8) << 4)
                            | static_cast<uint8_t>(vg_b + 8)
                        ));
                    } else {
                        out_bytes.push_back(kQoiOpRgb);
                        out_bytes.push_back(cur.r);
                        out_bytes.push_back(cur.g);
                        out_bytes.push_back(cur.b);
                    }
                } else {
                    out_bytes.push_back(kQoiOpRgba);
                    out_bytes.push_back(cur.r);
                    out_bytes.push_back(cur.g);
                    out_bytes.push_back(cur.b);
                    out_bytes.push_back(cur.a);
                }
            }
            prev = cur;
        }
    }

    out_bytes.insert(out_bytes.end(), kQoiEndMarker.begin(), kQoiEndMarker.end());
    return true;
}

bool qoi_decode(
    const uint8_t* data,
    size_t len,
    QoiImageDesc& out_desc,
    std::vector<uint8_t>& out_pixels,
    uint8_t desired_channels
) {
    out_desc = QoiImageDesc{};
    out_pixels.clear();

    if (data == nullptr || len < kQoiHeaderSize + kQoiEndMarkerSize) {
        return false;
    }
    if (desired_channels != 0U && desired_channels != 3U && desired_channels != 4U) {
        return false;
    }

    const uint32_t magic = load32_be(data);
    if (magic != kQoiMagic) {
        return false;
    }

    const uint32_t width = load32_be(data + 4U);
    const uint32_t height = load32_be(data + 8U);
    const uint8_t header_channels = data[12U];
    const uint8_t colorspace = data[13U];
    if ((header_channels != 3U && header_channels != 4U) || colorspace > 1U) {
        return false;
    }

    const uint8_t out_channels = (desired_channels == 0U) ? header_channels : desired_channels;
    size_t pixel_count = 0;
    size_t out_byte_size = 0;
    if (!validate_dimensions_and_size(width, height, out_channels, pixel_count, out_byte_size)) {
        return false;
    }

    // Verify 8-byte end marker at the tail of the stream.
    const size_t chunks_end = len - kQoiEndMarkerSize;
    for (size_t i = 0; i < kQoiEndMarkerSize; ++i) {
        if (data[chunks_end + i] != kQoiEndMarker[i]) {
            return false;
        }
    }

    // Each 1-byte QOI_OP_RUN emits at most 62 pixels; reject impossible dimensions before allocating.
    const uint64_t chunk_bytes = static_cast<uint64_t>(chunks_end - kQoiHeaderSize);
    if (chunk_bytes <= (std::numeric_limits<uint64_t>::max() / 62ULL)
        && static_cast<uint64_t>(pixel_count) > chunk_bytes * 62ULL) {
        return false;
    }

    out_pixels.resize(out_byte_size);
    std::array<QoiRgba, 64> index{};
    QoiRgba px{0U, 0U, 0U, 255U};
    uint8_t run = 0U;
    size_t p = kQoiHeaderSize;

    for (size_t i = 0; i < pixel_count; ++i) {
        if (run > 0U) {
            --run;
        } else {
            if (p >= chunks_end) {
                out_pixels.clear();
                return false;
            }
            const uint8_t b1 = data[p++];
            if (b1 == kQoiOpRgb) {
                if (chunks_end - p < 3U) {
                    out_pixels.clear();
                    return false;
                }
                px.r = data[p++];
                px.g = data[p++];
                px.b = data[p++];
            } else if (b1 == kQoiOpRgba) {
                if (chunks_end - p < 4U) {
                    out_pixels.clear();
                    return false;
                }
                px.r = data[p++];
                px.g = data[p++];
                px.b = data[p++];
                px.a = data[p++];
            } else if ((b1 & kQoiMask2) == kQoiOpIndex) {
                px = index[b1 & 0x3FU];
            } else if ((b1 & kQoiMask2) == kQoiOpDiff) {
                const int dr = static_cast<int>((b1 >> 4U) & 0x03U) - 2;
                const int dg = static_cast<int>((b1 >> 2U) & 0x03U) - 2;
                const int db = static_cast<int>(b1 & 0x03U) - 2;
                px.r = static_cast<uint8_t>(px.r + dr);
                px.g = static_cast<uint8_t>(px.g + dg);
                px.b = static_cast<uint8_t>(px.b + db);
            } else if ((b1 & kQoiMask2) == kQoiOpLuma) {
                if (chunks_end - p < 1U) {
                    out_pixels.clear();
                    return false;
                }
                const uint8_t b2 = data[p++];
                const int vg = static_cast<int>(b1 & 0x3FU) - 32;
                const int dr = vg - 8 + static_cast<int>((b2 >> 4U) & 0x0FU);
                const int db = vg - 8 + static_cast<int>(b2 & 0x0FU);
                px.r = static_cast<uint8_t>(px.r + dr);
                px.g = static_cast<uint8_t>(px.g + vg);
                px.b = static_cast<uint8_t>(px.b + db);
            } else {
                // kQoiOpRun: 0..61 represents 1..62 repeated pixels (1 emitted now + run more).
                run = static_cast<uint8_t>(b1 & 0x3FU);
            }
            index[qoi_color_hash(px)] = px;
        }

        const size_t off = i * static_cast<size_t>(out_channels);
        out_pixels[off + 0U] = px.r;
        out_pixels[off + 1U] = px.g;
        out_pixels[off + 2U] = px.b;
        if (out_channels == 4U) {
            out_pixels[off + 3U] = px.a;
        }
    }

    // Reject trailing garbage or unconsumed run length extending past image end.
    if (run != 0U || p != chunks_end) {
        out_pixels.clear();
        return false;
    }

    out_desc.width = width;
    out_desc.height = height;
    out_desc.channels = out_channels;
    out_desc.colorspace = colorspace;
    return true;
}

}  // namespace hive::stream

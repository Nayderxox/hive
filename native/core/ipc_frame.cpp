#include "ipc_frame.hpp"

#include <cstring>

namespace hive::ipc {

void encode_header(uint16_t type, uint16_t flags, uint32_t length, uint8_t out[kHeaderLen]) {
    out[0] = static_cast<uint8_t>((kIpcMagic >> 24U) & 0xFFU);
    out[1] = static_cast<uint8_t>((kIpcMagic >> 16U) & 0xFFU);
    out[2] = static_cast<uint8_t>((kIpcMagic >> 8U) & 0xFFU);
    out[3] = static_cast<uint8_t>(kIpcMagic & 0xFFU);

    out[4] = static_cast<uint8_t>((type >> 8U) & 0xFFU);
    out[5] = static_cast<uint8_t>(type & 0xFFU);

    out[6] = static_cast<uint8_t>((flags >> 8U) & 0xFFU);
    out[7] = static_cast<uint8_t>(flags & 0xFFU);

    out[8] = static_cast<uint8_t>((length >> 24U) & 0xFFU);
    out[9] = static_cast<uint8_t>((length >> 16U) & 0xFFU);
    out[10] = static_cast<uint8_t>((length >> 8U) & 0xFFU);
    out[11] = static_cast<uint8_t>(length & 0xFFU);
}

bool decode_header(const uint8_t in[kHeaderLen], IpcHeader& out) {
    uint32_t magic = (static_cast<uint32_t>(in[0]) << 24U)
                   | (static_cast<uint32_t>(in[1]) << 16U)
                   | (static_cast<uint32_t>(in[2]) << 8U)
                   | static_cast<uint32_t>(in[3]);
    if (magic != kIpcMagic) {
        return false;
    }

    uint16_t type = static_cast<uint16_t>((static_cast<uint16_t>(in[4]) << 8U) | in[5]);
    uint16_t flags = static_cast<uint16_t>((static_cast<uint16_t>(in[6]) << 8U) | in[7]);
    uint32_t length = (static_cast<uint32_t>(in[8]) << 24U)
                    | (static_cast<uint32_t>(in[9]) << 16U)
                    | (static_cast<uint32_t>(in[10]) << 8U)
                    | static_cast<uint32_t>(in[11]);
    if (length > kMaxPayloadBytes) {
        return false;
    }

    out.type = type;
    out.flags = flags;
    out.length = length;
    return true;
}

bool serialize_frame(const IpcFrame& frame, std::vector<uint8_t>& out) {
    if (frame.payload.size() > kMaxPayloadBytes) {
        return false;
    }
    uint32_t len = static_cast<uint32_t>(frame.payload.size());
    out.resize(kHeaderLen + len);
    encode_header(frame.type, frame.flags, len, out.data());
    if (len > 0) {
        std::memcpy(out.data() + kHeaderLen, frame.payload.data(), len);
    }
    return true;
}

bool deserialize_frame(const std::vector<uint8_t>& bytes, IpcFrame& out) {
    if (bytes.size() < kHeaderLen) {
        return false;
    }
    IpcHeader hdr{};
    if (!decode_header(bytes.data(), hdr)) {
        return false;
    }
    if (bytes.size() != kHeaderLen + hdr.length) {
        return false;
    }
    out.type = hdr.type;
    out.flags = hdr.flags;
    out.payload.assign(bytes.begin() + static_cast<ptrdiff_t>(kHeaderLen), bytes.end());
    return true;
}

}  // namespace hive::ipc

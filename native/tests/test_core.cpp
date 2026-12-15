#include "hmac_sha256.hpp"
#include "ipc_frame.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

int failures = 0;

void expect(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "FAIL: " << msg << "\n";
        ++failures;
    }
}

void test_rfc4231_vectors() {
    // RFC 4231 Test Case 1
    {
        std::array<uint8_t, 20> key{};
        key.fill(0x0bU);
        const std::string data = "Hi There";
        const uint8_t expected[32] = {
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
            0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
            0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
            0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7
        };
        uint8_t actual[32]{};
        hive::ipc::hmac_sha256(
            key.data(), key.size(),
            reinterpret_cast<const uint8_t*>(data.data()), data.size(),
            actual
        );
        expect(hive::ipc::ct_equal(actual, expected, 32), "RFC 4231 Test Case 1");
    }

    // RFC 4231 Test Case 2
    {
        const std::string key = "Jefe";
        const std::string data = "what do ya want for nothing?";
        const uint8_t expected[32] = {
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
            0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
            0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
            0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
        };
        uint8_t actual[32]{};
        hive::ipc::hmac_sha256(
            reinterpret_cast<const uint8_t*>(key.data()), key.size(),
            reinterpret_cast<const uint8_t*>(data.data()), data.size(),
            actual
        );
        expect(hive::ipc::ct_equal(actual, expected, 32), "RFC 4231 Test Case 2");
    }

    // RFC 4231 Test Case 3
    {
        std::array<uint8_t, 20> key{};
        key.fill(0xaaU);
        std::array<uint8_t, 50> data{};
        data.fill(0xddU);
        const uint8_t expected[32] = {
            0x77, 0x3e, 0xa9, 0x1e, 0x36, 0x80, 0x0e, 0x46,
            0x85, 0x4d, 0xb8, 0xeb, 0xd0, 0x91, 0x81, 0xa7,
            0x29, 0x59, 0x09, 0x8b, 0x3e, 0xf8, 0xc1, 0x22,
            0xd9, 0x63, 0x55, 0x14, 0xce, 0xd5, 0x65, 0xfe
        };
        uint8_t actual[32]{};
        hive::ipc::hmac_sha256(key.data(), key.size(), data.data(), data.size(), actual);
        expect(hive::ipc::ct_equal(actual, expected, 32), "RFC 4231 Test Case 3");
    }
}

void test_ct_equal_and_hex() {
    uint8_t a[4] = {1, 2, 3, 4};
    uint8_t b[4] = {1, 2, 3, 4};
    uint8_t c[4] = {1, 2, 3, 5};
    expect(hive::ipc::ct_equal(a, b, 4), "ct_equal matching");
    expect(!hive::ipc::ct_equal(a, c, 4), "ct_equal mismatch");

    uint8_t key[32]{};
    expect(hive::ipc::hex_decode_32("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", key),
           "hex_decode_32 valid");
    expect(key[0] == 0x01U && key[31] == 0xefU, "hex_decode_32 bytes");
    expect(!hive::ipc::hex_decode_32("short", key), "hex_decode_32 rejects short");
    expect(!hive::ipc::hex_decode_32("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", key),
           "hex_decode_32 rejects non-hex");
}

void test_ipc_frame() {
    hive::ipc::IpcFrame frame;
    frame.type = hive::ipc::kMsgPing;
    frame.flags = hive::ipc::kFlagAckRequired;
    frame.payload = {0x01U, 0x02U, 0x03U, 0x04U};

    std::vector<uint8_t> raw;
    expect(hive::ipc::serialize_frame(frame, raw), "serialize_frame");
    expect(raw.size() == hive::ipc::kHeaderLen + 4, "serialized size");

    hive::ipc::IpcFrame decoded;
    expect(hive::ipc::deserialize_frame(raw, decoded), "deserialize_frame");
    expect(decoded.type == frame.type && decoded.flags == frame.flags && decoded.payload == frame.payload,
           "round-trip payload");

    // Bad magic
    std::vector<uint8_t> bad_magic = raw;
    bad_magic[0] = 0x00U;
    expect(!hive::ipc::deserialize_frame(bad_magic, decoded), "reject bad magic");

    // Oversized payload (> 1 MiB)
    uint8_t oversized_hdr[hive::ipc::kHeaderLen]{};
    hive::ipc::encode_header(hive::ipc::kMsgPing, 0, hive::ipc::kMaxPayloadBytes + 1U, oversized_hdr);
    hive::ipc::IpcHeader hdr{};
    expect(!hive::ipc::decode_header(oversized_hdr, hdr), "reject oversized payload");

    // Truncated buffer
    std::vector<uint8_t> truncated(raw.begin(), raw.begin() + 6);
    expect(!hive::ipc::deserialize_frame(truncated, decoded), "reject truncated buffer");
}

}  // namespace

int main() {
    test_rfc4231_vectors();
    test_ct_equal_and_hex();
    test_ipc_frame();
    if (failures != 0) {
        std::cerr << failures << " test(s) failed.\n";
        return 1;
    }
    std::cout << "All hive_core_tests passed.\n";
    return 0;
}

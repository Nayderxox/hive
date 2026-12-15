#include "chacha20_poly1305.hpp"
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

void test_rfc8439_chacha20_poly1305() {
    // RFC 8439 Section 2.8.2 official AEAD test vector
    const uint8_t key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    };
    const uint8_t nonce[12] = {
        0x07, 0x00, 0x00, 0x00,
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47
    };
    const uint8_t aad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7
    };
    const std::string plaintext =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    expect(plaintext.size() == 114U, "RFC 8439 plaintext length == 114");

    const uint8_t expected_ct[114] = {
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc,
        0x53, 0xef, 0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe,
        0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e,
        0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
        0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c,
        0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
        0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
        0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65,
        0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16
    };
    const uint8_t expected_tag[16] = {
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
    };

    std::vector<uint8_t> ct(plaintext.size());
    uint8_t tag[16]{};
    expect(
        hive::crypto::aead_encrypt(
            key, nonce, aad, sizeof(aad),
            reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size(),
            ct.data(), tag
        ),
        "RFC 8439 aead_encrypt"
    );
    expect(hive::ipc::ct_equal(ct.data(), expected_ct, sizeof(expected_ct)), "RFC 8439 ciphertext match");
    expect(hive::ipc::ct_equal(tag, expected_tag, sizeof(expected_tag)), "RFC 8439 tag match");

    std::vector<uint8_t> decrypted(ct.size());
    expect(
        hive::crypto::aead_decrypt(
            key, nonce, aad, sizeof(aad),
            ct.data(), ct.size(), tag, decrypted.data()
        ),
        "RFC 8439 aead_decrypt"
    );
    expect(
        std::memcmp(decrypted.data(), plaintext.data(), plaintext.size()) == 0,
        "RFC 8439 plaintext roundtrip"
    );

    // Tamper ciphertext
    std::vector<uint8_t> bad_ct = ct;
    bad_ct[0] ^= 0x01U;
    expect(
        !hive::crypto::aead_decrypt(key, nonce, aad, sizeof(aad), bad_ct.data(), bad_ct.size(), tag, decrypted.data()),
        "RFC 8439 reject tampered ciphertext"
    );

    // Tamper tag
    uint8_t bad_tag[16]{};
    std::memcpy(bad_tag, tag, 16);
    bad_tag[15] ^= 0x80U;
    expect(
        !hive::crypto::aead_decrypt(key, nonce, aad, sizeof(aad), ct.data(), ct.size(), bad_tag, decrypted.data()),
        "RFC 8439 reject tampered tag"
    );

    // Tamper AAD
    uint8_t bad_aad[12]{};
    std::memcpy(bad_aad, aad, 12);
    bad_aad[0] ^= 0x01U;
    expect(
        !hive::crypto::aead_decrypt(key, nonce, bad_aad, sizeof(bad_aad), ct.data(), ct.size(), tag, decrypted.data()),
        "RFC 8439 reject tampered AAD"
    );
}

}  // namespace

int main() {
    test_rfc4231_vectors();
    test_ct_equal_and_hex();
    test_ipc_frame();
    test_rfc8439_chacha20_poly1305();
    if (failures != 0) {
        std::cerr << failures << " test(s) failed.\n";
        return 1;
    }
    std::cout << "All hive_core_tests passed.\n";
    return 0;
}

#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace hive::ipc {

void sha256(const uint8_t* data, size_t len, uint8_t out[32]);

void hmac_sha256(
    const uint8_t* key,
    size_t key_len,
    const uint8_t* msg,
    size_t msg_len,
    uint8_t out[32]
);

bool hex_decode_32(std::string_view hex, uint8_t out[32]);

bool ct_equal(const uint8_t* a, const uint8_t* b, size_t len);

void secure_zero(void* p, size_t n);

}  // namespace hive::ipc

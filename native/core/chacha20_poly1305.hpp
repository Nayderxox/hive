#pragma once

#include <cstddef>
#include <cstdint>

namespace hive::crypto {

// RFC 8439 AEAD_CHACHA20_POLY1305 encryption.
// Returns false on invalid arguments (e.g. null non-empty buffers).
bool aead_encrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t* aad,
    size_t aad_len,
    const uint8_t* plaintext,
    size_t pt_len,
    uint8_t* ciphertext,
    uint8_t tag[16]
);

// RFC 8439 AEAD_CHACHA20_POLY1305 decryption with constant-time tag verification.
// Returns false if authentication fails (plaintext is zeroed on failure).
bool aead_decrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t* aad,
    size_t aad_len,
    const uint8_t* ciphertext,
    size_t ct_len,
    const uint8_t tag[16],
    uint8_t* plaintext
);

}  // namespace hive::crypto

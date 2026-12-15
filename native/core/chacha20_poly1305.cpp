#include "chacha20_poly1305.hpp"
#include "hmac_sha256.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace hive::crypto {

namespace {

inline uint32_t load32_le(const uint8_t* p) {
    return static_cast<uint32_t>(p[0])
        | (static_cast<uint32_t>(p[1]) << 8U)
        | (static_cast<uint32_t>(p[2]) << 16U)
        | (static_cast<uint32_t>(p[3]) << 24U);
}

inline void store32_le(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

inline void store64_le(uint8_t* p, uint64_t v) {
    for (size_t i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
}

inline uint32_t rotl32(uint32_t v, unsigned n) {
    return (v << n) | (v >> (32U - n));
}

inline void quarter_round(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    a += b; d ^= a; d = rotl32(d, 16);
    c += d; b ^= c; b = rotl32(b, 12);
    a += b; d ^= a; d = rotl32(d, 8);
    c += d; b ^= c; b = rotl32(b, 7);
}

void chacha20_block(
    const uint8_t key[32],
    uint32_t counter,
    const uint8_t nonce[12],
    uint8_t out[64]
) {
    uint32_t state[16] = {
        0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U,
        load32_le(key + 0),  load32_le(key + 4),  load32_le(key + 8),  load32_le(key + 12),
        load32_le(key + 16), load32_le(key + 20), load32_le(key + 24), load32_le(key + 28),
        counter,
        load32_le(nonce + 0), load32_le(nonce + 4), load32_le(nonce + 8)
    };

    uint32_t x[16];
    std::memcpy(x, state, sizeof(state));

    for (int i = 0; i < 10; ++i) {
        // Column rounds
        quarter_round(x[0], x[4], x[8],  x[12]);
        quarter_round(x[1], x[5], x[9],  x[13]);
        quarter_round(x[2], x[6], x[10], x[14]);
        quarter_round(x[3], x[7], x[11], x[15]);
        // Diagonal rounds
        quarter_round(x[0], x[5], x[10], x[15]);
        quarter_round(x[1], x[6], x[11], x[12]);
        quarter_round(x[2], x[7], x[8],  x[13]);
        quarter_round(x[3], x[4], x[9],  x[14]);
    }

    for (size_t i = 0; i < 16; ++i) {
        store32_le(out + i * 4U, x[i] + state[i]);
    }
    hive::ipc::secure_zero(state, sizeof(state));
    hive::ipc::secure_zero(x, sizeof(x));
}

void chacha20_xor(
    const uint8_t key[32],
    uint32_t initial_counter,
    const uint8_t nonce[12],
    const uint8_t* in,
    size_t len,
    uint8_t* out
) {
    std::array<uint8_t, 64> keystream{};
    uint32_t counter = initial_counter;
    size_t offset = 0;
    while (offset < len) {
        chacha20_block(key, counter, nonce, keystream.data());
        const size_t chunk = std::min<size_t>(64, len - offset);
        for (size_t i = 0; i < chunk; ++i) {
            out[offset + i] = static_cast<uint8_t>(in[offset + i] ^ keystream[i]);
        }
        offset += chunk;
        ++counter;
    }
    hive::ipc::secure_zero(keystream.data(), keystream.size());
}

struct Poly1305State {
    uint32_t r[5]{};
    uint32_t h[5]{};
    uint32_t pad[4]{};
    uint8_t buf[16]{};
    size_t leftover = 0;
};

void poly1305_init(Poly1305State& st, const uint8_t otk[32]) {
    st.r[0] = (load32_le(otk + 0)) & 0x3ffffffU;
    st.r[1] = (load32_le(otk + 3) >> 2U) & 0x3ffff03U;
    st.r[2] = (load32_le(otk + 6) >> 4U) & 0x3ffc0ffU;
    st.r[3] = (load32_le(otk + 9) >> 6U) & 0x3f03fffU;
    st.r[4] = (load32_le(otk + 12) >> 8U) & 0x00fffffU;

    for (size_t i = 0; i < 5; ++i) {
        st.h[i] = 0;
    }
    st.pad[0] = load32_le(otk + 16);
    st.pad[1] = load32_le(otk + 20);
    st.pad[2] = load32_le(otk + 24);
    st.pad[3] = load32_le(otk + 28);
    st.leftover = 0;
}

void poly1305_blocks(Poly1305State& st, const uint8_t* m, size_t bytes, uint32_t hibit) {
    const uint32_t r0 = st.r[0];
    const uint32_t r1 = st.r[1];
    const uint32_t r2 = st.r[2];
    const uint32_t r3 = st.r[3];
    const uint32_t r4 = st.r[4];

    const uint32_t s1 = r1 * 5U;
    const uint32_t s2 = r2 * 5U;
    const uint32_t s3 = r3 * 5U;
    const uint32_t s4 = r4 * 5U;

    uint32_t h0 = st.h[0];
    uint32_t h1 = st.h[1];
    uint32_t h2 = st.h[2];
    uint32_t h3 = st.h[3];
    uint32_t h4 = st.h[4];

    while (bytes >= 16U) {
        h0 += load32_le(m + 0) & 0x3ffffffU;
        h1 += (load32_le(m + 3) >> 2U) & 0x3ffffffU;
        h2 += (load32_le(m + 6) >> 4U) & 0x3ffffffU;
        h3 += (load32_le(m + 9) >> 6U) & 0x3ffffffU;
        h4 += (load32_le(m + 12) >> 8U) | hibit;

        const uint64_t d0 = static_cast<uint64_t>(h0) * r0
            + static_cast<uint64_t>(h1) * s4
            + static_cast<uint64_t>(h2) * s3
            + static_cast<uint64_t>(h3) * s2
            + static_cast<uint64_t>(h4) * s1;
        uint64_t d1 = static_cast<uint64_t>(h0) * r1
            + static_cast<uint64_t>(h1) * r0
            + static_cast<uint64_t>(h2) * s4
            + static_cast<uint64_t>(h3) * s3
            + static_cast<uint64_t>(h4) * s2;
        uint64_t d2 = static_cast<uint64_t>(h0) * r2
            + static_cast<uint64_t>(h1) * r1
            + static_cast<uint64_t>(h2) * r0
            + static_cast<uint64_t>(h3) * s4
            + static_cast<uint64_t>(h4) * s3;
        uint64_t d3 = static_cast<uint64_t>(h0) * r3
            + static_cast<uint64_t>(h1) * r2
            + static_cast<uint64_t>(h2) * r1
            + static_cast<uint64_t>(h3) * r0
            + static_cast<uint64_t>(h4) * s4;
        uint64_t d4 = static_cast<uint64_t>(h0) * r4
            + static_cast<uint64_t>(h1) * r3
            + static_cast<uint64_t>(h2) * r2
            + static_cast<uint64_t>(h3) * r1
            + static_cast<uint64_t>(h4) * r0;

        uint32_t c = static_cast<uint32_t>(d0 >> 26U);
        h0 = static_cast<uint32_t>(d0) & 0x3ffffffU;
        d1 += c; c = static_cast<uint32_t>(d1 >> 26U); h1 = static_cast<uint32_t>(d1) & 0x3ffffffU;
        d2 += c; c = static_cast<uint32_t>(d2 >> 26U); h2 = static_cast<uint32_t>(d2) & 0x3ffffffU;
        d3 += c; c = static_cast<uint32_t>(d3 >> 26U); h3 = static_cast<uint32_t>(d3) & 0x3ffffffU;
        d4 += c; c = static_cast<uint32_t>(d4 >> 26U); h4 = static_cast<uint32_t>(d4) & 0x3ffffffU;
        h0 += c * 5U;
        c = h0 >> 26U;
        h0 &= 0x3ffffffU;
        h1 += c;

        m += 16U;
        bytes -= 16U;
    }

    st.h[0] = h0;
    st.h[1] = h1;
    st.h[2] = h2;
    st.h[3] = h3;
    st.h[4] = h4;
}

void poly1305_update(Poly1305State& st, const uint8_t* m, size_t bytes) {
    if (bytes == 0U) {
        return;
    }
    if (st.leftover > 0U) {
        const size_t want = std::min(16U - st.leftover, bytes);
        std::memcpy(st.buf + st.leftover, m, want);
        bytes -= want;
        m += want;
        st.leftover += want;
        if (st.leftover < 16U) {
            return;
        }
        poly1305_blocks(st, st.buf, 16U, 1U << 24U);
        st.leftover = 0U;
    }
    if (bytes >= 16U) {
        const size_t want = bytes & ~size_t{15U};
        poly1305_blocks(st, m, want, 1U << 24U);
        m += want;
        bytes -= want;
    }
    if (bytes > 0U) {
        std::memcpy(st.buf, m, bytes);
        st.leftover = bytes;
    }
}

void poly1305_finish(Poly1305State& st, uint8_t tag[16]) {
    if (st.leftover > 0U) {
        st.buf[st.leftover] = 1U;
        for (size_t i = st.leftover + 1U; i < 16U; ++i) {
            st.buf[i] = 0U;
        }
        poly1305_blocks(st, st.buf, 16U, 0U);
    }

    uint32_t h0 = st.h[0];
    uint32_t h1 = st.h[1];
    uint32_t h2 = st.h[2];
    uint32_t h3 = st.h[3];
    uint32_t h4 = st.h[4];

    uint32_t c = h1 >> 26U; h1 &= 0x3ffffffU;
    h2 += c; c = h2 >> 26U; h2 &= 0x3ffffffU;
    h3 += c; c = h3 >> 26U; h3 &= 0x3ffffffU;
    h4 += c; c = h4 >> 26U; h4 &= 0x3ffffffU;
    h0 += c * 5U; c = h0 >> 26U; h0 &= 0x3ffffffU;
    h1 += c;

    uint32_t g0 = h0 + 5U; c = g0 >> 26U; g0 &= 0x3ffffffU;
    uint32_t g1 = h1 + c; c = g1 >> 26U; g1 &= 0x3ffffffU;
    uint32_t g2 = h2 + c; c = g2 >> 26U; g2 &= 0x3ffffffU;
    uint32_t g3 = h3 + c; c = g3 >> 26U; g3 &= 0x3ffffffU;
    uint32_t g4 = h4 + c - (1U << 26U);

    const uint32_t mask = (g4 >> 31U) - 1U;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    const uint32_t inv_mask = ~mask;
    h0 = (h0 & inv_mask) | g0;
    h1 = (h1 & inv_mask) | g1;
    h2 = (h2 & inv_mask) | g2;
    h3 = (h3 & inv_mask) | g3;
    h4 = (h4 & inv_mask) | g4;

    h0 = (h0 | (h1 << 26U)) & 0xffffffffU;
    h1 = ((h1 >> 6U) | (h2 << 20U)) & 0xffffffffU;
    h2 = ((h2 >> 12U) | (h3 << 14U)) & 0xffffffffU;
    h3 = ((h3 >> 18U) | (h4 << 8U)) & 0xffffffffU;

    uint64_t f = static_cast<uint64_t>(h0) + st.pad[0];
    h0 = static_cast<uint32_t>(f);
    f = static_cast<uint64_t>(h1) + st.pad[1] + (f >> 32U);
    h1 = static_cast<uint32_t>(f);
    f = static_cast<uint64_t>(h2) + st.pad[2] + (f >> 32U);
    h2 = static_cast<uint32_t>(f);
    f = static_cast<uint64_t>(h3) + st.pad[3] + (f >> 32U);
    h3 = static_cast<uint32_t>(f);

    store32_le(tag + 0, h0);
    store32_le(tag + 4, h1);
    store32_le(tag + 8, h2);
    store32_le(tag + 12, h3);

    hive::ipc::secure_zero(&st, sizeof(st));
}

void compute_aead_tag(
    const uint8_t otk[32],
    const uint8_t* aad,
    size_t aad_len,
    const uint8_t* ct,
    size_t ct_len,
    uint8_t tag[16]
) {
    static constexpr uint8_t kZeros[16]{};
    Poly1305State st;
    poly1305_init(st, otk);

    if (aad_len > 0U) {
        poly1305_update(st, aad, aad_len);
        const size_t pad = (16U - (aad_len & 15U)) & 15U;
        if (pad > 0U) {
            poly1305_update(st, kZeros, pad);
        }
    }
    if (ct_len > 0U) {
        poly1305_update(st, ct, ct_len);
        const size_t pad = (16U - (ct_len & 15U)) & 15U;
        if (pad > 0U) {
            poly1305_update(st, kZeros, pad);
        }
    }

    uint8_t lens[16]{};
    store64_le(lens + 0, static_cast<uint64_t>(aad_len));
    store64_le(lens + 8, static_cast<uint64_t>(ct_len));
    poly1305_update(st, lens, 16U);
    poly1305_finish(st, tag);
}

}  // namespace

bool aead_encrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t* aad,
    size_t aad_len,
    const uint8_t* plaintext,
    size_t pt_len,
    uint8_t* ciphertext,
    uint8_t tag[16]
) {
    if (key == nullptr || nonce == nullptr || tag == nullptr) {
        return false;
    }
    if ((aad_len > 0U && aad == nullptr) || (pt_len > 0U && (plaintext == nullptr || ciphertext == nullptr))) {
        return false;
    }

    std::array<uint8_t, 64> otk_block{};
    chacha20_block(key, 0U, nonce, otk_block.data());
    if (pt_len > 0U) {
        chacha20_xor(key, 1U, nonce, plaintext, pt_len, ciphertext);
    }
    compute_aead_tag(otk_block.data(), aad, aad_len, ciphertext, pt_len, tag);
    hive::ipc::secure_zero(otk_block.data(), otk_block.size());
    return true;
}

bool aead_decrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t* aad,
    size_t aad_len,
    const uint8_t* ciphertext,
    size_t ct_len,
    const uint8_t tag[16],
    uint8_t* plaintext
) {
    if (key == nullptr || nonce == nullptr || tag == nullptr) {
        return false;
    }
    if ((aad_len > 0U && aad == nullptr) || (ct_len > 0U && (ciphertext == nullptr || plaintext == nullptr))) {
        return false;
    }

    std::array<uint8_t, 64> otk_block{};
    chacha20_block(key, 0U, nonce, otk_block.data());

    uint8_t expected_tag[16]{};
    compute_aead_tag(otk_block.data(), aad, aad_len, ciphertext, ct_len, expected_tag);
    hive::ipc::secure_zero(otk_block.data(), otk_block.size());

    const bool ok = hive::ipc::ct_equal(expected_tag, tag, 16U);
    hive::ipc::secure_zero(expected_tag, sizeof(expected_tag));
    if (!ok) {
        if (ct_len > 0U && plaintext != nullptr) {
            hive::ipc::secure_zero(plaintext, ct_len);
        }
        return false;
    }

    if (ct_len > 0U) {
        chacha20_xor(key, 1U, nonce, ciphertext, ct_len, plaintext);
    }
    return true;
}

}  // namespace hive::crypto

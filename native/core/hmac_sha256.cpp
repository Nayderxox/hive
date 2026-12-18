#include "hmac_sha256.hpp"

#include <array>
#include <cstring>

namespace hive::ipc {
namespace {

constexpr std::array<uint32_t, 64> kSha256K = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

inline uint32_t rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

struct Sha256Ctx {
    std::array<uint32_t, 8> state = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    uint64_t bit_len = 0;
    std::array<uint8_t, 64> buf{};
    size_t buf_len = 0;

    void transform(const uint8_t block[64]) {
        uint32_t w[64]{};
        for (size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24U)
                 | (static_cast<uint32_t>(block[i * 4 + 1]) << 16U)
                 | (static_cast<uint32_t>(block[i * 4 + 2]) << 8U)
                 | static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (size_t i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7U) ^ rotr(w[i - 15], 18U) ^ (w[i - 15] >> 3U);
            uint32_t s1 = rotr(w[i - 2], 17U) ^ rotr(w[i - 2], 19U) ^ (w[i - 2] >> 10U);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state[0];
        uint32_t b = state[1];
        uint32_t c = state[2];
        uint32_t d = state[3];
        uint32_t e = state[4];
        uint32_t f = state[5];
        uint32_t g = state[6];
        uint32_t h = state[7];

        for (size_t i = 0; i < 64; ++i) {
            uint32_t s1 = rotr(e, 6U) ^ rotr(e, 11U) ^ rotr(e, 25U);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
            uint32_t s0 = rotr(a, 2U) ^ rotr(a, 13U) ^ rotr(a, 22U);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = s0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }

    void update(const uint8_t* data, size_t len) {
        if (len == 0 || data == nullptr) {
            return;
        }
        bit_len += static_cast<uint64_t>(len) * 8ULL;
        size_t offset = 0;
        if (buf_len > 0) {
            size_t copy = std::min(64 - buf_len, len);
            std::memcpy(buf.data() + buf_len, data, copy);
            buf_len += copy;
            offset += copy;
            if (buf_len == 64) {
                transform(buf.data());
                buf_len = 0;
            }
        }
        while (offset + 64 <= len) {
            transform(data + offset);
            offset += 64;
        }
        if (offset < len) {
            buf_len = len - offset;
            std::memcpy(buf.data(), data + offset, buf_len);
        }
    }

    void finish(uint8_t out[32]) {
        buf[buf_len++] = 0x80U;
        if (buf_len > 56) {
            while (buf_len < 64) {
                buf[buf_len++] = 0x00U;
            }
            transform(buf.data());
            buf_len = 0;
        }
        while (buf_len < 56) {
            buf[buf_len++] = 0x00U;
        }
        for (int i = 7; i >= 0; --i) {
            buf[buf_len++] = static_cast<uint8_t>((bit_len >> (static_cast<unsigned>(i) * 8U)) & 0xFFU);
        }
        transform(buf.data());
        for (size_t i = 0; i < 8; ++i) {
            out[i * 4] = static_cast<uint8_t>((state[i] >> 24U) & 0xFFU);
            out[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16U) & 0xFFU);
            out[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8U) & 0xFFU);
            out[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xFFU);
        }
        secure_zero(buf.data(), buf.size());
        secure_zero(state.data(), state.size() * sizeof(uint32_t));
    }
};

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

}  // namespace

void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    Sha256Ctx ctx;
    ctx.update(data, len);
    ctx.finish(out);
}

void hmac_sha256(
    const uint8_t* key,
    size_t key_len,
    const uint8_t* msg,
    size_t msg_len,
    uint8_t out[32]
) {
    std::array<uint8_t, 64> k_pad{};
    if (key_len > 64) {
        sha256(key, key_len, k_pad.data());
    } else if (key_len > 0 && key != nullptr) {
        std::memcpy(k_pad.data(), key, key_len);
    }

    std::array<uint8_t, 64> ipad{};
    std::array<uint8_t, 64> opad{};
    for (size_t i = 0; i < 64; ++i) {
        ipad[i] = static_cast<uint8_t>(k_pad[i] ^ 0x36U);
        opad[i] = static_cast<uint8_t>(k_pad[i] ^ 0x5cU);
    }

    std::array<uint8_t, 32> inner_hash{};
    {
        Sha256Ctx inner;
        inner.update(ipad.data(), ipad.size());
        inner.update(msg, msg_len);
        inner.finish(inner_hash.data());
    }
    {
        Sha256Ctx outer;
        outer.update(opad.data(), opad.size());
        outer.update(inner_hash.data(), inner_hash.size());
        outer.finish(out);
    }

    secure_zero(k_pad.data(), k_pad.size());
    secure_zero(ipad.data(), ipad.size());
    secure_zero(opad.data(), opad.size());
    secure_zero(inner_hash.data(), inner_hash.size());
}

bool hex_decode_32(std::string_view hex, uint8_t out[32]) {
    if (hex.size() != 64) {
        return false;
    }
    for (size_t i = 0; i < 32; ++i) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            secure_zero(out, 32);
            return false;
        }
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool ct_equal(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

void secure_zero(void* p, size_t n) {
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) {
        vp[i] = 0;
    }
}

}  // namespace hive::ipc

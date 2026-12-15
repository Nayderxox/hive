#include "rs_fec.hpp"

#include <array>
#include <cstring>

namespace hive::stream {

namespace {

constexpr uint16_t kGfPoly = 0x11DU;  // x^8 + x^4 + x^3 + x^2 + 1

struct GfTables {
    std::array<uint8_t, 512> exp{};
    std::array<uint8_t, 256> log{};

    constexpr GfTables() {
        uint16_t x = 1U;
        for (size_t i = 0; i < 255U; ++i) {
            exp[i] = static_cast<uint8_t>(x);
            log[x] = static_cast<uint8_t>(i);
            x <<= 1U;
            if ((x & 0x100U) != 0U) {
                x ^= kGfPoly;
            }
        }
        for (size_t i = 255U; i < 512U; ++i) {
            exp[i] = exp[i - 255U];
        }
        log[0] = 0U;
    }
};

constexpr GfTables kGf{};

inline uint8_t gf_mul(uint8_t a, uint8_t b) {
    if (a == 0U || b == 0U) {
        return 0U;
    }
    return kGf.exp[static_cast<size_t>(kGf.log[a]) + static_cast<size_t>(kGf.log[b])];
}

inline uint8_t gf_inv(uint8_t a) {
    if (a == 0U) {
        return 0U;
    }
    return kGf.exp[255U - static_cast<size_t>(kGf.log[a])];
}

inline uint8_t cauchy_coeff(uint8_t k, uint8_t parity_row, uint8_t data_col) {
    const uint8_t denom = static_cast<uint8_t>(static_cast<uint8_t>(k + parity_row) ^ data_col);
    return gf_inv(denom);
}

void gf_mul_add(uint8_t* dst, const uint8_t* src, uint8_t coeff, size_t len) {
    if (coeff == 0U) {
        return;
    }
    if (coeff == 1U) {
        for (size_t i = 0; i < len; ++i) {
            dst[i] ^= src[i];
        }
        return;
    }
    std::array<uint8_t, 256> mul_row{};
    mul_row[0] = 0U;
    const size_t log_c = static_cast<size_t>(kGf.log[coeff]);
    for (size_t v = 1U; v < 256U; ++v) {
        mul_row[v] = kGf.exp[static_cast<size_t>(kGf.log[v]) + log_c];
    }
    for (size_t i = 0; i < len; ++i) {
        dst[i] ^= mul_row[src[i]];
    }
}

bool invert_matrix(
    std::array<std::array<uint8_t, kMaxDataShards>, kMaxDataShards>& mat,
    std::array<std::array<uint8_t, kMaxDataShards>, kMaxDataShards>& inv,
    uint8_t k
) {
    for (uint8_t r = 0; r < k; ++r) {
        for (uint8_t c = 0; c < k; ++c) {
            inv[r][c] = (r == c) ? 1U : 0U;
        }
    }

    for (uint8_t col = 0; col < k; ++col) {
        uint8_t pivot = col;
        while (pivot < k && mat[pivot][col] == 0U) {
            ++pivot;
        }
        if (pivot == k) {
            return false;
        }
        if (pivot != col) {
            for (uint8_t c = 0; c < k; ++c) {
                const uint8_t tmp_m = mat[col][c];
                mat[col][c] = mat[pivot][c];
                mat[pivot][c] = tmp_m;

                const uint8_t tmp_i = inv[col][c];
                inv[col][c] = inv[pivot][c];
                inv[pivot][c] = tmp_i;
            }
        }

        const uint8_t piv_val = mat[col][col];
        if (piv_val != 1U) {
            const uint8_t inv_piv = gf_inv(piv_val);
            for (uint8_t c = 0; c < k; ++c) {
                mat[col][c] = gf_mul(mat[col][c], inv_piv);
                inv[col][c] = gf_mul(inv[col][c], inv_piv);
            }
        }

        for (uint8_t row = 0; row < k; ++row) {
            if (row == col) {
                continue;
            }
            const uint8_t factor = mat[row][col];
            if (factor == 0U) {
                continue;
            }
            for (uint8_t c = 0; c < k; ++c) {
                mat[row][c] ^= gf_mul(factor, mat[col][c]);
                inv[row][c] ^= gf_mul(factor, inv[col][c]);
            }
        }
    }
    return true;
}

}  // namespace

bool encode_parity(
    const uint8_t* const* data_shards,
    uint8_t k,
    uint8_t m,
    size_t shard_len,
    uint8_t* const* parity_shards
) {
    if (k < 1U || k > kMaxDataShards || m > kMaxParityShards
        || shard_len < 1U || shard_len > kMaxShardBytes
        || data_shards == nullptr) {
        return false;
    }
    for (uint8_t j = 0; j < k; ++j) {
        if (data_shards[j] == nullptr) {
            return false;
        }
    }
    if (m == 0U) {
        return true;
    }
    if (parity_shards == nullptr) {
        return false;
    }
    for (uint8_t i = 0; i < m; ++i) {
        if (parity_shards[i] == nullptr) {
            return false;
        }
    }

    for (uint8_t i = 0; i < m; ++i) {
        std::memset(parity_shards[i], 0, shard_len);
        for (uint8_t j = 0; j < k; ++j) {
            gf_mul_add(parity_shards[i], data_shards[j], cauchy_coeff(k, i, j), shard_len);
        }
    }
    return true;
}

bool reconstruct_data(
    uint8_t* const* all_shards,
    const bool* present,
    uint8_t k,
    uint8_t m,
    size_t shard_len
) {
    if (k < 1U || k > kMaxDataShards || m > kMaxParityShards
        || shard_len < 1U || shard_len > kMaxShardBytes
        || all_shards == nullptr || present == nullptr) {
        return false;
    }

    const size_t total = static_cast<size_t>(k) + static_cast<size_t>(m);
    for (size_t i = 0; i < total; ++i) {
        if (all_shards[i] == nullptr) {
            return false;
        }
    }

    bool all_data_present = true;
    for (uint8_t j = 0; j < k; ++j) {
        if (!present[j]) {
            all_data_present = false;
            break;
        }
    }
    if (all_data_present) {
        return true;
    }

    std::array<uint8_t, kMaxDataShards> selected{};
    uint8_t found = 0;
    for (size_t i = 0; i < total && found < k; ++i) {
        if (present[i]) {
            selected[found++] = static_cast<uint8_t>(i);
        }
    }
    if (found < k) {
        return false;
    }

    std::array<std::array<uint8_t, kMaxDataShards>, kMaxDataShards> submatrix{};
    std::array<std::array<uint8_t, kMaxDataShards>, kMaxDataShards> inverse{};
    for (uint8_t r = 0; r < k; ++r) {
        const uint8_t shard_idx = selected[r];
        if (shard_idx < k) {
            submatrix[r][shard_idx] = 1U;
        } else {
            const uint8_t p_row = static_cast<uint8_t>(shard_idx - k);
            for (uint8_t c = 0; c < k; ++c) {
                submatrix[r][c] = cauchy_coeff(k, p_row, c);
            }
        }
    }

    if (!invert_matrix(submatrix, inverse, k)) {
        return false;
    }

    // Reconstruct every missing data shard j in-place. Because !present[j], j is never in selected[].
    for (uint8_t j = 0; j < k; ++j) {
        if (present[j]) {
            continue;
        }
        std::memset(all_shards[j], 0, shard_len);
        for (uint8_t r = 0; r < k; ++r) {
            gf_mul_add(all_shards[j], all_shards[selected[r]], inverse[j][r], shard_len);
        }
    }
    return true;
}

}  // namespace hive::stream

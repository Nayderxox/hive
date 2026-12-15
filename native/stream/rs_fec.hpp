#pragma once

#include <cstddef>
#include <cstdint>

namespace hive::stream {

inline constexpr uint8_t kMaxDataShards = 64;
inline constexpr uint8_t kMaxParityShards = 32;
inline constexpr size_t kMaxShardBytes = 8600;

// Encodes m systematic Cauchy Reed-Solomon parity shards over GF(2^8) (poly 0x11D).
// Validates 1 <= k <= kMaxDataShards, m <= kMaxParityShards, 1 <= shard_len <= kMaxShardBytes,
// and non-null pointers. If m == 0, returns true immediately after validation.
bool encode_parity(
    const uint8_t* const* data_shards,
    uint8_t k,
    uint8_t m,
    size_t shard_len,
    uint8_t* const* parity_shards
);

// Reconstructs any missing data shards [0..k-1] in-place from any k present shards out of k + m.
// all_shards has length k + m ([0..k-1] data, [k..k+m-1] parity), each pointing to a writable
// shard_len-byte buffer. Returns true immediately if all k data shards are already present.
// Returns false if fewer than k shards are present or arguments are invalid.
bool reconstruct_data(
    uint8_t* const* all_shards,
    const bool* present,
    uint8_t k,
    uint8_t m,
    size_t shard_len
);

}  // namespace hive::stream

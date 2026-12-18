#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <vector>

namespace hive::stream {

inline constexpr size_t kAudioFrameHeaderLen = 16U;
inline constexpr uint32_t kAudioDefaultSampleRate = 48000U;
inline constexpr uint8_t kAudioDefaultChannels = 2U;
inline constexpr uint16_t kAudioDefaultFrameMs = 10U;
inline constexpr uint16_t kAudioDefaultFrameSamples = 480U;
inline constexpr uint16_t kAudioMaxFrameSamples = 1920U;

inline constexpr uint8_t kAudioWireCodecImaAdpcm = 1U;
inline constexpr uint8_t kAudioWireCodecPcm16 = 2U;
inline constexpr uint8_t kAudioWireCodecOpusReserved = 3U;

inline constexpr uint16_t kAudioFlagSilenceDtx = 0x0001U;
inline constexpr uint16_t kAudioFlagPerAppLoopback = 0x0002U;
inline constexpr uint16_t kAudioFlagDryRun = 0x0004U;

struct AudioFrameHeader {
    uint8_t codec_id = kAudioWireCodecImaAdpcm;
    uint8_t channels = kAudioDefaultChannels;
    uint16_t sample_rate_hz = static_cast<uint16_t>(kAudioDefaultSampleRate);
    uint16_t frame_samples = kAudioDefaultFrameSamples;
    uint16_t flags = 0U;
    uint64_t pts_us = 0ULL;
};

struct DecodedAudioFrame {
    AudioFrameHeader header{};
    std::vector<int16_t> pcm;  // interleaved PCM16: frame_samples * channels
};

struct ImaAdpcmChannelState {
    int32_t predictor = 0;
    int32_t step_index = 0;
    bool initialized = false;
};

class ImaAdpcmState {
public:
    void reset();
    ImaAdpcmChannelState& channel(size_t ch);
    const ImaAdpcmChannelState& channel(size_t ch) const;

private:
    std::array<ImaAdpcmChannelState, 2> ch_{};
};

// Encodes interleaved PCM16 audio into the 16-byte big-endian wire header + codec payload.
// If state is non-null, carries predictor/step_index across frames while keeping each packet
// self-describing (header carries the starting predictor/step_index for stateless recovery).
bool encode_audio_frame(
    const AudioFrameHeader& hdr,
    const int16_t* pcm_interleaved,
    size_t pcm_sample_count,
    std::vector<uint8_t>& out_packet,
    ImaAdpcmState* state = nullptr
);

// Decodes a 16-byte big-endian audio wire packet into interleaved PCM16 samples.
// Strictly bounds-checks header fields, codec payload size, and ADPCM step indices.
bool decode_audio_frame(
    const uint8_t* data,
    size_t len,
    DecodedAudioFrame& out_frame
);

// Bounded adaptive jitter buffer ordered by pts_us.
// Drops late/duplicate frames and evicts oldest frames on overflow.
// On underrun, outputs smooth fade-to-zero concealment (no clicks).
class AudioJitterBuffer {
public:
    static constexpr size_t kDefaultTargetDepth = 2U;  // 20 ms at 10 ms frames
    static constexpr size_t kDefaultMaxCapacity = 8U;  // 80 ms at 10 ms frames

    explicit AudioJitterBuffer(
        size_t target_depth = kDefaultTargetDepth,
        size_t max_capacity = kDefaultMaxCapacity,
        uint8_t channels = kAudioDefaultChannels,
        uint16_t frame_samples = kAudioDefaultFrameSamples
    );

    void reset();
    void configure(uint8_t channels, uint16_t frame_samples);

    // Returns true if inserted; false if dropped as late/duplicate or invalid.
    bool push(DecodedAudioFrame&& frame);

    // Pops the next ordered frame into out_pcm.
    // Returns true if a real decoded frame was returned; false if fade-to-zero concealment was generated.
    bool pop(std::vector<int16_t>& out_pcm, uint64_t* out_pts_us = nullptr);

    size_t size() const;
    uint64_t jitter_drops() const;
    uint64_t underrun_count() const;

private:
    size_t target_depth_ = kDefaultTargetDepth;
    size_t max_capacity_ = kDefaultMaxCapacity;
    uint8_t channels_ = kAudioDefaultChannels;
    uint16_t frame_samples_ = kAudioDefaultFrameSamples;

    std::deque<DecodedAudioFrame> queue_;
    bool primed_ = false;
    bool has_last_popped_ = false;
    uint64_t last_popped_pts_us_ = 0ULL;
    std::array<int16_t, 2> last_sample_{0, 0};
    uint64_t jitter_drops_ = 0ULL;
    uint64_t underrun_count_ = 0ULL;
};

}  // namespace hive::stream

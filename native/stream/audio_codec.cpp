#include "audio_codec.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <utility>

namespace hive::stream {

namespace {

constexpr std::array<int32_t, 16> kImaIndexTable = {
    -1, -1, -1, -1, 2, 4, 6, 8,
    -1, -1, -1, -1, 2, 4, 6, 8
};

constexpr std::array<int32_t, 89> kImaStepTable = {
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17,
    19, 21, 23, 25, 28, 31, 34, 37, 41, 45,
    50, 55, 60, 66, 73, 80, 88, 97, 107, 118,
    130, 143, 157, 173, 190, 209, 230, 253, 279, 307,
    337, 371, 408, 449, 494, 544, 598, 658, 724, 796,
    876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
    2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
    5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
    15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767
};

inline void store16_be(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
}

inline void store64_be(std::vector<uint8_t>& out, uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<uint8_t>((v >> static_cast<unsigned>(shift)) & 0xFFU));
    }
}

inline uint16_t load16_be(const uint8_t* p) {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(p[0]) << 8U) | static_cast<uint16_t>(p[1])
    );
}

inline uint64_t load64_be(const uint8_t* p) {
    uint64_t v = 0ULL;
    for (size_t i = 0; i < 8U; ++i) {
        v = (v << 8U) | static_cast<uint64_t>(p[i]);
    }
    return v;
}

inline void store16_le(std::vector<uint8_t>& out, int16_t s) {
    const uint16_t u = static_cast<uint16_t>(s);
    out.push_back(static_cast<uint8_t>(u & 0xFFU));
    out.push_back(static_cast<uint8_t>((u >> 8U) & 0xFFU));
}

inline int16_t load16_le(const uint8_t* p) {
    const uint16_t u = static_cast<uint16_t>(
        static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8U)
    );
    return static_cast<int16_t>(u);
}

inline uint8_t encode_ima_nibble(int16_t sample, ImaAdpcmChannelState& st) {
    int32_t step = kImaStepTable[static_cast<size_t>(st.step_index)];
    int32_t diff = static_cast<int32_t>(sample) - st.predictor;
    uint8_t nibble = 0U;
    if (diff < 0) {
        nibble = 8U;
        diff = -diff;
    }

    int32_t delta = step >> 3;
    if (diff >= step) {
        nibble |= 4U;
        diff -= step;
        delta += step;
    }
    step >>= 1;
    if (diff >= step) {
        nibble |= 2U;
        diff -= step;
        delta += step;
    }
    step >>= 1;
    if (diff >= step) {
        nibble |= 1U;
        delta += step;
    }

    if ((nibble & 8U) != 0U) {
        st.predictor -= delta;
    } else {
        st.predictor += delta;
    }
    st.predictor = std::clamp(st.predictor, -32768, 32767);
    st.step_index = std::clamp(st.step_index + kImaIndexTable[nibble & 0x0FU], 0, 88);
    return nibble;
}

inline int16_t decode_ima_nibble(uint8_t nibble, ImaAdpcmChannelState& st) {
    const int32_t step = kImaStepTable[static_cast<size_t>(st.step_index)];
    int32_t delta = step >> 3;
    if ((nibble & 4U) != 0U) {
        delta += step;
    }
    if ((nibble & 2U) != 0U) {
        delta += (step >> 1);
    }
    if ((nibble & 1U) != 0U) {
        delta += (step >> 2);
    }

    if ((nibble & 8U) != 0U) {
        st.predictor -= delta;
    } else {
        st.predictor += delta;
    }
    st.predictor = std::clamp(st.predictor, -32768, 32767);
    st.step_index = std::clamp(st.step_index + kImaIndexTable[nibble & 0x0FU], 0, 88);
    return static_cast<int16_t>(st.predictor);
}

inline bool validate_header(const AudioFrameHeader& hdr) {
    if (hdr.codec_id != kAudioWireCodecImaAdpcm && hdr.codec_id != kAudioWireCodecPcm16) {
        return false;
    }
    if (hdr.channels != 1U && hdr.channels != 2U) {
        return false;
    }
    if (hdr.sample_rate_hz < 8000U || hdr.sample_rate_hz > 48000U) {
        return false;
    }
    if (hdr.frame_samples == 0U || hdr.frame_samples > kAudioMaxFrameSamples) {
        return false;
    }
    return true;
}

inline size_t expected_adpcm_payload_bytes(uint8_t channels, uint16_t frame_samples) {
    const size_t state_hdr_bytes = static_cast<size_t>(channels) * 4U;
    if (channels == 2U) {
        // 1 byte per stereo sample pair: low nibble = L, high nibble = R.
        return state_hdr_bytes + static_cast<size_t>(frame_samples);
    }
    // Mono: 2 samples per byte (low nibble = even sample, high nibble = odd sample).
    return state_hdr_bytes + (static_cast<size_t>(frame_samples) + 1U) / 2U;
}

}  // namespace

void ImaAdpcmState::reset() {
    ch_[0] = ImaAdpcmChannelState{};
    ch_[1] = ImaAdpcmChannelState{};
}

ImaAdpcmChannelState& ImaAdpcmState::channel(size_t ch) {
    return ch_[ch & 1U];
}

const ImaAdpcmChannelState& ImaAdpcmState::channel(size_t ch) const {
    return ch_[ch & 1U];
}

bool encode_audio_frame(
    const AudioFrameHeader& hdr,
    const int16_t* pcm_interleaved,
    size_t pcm_sample_count,
    std::vector<uint8_t>& out_packet,
    ImaAdpcmState* state
) {
    out_packet.clear();
    if (!validate_header(hdr)) {
        return false;
    }
    const size_t required_samples = static_cast<size_t>(hdr.frame_samples) * static_cast<size_t>(hdr.channels);
    if ((hdr.flags & kAudioFlagSilenceDtx) != 0U && pcm_interleaved == nullptr && pcm_sample_count == 0U) {
        out_packet.reserve(kAudioFrameHeaderLen);
        out_packet.push_back(hdr.codec_id);
        out_packet.push_back(hdr.channels);
        store16_be(out_packet, hdr.sample_rate_hz);
        store16_be(out_packet, hdr.frame_samples);
        store16_be(out_packet, hdr.flags);
        store64_be(out_packet, hdr.pts_us);
        return true;
    }

    if (pcm_interleaved == nullptr || pcm_sample_count < required_samples) {
        return false;
    }

    if (hdr.codec_id == kAudioWireCodecPcm16) {
        out_packet.reserve(kAudioFrameHeaderLen + required_samples * 2U);
        out_packet.push_back(hdr.codec_id);
        out_packet.push_back(hdr.channels);
        store16_be(out_packet, hdr.sample_rate_hz);
        store16_be(out_packet, hdr.frame_samples);
        store16_be(out_packet, hdr.flags);
        store64_be(out_packet, hdr.pts_us);
        for (size_t i = 0; i < required_samples; ++i) {
            store16_le(out_packet, pcm_interleaved[i]);
        }
        return true;
    }

    // IMA-ADPCM (codec_id == 1)
    ImaAdpcmState local_state;
    ImaAdpcmState& st = (state != nullptr) ? *state : local_state;
    for (uint8_t ch = 0; ch < hdr.channels; ++ch) {
        auto& cst = st.channel(ch);
        if (!cst.initialized) {
            cst.predictor = static_cast<int32_t>(pcm_interleaved[ch]);
            int32_t init_idx = 0;
            if (hdr.frame_samples >= 2U) {
                const int32_t first_delta = std::abs(
                    static_cast<int32_t>(pcm_interleaved[static_cast<size_t>(hdr.channels) + ch])
                    - static_cast<int32_t>(pcm_interleaved[ch])
                );
                while (init_idx < 88 && kImaStepTable[static_cast<size_t>(init_idx)] < first_delta) {
                    ++init_idx;
                }
            }
            cst.step_index = init_idx;
            cst.initialized = true;
        }
    }

    const size_t payload_bytes = expected_adpcm_payload_bytes(hdr.channels, hdr.frame_samples);
    out_packet.reserve(kAudioFrameHeaderLen + payload_bytes);
    out_packet.push_back(hdr.codec_id);
    out_packet.push_back(hdr.channels);
    store16_be(out_packet, hdr.sample_rate_hz);
    store16_be(out_packet, hdr.frame_samples);
    store16_be(out_packet, hdr.flags);
    store64_be(out_packet, hdr.pts_us);

    // Per-channel 4-byte block header: [i16le predictor][u8 step_index][u8 reserved=0]
    for (uint8_t ch = 0; ch < hdr.channels; ++ch) {
        auto& cst = st.channel(ch);
        cst.predictor = std::clamp(cst.predictor, -32768, 32767);
        cst.step_index = std::clamp(cst.step_index, 0, 88);
        store16_le(out_packet, static_cast<int16_t>(cst.predictor));
        out_packet.push_back(static_cast<uint8_t>(cst.step_index));
        out_packet.push_back(0U);
    }

    if (hdr.channels == 2U) {
        auto& st_l = st.channel(0);
        auto& st_r = st.channel(1);
        for (size_t i = 0; i < hdr.frame_samples; ++i) {
            const uint8_t nl = encode_ima_nibble(pcm_interleaved[i * 2U + 0U], st_l);
            const uint8_t nr = encode_ima_nibble(pcm_interleaved[i * 2U + 1U], st_r);
            out_packet.push_back(static_cast<uint8_t>((nl & 0x0FU) | ((nr & 0x0FU) << 4U)));
        }
    } else {
        auto& st_m = st.channel(0);
        for (size_t i = 0; i < hdr.frame_samples; i += 2U) {
            const uint8_t n0 = encode_ima_nibble(pcm_interleaved[i], st_m);
            uint8_t n1 = 0U;
            if (i + 1U < hdr.frame_samples) {
                n1 = encode_ima_nibble(pcm_interleaved[i + 1U], st_m);
            }
            out_packet.push_back(static_cast<uint8_t>((n0 & 0x0FU) | ((n1 & 0x0FU) << 4U)));
        }
    }
    return true;
}

bool decode_audio_frame(
    const uint8_t* data,
    size_t len,
    DecodedAudioFrame& out_frame
) {
    out_frame = DecodedAudioFrame{};
    if (data == nullptr || len < kAudioFrameHeaderLen) {
        return false;
    }

    AudioFrameHeader hdr;
    hdr.codec_id = data[0];
    hdr.channels = data[1];
    hdr.sample_rate_hz = load16_be(data + 2U);
    hdr.frame_samples = load16_be(data + 4U);
    hdr.flags = load16_be(data + 6U);
    hdr.pts_us = load64_be(data + 8U);

    if (!validate_header(hdr)) {
        return false;
    }

    const size_t payload_len = len - kAudioFrameHeaderLen;
    const uint8_t* payload = data + kAudioFrameHeaderLen;
    const size_t total_samples = static_cast<size_t>(hdr.frame_samples) * static_cast<size_t>(hdr.channels);

    // Silence/DTX packet with empty payload decodes directly to zeroed PCM.
    if ((hdr.flags & kAudioFlagSilenceDtx) != 0U && payload_len == 0U) {
        out_frame.header = hdr;
        out_frame.pcm.assign(total_samples, 0);
        return true;
    }

    if (hdr.codec_id == kAudioWireCodecPcm16) {
        if (payload_len != total_samples * 2U) {
            return false;
        }
        out_frame.header = hdr;
        out_frame.pcm.resize(total_samples);
        for (size_t i = 0; i < total_samples; ++i) {
            out_frame.pcm[i] = load16_le(payload + i * 2U);
        }
        return true;
    }

    // IMA-ADPCM (codec_id == 1)
    const size_t expected_len = expected_adpcm_payload_bytes(hdr.channels, hdr.frame_samples);
    if (payload_len != expected_len) {
        return false;
    }

    ImaAdpcmState st;
    size_t offset = 0U;
    for (uint8_t ch = 0; ch < hdr.channels; ++ch) {
        const int16_t pred = load16_le(payload + offset);
        const uint8_t step_idx = payload[offset + 2U];
        if (step_idx > 88U) {
            return false;
        }
        st.channel(ch).predictor = static_cast<int32_t>(pred);
        st.channel(ch).step_index = static_cast<int32_t>(step_idx);
        offset += 4U;
    }

    out_frame.header = hdr;
    out_frame.pcm.resize(total_samples);

    if (hdr.channels == 2U) {
        auto& st_l = st.channel(0);
        auto& st_r = st.channel(1);
        for (size_t i = 0; i < hdr.frame_samples; ++i) {
            const uint8_t packed = payload[offset + i];
            out_frame.pcm[i * 2U + 0U] = decode_ima_nibble(static_cast<uint8_t>(packed & 0x0FU), st_l);
            out_frame.pcm[i * 2U + 1U] = decode_ima_nibble(static_cast<uint8_t>((packed >> 4U) & 0x0FU), st_r);
        }
    } else {
        auto& st_m = st.channel(0);
        size_t byte_idx = 0U;
        for (size_t i = 0; i < hdr.frame_samples; i += 2U) {
            const uint8_t packed = payload[offset + byte_idx++];
            out_frame.pcm[i] = decode_ima_nibble(static_cast<uint8_t>(packed & 0x0FU), st_m);
            if (i + 1U < hdr.frame_samples) {
                out_frame.pcm[i + 1U] = decode_ima_nibble(static_cast<uint8_t>((packed >> 4U) & 0x0FU), st_m);
            }
        }
    }
    return true;
}

AudioJitterBuffer::AudioJitterBuffer(
    size_t target_depth,
    size_t max_capacity,
    uint8_t channels,
    uint16_t frame_samples
)
    : target_depth_(std::max<size_t>(1U, target_depth)),
      max_capacity_(std::max<size_t>(target_depth_, max_capacity)),
      channels_((channels == 1U || channels == 2U) ? channels : kAudioDefaultChannels),
      frame_samples_((frame_samples > 0U && frame_samples <= kAudioMaxFrameSamples)
                         ? frame_samples
                         : kAudioDefaultFrameSamples) {}

void AudioJitterBuffer::reset() {
    queue_.clear();
    primed_ = false;
    has_last_popped_ = false;
    last_popped_pts_us_ = 0ULL;
    last_sample_ = {0, 0};
    jitter_drops_ = 0ULL;
    underrun_count_ = 0ULL;
}

void AudioJitterBuffer::configure(uint8_t channels, uint16_t frame_samples) {
    if (channels == 1U || channels == 2U) {
        channels_ = channels;
    }
    if (frame_samples > 0U && frame_samples <= kAudioMaxFrameSamples) {
        frame_samples_ = frame_samples;
    }
}

bool AudioJitterBuffer::push(DecodedAudioFrame&& frame) {
    if (frame.pcm.empty() || frame.header.channels == 0U || frame.header.frame_samples == 0U) {
        ++jitter_drops_;
        return false;
    }

    const uint64_t pts = frame.header.pts_us;
    if (has_last_popped_ && pts <= last_popped_pts_us_) {
        ++jitter_drops_;
        return false;
    }

    auto it = queue_.begin();
    while (it != queue_.end() && it->header.pts_us < pts) {
        ++it;
    }
    if (it != queue_.end() && it->header.pts_us == pts) {
        ++jitter_drops_;
        return false;
    }

    queue_.insert(it, std::move(frame));

    if (queue_.size() > max_capacity_) {
        queue_.pop_front();
        ++jitter_drops_;
    }

    if (queue_.size() >= target_depth_) {
        primed_ = true;
    }
    return true;
}

bool AudioJitterBuffer::pop(std::vector<int16_t>& out_pcm, uint64_t* out_pts_us) {
    if (primed_ && !queue_.empty()) {
        DecodedAudioFrame front = std::move(queue_.front());
        queue_.pop_front();
        has_last_popped_ = true;
        last_popped_pts_us_ = front.header.pts_us;
        if (out_pts_us != nullptr) {
            *out_pts_us = front.header.pts_us;
        }
        const uint8_t ch = front.header.channels;
        if (ch == 2U && front.pcm.size() >= 2U) {
            last_sample_[0] = front.pcm[front.pcm.size() - 2U];
            last_sample_[1] = front.pcm[front.pcm.size() - 1U];
        } else if (ch == 1U && !front.pcm.empty()) {
            last_sample_[0] = front.pcm.back();
            last_sample_[1] = 0;
        }
        out_pcm = std::move(front.pcm);
        return true;
    }

    // Underrun or initial pre-roll: emit smooth linear fade-to-zero concealment (no clicks).
    if (primed_) {
        ++underrun_count_;
    }
    if (out_pts_us != nullptr) {
        *out_pts_us = last_popped_pts_us_;
    }

    const size_t total = static_cast<size_t>(frame_samples_) * static_cast<size_t>(channels_);
    out_pcm.assign(total, 0);

    if (last_sample_[0] != 0 || last_sample_[1] != 0) {
        const size_t fade_len = std::min<size_t>(static_cast<size_t>(frame_samples_), 64U);
        for (size_t i = 0; i < fade_len; ++i) {
            const int32_t num = static_cast<int32_t>(fade_len - 1U - i);
            const int32_t den = static_cast<int32_t>(fade_len);
            for (uint8_t c = 0; c < channels_; ++c) {
                const int32_t s = (static_cast<int32_t>(last_sample_[c]) * num) / den;
                out_pcm[i * static_cast<size_t>(channels_) + c] = static_cast<int16_t>(s);
            }
        }
        last_sample_ = {0, 0};
    }
    return false;
}

size_t AudioJitterBuffer::size() const {
    return queue_.size();
}

uint64_t AudioJitterBuffer::jitter_drops() const {
    return jitter_drops_;
}

uint64_t AudioJitterBuffer::underrun_count() const {
    return underrun_count_;
}

}  // namespace hive::stream

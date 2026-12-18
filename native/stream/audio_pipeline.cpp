#include "audio_pipeline.hpp"

#include <algorithm>
#include <cmath>
#include <utility>

namespace hive::stream {

bool parse_audio_role(std::string_view s, AudioRole& out) {
    if (s == "idle") {
        out = AudioRole::kIdle;
        return true;
    }
    if (s == "capture") {
        out = AudioRole::kCapture;
        return true;
    }
    if (s == "playback") {
        out = AudioRole::kPlayback;
        return true;
    }
    if (s == "duplex") {
        out = AudioRole::kDuplex;
        return true;
    }
    return false;
}

std::string_view audio_role_name(AudioRole role) {
    switch (role) {
        case AudioRole::kIdle: return "idle";
        case AudioRole::kCapture: return "capture";
        case AudioRole::kPlayback: return "playback";
        case AudioRole::kDuplex: return "duplex";
    }
    return "idle";
}

bool parse_audio_codec(std::string_view s, AudioCodecId& out) {
    if (s == "ima_adpcm") {
        out = AudioCodecId::kImaAdpcm;
        return true;
    }
    if (s == "pcm16") {
        out = AudioCodecId::kPcm16;
        return true;
    }
    return false;
}

std::string_view audio_codec_name(AudioCodecId codec) {
    switch (codec) {
        case AudioCodecId::kImaAdpcm: return "ima_adpcm";
        case AudioCodecId::kPcm16: return "pcm16";
    }
    return "ima_adpcm";
}

bool parse_audio_route_mode(std::string_view s, AudioRouteMode& out) {
    if (s == "local") {
        out = AudioRouteMode::kLocal;
        return true;
    }
    if (s == "follow_focus") {
        out = AudioRouteMode::kFollowFocus;
        return true;
    }
    if (s == "pinned") {
        out = AudioRouteMode::kPinned;
        return true;
    }
    return false;
}

std::string_view audio_route_mode_name(AudioRouteMode mode) {
    switch (mode) {
        case AudioRouteMode::kLocal: return "local";
        case AudioRouteMode::kFollowFocus: return "follow_focus";
        case AudioRouteMode::kPinned: return "pinned";
    }
    return "local";
}

uint16_t audio_frame_samples_for_config(const AudioPipelineConfig& cfg) {
    const uint64_t samples = (static_cast<uint64_t>(cfg.sample_rate) * static_cast<uint64_t>(cfg.frame_ms)) / 1000ULL;
    if (samples == 0ULL || samples > kAudioMaxFrameSamples) {
        return 0U;
    }
    return static_cast<uint16_t>(samples);
}

bool validate_audio_pipeline_config(const AudioPipelineConfig& cfg) {
    if (cfg.role == AudioRole::kIdle) {
        return false;
    }
    if (cfg.codec != AudioCodecId::kImaAdpcm && cfg.codec != AudioCodecId::kPcm16) {
        return false;
    }
    if (cfg.sample_rate < 8000U || cfg.sample_rate > 48000U) {
        return false;
    }
    if (cfg.channels != 1U && cfg.channels != 2U) {
        return false;
    }
    if (cfg.frame_ms != 10U && cfg.frame_ms != 20U) {
        return false;
    }
    const uint16_t frame_samples = audio_frame_samples_for_config(cfg);
    if (frame_samples == 0U || frame_samples > kAudioMaxFrameSamples) {
        return false;
    }
    return true;
}

namespace detail {

void fill_dry_run_sine_pcm16(
    uint32_t sample_rate,
    uint8_t channels,
    uint16_t frame_samples,
    uint64_t frame_index,
    std::vector<int16_t>& out_pcm
) {
    constexpr double kTwoPi = 6.28318530717958647692;
    constexpr double kFreqHz = 440.0;
    constexpr double kAmplitude = 16000.0;

    out_pcm.resize(static_cast<size_t>(frame_samples) * static_cast<size_t>(channels));
    const double sr = static_cast<double>(sample_rate > 0U ? sample_rate : kAudioDefaultSampleRate);
    const uint64_t base_sample = frame_index * static_cast<uint64_t>(frame_samples);

    for (uint16_t i = 0; i < frame_samples; ++i) {
        const double t = static_cast<double>(base_sample + i) / sr;
        const double s_l = std::sin(kTwoPi * kFreqHz * t) * kAmplitude;
        const int16_t pcm_l = static_cast<int16_t>(std::clamp(s_l, -32768.0, 32767.0));
        if (channels == 2U) {
            const double s_r = std::sin(kTwoPi * kFreqHz * t + 0.25) * kAmplitude;
            const int16_t pcm_r = static_cast<int16_t>(std::clamp(s_r, -32768.0, 32767.0));
            out_pcm[static_cast<size_t>(i) * 2U + 0U] = pcm_l;
            out_pcm[static_cast<size_t>(i) * 2U + 1U] = pcm_r;
        } else {
            out_pcm[static_cast<size_t>(i)] = pcm_l;
        }
    }
}

}  // namespace detail

PlatformAudioPipeline::PlatformAudioPipeline()
    : backend_(detail::create_platform_audio_backend()) {}

PlatformAudioPipeline::~PlatformAudioPipeline() {
    stop();
}

bool PlatformAudioPipeline::start(const AudioPipelineConfig& cfg, UdpMediaChannel* media_channel) {
    if (!validate_audio_pipeline_config(cfg)) {
        return false;
    }

    const bool need_capture = (cfg.role == AudioRole::kCapture || cfg.role == AudioRole::kDuplex);
    const bool need_playback = (cfg.role == AudioRole::kPlayback || cfg.role == AudioRole::kDuplex);
    if (need_capture && media_channel == nullptr) {
        return false;
    }

    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    stop_locked();

    if (!backend_) {
        backend_ = detail::create_platform_audio_backend();
    }
    if (!backend_) {
        return false;
    }

    const uint16_t frame_samples = audio_frame_samples_for_config(cfg);
    {
        std::lock_guard<std::mutex> enc_lock(encode_mutex_);
        enc_adpcm_state_.reset();
    }
    {
        std::lock_guard<std::mutex> jit_lock(jitter_mutex_);
        jitter_buffer_.reset();
        jitter_buffer_.configure(cfg.channels, frame_samples);
        playback_active_ = false;
    }
    {
        std::lock_guard<std::mutex> st_lock(stats_mutex_);
        const AudioRouteMode preserved_mode = stats_.route_mode;
        const std::string preserved_node = stats_.active_node_id;
        const bool preserved_muted = stats_.muted;
        stats_ = AudioPipelineStats{};
        stats_.route_mode = preserved_mode;
        stats_.active_node_id = preserved_node;
        stats_.muted = preserved_muted;
    }

    active_cfg_ = cfg;
    media_channel_ = media_channel;
    stopping_.store(false, std::memory_order_release);

    std::string backend_name;
    if (need_playback) {
        std::string play_backend;
        auto on_pull = [this](std::vector<int16_t>& out_pcm) {
            handle_playback_pull(out_pcm);
        };
        auto on_err = [this]() {
            if (stopping_.load(std::memory_order_acquire)) {
                return;
            }
            std::lock_guard<std::mutex> st_lock(stats_mutex_);
            ++stats_.decode_errors;
        };
        {
            std::lock_guard<std::mutex> jit_lock(jitter_mutex_);
            playback_active_ = true;
        }
        if (!backend_->start_playback(cfg, std::move(on_pull), std::move(on_err), play_backend)) {
            stop_locked();
            return false;
        }
        backend_name = play_backend;
        std::lock_guard<std::mutex> st_lock(stats_mutex_);
        stats_.playing = true;
        stats_.backend = backend_name;
    }

    if (need_capture) {
        std::string cap_backend;
        auto on_pcm = [this](const int16_t* pcm, size_t sample_count, uint64_t pts_us) {
            handle_captured_pcm(pcm, sample_count, pts_us);
        };
        auto on_err = []() {};
        if (!backend_->start_capture(cfg, std::move(on_pcm), std::move(on_err), cap_backend)) {
            stop_locked();
            return false;
        }
        if (!cap_backend.empty()) {
            backend_name = cap_backend;
        }
        std::lock_guard<std::mutex> st_lock(stats_mutex_);
        stats_.capturing = true;
        stats_.backend = backend_name;
    }

    return true;
}

void PlatformAudioPipeline::stop() {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    stop_locked();
}

void PlatformAudioPipeline::stop_locked() {
    stopping_.store(true, std::memory_order_release);

    if (backend_) {
        backend_->stop_capture();
        backend_->stop_playback();
    }

    {
        std::lock_guard<std::mutex> jit_lock(jitter_mutex_);
        playback_active_ = false;
        jitter_buffer_.reset();
    }

    {
        std::lock_guard<std::mutex> st_lock(stats_mutex_);
        stats_.capturing = false;
        stats_.playing = false;
    }

    media_channel_ = nullptr;
}

void PlatformAudioPipeline::set_route(AudioRouteMode mode, std::string active_node_id, bool muted) {
    std::lock_guard<std::mutex> st_lock(stats_mutex_);
    stats_.route_mode = mode;
    stats_.active_node_id = std::move(active_node_id);
    stats_.muted = muted;
}

void PlatformAudioPipeline::handle_captured_pcm(const int16_t* pcm, size_t sample_count, uint64_t pts_us) {
    if (stopping_.load(std::memory_order_acquire) || media_channel_ == nullptr) {
        return;
    }

    bool muted = false;
    {
        std::lock_guard<std::mutex> st_lock(stats_mutex_);
        muted = stats_.muted;
    }

    const uint16_t frame_samples = audio_frame_samples_for_config(active_cfg_);
    AudioFrameHeader hdr;
    hdr.codec_id = (active_cfg_.codec == AudioCodecId::kPcm16)
        ? kAudioWireCodecPcm16
        : kAudioWireCodecImaAdpcm;
    hdr.channels = active_cfg_.channels;
    hdr.sample_rate_hz = static_cast<uint16_t>(active_cfg_.sample_rate);
    hdr.frame_samples = frame_samples;
    hdr.flags = 0U;
    if (active_cfg_.target_pid > 0U) {
        hdr.flags |= kAudioFlagPerAppLoopback;
    }
    if (active_cfg_.dry_run) {
        hdr.flags |= kAudioFlagDryRun;
    }
    if (muted) {
        hdr.flags |= kAudioFlagSilenceDtx;
    }
    hdr.pts_us = pts_us;

    std::vector<uint8_t> wire_packet;
    bool encoded = false;
    {
        std::lock_guard<std::mutex> enc_lock(encode_mutex_);
        if (muted) {
            encoded = encode_audio_frame(hdr, nullptr, 0U, wire_packet, nullptr);
        } else {
            encoded = encode_audio_frame(hdr, pcm, sample_count, wire_packet, &enc_adpcm_state_);
        }
    }
    if (!encoded || wire_packet.empty()) {
        return;
    }

    if (media_channel_->send_frame(StreamKind::kAudioOpus, 0U, wire_packet.data(), wire_packet.size())) {
        std::lock_guard<std::mutex> st_lock(stats_mutex_);
        ++stats_.frames_sent;
    }
}

bool PlatformAudioPipeline::on_network_frame(const AssembledFrame& frame) {
    if (stopping_.load(std::memory_order_acquire) || frame.kind != StreamKind::kAudioOpus) {
        return false;
    }

    DecodedAudioFrame decoded;
    if (!decode_audio_frame(frame.payload.data(), frame.payload.size(), decoded)) {
        std::lock_guard<std::mutex> st_lock(stats_mutex_);
        ++stats_.decode_errors;
        return false;
    }

    uint64_t drops = 0ULL;
    {
        std::lock_guard<std::mutex> jit_lock(jitter_mutex_);
        if (stopping_.load(std::memory_order_acquire) || !playback_active_) {
            return false;
        }
        (void)jitter_buffer_.push(std::move(decoded));
        drops = jitter_buffer_.jitter_drops();
    }

    {
        std::lock_guard<std::mutex> st_lock(stats_mutex_);
        ++stats_.frames_decoded;
        stats_.jitter_drops = drops;
    }
    return true;
}

void PlatformAudioPipeline::handle_playback_pull(std::vector<int16_t>& out_pcm) {
    if (stopping_.load(std::memory_order_acquire)) {
        out_pcm.clear();
        return;
    }

    uint64_t drops = 0ULL;
    {
        std::lock_guard<std::mutex> jit_lock(jitter_mutex_);
        (void)jitter_buffer_.pop(out_pcm);
        drops = jitter_buffer_.jitter_drops();
    }

    bool muted = false;
    {
        std::lock_guard<std::mutex> st_lock(stats_mutex_);
        stats_.jitter_drops = drops;
        muted = stats_.muted;
    }
    if (muted) {
        std::fill(out_pcm.begin(), out_pcm.end(), static_cast<int16_t>(0));
    }
}

AudioPipelineStats PlatformAudioPipeline::stats() const {
    std::lock_guard<std::mutex> st_lock(stats_mutex_);
    return stats_;
}

}  // namespace hive::stream

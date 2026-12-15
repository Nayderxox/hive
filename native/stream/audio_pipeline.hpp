#pragma once

#include "audio_codec.hpp"
#include "media_packet.hpp"
#include "udp_media_channel.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace hive::stream {

enum class AudioRole : uint8_t {
    kIdle = 0,
    kCapture = 1,
    kPlayback = 2,
    kDuplex = 3,
};

enum class AudioCodecId : uint8_t {
    kImaAdpcm = 1,
    kPcm16 = 2,
};

enum class AudioRouteMode : uint8_t {
    kLocal = 0,
    kFollowFocus = 1,
    kPinned = 2,
};

struct AudioPipelineConfig {
    AudioRole role = AudioRole::kIdle;
    AudioCodecId codec = AudioCodecId::kImaAdpcm;
    uint32_t sample_rate = kAudioDefaultSampleRate;
    uint8_t channels = kAudioDefaultChannels;
    uint16_t frame_ms = kAudioDefaultFrameMs;
    uint32_t target_pid = 0U;
    bool dry_run = true;
};

struct AudioPipelineStats {
    bool capturing = false;
    bool playing = false;
    uint64_t frames_sent = 0ULL;
    uint64_t frames_decoded = 0ULL;
    uint64_t decode_errors = 0ULL;
    uint64_t jitter_drops = 0ULL;
    AudioRouteMode route_mode = AudioRouteMode::kLocal;
    std::string active_node_id;
    bool muted = false;
    std::string backend;
};

bool parse_audio_role(std::string_view s, AudioRole& out);
std::string_view audio_role_name(AudioRole role);
bool parse_audio_codec(std::string_view s, AudioCodecId& out);
std::string_view audio_codec_name(AudioCodecId codec);
bool parse_audio_route_mode(std::string_view s, AudioRouteMode& out);
std::string_view audio_route_mode_name(AudioRouteMode mode);
bool validate_audio_pipeline_config(const AudioPipelineConfig& cfg);
uint16_t audio_frame_samples_for_config(const AudioPipelineConfig& cfg);

namespace detail {

// Deterministic 440 Hz sine-wave generator for dry_run mode (zero OS audio / TCC calls).
void fill_dry_run_sine_pcm16(
    uint32_t sample_rate,
    uint8_t channels,
    uint16_t frame_samples,
    uint64_t frame_index,
    std::vector<int16_t>& out_pcm
);

class AudioBackend {
public:
    using PcmCapturedCallback = std::function<void(const int16_t* pcm, size_t sample_count, uint64_t pts_us)>;
    using PcmPullCallback = std::function<void(std::vector<int16_t>& out_pcm)>;
    using ErrorCallback = std::function<void()>;

    virtual ~AudioBackend() = default;

    virtual bool start_capture(
        const AudioPipelineConfig& cfg,
        PcmCapturedCallback on_pcm,
        ErrorCallback on_error,
        std::string& out_backend
    ) = 0;

    virtual void stop_capture() = 0;

    virtual bool start_playback(
        const AudioPipelineConfig& cfg,
        PcmPullCallback on_pull_pcm,
        ErrorCallback on_error,
        std::string& out_backend
    ) = 0;

    virtual void stop_playback() = 0;
};

std::unique_ptr<AudioBackend> create_platform_audio_backend();

}  // namespace detail

class PlatformAudioPipeline {
public:
    PlatformAudioPipeline();
    ~PlatformAudioPipeline();

    PlatformAudioPipeline(const PlatformAudioPipeline&) = delete;
    PlatformAudioPipeline& operator=(const PlatformAudioPipeline&) = delete;

    bool start(const AudioPipelineConfig& cfg, UdpMediaChannel* media_channel);
    void stop();

    void set_route(AudioRouteMode mode, std::string active_node_id, bool muted);
    bool on_network_frame(const AssembledFrame& frame);

    AudioPipelineStats stats() const;

private:
    void stop_locked();
    void handle_captured_pcm(const int16_t* pcm, size_t sample_count, uint64_t pts_us);
    void handle_playback_pull(std::vector<int16_t>& out_pcm);

    mutable std::mutex lifecycle_mutex_;
    mutable std::mutex encode_mutex_;
    mutable std::mutex jitter_mutex_;
    mutable std::mutex stats_mutex_;

    std::atomic<bool> stopping_{true};
    bool playback_active_ = false;
    AudioPipelineConfig active_cfg_{};
    UdpMediaChannel* media_channel_ = nullptr;

    std::unique_ptr<detail::AudioBackend> backend_;
    ImaAdpcmState enc_adpcm_state_;
    AudioJitterBuffer jitter_buffer_;
    AudioPipelineStats stats_{};
};

}  // namespace hive::stream

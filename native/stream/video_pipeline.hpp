#pragma once

#include "media_packet.hpp"
#include "nal_format.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace hive::stream {

enum class VideoCodec : uint8_t {
    kH264 = 1,
    kHevc = 2,
};

enum class StreamRole : uint8_t {
    kIdle = 0,
    kSender = 1,
    kReceiver = 2,
    kLoopback = 3,
};

struct VideoPipelineConfig {
    StreamRole role = StreamRole::kIdle;
    VideoCodec codec = VideoCodec::kHevc;
    uint32_t width = 1920;
    uint32_t height = 1080;
    uint32_t fps = 60;
    uint32_t bitrate_kbps = 12000;
    uint32_t display_index = 0;
    uint64_t target_window_handle = 0;
    bool dry_run = true;
};

struct EncodedAccessUnit {
    VideoCodec codec = VideoCodec::kH264;
    uint32_t width = 0;
    uint32_t height = 0;
    uint64_t pts_us = 0;
    bool is_keyframe = false;
    std::vector<uint8_t> annexb_bytes;
};

struct DecodedFrameInfo {
    uint32_t width = 0;
    uint32_t height = 0;
    uint64_t pts_us = 0;
    bool zero_copy_surface = false;
    uintptr_t native_surface = 0;
};

struct StreamCapabilities {
    std::string platform;
    std::string capture_backend;
    std::string encoder_backend;
    std::string decoder_backend;
    bool screen_capture_granted = false;
    bool hw_hevc_available = false;
    bool hw_h264_available = false;
};

struct PipelineStats {
    std::string encoder_backend;
    std::string decoder_backend;
    bool capturing = false;
    bool decoding = false;
    uint64_t frames_captured = 0;
    uint64_t frames_encoded = 0;
    uint64_t frames_decoded = 0;
    uint64_t encode_errors = 0;
    uint64_t decode_errors = 0;
    uint32_t last_decoded_width = 0;
    uint32_t last_decoded_height = 0;
};

bool parse_stream_role(std::string_view s, StreamRole& out);
std::string_view stream_role_name(StreamRole role);
bool parse_video_codec(std::string_view s, VideoCodec& out);
std::string_view video_codec_name(VideoCodec codec);
bool validate_video_pipeline_config(const VideoPipelineConfig& cfg);

// Non-blocking capability probe. NEVER triggers OS permission dialogs.
StreamCapabilities probe_platform_stream_capabilities();

namespace detail {

class VideoBackend {
public:
    using CapturedCallback = std::function<void()>;
    using EncodedCallback = std::function<void(EncodedAccessUnit&&)>;
    using DecodedCallback = std::function<void(const DecodedFrameInfo&)>;
    using ErrorCallback = std::function<void()>;

    virtual ~VideoBackend() = default;

    virtual bool start_encoder(
        const VideoPipelineConfig& cfg,
        CapturedCallback on_captured,
        EncodedCallback on_encoded,
        ErrorCallback on_error,
        std::string& out_encoder_backend
    ) = 0;

    virtual void stop_encoder() = 0;

    virtual bool start_decoder(
        const VideoPipelineConfig& cfg,
        DecodedCallback on_decoded,
        ErrorCallback on_error,
        std::string& out_decoder_backend
    ) = 0;

    virtual bool decode_access_unit(const EncodedAccessUnit& au) = 0;

    virtual void stop_decoder() = 0;
};

std::unique_ptr<VideoBackend> create_platform_video_backend();

}  // namespace detail

class PlatformVideoPipeline {
public:
    using EncodedCallback = std::function<void(const EncodedAccessUnit&)>;
    using DecodedCallback = std::function<void(const DecodedFrameInfo&)>;

    PlatformVideoPipeline();
    ~PlatformVideoPipeline();

    PlatformVideoPipeline(const PlatformVideoPipeline&) = delete;
    PlatformVideoPipeline& operator=(const PlatformVideoPipeline&) = delete;

    bool start(const VideoPipelineConfig& cfg, EncodedCallback on_encoded, DecodedCallback on_decoded);
    void stop();

    bool submit_encoded_access_unit(const EncodedAccessUnit& au);
    bool on_network_frame(const AssembledFrame& frame);

    PipelineStats stats() const;

private:
    void stop_locked();

    mutable std::mutex lifecycle_mutex_;
    mutable std::mutex decode_mutex_;
    mutable std::mutex stats_mutex_;

    std::atomic<bool> stopping_{true};
    bool decoder_active_ = false;
    StreamRole active_role_ = StreamRole::kIdle;

    std::unique_ptr<detail::VideoBackend> backend_;
    VideoAccessUnitAssembler assembler_;
    EncodedCallback user_on_encoded_;
    DecodedCallback user_on_decoded_;
    PipelineStats stats_{};
};

}  // namespace hive::stream

#include "video_pipeline.hpp"

#include <utility>

namespace hive::stream {

bool parse_stream_role(std::string_view s, StreamRole& out) {
    if (s == "idle") {
        out = StreamRole::kIdle;
        return true;
    }
    if (s == "sender") {
        out = StreamRole::kSender;
        return true;
    }
    if (s == "receiver") {
        out = StreamRole::kReceiver;
        return true;
    }
    if (s == "loopback") {
        out = StreamRole::kLoopback;
        return true;
    }
    return false;
}

std::string_view stream_role_name(StreamRole role) {
    switch (role) {
        case StreamRole::kIdle: return "idle";
        case StreamRole::kSender: return "sender";
        case StreamRole::kReceiver: return "receiver";
        case StreamRole::kLoopback: return "loopback";
    }
    return "idle";
}

bool parse_video_codec(std::string_view s, VideoCodec& out) {
    if (s == "h264") {
        out = VideoCodec::kH264;
        return true;
    }
    if (s == "hevc") {
        out = VideoCodec::kHevc;
        return true;
    }
    return false;
}

std::string_view video_codec_name(VideoCodec codec) {
    switch (codec) {
        case VideoCodec::kH264: return "h264";
        case VideoCodec::kHevc: return "hevc";
    }
    return "h264";
}

bool validate_video_pipeline_config(const VideoPipelineConfig& cfg) {
    if (cfg.role == StreamRole::kIdle) {
        return false;
    }
    if (cfg.codec != VideoCodec::kH264 && cfg.codec != VideoCodec::kHevc) {
        return false;
    }
    if (cfg.width < 64U || cfg.width > 7680U) {
        return false;
    }
    if (cfg.height < 64U || cfg.height > 4320U) {
        return false;
    }
    if (cfg.fps < 1U || cfg.fps > 240U) {
        return false;
    }
    if (cfg.bitrate_kbps < 100U || cfg.bitrate_kbps > 200000U) {
        return false;
    }
    if (cfg.display_index > 64U) {
        return false;
    }
    return true;
}

PlatformVideoPipeline::PlatformVideoPipeline()
    : backend_(detail::create_platform_video_backend()) {}

PlatformVideoPipeline::~PlatformVideoPipeline() {
    stop();
}

bool PlatformVideoPipeline::start(
    const VideoPipelineConfig& cfg,
    EncodedCallback on_encoded,
    DecodedCallback on_decoded
) {
    if (!validate_video_pipeline_config(cfg)) {
        return false;
    }

    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    stop_locked();

    if (!backend_) {
        backend_ = detail::create_platform_video_backend();
    }
    if (!backend_) {
        return false;
    }

    {
        std::lock_guard<std::mutex> stats_lock(stats_mutex_);
        stats_ = PipelineStats{};
    }
    {
        std::lock_guard<std::mutex> dec_lock(decode_mutex_);
        assembler_.reset();
        decoder_active_ = false;
    }

    user_on_encoded_ = std::move(on_encoded);
    user_on_decoded_ = std::move(on_decoded);
    active_role_ = cfg.role;
    stopping_.store(false, std::memory_order_release);

    const bool need_decoder = (cfg.role == StreamRole::kReceiver || cfg.role == StreamRole::kLoopback);
    const bool need_encoder = (cfg.role == StreamRole::kSender || cfg.role == StreamRole::kLoopback);

    if (need_decoder) {
        std::string dec_backend;
        auto on_dec = [this](const DecodedFrameInfo& info) {
            if (stopping_.load(std::memory_order_acquire)) {
                return;
            }
            {
                std::lock_guard<std::mutex> stats_lock(stats_mutex_);
                ++stats_.frames_decoded;
                stats_.last_decoded_width = info.width;
                stats_.last_decoded_height = info.height;
            }
            if (user_on_decoded_) {
                user_on_decoded_(info);
            }
        };
        auto on_dec_err = [this]() {
            if (stopping_.load(std::memory_order_acquire)) {
                return;
            }
            std::lock_guard<std::mutex> stats_lock(stats_mutex_);
            ++stats_.decode_errors;
        };
        std::lock_guard<std::mutex> dec_lock(decode_mutex_);
        if (!backend_->start_decoder(cfg, std::move(on_dec), std::move(on_dec_err), dec_backend)) {
            stopping_.store(true, std::memory_order_release);
            return false;
        }
        decoder_active_ = true;
        std::lock_guard<std::mutex> stats_lock(stats_mutex_);
        stats_.decoder_backend = std::move(dec_backend);
        stats_.decoding = true;
    }

    if (need_encoder) {
        std::string enc_backend;
        auto on_cap = [this]() {
            if (stopping_.load(std::memory_order_acquire)) {
                return;
            }
            std::lock_guard<std::mutex> stats_lock(stats_mutex_);
            ++stats_.frames_captured;
        };
        auto on_enc = [this, loopback = (cfg.role == StreamRole::kLoopback)](EncodedAccessUnit&& au) {
            if (stopping_.load(std::memory_order_acquire)) {
                return;
            }
            {
                std::lock_guard<std::mutex> stats_lock(stats_mutex_);
                ++stats_.frames_encoded;
            }
            if (user_on_encoded_) {
                user_on_encoded_(au);
            }
            if (loopback) {
                submit_encoded_access_unit(au);
            }
        };
        auto on_enc_err = [this]() {
            if (stopping_.load(std::memory_order_acquire)) {
                return;
            }
            std::lock_guard<std::mutex> stats_lock(stats_mutex_);
            ++stats_.encode_errors;
        };
        if (!backend_->start_encoder(cfg, std::move(on_cap), std::move(on_enc), std::move(on_enc_err), enc_backend)) {
            stop_locked();
            return false;
        }
        std::lock_guard<std::mutex> stats_lock(stats_mutex_);
        stats_.encoder_backend = std::move(enc_backend);
        stats_.capturing = true;
    }

    return true;
}

void PlatformVideoPipeline::stop() {
    std::lock_guard<std::mutex> lifecycle_lock(lifecycle_mutex_);
    stop_locked();
}

void PlatformVideoPipeline::stop_locked() {
    stopping_.store(true, std::memory_order_release);

    if (backend_) {
        // Stop encoder first so any loopback encode callbacks finish before locking decode_mutex_.
        backend_->stop_encoder();
    }

    {
        std::lock_guard<std::mutex> dec_lock(decode_mutex_);
        if (backend_ && decoder_active_) {
            backend_->stop_decoder();
        }
        decoder_active_ = false;
        assembler_.reset();
    }

    {
        std::lock_guard<std::mutex> stats_lock(stats_mutex_);
        stats_.capturing = false;
        stats_.decoding = false;
    }

    active_role_ = StreamRole::kIdle;
    user_on_encoded_ = nullptr;
    user_on_decoded_ = nullptr;
}

bool PlatformVideoPipeline::submit_encoded_access_unit(const EncodedAccessUnit& au) {
    if (stopping_.load(std::memory_order_acquire)) {
        return false;
    }
    std::lock_guard<std::mutex> dec_lock(decode_mutex_);
    if (stopping_.load(std::memory_order_acquire) || !decoder_active_ || !backend_) {
        return false;
    }
    return backend_->decode_access_unit(au);
}

bool PlatformVideoPipeline::on_network_frame(const AssembledFrame& frame) {
    if (stopping_.load(std::memory_order_acquire)) {
        return false;
    }
    std::lock_guard<std::mutex> dec_lock(decode_mutex_);
    if (stopping_.load(std::memory_order_acquire) || !decoder_active_ || !backend_) {
        return false;
    }

    bool au_ready = false;
    ReassembledAccessUnit reassembled;
    if (!assembler_.ingest_frame(frame, au_ready, reassembled)) {
        return false;
    }
    if (!au_ready) {
        return true;
    }

    EncodedAccessUnit au;
    au.codec = (reassembled.codec == kWireCodecHevc) ? VideoCodec::kHevc : VideoCodec::kH264;
    au.width = reassembled.width;
    au.height = reassembled.height;
    au.pts_us = reassembled.pts_us;
    au.is_keyframe = reassembled.is_keyframe;
    au.annexb_bytes = std::move(reassembled.annexb_bytes);
    return backend_->decode_access_unit(au);
}

PipelineStats PlatformVideoPipeline::stats() const {
    std::lock_guard<std::mutex> stats_lock(stats_mutex_);
    return stats_;
}

}  // namespace hive::stream

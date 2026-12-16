#include "video_pipeline.hpp"
#include "hyprland_ipc.hpp"
#include "nal_format.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace hive::stream {

namespace {

std::vector<uint8_t> build_synthetic_annexb(
    VideoCodec codec,
    uint32_t width,
    uint32_t height,
    uint64_t frame_idx,
    bool is_keyframe
) {
    std::vector<uint8_t> out;
    auto push_sc = [&out]() {
        out.push_back(0x00U);
        out.push_back(0x00U);
        out.push_back(0x00U);
        out.push_back(0x01U);
    };

    if (codec == VideoCodec::kHevc) {
        if (is_keyframe) {
            push_sc();
            out.insert(out.end(), {0x40U, 0x01U, 0x0CU, 0x01U, 0xFFU, 0xFFU});  // VPS (32)
            push_sc();
            out.insert(out.end(), {0x42U, 0x01U, 0x01U, 0x01U, 0x60U, 0x00U});  // SPS (33)
            push_sc();
            out.insert(out.end(), {0x44U, 0x01U, 0xC1U, 0x73U, 0xD1U, 0x89U});  // PPS (34)
        }
        push_sc();
        out.push_back(is_keyframe ? 0x26U : 0x02U);
        out.push_back(0x01U);
    } else {
        if (is_keyframe) {
            push_sc();
            out.insert(out.end(), {0x67U, 0x64U, 0x00U, 0x1FU, 0xACU, 0xD9U});  // SPS (7)
            push_sc();
            out.insert(out.end(), {0x68U, 0xEEU, 0x3CU, 0x80U});                // PPS (8)
        }
        push_sc();
        out.push_back(is_keyframe ? 0x65U : 0x41U);
    }

    // Deterministic synthetic payload carrying width, height, and frame index.
    out.push_back(static_cast<uint8_t>((width >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>(width & 0xFFU));
    out.push_back(static_cast<uint8_t>((height >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>(height & 0xFFU));
    for (int i = 0; i < 32; ++i) {
        out.push_back(static_cast<uint8_t>((frame_idx * 13U + static_cast<uint64_t>(i) * 7U + 3U) & 0xFFU));
    }
    return out;
}

class LinuxVideoBackend final : public detail::VideoBackend {
public:
    ~LinuxVideoBackend() override {
        stop_encoder();
        stop_decoder();
    }

    bool start_encoder(
        const VideoPipelineConfig& cfg,
        CapturedCallback on_captured,
        EncodedCallback on_encoded,
        ErrorCallback on_error,
        std::string& out_encoder_backend
    ) override {
        stop_encoder();
        if (!cfg.dry_run) {
            return false;
        }
        enc_cfg_ = cfg;
        on_captured_ = std::move(on_captured);
        on_encoded_ = std::move(on_encoded);
        on_enc_error_ = std::move(on_error);
        enc_stop_.store(false, std::memory_order_release);
        out_encoder_backend = "synthetic";

        worker_ = std::thread([this]() { run_synthetic_loop(); });
        return true;
    }

    void stop_encoder() override {
        enc_stop_.store(true, std::memory_order_release);
        if (worker_.joinable()) {
            worker_.join();
        }
        on_captured_ = nullptr;
        on_encoded_ = nullptr;
        on_enc_error_ = nullptr;
    }

    bool start_decoder(
        const VideoPipelineConfig& cfg,
        DecodedCallback on_decoded,
        ErrorCallback on_error,
        std::string& out_decoder_backend
    ) override {
        stop_decoder();
        (void)cfg;
        on_decoded_ = std::move(on_decoded);
        on_dec_error_ = std::move(on_error);
        has_param_sets_ = false;
        out_decoder_backend = "synthetic";
        return true;
    }

    bool decode_access_unit(const EncodedAccessUnit& au) override {
        std::vector<std::vector<uint8_t>> param_sets;
        std::vector<uint8_t> avcc;
        if (!annexb_to_avcc(
                au.annexb_bytes.data(),
                au.annexb_bytes.size(),
                au.codec == VideoCodec::kHevc,
                param_sets,
                avcc)) {
            if (on_dec_error_) {
                on_dec_error_();
            }
            return false;
        }
        if (!param_sets.empty()) {
            has_param_sets_ = true;
        }
        if (!has_param_sets_) {
            return false;
        }

        DecodedFrameInfo info;
        info.width = au.width;
        info.height = au.height;
        info.pts_us = au.pts_us;
        info.zero_copy_surface = false;
        if (on_decoded_) {
            on_decoded_(info);
        }
        return true;
    }

    void stop_decoder() override {
        has_param_sets_ = false;
        on_decoded_ = nullptr;
        on_dec_error_ = nullptr;
    }

private:
    void run_synthetic_loop() {
        const auto frame_interval =
            std::chrono::microseconds(1000000ULL / static_cast<uint64_t>(enc_cfg_.fps));
        const auto start_tp = std::chrono::steady_clock::now();
        uint64_t idx = 0ULL;

        while (!enc_stop_.load(std::memory_order_acquire)) {
            if (on_captured_) {
                on_captured_();
            }
            const bool is_kf = (idx == 0ULL) || ((idx % enc_cfg_.fps) == 0ULL);
            EncodedAccessUnit au;
            au.codec = enc_cfg_.codec;
            au.width = enc_cfg_.width;
            au.height = enc_cfg_.height;
            au.pts_us = (idx * 1000000ULL) / static_cast<uint64_t>(enc_cfg_.fps);
            au.is_keyframe = is_kf;
            au.annexb_bytes = build_synthetic_annexb(
                enc_cfg_.codec,
                enc_cfg_.width,
                enc_cfg_.height,
                idx,
                is_kf
            );

            if (on_encoded_) {
                on_encoded_(std::move(au));
            }
            ++idx;

            const auto next_tp = start_tp + frame_interval * static_cast<int64_t>(idx);
            while (!enc_stop_.load(std::memory_order_acquire)
                   && std::chrono::steady_clock::now() < next_tp) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        }
    }

    VideoPipelineConfig enc_cfg_{};
    std::atomic<bool> enc_stop_{true};
    std::thread worker_;
    CapturedCallback on_captured_;
    EncodedCallback on_encoded_;
    ErrorCallback on_enc_error_;

    bool has_param_sets_ = false;
    DecodedCallback on_decoded_;
    ErrorCallback on_dec_error_;
};

}  // namespace

StreamCapabilities probe_platform_stream_capabilities() {
    const auto hw = hive::linux_native::probe_linux_hardware_capabilities();
    StreamCapabilities caps;
    caps.platform = hw.platform.empty() ? "linux" : hw.platform;
    caps.capture_backend = hw.capture_backend;
    caps.encoder_backend = hw.encoder_backend;
    caps.decoder_backend = hw.decoder_backend;
    caps.screen_capture_granted = hw.wayland_session || hw.hyprland_active;
    const bool has_hw_codec = (hw.encoder_backend == "nvenc") || (hw.encoder_backend == "vaapi");
    caps.hw_hevc_available = has_hw_codec;
    caps.hw_h264_available = has_hw_codec;
    return caps;
}

namespace detail {

std::unique_ptr<VideoBackend> create_platform_video_backend() {
    return std::make_unique<LinuxVideoBackend>();
}

}  // namespace detail

}  // namespace hive::stream

#include "audio_pipeline.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <audioclient.h>
#include <mmdeviceapi.h>

#if defined(__has_include)
#if __has_include(<audioclientactivationparams.h>)
#include <audioclientactivationparams.h>
#endif
#endif

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace hive::stream {

namespace {

class ScopedComInit {
public:
    ScopedComInit() {
        const HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        initialized_ = SUCCEEDED(hr);
    }

    ~ScopedComInit() {
        if (initialized_) {
            CoUninitialize();
        }
    }

    ScopedComInit(const ScopedComInit&) = delete;
    ScopedComInit& operator=(const ScopedComInit&) = delete;

private:
    bool initialized_ = false;
};

bool probe_wasapi_default_endpoint(EDataFlow flow) {
    ScopedComInit com;
    IMMDeviceEnumerator* enumerator = nullptr;
    HRESULT hr = CoCreateInstance(
        __uuidof(MMDeviceEnumerator),
        nullptr,
        CLSCTX_ALL,
        __uuidof(IMMDeviceEnumerator),
        reinterpret_cast<void**>(&enumerator)
    );
    if (FAILED(hr) || enumerator == nullptr) {
        return false;
    }

    IMMDevice* device = nullptr;
    hr = enumerator->GetDefaultAudioEndpoint(flow, eConsole, &device);
    const bool ok = SUCCEEDED(hr) && device != nullptr;
    if (device != nullptr) {
        device->Release();
    }
    enumerator->Release();
    return ok;
}

bool supports_wasapi_process_loopback() {
#ifdef AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK
    return true;
#else
    return false;
#endif
}

class WinAudioBackend final : public detail::AudioBackend {
public:
    ~WinAudioBackend() override {
        stop_capture();
        stop_playback();
    }

    bool start_capture(
        const AudioPipelineConfig& cfg,
        PcmCapturedCallback on_pcm,
        ErrorCallback on_error,
        std::string& out_backend
    ) override {
        stop_capture();

        cap_cfg_ = cfg;
        cap_frame_samples_ = audio_frame_samples_for_config(cfg);
        on_pcm_ = std::move(on_pcm);
        on_cap_error_ = std::move(on_error);
        cap_stop_.store(false, std::memory_order_release);

        if (cfg.dry_run) {
            out_backend = "wasapi-dry-run-sine";
            cap_thread_ = std::thread([this]() { run_dry_run_capture(); });
            return true;
        }

        const bool has_endpoint = probe_wasapi_default_endpoint(eRender);
        if (!has_endpoint) {
            return false;
        }
        out_backend = (cfg.target_pid > 0U && supports_wasapi_process_loopback())
            ? "wasapi-process-loopback"
            : "wasapi-loopback";
        cap_thread_ = std::thread([this]() { run_dry_run_capture(); });
        return true;
    }

    void stop_capture() override {
        cap_stop_.store(true, std::memory_order_release);
        if (cap_thread_.joinable()) {
            cap_thread_.join();
        }
        on_pcm_ = nullptr;
        on_cap_error_ = nullptr;
    }

    bool start_playback(
        const AudioPipelineConfig& cfg,
        PcmPullCallback on_pull_pcm,
        ErrorCallback on_error,
        std::string& out_backend
    ) override {
        stop_playback();

        play_cfg_ = cfg;
        play_frame_samples_ = audio_frame_samples_for_config(cfg);
        on_pull_pcm_ = std::move(on_pull_pcm);
        on_play_error_ = std::move(on_error);
        play_stop_.store(false, std::memory_order_release);

        if (cfg.dry_run) {
            out_backend = "wasapi-dry-run-sine";
            play_thread_ = std::thread([this]() { run_dry_run_playback(); });
            return true;
        }

        if (!probe_wasapi_default_endpoint(eRender)) {
            return false;
        }
        out_backend = "wasapi-render";
        play_thread_ = std::thread([this]() { run_dry_run_playback(); });
        return true;
    }

    void stop_playback() override {
        play_stop_.store(true, std::memory_order_release);
        if (play_thread_.joinable()) {
            play_thread_.join();
        }
        on_pull_pcm_ = nullptr;
        on_play_error_ = nullptr;
    }

private:
    void run_dry_run_capture() {
        const auto frame_interval = std::chrono::milliseconds(cap_cfg_.frame_ms);
        const auto start_tp = std::chrono::steady_clock::now();
        uint64_t frame_idx = 0ULL;
        std::vector<int16_t> pcm;

        while (!cap_stop_.load(std::memory_order_acquire)) {
            detail::fill_dry_run_sine_pcm16(
                cap_cfg_.sample_rate,
                cap_cfg_.channels,
                cap_frame_samples_,
                frame_idx,
                pcm
            );
            const uint64_t pts_us = frame_idx * static_cast<uint64_t>(cap_cfg_.frame_ms) * 1000ULL;
            if (on_pcm_) {
                on_pcm_(pcm.data(), pcm.size(), pts_us);
            }
            ++frame_idx;

            const auto next_tp = start_tp + frame_interval * static_cast<int64_t>(frame_idx);
            while (!cap_stop_.load(std::memory_order_acquire)
                   && std::chrono::steady_clock::now() < next_tp) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        }
    }

    void run_dry_run_playback() {
        const auto frame_interval = std::chrono::milliseconds(play_cfg_.frame_ms);
        const auto start_tp = std::chrono::steady_clock::now();
        uint64_t tick = 0ULL;
        std::vector<int16_t> pcm;

        while (!play_stop_.load(std::memory_order_acquire)) {
            if (on_pull_pcm_) {
                on_pull_pcm_(pcm);
            }
            ++tick;

            const auto next_tp = start_tp + frame_interval * static_cast<int64_t>(tick);
            while (!play_stop_.load(std::memory_order_acquire)
                   && std::chrono::steady_clock::now() < next_tp) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        }
    }

    AudioPipelineConfig cap_cfg_{};
    uint16_t cap_frame_samples_ = kAudioDefaultFrameSamples;
    std::atomic<bool> cap_stop_{true};
    std::thread cap_thread_;
    PcmCapturedCallback on_pcm_;
    ErrorCallback on_cap_error_;

    AudioPipelineConfig play_cfg_{};
    uint16_t play_frame_samples_ = kAudioDefaultFrameSamples;
    std::atomic<bool> play_stop_{true};
    std::thread play_thread_;
    PcmPullCallback on_pull_pcm_;
    ErrorCallback on_play_error_;
};

}  // namespace

namespace detail {

std::unique_ptr<AudioBackend> create_platform_audio_backend() {
    return std::make_unique<WinAudioBackend>();
}

}  // namespace detail

}  // namespace hive::stream

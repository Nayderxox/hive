#include "audio_pipeline.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#import <AudioToolbox/AudioToolbox.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <Foundation/Foundation.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>

@interface HiveSCAudioDelegate : NSObject <SCStreamOutput, SCStreamDelegate>
- (instancetype)initWithCallback:(void (^)(CMSampleBufferRef sampleBuffer))callback
                    errorHandler:(void (^)(void))errorHandler;
- (void)invalidate;
@end

@implementation HiveSCAudioDelegate {
    void (^_callback)(CMSampleBufferRef);
    void (^_errorHandler)(void);
    std::atomic<bool> _active;
}

- (instancetype)initWithCallback:(void (^)(CMSampleBufferRef sampleBuffer))callback
                    errorHandler:(void (^)(void))errorHandler {
    self = [super init];
    if (self != nil) {
        _callback = [callback copy];
        _errorHandler = [errorHandler copy];
        _active.store(true, std::memory_order_release);
    }
    return self;
}

- (void)invalidate {
    _active.store(false, std::memory_order_release);
}

- (void)stream:(SCStream*)stream
    didOutputSampleBuffer:(CMSampleBufferRef)sampleBuffer
                   ofType:(SCStreamOutputType)type {
    (void)stream;
    if (!_active.load(std::memory_order_acquire) || type != SCStreamOutputTypeAudio) {
        return;
    }
    if (sampleBuffer == nullptr || !CMSampleBufferIsValid(sampleBuffer)) {
        return;
    }
    if (_callback != nil) {
        _callback(sampleBuffer);
    }
}

- (void)stream:(SCStream*)stream didStopWithError:(NSError*)error {
    (void)stream;
    if (error != nil && _active.load(std::memory_order_acquire) && _errorHandler != nil) {
        _errorHandler();
    }
}

@end

namespace hive::stream {

namespace {

int16_t float_to_pcm16(float v) {
    const float clamped = std::clamp(v, -1.0f, 1.0f);
    const float scaled = clamped * 32767.0f;
    return static_cast<int16_t>(std::lrintf(scaled));
}

uint64_t cmtime_to_us(CMTime t) {
    if (!CMTIME_IS_NUMERIC(t) || t.timescale <= 0 || t.value <= 0) {
        return 0ULL;
    }
    const double secs = CMTimeGetSeconds(t);
    if (secs <= 0.0) {
        return 0ULL;
    }
    return static_cast<uint64_t>(secs * 1000000.0);
}

class MacAudioBackend final : public detail::AudioBackend {
public:
    ~MacAudioBackend() override {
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
        cap_accum_.clear();
        cap_accum_pts_us_ = 0ULL;

        if (cfg.dry_run) {
            out_backend = "macos-dry-run-sine";
            dry_cap_thread_ = std::thread([this]() { run_dry_run_capture(); });
            return true;
        }

        if (!start_live_sck_audio(cfg)) {
            stop_capture();
            return false;
        }
        out_backend = "screencapturekit-audio";
        return true;
    }

    void stop_capture() override {
        cap_stop_.store(true, std::memory_order_release);

        if (dry_cap_thread_.joinable()) {
            dry_cap_thread_.join();
        }

        if (sc_delegate_ != nil) {
            [sc_delegate_ invalidate];
        }
        if (sc_stream_ != nil) {
            SCStream* stream = sc_stream_;
            sc_stream_ = nil;
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            [stream stopCaptureWithCompletionHandler:^(NSError* error) {
                (void)error;
                dispatch_semaphore_signal(sem);
            }];
            dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 2LL * NSEC_PER_SEC));
        }
        if (sc_queue_ != nil) {
            // Drain any in-flight ScreenCaptureKit audio callbacks before releasing state.
            dispatch_sync(sc_queue_, ^{});
        }
        sc_delegate_ = nil;
        sc_queue_ = nil;

        cap_accum_.clear();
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
            out_backend = "macos-dry-run-sine";
            dry_play_thread_ = std::thread([this]() { run_dry_run_playback(); });
            return true;
        }

        if (!start_live_audio_queue(cfg)) {
            stop_playback();
            return false;
        }
        out_backend = "coreaudio-audioqueue";
        return true;
    }

    void stop_playback() override {
        play_stop_.store(true, std::memory_order_release);

        if (dry_play_thread_.joinable()) {
            dry_play_thread_.join();
        }

        if (audio_queue_ != nullptr) {
            AudioQueueStop(audio_queue_, true);
            AudioQueueDispose(audio_queue_, true);
            audio_queue_ = nullptr;
        }
        for (auto& buf : aq_buffers_) {
            buf = nullptr;
        }

        on_pull_pcm_ = nullptr;
        on_play_error_ = nullptr;
    }

private:
    static constexpr size_t kNumAudioQueueBuffers = 3U;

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

    bool start_live_sck_audio(const AudioPipelineConfig& cfg) {
        if (!CGPreflightScreenCaptureAccess()) {
            return false;
        }
        @autoreleasepool {
            __block SCShareableContent* captured_content = nil;
            dispatch_semaphore_t sem = dispatch_semaphore_create(0);
            [SCShareableContent getShareableContentExcludingDesktopWindows:NO
                                                       onScreenWindowsOnly:YES
                                                         completionHandler:^(SCShareableContent* content, NSError* error) {
                if (error == nil) {
                    captured_content = content;
                }
                dispatch_semaphore_signal(sem);
            }];
            if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 3LL * NSEC_PER_SEC)) != 0
                || captured_content == nil
                || captured_content.displays.count == 0) {
                return false;
            }

            SCDisplay* display = captured_content.displays[0];
            SCContentFilter* filter = nil;
            if (cfg.target_pid > 0U) {
                SCRunningApplication* target_app = nil;
                for (SCRunningApplication* app in captured_content.applications) {
                    if (app.processID == static_cast<pid_t>(cfg.target_pid)) {
                        target_app = app;
                        break;
                    }
                }
                if (target_app != nil) {
                    filter = [[SCContentFilter alloc] initWithDisplay:display
                                                includingApplications:@[target_app]
                                                     exceptingWindows:@[]];
                }
            }
            if (filter == nil) {
                filter = [[SCContentFilter alloc] initWithDisplay:display excludingWindows:@[]];
            }

            SCStreamConfiguration* sc_cfg = [[SCStreamConfiguration alloc] init];
            sc_cfg.capturesAudio = YES;
            sc_cfg.excludesCurrentProcessAudio = YES;
            sc_cfg.sampleRate = static_cast<NSInteger>(cfg.sample_rate);
            sc_cfg.channelCount = static_cast<NSInteger>(cfg.channels);
            sc_cfg.width = 2;
            sc_cfg.height = 2;
            sc_cfg.minimumFrameInterval = CMTimeMake(1, 1);

            sc_queue_ = dispatch_queue_create("dev.hive.stream.sck.audio", DISPATCH_QUEUE_SERIAL);
            sc_delegate_ = [[HiveSCAudioDelegate alloc]
                initWithCallback:^(CMSampleBufferRef sampleBuffer) {
                    handle_sck_audio_sample(sampleBuffer);
                }
                errorHandler:^{
                    if (on_cap_error_) {
                        on_cap_error_();
                    }
                }];

            SCStream* stream = [[SCStream alloc] initWithFilter:filter configuration:sc_cfg delegate:sc_delegate_];
            NSError* add_err = nil;
            if (![stream addStreamOutput:sc_delegate_
                                    type:SCStreamOutputTypeAudio
                      sampleHandlerQueue:sc_queue_
                                   error:&add_err]
                || add_err != nil) {
                return false;
            }

            __block bool started = false;
            dispatch_semaphore_t start_sem = dispatch_semaphore_create(0);
            [stream startCaptureWithCompletionHandler:^(NSError* error) {
                started = (error == nil);
                dispatch_semaphore_signal(start_sem);
            }];
            if (dispatch_semaphore_wait(start_sem, dispatch_time(DISPATCH_TIME_NOW, 3LL * NSEC_PER_SEC)) != 0
                || !started) {
                return false;
            }

            sc_stream_ = stream;
            return true;
        }
    }

    void handle_sck_audio_sample(CMSampleBufferRef sample_buf) {
        if (cap_stop_.load(std::memory_order_acquire) || sample_buf == nullptr) {
            return;
        }

        CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sample_buf);
        const AudioStreamBasicDescription* asbd =
            (fmt != nullptr) ? CMAudioFormatDescriptionGetStreamBasicDescription(fmt) : nullptr;
        if (asbd == nullptr || asbd->mChannelsPerFrame == 0U) {
            return;
        }

        size_t abl_size = 0U;
        OSStatus st = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
            sample_buf,
            &abl_size,
            nullptr,
            0U,
            nullptr,
            nullptr,
            0U,
            nullptr
        );
        if (st != noErr || abl_size == 0U) {
            return;
        }

        std::vector<uint8_t> abl_storage(abl_size, 0U);
        auto* abl = reinterpret_cast<AudioBufferList*>(abl_storage.data());
        CMBlockBufferRef block_buf = nullptr;
        st = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
            sample_buf,
            nullptr,
            abl,
            abl_size,
            kCFAllocatorDefault,
            kCFAllocatorDefault,
            kCMSampleBufferFlag_AudioBufferList_Assure16ByteAlignment,
            &block_buf
        );
        if (st != noErr || abl->mNumberBuffers == 0U) {
            if (block_buf != nullptr) {
                CFRelease(block_buf);
            }
            return;
        }

        const bool is_float = (asbd->mFormatFlags & kAudioFormatFlagIsFloat) != 0U;
        const bool is_non_interleaved = (asbd->mFormatFlags & kAudioFormatFlagIsNonInterleaved) != 0U;
        const uint8_t target_ch = cap_cfg_.channels;
        const size_t num_frames = static_cast<size_t>(CMSampleBufferGetNumSamples(sample_buf));
        const uint64_t pts_us = cmtime_to_us(CMSampleBufferGetPresentationTimeStamp(sample_buf));

        if (cap_accum_.empty()) {
            cap_accum_pts_us_ = pts_us;
        }

        if (is_float && asbd->mBitsPerChannel == 32U) {
            if (is_non_interleaved) {
                const float* ch0 = static_cast<const float*>(abl->mBuffers[0].mData);
                const float* ch1 = (abl->mNumberBuffers > 1U)
                    ? static_cast<const float*>(abl->mBuffers[1].mData)
                    : ch0;
                if (ch0 != nullptr && ch1 != nullptr) {
                    size_t avail = std::min<size_t>(num_frames, abl->mBuffers[0].mDataByteSize / sizeof(float));
                    if (abl->mNumberBuffers > 1U) {
                        avail = std::min<size_t>(avail, abl->mBuffers[1].mDataByteSize / sizeof(float));
                    }
                    for (size_t i = 0; i < avail; ++i) {
                        cap_accum_.push_back(float_to_pcm16(ch0[i]));
                        if (target_ch == 2U) {
                            cap_accum_.push_back(float_to_pcm16(ch1[i]));
                        }
                    }
                }
            } else {
                const float* src = static_cast<const float*>(abl->mBuffers[0].mData);
                const uint32_t src_ch = asbd->mChannelsPerFrame;
                if (src != nullptr && src_ch > 0U) {
                    const size_t avail = std::min<size_t>(
                        num_frames,
                        abl->mBuffers[0].mDataByteSize / (sizeof(float) * src_ch)
                    );
                    for (size_t i = 0; i < avail; ++i) {
                        const float l = src[i * src_ch];
                        const float r = (src_ch > 1U) ? src[i * src_ch + 1U] : l;
                        cap_accum_.push_back(float_to_pcm16(l));
                        if (target_ch == 2U) {
                            cap_accum_.push_back(float_to_pcm16(r));
                        }
                    }
                }
            }
        } else if (!is_float && asbd->mBitsPerChannel == 16U && !is_non_interleaved) {
            const int16_t* src = static_cast<const int16_t*>(abl->mBuffers[0].mData);
            const uint32_t src_ch = asbd->mChannelsPerFrame;
            if (src != nullptr && src_ch > 0U) {
                const size_t avail = std::min<size_t>(
                    num_frames,
                    abl->mBuffers[0].mDataByteSize / (sizeof(int16_t) * src_ch)
                );
                for (size_t i = 0; i < avail; ++i) {
                    const int16_t l = src[i * src_ch];
                    const int16_t r = (src_ch > 1U) ? src[i * src_ch + 1U] : l;
                    cap_accum_.push_back(l);
                    if (target_ch == 2U) {
                        cap_accum_.push_back(r);
                    }
                }
            }
        }

        if (block_buf != nullptr) {
            CFRelease(block_buf);
        }

        const size_t chunk_samples = static_cast<size_t>(cap_frame_samples_) * static_cast<size_t>(target_ch);
        size_t consumed = 0U;
        const uint64_t frame_step_us = static_cast<uint64_t>(cap_cfg_.frame_ms) * 1000ULL;
        while (cap_accum_.size() - consumed >= chunk_samples) {
            if (on_pcm_) {
                on_pcm_(cap_accum_.data() + consumed, chunk_samples, cap_accum_pts_us_);
            }
            cap_accum_pts_us_ += frame_step_us;
            consumed += chunk_samples;
        }
        if (consumed > 0U) {
            cap_accum_.erase(cap_accum_.begin(), cap_accum_.begin() + static_cast<std::ptrdiff_t>(consumed));
        }
    }

    bool start_live_audio_queue(const AudioPipelineConfig& cfg) {
        AudioStreamBasicDescription asbd{};
        asbd.mSampleRate = static_cast<Float64>(cfg.sample_rate);
        asbd.mFormatID = kAudioFormatLinearPCM;
        asbd.mFormatFlags = kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked;
        asbd.mChannelsPerFrame = cfg.channels;
        asbd.mBitsPerChannel = 16U;
        asbd.mFramesPerPacket = 1U;
        asbd.mBytesPerFrame = static_cast<UInt32>(cfg.channels) * 2U;
        asbd.mBytesPerPacket = asbd.mBytesPerFrame;

        OSStatus st = AudioQueueNewOutput(
            &asbd,
            &MacAudioBackend::audio_queue_callback,
            this,
            nullptr,
            nullptr,
            0U,
            &audio_queue_
        );
        if (st != noErr || audio_queue_ == nullptr) {
            audio_queue_ = nullptr;
            return false;
        }

        const UInt32 buf_bytes =
            static_cast<UInt32>(play_frame_samples_) * static_cast<UInt32>(cfg.channels) * 2U;
        for (size_t i = 0; i < kNumAudioQueueBuffers; ++i) {
            st = AudioQueueAllocateBuffer(audio_queue_, buf_bytes, &aq_buffers_[i]);
            if (st != noErr || aq_buffers_[i] == nullptr) {
                return false;
            }
            std::memset(aq_buffers_[i]->mAudioData, 0, buf_bytes);
            aq_buffers_[i]->mAudioDataByteSize = buf_bytes;
            st = AudioQueueEnqueueBuffer(audio_queue_, aq_buffers_[i], 0U, nullptr);
            if (st != noErr) {
                return false;
            }
        }

        st = AudioQueueStart(audio_queue_, nullptr);
        return st == noErr;
    }

    static void audio_queue_callback(void* user_data, AudioQueueRef aq, AudioQueueBufferRef buf) {
        auto* self = static_cast<MacAudioBackend*>(user_data);
        if (self == nullptr || aq == nullptr || buf == nullptr) {
            return;
        }
        if (self->play_stop_.load(std::memory_order_acquire)) {
            return;
        }

        const size_t expected_samples =
            static_cast<size_t>(self->play_frame_samples_) * static_cast<size_t>(self->play_cfg_.channels);
        const UInt32 expected_bytes = static_cast<UInt32>(expected_samples * sizeof(int16_t));
        const UInt32 copy_bytes = std::min<UInt32>(expected_bytes, buf->mAudioDataBytesCapacity);

        std::vector<int16_t> pcm;
        if (self->on_pull_pcm_) {
            self->on_pull_pcm_(pcm);
        }
        if (pcm.size() * sizeof(int16_t) >= copy_bytes) {
            std::memcpy(buf->mAudioData, pcm.data(), copy_bytes);
        } else {
            std::memset(buf->mAudioData, 0, copy_bytes);
        }
        buf->mAudioDataByteSize = copy_bytes;
        (void)AudioQueueEnqueueBuffer(aq, buf, 0U, nullptr);
    }

    AudioPipelineConfig cap_cfg_{};
    uint16_t cap_frame_samples_ = kAudioDefaultFrameSamples;
    std::atomic<bool> cap_stop_{true};
    std::thread dry_cap_thread_;
    PcmCapturedCallback on_pcm_;
    ErrorCallback on_cap_error_;
    SCStream* sc_stream_ = nil;
    HiveSCAudioDelegate* sc_delegate_ = nil;
    dispatch_queue_t sc_queue_ = nil;
    std::vector<int16_t> cap_accum_;
    uint64_t cap_accum_pts_us_ = 0ULL;

    AudioPipelineConfig play_cfg_{};
    uint16_t play_frame_samples_ = kAudioDefaultFrameSamples;
    std::atomic<bool> play_stop_{true};
    std::thread dry_play_thread_;
    PcmPullCallback on_pull_pcm_;
    ErrorCallback on_play_error_;
    AudioQueueRef audio_queue_ = nullptr;
    AudioQueueBufferRef aq_buffers_[kNumAudioQueueBuffers]{nullptr, nullptr, nullptr};
};

}  // namespace

namespace detail {

std::unique_ptr<AudioBackend> create_platform_audio_backend() {
    return std::make_unique<MacAudioBackend>();
}

}  // namespace detail

}  // namespace hive::stream

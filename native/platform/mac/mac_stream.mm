#include "video_pipeline.hpp"
#include "nal_format.hpp"

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurface.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <VideoToolbox/VideoToolbox.h>

namespace hive::stream {

namespace {

class MacVideoBackend;

}  // namespace

}  // namespace hive::stream

@interface HiveSCStreamDelegate : NSObject <SCStreamOutput, SCStreamDelegate>
- (instancetype)initWithCallback:(void (^)(CVPixelBufferRef pixelBuffer, CMTime pts))callback
                    errorHandler:(void (^)(void))errorHandler;
- (void)invalidate;
@end

@implementation HiveSCStreamDelegate {
    void (^_callback)(CVPixelBufferRef, CMTime);
    void (^_errorHandler)(void);
    std::atomic<bool> _active;
}

- (instancetype)initWithCallback:(void (^)(CVPixelBufferRef pixelBuffer, CMTime pts))callback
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
    if (!_active.load(std::memory_order_acquire) || type != SCStreamOutputTypeScreen) {
        return;
    }
    if (sampleBuffer == nullptr || !CMSampleBufferIsValid(sampleBuffer)) {
        return;
    }
    CVImageBufferRef imageBuffer = CMSampleBufferGetImageBuffer(sampleBuffer);
    if (imageBuffer == nullptr) {
        return;
    }
    CMTime pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer);
    if (_callback != nil) {
        _callback(imageBuffer, pts);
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

class MacVideoBackend final : public detail::VideoBackend {
public:
    ~MacVideoBackend() override {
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

        enc_cfg_ = cfg;
        active_enc_codec_ = cfg.codec;
        on_captured_ = std::move(on_captured);
        on_encoded_ = std::move(on_encoded);
        on_enc_error_ = std::move(on_error);
        enc_stop_.store(false, std::memory_order_release);
        enc_frame_index_.store(0ULL, std::memory_order_release);

        if (!create_compression_session(cfg, out_encoder_backend)) {
            stop_encoder();
            return false;
        }

        if (cfg.dry_run) {
            if (!create_dry_run_pool(cfg.width, cfg.height)) {
                stop_encoder();
                return false;
            }
            dry_run_thread_ = std::thread([this]() { run_dry_run_loop(); });
            return true;
        }

        if (!start_live_screencapture(cfg)) {
            stop_encoder();
            return false;
        }
        return true;
    }

    void stop_encoder() override {
        enc_stop_.store(true, std::memory_order_release);

        if (dry_run_thread_.joinable()) {
            dry_run_thread_.join();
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
            dispatch_sync(sc_queue_, ^{});
        }
        sc_delegate_ = nil;
        sc_queue_ = nil;

        if (enc_session_ != nullptr) {
            VTCompressionSessionCompleteFrames(enc_session_, kCMTimeInvalid);
            VTCompressionSessionInvalidate(enc_session_);
            CFRelease(enc_session_);
            enc_session_ = nullptr;
        }

        if (dry_run_pool_ != nullptr) {
            CVPixelBufferPoolRelease(dry_run_pool_);
            dry_run_pool_ = nullptr;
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
        const bool hw_any = VTIsHardwareDecodeSupported(kCMVideoCodecType_HEVC)
            || VTIsHardwareDecodeSupported(kCMVideoCodecType_H264);
        out_decoder_backend = hw_any ? "videotoolbox-hw" : "videotoolbox";
        return true;
    }

    bool decode_access_unit(const EncodedAccessUnit& au) override {
        const bool is_hevc = (au.codec == VideoCodec::kHevc);
        std::vector<std::vector<uint8_t>> param_sets;
        std::vector<uint8_t> avcc;
        if (!annexb_to_avcc(
                au.annexb_bytes.data(),
                au.annexb_bytes.size(),
                is_hevc,
                param_sets,
                avcc)) {
            if (on_dec_error_) {
                on_dec_error_();
            }
            return false;
        }

        if (!param_sets.empty()
            && (dec_session_ == nullptr || dec_codec_ != au.codec || param_sets != dec_param_sets_)) {
            if (!rebuild_decompression_session(au.codec, param_sets)) {
                if (on_dec_error_) {
                    on_dec_error_();
                }
                return false;
            }
        }

        if (dec_session_ == nullptr || dec_format_desc_ == nullptr) {
            return false;
        }

        CMBlockBufferRef block_buf = nullptr;
        OSStatus status = CMBlockBufferCreateWithMemoryBlock(
            kCFAllocatorDefault,
            nullptr,
            avcc.size(),
            kCFAllocatorDefault,
            nullptr,
            0,
            avcc.size(),
            0,
            &block_buf
        );
        if (status != kCMBlockBufferNoErr || block_buf == nullptr) {
            if (on_dec_error_) {
                on_dec_error_();
            }
            return false;
        }

        status = CMBlockBufferReplaceDataBytes(avcc.data(), block_buf, 0, avcc.size());
        if (status != kCMBlockBufferNoErr) {
            CFRelease(block_buf);
            if (on_dec_error_) {
                on_dec_error_();
            }
            return false;
        }

        CMSampleTimingInfo timing{};
        timing.duration = kCMTimeInvalid;
        timing.presentationTimeStamp = CMTimeMake(static_cast<int64_t>(au.pts_us), 1000000);
        timing.decodeTimeStamp = kCMTimeInvalid;

        const size_t sample_size = avcc.size();
        CMSampleBufferRef sample_buf = nullptr;
        status = CMSampleBufferCreateReady(
            kCFAllocatorDefault,
            block_buf,
            dec_format_desc_,
            1,
            1,
            &timing,
            1,
            &sample_size,
            &sample_buf
        );
        CFRelease(block_buf);
        if (status != noErr || sample_buf == nullptr) {
            if (on_dec_error_) {
                on_dec_error_();
            }
            return false;
        }

        VTDecodeInfoFlags info_flags = 0;
        status = VTDecompressionSessionDecodeFrame(
            dec_session_,
            sample_buf,
            0,  // synchronous low-latency decode
            nullptr,
            &info_flags
        );
        CFRelease(sample_buf);
        if (status != noErr) {
            if (on_dec_error_) {
                on_dec_error_();
            }
            return false;
        }
        return true;
    }

    void stop_decoder() override {
        if (dec_session_ != nullptr) {
            VTDecompressionSessionWaitForAsynchronousFrames(dec_session_);
            VTDecompressionSessionInvalidate(dec_session_);
            CFRelease(dec_session_);
            dec_session_ = nullptr;
        }
        if (dec_format_desc_ != nullptr) {
            CFRelease(dec_format_desc_);
            dec_format_desc_ = nullptr;
        }
        dec_param_sets_.clear();
        on_decoded_ = nullptr;
        on_dec_error_ = nullptr;
    }

private:
    bool create_compression_session(const VideoPipelineConfig& cfg, std::string& out_backend) {
        @autoreleasepool {
            NSDictionary* spec = @{
                (__bridge NSString*)kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder : @YES
            };

            CMVideoCodecType codec_type =
                (cfg.codec == VideoCodec::kHevc) ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264;
            active_enc_codec_ = cfg.codec;

            OSStatus status = VTCompressionSessionCreate(
                kCFAllocatorDefault,
                static_cast<int32_t>(cfg.width),
                static_cast<int32_t>(cfg.height),
                codec_type,
                (__bridge CFDictionaryRef)spec,
                nullptr,
                kCFAllocatorDefault,
                &MacVideoBackend::vt_encode_callback,
                this,
                &enc_session_
            );

            if ((status != noErr || enc_session_ == nullptr) && cfg.codec == VideoCodec::kHevc) {
                active_enc_codec_ = VideoCodec::kH264;
                codec_type = kCMVideoCodecType_H264;
                status = VTCompressionSessionCreate(
                    kCFAllocatorDefault,
                    static_cast<int32_t>(cfg.width),
                    static_cast<int32_t>(cfg.height),
                    codec_type,
                    (__bridge CFDictionaryRef)spec,
                    nullptr,
                    kCFAllocatorDefault,
                    &MacVideoBackend::vt_encode_callback,
                    this,
                    &enc_session_
                );
            }

            if (status != noErr || enc_session_ == nullptr) {
                return false;
            }

            VTSessionSetProperty(enc_session_, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
            VTSessionSetProperty(enc_session_, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);

            const int32_t zero_delay = 0;
            CFNumberRef delay_num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &zero_delay);
            if (delay_num != nullptr) {
                VTSessionSetProperty(enc_session_, kVTCompressionPropertyKey_MaxFrameDelayCount, delay_num);
                CFRelease(delay_num);
            }

            const int32_t fps_val = static_cast<int32_t>(cfg.fps);
            CFNumberRef fps_num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &fps_val);
            if (fps_num != nullptr) {
                VTSessionSetProperty(enc_session_, kVTCompressionPropertyKey_ExpectedFrameRate, fps_num);
                VTSessionSetProperty(enc_session_, kVTCompressionPropertyKey_MaxKeyFrameInterval, fps_num);
                CFRelease(fps_num);
            }

            const int64_t bitrate_bps = static_cast<int64_t>(cfg.bitrate_kbps) * 1000LL;
            CFNumberRef br_num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &bitrate_bps);
            if (br_num != nullptr) {
                VTSessionSetProperty(enc_session_, kVTCompressionPropertyKey_AverageBitRate, br_num);
                CFRelease(br_num);
            }

            if (active_enc_codec_ == VideoCodec::kHevc) {
                VTSessionSetProperty(
                    enc_session_,
                    kVTCompressionPropertyKey_ProfileLevel,
                    kVTProfileLevel_HEVC_Main_AutoLevel
                );
            } else {
                VTSessionSetProperty(
                    enc_session_,
                    kVTCompressionPropertyKey_ProfileLevel,
                    kVTProfileLevel_H264_High_AutoLevel
                );
            }

            if (VTCompressionSessionPrepareToEncodeFrames(enc_session_) != noErr) {
                return false;
            }

            CFBooleanRef using_hw = nullptr;
            bool is_hw = false;
            if (VTSessionCopyProperty(
                    enc_session_,
                    kVTCompressionPropertyKey_UsingHardwareAcceleratedVideoEncoder,
                    kCFAllocatorDefault,
                    &using_hw) == noErr
                && using_hw != nullptr) {
                is_hw = CFBooleanGetValue(using_hw);
                CFRelease(using_hw);
            }
            out_backend = is_hw ? "videotoolbox-hw" : "videotoolbox-sw";
            return true;
        }
    }

    bool create_dry_run_pool(uint32_t width, uint32_t height) {
        @autoreleasepool {
            NSDictionary* attrs = @{
                (__bridge NSString*)kCVPixelBufferPixelFormatTypeKey : @(kCVPixelFormatType_32BGRA),
                (__bridge NSString*)kCVPixelBufferWidthKey : @(width),
                (__bridge NSString*)kCVPixelBufferHeightKey : @(height),
                (__bridge NSString*)kCVPixelBufferIOSurfacePropertiesKey : @{},
                (__bridge NSString*)kCVPixelBufferMetalCompatibilityKey : @YES,
            };
            const CVReturn rc = CVPixelBufferPoolCreate(
                kCFAllocatorDefault,
                nullptr,
                (__bridge CFDictionaryRef)attrs,
                &dry_run_pool_
            );
            return rc == kCVReturnSuccess && dry_run_pool_ != nullptr;
        }
    }

    void run_dry_run_loop() {
        const auto frame_interval =
            std::chrono::microseconds(1000000ULL / static_cast<uint64_t>(enc_cfg_.fps));
        const auto start_tp = std::chrono::steady_clock::now();

        while (!enc_stop_.load(std::memory_order_acquire)) {
            const uint64_t idx = enc_frame_index_.fetch_add(1ULL, std::memory_order_relaxed);
            CVPixelBufferRef pb = nullptr;
            if (CVPixelBufferPoolCreatePixelBuffer(kCFAllocatorDefault, dry_run_pool_, &pb) != kCVReturnSuccess
                || pb == nullptr) {
                if (on_enc_error_) {
                    on_enc_error_();
                }
                break;
            }

            if (CVPixelBufferLockBaseAddress(pb, 0) == kCVReturnSuccess) {
                auto* base = static_cast<uint8_t*>(CVPixelBufferGetBaseAddress(pb));
                const size_t bpr = CVPixelBufferGetBytesPerRow(pb);
                const size_t h = CVPixelBufferGetHeight(pb);
                const size_t w = CVPixelBufferGetWidth(pb);
                if (base != nullptr) {
                    const uint8_t shift = static_cast<uint8_t>((idx * 17U) & 0xFFU);
                    for (size_t y = 0; y < h; ++y) {
                        uint8_t* row = base + y * bpr;
                        const uint8_t g = static_cast<uint8_t>((y + shift) & 0xFFU);
                        for (size_t x = 0; x < w; ++x) {
                            row[x * 4U + 0U] = static_cast<uint8_t>((x + shift) & 0xFFU);
                            row[x * 4U + 1U] = g;
                            row[x * 4U + 2U] = static_cast<uint8_t>((x ^ y ^ shift) & 0xFFU);
                            row[x * 4U + 3U] = 0xFFU;
                        }
                    }
                }
                CVPixelBufferUnlockBaseAddress(pb, 0);
            }

            if (on_captured_) {
                on_captured_();
            }

            const int64_t pts_us = static_cast<int64_t>(
                (idx * 1000000ULL) / static_cast<uint64_t>(enc_cfg_.fps)
            );
            const CMTime pts = CMTimeMake(pts_us, 1000000);
            const CMTime dur = CMTimeMake(1, static_cast<int32_t>(enc_cfg_.fps));
            const bool force_kf = (idx == 0ULL) || ((idx % enc_cfg_.fps) == 0ULL);

            encode_pixel_buffer(pb, pts, dur, force_kf);
            CVPixelBufferRelease(pb);

            const auto next_tp = start_tp + frame_interval * static_cast<int64_t>(idx + 1ULL);
            while (!enc_stop_.load(std::memory_order_acquire)
                   && std::chrono::steady_clock::now() < next_tp) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        }
    }

    bool start_live_screencapture(const VideoPipelineConfig& cfg) {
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

            SCContentFilter* filter = nil;
            if (cfg.target_window_handle != 0ULL) {
                SCWindow* target_win = nil;
                for (SCWindow* w in captured_content.windows) {
                    if (static_cast<uint64_t>(w.windowID) == cfg.target_window_handle) {
                        target_win = w;
                        break;
                    }
                }
                if (target_win == nil) {
                    for (SCWindow* w in captured_content.windows) {
                        if (w.owningApplication != nil
                            && static_cast<uint64_t>(w.owningApplication.processID) == cfg.target_window_handle) {
                            target_win = w;
                            break;
                        }
                    }
                }
                if (target_win != nil) {
                    filter = [[SCContentFilter alloc] initWithDesktopIndependentWindow:target_win];
                }
            }
            if (filter == nil) {
                const NSUInteger idx = (cfg.display_index < captured_content.displays.count)
                    ? static_cast<NSUInteger>(cfg.display_index)
                    : 0U;
                SCDisplay* display = captured_content.displays[idx];
                filter = [[SCContentFilter alloc] initWithDisplay:display excludingWindows:@[]];
            }

            SCStreamConfiguration* sc_cfg = [[SCStreamConfiguration alloc] init];
            sc_cfg.width = cfg.width;
            sc_cfg.height = cfg.height;
            sc_cfg.minimumFrameInterval = CMTimeMake(1, static_cast<int32_t>(cfg.fps));
            sc_cfg.showsCursor = NO;
            sc_cfg.queueDepth = 3;
            sc_cfg.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;

            sc_queue_ = dispatch_queue_create("dev.hive.stream.sck", DISPATCH_QUEUE_SERIAL);
            sc_delegate_ = [[HiveSCStreamDelegate alloc]
                initWithCallback:^(CVPixelBufferRef pixelBuffer, CMTime pts) {
                    if (enc_stop_.load(std::memory_order_acquire)) {
                        return;
                    }
                    if (on_captured_) {
                        on_captured_();
                    }
                    const uint64_t fidx = enc_frame_index_.fetch_add(1ULL, std::memory_order_relaxed);
                    const bool force_kf = (fidx == 0ULL) || ((fidx % enc_cfg_.fps) == 0ULL);
                    const CMTime dur = CMTimeMake(1, static_cast<int32_t>(enc_cfg_.fps));
                    encode_pixel_buffer(pixelBuffer, pts, dur, force_kf);
                }
                errorHandler:^{
                    if (on_enc_error_) {
                        on_enc_error_();
                    }
                }];

            SCStream* stream = [[SCStream alloc] initWithFilter:filter configuration:sc_cfg delegate:sc_delegate_];
            NSError* add_err = nil;
            if (![stream addStreamOutput:sc_delegate_
                                    type:SCStreamOutputTypeScreen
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

    void encode_pixel_buffer(CVPixelBufferRef pb, CMTime pts, CMTime dur, bool force_keyframe) {
        if (enc_session_ == nullptr || pb == nullptr || enc_stop_.load(std::memory_order_acquire)) {
            return;
        }
        CFDictionaryRef frame_props = nullptr;
        if (force_keyframe) {
            const void* keys[] = { kVTEncodeFrameOptionKey_ForceKeyFrame };
            const void* vals[] = { kCFBooleanTrue };
            frame_props = CFDictionaryCreate(
                kCFAllocatorDefault,
                keys,
                vals,
                1,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks
            );
        }

        const OSStatus st = VTCompressionSessionEncodeFrame(
            enc_session_,
            pb,
            pts,
            dur,
            frame_props,
            nullptr,
            nullptr
        );
        if (frame_props != nullptr) {
            CFRelease(frame_props);
        }
        if (st != noErr && on_enc_error_) {
            on_enc_error_();
        }
    }

    static void vt_encode_callback(
        void* outputCallbackRefCon,
        void* sourceFrameRefCon,
        OSStatus status,
        VTEncodeInfoFlags infoFlags,
        CMSampleBufferRef sampleBuffer
    ) {
        (void)sourceFrameRefCon;
        (void)infoFlags;
        auto* self = static_cast<MacVideoBackend*>(outputCallbackRefCon);
        if (self == nullptr || self->enc_stop_.load(std::memory_order_acquire)) {
            return;
        }
        if (status != noErr || sampleBuffer == nullptr || !CMSampleBufferDataIsReady(sampleBuffer)) {
            if (self->on_enc_error_) {
                self->on_enc_error_();
            }
            return;
        }

        bool is_keyframe = true;
        CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, false);
        if (attachments != nullptr && CFArrayGetCount(attachments) > 0) {
            auto dict = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(attachments, 0));
            if (dict != nullptr && CFDictionaryContainsKey(dict, kCMSampleAttachmentKey_NotSync)) {
                auto not_sync = static_cast<CFBooleanRef>(
                    CFDictionaryGetValue(dict, kCMSampleAttachmentKey_NotSync)
                );
                if (not_sync != nullptr && CFBooleanGetValue(not_sync)) {
                    is_keyframe = false;
                }
            }
        }

        std::vector<std::vector<uint8_t>> param_sets;
        if (is_keyframe) {
            CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sampleBuffer);
            if (fmt != nullptr) {
                size_t count = 0;
                if (self->active_enc_codec_ == VideoCodec::kHevc) {
                    if (CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                            fmt, 0, nullptr, nullptr, &count, nullptr) == noErr) {
                        for (size_t i = 0; i < count; ++i) {
                            const uint8_t* ptr = nullptr;
                            size_t sz = 0;
                            if (CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
                                    fmt, i, &ptr, &sz, nullptr, nullptr) == noErr
                                && ptr != nullptr && sz > 0) {
                                param_sets.emplace_back(ptr, ptr + sz);
                            }
                        }
                    }
                } else {
                    if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                            fmt, 0, nullptr, nullptr, &count, nullptr) == noErr) {
                        for (size_t i = 0; i < count; ++i) {
                            const uint8_t* ptr = nullptr;
                            size_t sz = 0;
                            if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                                    fmt, i, &ptr, &sz, nullptr, nullptr) == noErr
                                && ptr != nullptr && sz > 0) {
                                param_sets.emplace_back(ptr, ptr + sz);
                            }
                        }
                    }
                }
            }
        }

        CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sampleBuffer);
        if (block == nullptr) {
            if (self->on_enc_error_) {
                self->on_enc_error_();
            }
            return;
        }
        const size_t total_len = CMBlockBufferGetDataLength(block);
        if (total_len < 4U) {
            if (self->on_enc_error_) {
                self->on_enc_error_();
            }
            return;
        }

        std::vector<uint8_t> avcc(total_len);
        if (CMBlockBufferCopyDataBytes(block, 0, total_len, avcc.data()) != kCMBlockBufferNoErr) {
            if (self->on_enc_error_) {
                self->on_enc_error_();
            }
            return;
        }

        EncodedAccessUnit au;
        au.codec = self->active_enc_codec_;
        au.width = self->enc_cfg_.width;
        au.height = self->enc_cfg_.height;
        au.pts_us = cmtime_to_us(CMSampleBufferGetPresentationTimeStamp(sampleBuffer));
        au.is_keyframe = is_keyframe;

        if (!avcc_to_annexb(avcc.data(), avcc.size(), param_sets, is_keyframe, au.annexb_bytes)) {
            if (self->on_enc_error_) {
                self->on_enc_error_();
            }
            return;
        }

        if (self->on_encoded_) {
            self->on_encoded_(std::move(au));
        }
    }

    bool rebuild_decompression_session(
        VideoCodec codec,
        const std::vector<std::vector<uint8_t>>& param_sets
    ) {
        if (dec_session_ != nullptr) {
            VTDecompressionSessionWaitForAsynchronousFrames(dec_session_);
            VTDecompressionSessionInvalidate(dec_session_);
            CFRelease(dec_session_);
            dec_session_ = nullptr;
        }
        if (dec_format_desc_ != nullptr) {
            CFRelease(dec_format_desc_);
            dec_format_desc_ = nullptr;
        }

        std::vector<const uint8_t*> ptrs;
        std::vector<size_t> sizes;
        ptrs.reserve(param_sets.size());
        sizes.reserve(param_sets.size());
        for (const auto& ps : param_sets) {
            if (!ps.empty()) {
                ptrs.push_back(ps.data());
                sizes.push_back(ps.size());
            }
        }
        if (ptrs.empty()) {
            return false;
        }

        OSStatus status = noErr;
        if (codec == VideoCodec::kHevc) {
            status = CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                kCFAllocatorDefault,
                ptrs.size(),
                ptrs.data(),
                sizes.data(),
                4,
                nullptr,
                &dec_format_desc_
            );
        } else {
            status = CMVideoFormatDescriptionCreateFromH264ParameterSets(
                kCFAllocatorDefault,
                ptrs.size(),
                ptrs.data(),
                sizes.data(),
                4,
                &dec_format_desc_
            );
        }
        if (status != noErr || dec_format_desc_ == nullptr) {
            return false;
        }

        @autoreleasepool {
            NSDictionary* dec_spec = @{
                (__bridge NSString*)kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder : @YES
            };
            NSDictionary* dest_attrs = @{
                (__bridge NSString*)kCVPixelBufferPixelFormatTypeKey : @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
                (__bridge NSString*)kCVPixelBufferIOSurfacePropertiesKey : @{},
                (__bridge NSString*)kCVPixelBufferMetalCompatibilityKey : @YES,
            };

            VTDecompressionOutputCallbackRecord cb{};
            cb.decompressionOutputCallback = &MacVideoBackend::vt_decode_callback;
            cb.decompressionOutputRefCon = this;

            status = VTDecompressionSessionCreate(
                kCFAllocatorDefault,
                dec_format_desc_,
                (__bridge CFDictionaryRef)dec_spec,
                (__bridge CFDictionaryRef)dest_attrs,
                &cb,
                &dec_session_
            );
            if (status != noErr || dec_session_ == nullptr) {
                CFRelease(dec_format_desc_);
                dec_format_desc_ = nullptr;
                return false;
            }
        }

        dec_codec_ = codec;
        dec_param_sets_ = param_sets;
        return true;
    }

    static void vt_decode_callback(
        void* decompressionOutputRefCon,
        void* sourceFrameRefCon,
        OSStatus status,
        VTDecodeInfoFlags infoFlags,
        CVImageBufferRef imageBuffer,
        CMTime presentationTimeStamp,
        CMTime presentationDuration
    ) {
        (void)sourceFrameRefCon;
        (void)infoFlags;
        (void)presentationDuration;
        auto* self = static_cast<MacVideoBackend*>(decompressionOutputRefCon);
        if (self == nullptr) {
            return;
        }
        if (status != noErr || imageBuffer == nullptr) {
            if (self->on_dec_error_) {
                self->on_dec_error_();
            }
            return;
        }

        DecodedFrameInfo info;
        info.width = static_cast<uint32_t>(CVPixelBufferGetWidth(imageBuffer));
        info.height = static_cast<uint32_t>(CVPixelBufferGetHeight(imageBuffer));
        info.pts_us = cmtime_to_us(presentationTimeStamp);
        info.zero_copy_surface = (CVPixelBufferGetIOSurface(imageBuffer) != nullptr);
        info.native_surface = reinterpret_cast<uintptr_t>(imageBuffer);

        if (self->on_decoded_) {
            self->on_decoded_(info);
        }
    }

    VideoPipelineConfig enc_cfg_{};
    VideoCodec active_enc_codec_ = VideoCodec::kHevc;
    std::atomic<bool> enc_stop_{true};
    std::atomic<uint64_t> enc_frame_index_{0ULL};

    VTCompressionSessionRef enc_session_ = nullptr;
    CVPixelBufferPoolRef dry_run_pool_ = nullptr;
    std::thread dry_run_thread_;

    SCStream* sc_stream_ = nil;
    HiveSCStreamDelegate* sc_delegate_ = nil;
    dispatch_queue_t sc_queue_ = nil;

    CapturedCallback on_captured_;
    EncodedCallback on_encoded_;
    ErrorCallback on_enc_error_;

    CMVideoFormatDescriptionRef dec_format_desc_ = nullptr;
    VTDecompressionSessionRef dec_session_ = nullptr;
    VideoCodec dec_codec_ = VideoCodec::kH264;
    std::vector<std::vector<uint8_t>> dec_param_sets_;
    DecodedCallback on_decoded_;
    ErrorCallback on_dec_error_;
};

}  // namespace

StreamCapabilities probe_platform_stream_capabilities() {
    StreamCapabilities caps;
    caps.platform = "macos";
    caps.capture_backend = "screencapturekit";
    caps.screen_capture_granted = CGPreflightScreenCaptureAccess();
    caps.hw_hevc_available = VTIsHardwareDecodeSupported(kCMVideoCodecType_HEVC);
    caps.hw_h264_available = VTIsHardwareDecodeSupported(kCMVideoCodecType_H264);
    const bool hw_any = caps.hw_hevc_available || caps.hw_h264_available;
    caps.encoder_backend = hw_any ? "videotoolbox-hw" : "videotoolbox";
    caps.decoder_backend = hw_any ? "videotoolbox-hw" : "videotoolbox";
    return caps;
}

namespace detail {

std::unique_ptr<VideoBackend> create_platform_video_backend() {
    return std::make_unique<MacVideoBackend>();
}

}  // namespace detail

}  // namespace hive::stream

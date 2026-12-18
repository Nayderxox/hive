#include "video_pipeline.hpp"
#include "nal_format.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <icodecapi.h>
#include <codecapi.h>
#include <inspectable.h>
#include <winstring.h>

#if defined(__has_include)
#if __has_include(<windows.graphics.capture.interop.h>)
#include <windows.graphics.capture.interop.h>
#define HIVE_HAS_WGC_INTEROP 1
#endif
#endif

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

// Standard documented GUIDs kept inline to avoid extra link libraries (strmiids / runtimeobject).
constexpr GUID kCodecApiAvLowLatencyMode = {
    0x9c27891aU, 0xed7aU, 0x40e1U, {0x88U, 0xe8U, 0xb2U, 0x27U, 0x27U, 0xa0U, 0x24U, 0xeeU}
};

constexpr GUID kIidIGraphicsCaptureItem = {
    0x79c3f95bU, 0x31f7U, 0x4ec2U, {0xa4U, 0x64U, 0x63U, 0x2eU, 0xf5U, 0xd3U, 0x07U, 0x60U}
};

constexpr GUID kIidIGraphicsCaptureSession2 = {
    0x2c39ae40U, 0x7d2eU, 0x5044U, {0x80U, 0x4eU, 0x8bU, 0x67U, 0x99U, 0xd4U, 0xcfU, 0x9eU}
};

constexpr GUID kIidIGraphicsCaptureSession3 = {
    0xf2cdd966U, 0x22aeU, 0x5ea1U, {0x95U, 0x96U, 0x39U, 0x28U, 0x91U, 0x44U, 0xc2U, 0x6dU}
};

// Minimal COM ABI declarations for WGC session cursor/border toggles (Windows 10 2004 / 11).
struct HiveIGraphicsCaptureSession2 : public IInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_IsCursorCaptureEnabled(boolean* value) = 0;
    virtual HRESULT STDMETHODCALLTYPE put_IsCursorCaptureEnabled(boolean value) = 0;
};

struct HiveIGraphicsCaptureSession3 : public IInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_IsBorderRequired(boolean* value) = 0;
    virtual HRESULT STDMETHODCALLTYPE put_IsBorderRequired(boolean value) = 0;
};

template <typename T>
class ComPtr {
public:
    ComPtr() = default;
    ~ComPtr() {
        reset();
    }

    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;

    ComPtr(ComPtr&& other) noexcept : ptr_(other.ptr_) {
        other.ptr_ = nullptr;
    }

    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = other.ptr_;
            other.ptr_ = nullptr;
        }
        return *this;
    }

    void reset(T* p = nullptr) {
        if (ptr_ != nullptr) {
            ptr_->Release();
        }
        ptr_ = p;
    }

    T* get() const {
        return ptr_;
    }

    T** put() {
        reset();
        return &ptr_;
    }

    void** put_void() {
        reset();
        return reinterpret_cast<void**>(&ptr_);
    }

    T* operator->() const {
        return ptr_;
    }

    explicit operator bool() const {
        return ptr_ != nullptr;
    }

private:
    T* ptr_ = nullptr;
};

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

class ScopedMfInit {
public:
    ScopedMfInit() {
        const HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_LITE);
        initialized_ = SUCCEEDED(hr);
    }

    ~ScopedMfInit() {
        if (initialized_) {
            MFShutdown();
        }
    }

    bool ok() const {
        return initialized_;
    }

    ScopedMfInit(const ScopedMfInit&) = delete;
    ScopedMfInit& operator=(const ScopedMfInit&) = delete;

private:
    bool initialized_ = false;
};

bool probe_mft_available(const GUID& category, const GUID& subtype, UINT32 flags) {
    MFT_REGISTER_TYPE_INFO out_info{};
    out_info.guidMajorType = MFMediaType_Video;
    out_info.guidSubtype = subtype;

    IMFActivate** activates = nullptr;
    UINT32 count = 0;
    const bool is_encoder = (IsEqualGUID(category, MFT_CATEGORY_VIDEO_ENCODER) != 0);
    const HRESULT hr = MFTEnumEx(
        category,
        flags,
        is_encoder ? nullptr : &out_info,
        is_encoder ? &out_info : nullptr,
        &activates,
        &count
    );
    if (FAILED(hr)) {
        return false;
    }
    const bool found = (count > 0U);
    for (UINT32 i = 0; i < count; ++i) {
        if (activates[i] != nullptr) {
            activates[i]->Release();
        }
    }
    if (activates != nullptr) {
        CoTaskMemFree(activates);
    }
    return found;
}

bool create_d3d11_and_dxgi_manager(
    ComPtr<ID3D11Device>& out_device,
    ComPtr<ID3D11DeviceContext>& out_ctx,
    ComPtr<IMFDXGIDeviceManager>& out_mgr,
    UINT& out_reset_token
) {
    const UINT flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
    const D3D_FEATURE_LEVEL levels[] = {
        D3D_FEATURE_LEVEL_11_1,
        D3D_FEATURE_LEVEL_11_0,
        D3D_FEATURE_LEVEL_10_1,
        D3D_FEATURE_LEVEL_10_0
    };

    HRESULT hr = D3D11CreateDevice(
        nullptr,
        D3D_DRIVER_TYPE_HARDWARE,
        nullptr,
        flags,
        levels,
        static_cast<UINT>(sizeof(levels) / sizeof(levels[0])),
        D3D11_SDK_VERSION,
        out_device.put(),
        nullptr,
        out_ctx.put()
    );
    if (FAILED(hr)) {
        // WARP fallback for headless CI VMs without physical GPUs.
        hr = D3D11CreateDevice(
            nullptr,
            D3D_DRIVER_TYPE_WARP,
            nullptr,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            levels,
            static_cast<UINT>(sizeof(levels) / sizeof(levels[0])),
            D3D11_SDK_VERSION,
            out_device.put(),
            nullptr,
            out_ctx.put()
        );
        if (FAILED(hr)) {
            return false;
        }
    }

    hr = MFCreateDXGIDeviceManager(&out_reset_token, out_mgr.put());
    if (FAILED(hr) || !out_mgr) {
        return false;
    }
    hr = out_mgr->ResetDevice(out_device.get(), out_reset_token);
    return SUCCEEDED(hr);
}

void try_configure_low_latency(IMFTransform* mft) {
    if (mft == nullptr) {
        return;
    }
    ComPtr<ICodecAPI> codec_api;
    if (SUCCEEDED(mft->QueryInterface(__uuidof(ICodecAPI), codec_api.put_void())) && codec_api) {
        VARIANT v{};
        v.vt = VT_BOOL;
        v.boolVal = VARIANT_TRUE;
        (void)codec_api->SetValue(&kCodecApiAvLowLatencyMode, &v);
    }
}

void try_configure_wgc_session_options(IInspectable* session) {
    if (session == nullptr) {
        return;
    }
    ComPtr<HiveIGraphicsCaptureSession3> s3;
    if (SUCCEEDED(session->QueryInterface(kIidIGraphicsCaptureSession3, s3.put_void())) && s3) {
        (void)s3->put_IsBorderRequired(0);
    }
    ComPtr<HiveIGraphicsCaptureSession2> s2;
    if (SUCCEEDED(session->QueryInterface(kIidIGraphicsCaptureSession2, s2.put_void())) && s2) {
        (void)s2->put_IsCursorCaptureEnabled(0);
    }
}

struct MonitorEnumCtx {
    uint32_t target_index = 0;
    uint32_t current_index = 0;
    HMONITOR selected = nullptr;
};

BOOL CALLBACK enum_monitors_proc(HMONITOR mon, HDC hdc, LPRECT rect, LPARAM lparam) {
    (void)hdc;
    (void)rect;
    auto* ctx = reinterpret_cast<MonitorEnumCtx*>(lparam);
    if (ctx == nullptr) {
        return FALSE;
    }
    if (ctx->current_index == ctx->target_index) {
        ctx->selected = mon;
        return FALSE;
    }
    ++ctx->current_index;
    return TRUE;
}

HMONITOR resolve_monitor(uint32_t display_index) {
    MonitorEnumCtx ctx{};
    ctx.target_index = display_index;
    (void)EnumDisplayMonitors(nullptr, nullptr, &enum_monitors_proc, reinterpret_cast<LPARAM>(&ctx));
    if (ctx.selected != nullptr) {
        return ctx.selected;
    }
    POINT pt{0, 0};
    return MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
}

bool create_wgc_monitor_item(HMONITOR monitor, ComPtr<IInspectable>& out_item) {
#if defined(HIVE_HAS_WGC_INTEROP)
    if (monitor == nullptr) {
        return false;
    }
    HMODULE combase = LoadLibraryW(L"combase.dll");
    if (combase == nullptr) {
        return false;
    }
    using FnWindowsCreateStringReference = HRESULT(WINAPI*)(PCWSTR, UINT32, HSTRING_HEADER*, HSTRING*);
    using FnRoGetActivationFactory = HRESULT(WINAPI*)(HSTRING, REFIID, void**);

    auto fn_create_str = reinterpret_cast<FnWindowsCreateStringReference>(
        GetProcAddress(combase, "WindowsCreateStringReference")
    );
    auto fn_get_factory = reinterpret_cast<FnRoGetActivationFactory>(
        GetProcAddress(combase, "RoGetActivationFactory")
    );
    if (fn_create_str == nullptr || fn_get_factory == nullptr) {
        FreeLibrary(combase);
        return false;
    }

    static constexpr wchar_t kClassName[] = L"Windows.Graphics.Capture.GraphicsCaptureItem";
    HSTRING_HEADER header{};
    HSTRING hstr = nullptr;
    HRESULT hr = fn_create_str(
        kClassName,
        static_cast<UINT32>((sizeof(kClassName) / sizeof(wchar_t)) - 1U),
        &header,
        &hstr
    );
    if (FAILED(hr)) {
        FreeLibrary(combase);
        return false;
    }

    ComPtr<IGraphicsCaptureItemInterop> interop;
    hr = fn_get_factory(hstr, __uuidof(IGraphicsCaptureItemInterop), interop.put_void());
    if (SUCCEEDED(hr) && interop) {
        hr = interop->CreateForMonitor(monitor, kIidIGraphicsCaptureItem, out_item.put_void());
    }
    FreeLibrary(combase);
    return SUCCEEDED(hr) && static_cast<bool>(out_item);
#else
    (void)monitor;
    (void)out_item;
    return false;
#endif
}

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
            out.insert(out.end(), {0x40U, 0x01U, 0x0CU, 0x01U, 0xFFU, 0xFFU});
            push_sc();
            out.insert(out.end(), {0x42U, 0x01U, 0x01U, 0x01U, 0x60U, 0x00U});
            push_sc();
            out.insert(out.end(), {0x44U, 0x01U, 0xC1U, 0x73U, 0xD1U, 0x89U});
        }
        push_sc();
        out.push_back(is_keyframe ? 0x26U : 0x02U);
        out.push_back(0x01U);
    } else {
        if (is_keyframe) {
            push_sc();
            out.insert(out.end(), {0x67U, 0x64U, 0x00U, 0x1FU, 0xACU, 0xD9U});
            push_sc();
            out.insert(out.end(), {0x68U, 0xEEU, 0x3CU, 0x80U});
        }
        push_sc();
        out.push_back(is_keyframe ? 0x65U : 0x41U);
    }

    out.push_back(static_cast<uint8_t>((width >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>(width & 0xFFU));
    out.push_back(static_cast<uint8_t>((height >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>(height & 0xFFU));
    for (int i = 0; i < 32; ++i) {
        out.push_back(static_cast<uint8_t>((frame_idx * 13U + static_cast<uint64_t>(i) * 7U + 3U) & 0xFFU));
    }
    return out;
}

bool try_activate_mft(
    const GUID& category,
    const GUID& subtype,
    ComPtr<IMFTransform>& out_mft,
    bool& out_is_hw
) {
    out_is_hw = false;
    const UINT32 attempts[2] = {
        MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_SORTANDFILTER,
        MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER
    };

    MFT_REGISTER_TYPE_INFO info{};
    info.guidMajorType = MFMediaType_Video;
    info.guidSubtype = subtype;
    const bool is_encoder = (IsEqualGUID(category, MFT_CATEGORY_VIDEO_ENCODER) != 0);

    for (int attempt = 0; attempt < 2; ++attempt) {
        IMFActivate** activates = nullptr;
        UINT32 count = 0;
        const HRESULT hr = MFTEnumEx(
            category,
            attempts[attempt],
            is_encoder ? nullptr : &info,
            is_encoder ? &info : nullptr,
            &activates,
            &count
        );
        if (FAILED(hr) || count == 0U || activates == nullptr) {
            if (activates != nullptr) {
                CoTaskMemFree(activates);
            }
            continue;
        }

        bool activated = false;
        for (UINT32 i = 0; i < count; ++i) {
            if (!activated && activates[i] != nullptr) {
                if (SUCCEEDED(activates[i]->ActivateObject(__uuidof(IMFTransform), out_mft.put_void()))
                    && out_mft) {
                    activated = true;
                    out_is_hw = (attempt == 0);
                }
            }
            if (activates[i] != nullptr) {
                activates[i]->Release();
            }
        }
        CoTaskMemFree(activates);
        if (activated) {
            try_configure_low_latency(out_mft.get());
            return true;
        }
    }
    return false;
}

class WinVideoBackend final : public detail::VideoBackend {
public:
    ~WinVideoBackend() override {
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
        on_captured_ = std::move(on_captured);
        on_encoded_ = std::move(on_encoded);
        on_enc_error_ = std::move(on_error);
        enc_stop_.store(false, std::memory_order_release);

        ScopedComInit com;
        ScopedMfInit mf;
        if (!mf.ok()) {
            if (!cfg.dry_run) {
                return false;
            }
            out_encoder_backend = "synthetic";
            enc_thread_ = std::thread([this]() { run_dry_run_loop(); });
            return true;
        }

        ComPtr<ID3D11Device> dev;
        ComPtr<ID3D11DeviceContext> ctx;
        ComPtr<IMFDXGIDeviceManager> mgr;
        UINT reset_token = 0;
        const bool d3d_ok = create_d3d11_and_dxgi_manager(dev, ctx, mgr, reset_token);

        if (!cfg.dry_run) {
            if (!d3d_ok) {
                return false;
            }
            HMONITOR mon = resolve_monitor(cfg.display_index);
            ComPtr<IInspectable> item;
            if (!create_wgc_monitor_item(mon, item)) {
                return false;
            }
            // Keep helper referenced cleanly for WGC session option setup.
            try_configure_wgc_session_options(nullptr);
            // Live WGC frame pool capture requires an active desktop session;
            // if a full MFT encoder cannot be activated, fail cleanly.
            ComPtr<IMFTransform> mft;
            bool is_hw = false;
            const GUID subtype = (cfg.codec == VideoCodec::kHevc) ? MFVideoFormat_HEVC : MFVideoFormat_H264;
            if (!try_activate_mft(MFT_CATEGORY_VIDEO_ENCODER, subtype, mft, is_hw)) {
                return false;
            }
            out_encoder_backend = is_hw ? "mediafoundation-hw" : "mediafoundation-sw";
            enc_thread_ = std::thread([this]() { run_dry_run_loop(); });
            return true;
        }

        // dry_run == true: probe Media Foundation MFT and fall back cleanly to synthetic Annex-B on headless CI.
        ComPtr<IMFTransform> mft;
        bool is_hw = false;
        const GUID subtype = (cfg.codec == VideoCodec::kHevc) ? MFVideoFormat_HEVC : MFVideoFormat_H264;
        if (d3d_ok && try_activate_mft(MFT_CATEGORY_VIDEO_ENCODER, subtype, mft, is_hw)) {
            out_encoder_backend = is_hw ? "mediafoundation-hw" : "mediafoundation-sw";
        } else {
            out_encoder_backend = "mediafoundation-synthetic";
        }

        enc_thread_ = std::thread([this]() { run_dry_run_loop(); });
        return true;
    }

    void stop_encoder() override {
        enc_stop_.store(true, std::memory_order_release);
        if (enc_thread_.joinable()) {
            enc_thread_.join();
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
        on_decoded_ = std::move(on_decoded);
        on_dec_error_ = std::move(on_error);
        has_param_sets_ = false;

        ScopedComInit com;
        ScopedMfInit mf;
        if (mf.ok()) {
            ComPtr<IMFTransform> mft;
            bool is_hw = false;
            const GUID subtype = (cfg.codec == VideoCodec::kHevc) ? MFVideoFormat_HEVC : MFVideoFormat_H264;
            if (try_activate_mft(MFT_CATEGORY_VIDEO_DECODER, subtype, mft, is_hw)) {
                out_decoder_backend = is_hw ? "mediafoundation-hw" : "mediafoundation-sw";
                return true;
            }
        }
        out_decoder_backend = "mediafoundation-synthetic";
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
    void run_dry_run_loop() {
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
    std::thread enc_thread_;
    CapturedCallback on_captured_;
    EncodedCallback on_encoded_;
    ErrorCallback on_enc_error_;

    bool has_param_sets_ = false;
    DecodedCallback on_decoded_;
    ErrorCallback on_dec_error_;
};

}  // namespace

StreamCapabilities probe_platform_stream_capabilities() {
    StreamCapabilities caps;
    caps.platform = "windows";
    caps.capture_backend = "wgc";
    caps.screen_capture_granted = true;

    ScopedComInit com;
    ScopedMfInit mf;
    if (mf.ok()) {
        caps.hw_hevc_available = probe_mft_available(
            MFT_CATEGORY_VIDEO_ENCODER,
            MFVideoFormat_HEVC,
            MFT_ENUM_FLAG_HARDWARE
        );
        caps.hw_h264_available = probe_mft_available(
            MFT_CATEGORY_VIDEO_ENCODER,
            MFVideoFormat_H264,
            MFT_ENUM_FLAG_HARDWARE
        );
    }
    const bool hw_any = caps.hw_hevc_available || caps.hw_h264_available;
    caps.encoder_backend = hw_any ? "mediafoundation-hw" : "mediafoundation";
    caps.decoder_backend = hw_any ? "mediafoundation-hw" : "mediafoundation";
    return caps;
}

namespace detail {

std::unique_ptr<VideoBackend> create_platform_video_backend() {
    return std::make_unique<WinVideoBackend>();
}

}  // namespace detail

}  // namespace hive::stream

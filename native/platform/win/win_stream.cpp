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

constexpr GUID kIidIGraphicsCaptureSession = {
    0x814e42a9U, 0xf70fU, 0x4ad7U, {0x93U, 0x9bU, 0xfdU, 0xdcU, 0xc6U, 0xebU, 0x88U, 0x0dU}
};

constexpr GUID kIidIGraphicsCaptureSession2 = {
    0x2c39ae40U, 0x7d2eU, 0x5044U, {0x80U, 0x4eU, 0x8bU, 0x67U, 0x99U, 0xd4U, 0xcfU, 0x9eU}
};

constexpr GUID kIidIGraphicsCaptureSession3 = {
    0xf2cdd966U, 0x22aeU, 0x5ea1U, {0x95U, 0x96U, 0x39U, 0x28U, 0x91U, 0x44U, 0xc2U, 0x6dU}
};

constexpr GUID kIidIDirect3D11CaptureFramePoolStatics2 = {
    0x589b103fU, 0x6bbcU, 0x5df5U, {0xa9U, 0x91U, 0x02U, 0xe2U, 0x8bU, 0x3bU, 0x66U, 0xd5U}
};

constexpr GUID kIidIDirect3DDxgiInterfaceAccess = {
    0xa9b3d012U, 0x3df2U, 0x4ee3U, {0xb8U, 0xd1U, 0x86U, 0x95U, 0xf4U, 0x57U, 0xd3U, 0xc1U}
};

constexpr GUID kIidIClosable = {
    0x30d5a829U, 0x7fa4U, 0x4026U, {0x83U, 0xbbU, 0xd7U, 0x5bU, 0xaeU, 0x4eU, 0xa9U, 0x9eU}
};

struct HiveSizeInt32 {
    int32_t width;
    int32_t height;
};

struct HiveIClosable : public IInspectable {
    virtual HRESULT STDMETHODCALLTYPE Close() = 0;
};

struct HiveIDirect3DDxgiInterfaceAccess : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetInterface(REFIID iid, void** p) = 0;
};

struct HiveIGraphicsCaptureItem : public IInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_DisplayName(HSTRING* value) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Size(HiveSizeInt32* value) = 0;
    virtual HRESULT STDMETHODCALLTYPE add_Closed(IUnknown* handler, int64_t* token) = 0;
    virtual HRESULT STDMETHODCALLTYPE remove_Closed(int64_t token) = 0;
};

struct HiveIDirect3D11CaptureFrame : public IInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_Surface(IInspectable** value) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_SystemRelativeTime(int64_t* value) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_ContentSize(HiveSizeInt32* value) = 0;
};

struct HiveIGraphicsCaptureSession : public IInspectable {
    virtual HRESULT STDMETHODCALLTYPE StartCapture() = 0;
};

struct HiveIDirect3D11CaptureFramePool : public IInspectable {
    virtual HRESULT STDMETHODCALLTYPE Recreate(
        IInspectable* device, int32_t pixel_format, int32_t num_buffers, HiveSizeInt32 size) = 0;
    virtual HRESULT STDMETHODCALLTYPE TryGetNextFrame(HiveIDirect3D11CaptureFrame** result) = 0;
    virtual HRESULT STDMETHODCALLTYPE add_FrameArrived(IUnknown* handler, int64_t* token) = 0;
    virtual HRESULT STDMETHODCALLTYPE remove_FrameArrived(int64_t token) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateCaptureSession(
        IInspectable* item, HiveIGraphicsCaptureSession** result) = 0;
};

struct HiveIDirect3D11CaptureFramePoolStatics2 : public IInspectable {
    virtual HRESULT STDMETHODCALLTYPE CreateFreeThreaded(
        IInspectable* device,
        int32_t pixel_format,
        int32_t num_buffers,
        HiveSizeInt32 size,
        HiveIDirect3D11CaptureFramePool** result) = 0;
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

bool create_wgc_window_item(HWND hwnd, ComPtr<IInspectable>& out_item) {
#if defined(HIVE_HAS_WGC_INTEROP)
    if (hwnd == nullptr || !IsWindow(hwnd)) {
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
        hr = interop->CreateForWindow(hwnd, kIidIGraphicsCaptureItem, out_item.put_void());
    }
    FreeLibrary(combase);
    return SUCCEEDED(hr) && static_cast<bool>(out_item);
#else
    (void)hwnd;
    (void)out_item;
    return false;
#endif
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

bool unlock_async_mft_if_needed(IMFTransform* mft, bool& out_is_async) {
    out_is_async = false;
    if (mft == nullptr) {
        return false;
    }
    ComPtr<IMFAttributes> attrs;
    if (SUCCEEDED(mft->GetAttributes(attrs.put())) && attrs) {
        UINT32 is_async = 0;
        if (SUCCEEDED(attrs->GetUINT32(MF_TRANSFORM_ASYNC, &is_async)) && is_async != 0U) {
            out_is_async = true;
            if (FAILED(attrs->SetUINT32(MF_TRANSFORM_ASYNC_UNLOCK, TRUE))) {
                return false;
            }
        }
    }
    return true;
}

bool configure_mft_encoder(
    IMFTransform* mft,
    IMFDXGIDeviceManager* mgr,
    const VideoPipelineConfig& cfg,
    bool& out_is_async
) {
    if (mft == nullptr) {
        return false;
    }
    if (!unlock_async_mft_if_needed(mft, out_is_async)) {
        return false;
    }
    if (mgr != nullptr) {
        (void)mft->ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, reinterpret_cast<ULONG_PTR>(mgr));
    }
    const GUID out_subtype = (cfg.codec == VideoCodec::kHevc) ? MFVideoFormat_HEVC : MFVideoFormat_H264;
    ComPtr<IMFMediaType> out_type;
    if (FAILED(MFCreateMediaType(out_type.put())) || !out_type) {
        return false;
    }
    (void)out_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    (void)out_type->SetGUID(MF_MT_SUBTYPE, out_subtype);
    (void)out_type->SetUINT32(MF_MT_AVG_BITRATE, cfg.bitrate_kbps * 1000U);
    (void)MFSetAttributeSize(out_type.get(), MF_MT_FRAME_SIZE, cfg.width, cfg.height);
    (void)MFSetAttributeRatio(out_type.get(), MF_MT_FRAME_RATE, cfg.fps, 1U);
    (void)out_type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    if (FAILED(mft->SetOutputType(0, out_type.get(), 0))) {
        return false;
    }

    ComPtr<IMFMediaType> in_type;
    if (FAILED(MFCreateMediaType(in_type.put())) || !in_type) {
        return false;
    }
    (void)in_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    (void)in_type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12);
    (void)MFSetAttributeSize(in_type.get(), MF_MT_FRAME_SIZE, cfg.width, cfg.height);
    (void)MFSetAttributeRatio(in_type.get(), MF_MT_FRAME_RATE, cfg.fps, 1U);
    (void)in_type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    if (FAILED(mft->SetInputType(0, in_type.get(), 0))) {
        return false;
    }
    (void)mft->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    (void)mft->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
    return true;
}

bool configure_mft_decoder(
    IMFTransform* mft,
    IMFDXGIDeviceManager* mgr,
    const VideoPipelineConfig& cfg,
    bool& out_is_async
) {
    if (mft == nullptr) {
        return false;
    }
    if (!unlock_async_mft_if_needed(mft, out_is_async)) {
        return false;
    }
    if (mgr != nullptr) {
        (void)mft->ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, reinterpret_cast<ULONG_PTR>(mgr));
    }
    const GUID in_subtype = (cfg.codec == VideoCodec::kHevc) ? MFVideoFormat_HEVC : MFVideoFormat_H264;
    ComPtr<IMFMediaType> in_type;
    if (FAILED(MFCreateMediaType(in_type.put())) || !in_type) {
        return false;
    }
    (void)in_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
    (void)in_type->SetGUID(MF_MT_SUBTYPE, in_subtype);
    (void)MFSetAttributeSize(in_type.get(), MF_MT_FRAME_SIZE, cfg.width, cfg.height);
    (void)MFSetAttributeRatio(in_type.get(), MF_MT_FRAME_RATE, cfg.fps, 1U);
    if (FAILED(mft->SetInputType(0, in_type.get(), 0))) {
        return false;
    }

    ComPtr<IMFMediaType> out_type;
    for (DWORD idx = 0; SUCCEEDED(mft->GetOutputAvailableType(0, idx, out_type.put())); ++idx) {
        GUID sub{};
        if (SUCCEEDED(out_type->GetGUID(MF_MT_SUBTYPE, &sub))
            && (IsEqualGUID(sub, MFVideoFormat_NV12) || IsEqualGUID(sub, MFVideoFormat_RGB32))) {
            if (SUCCEEDED(mft->SetOutputType(0, out_type.get(), 0))) {
                (void)mft->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
                (void)mft->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
                return true;
            }
        }
        out_type.reset();
    }
    return false;
}

bool create_wgc_frame_pool_and_session(
    ID3D11Device* d3d_device,
    IInspectable* capture_item,
    uint32_t fallback_width,
    uint32_t fallback_height,
    ComPtr<HiveIDirect3D11CaptureFramePool>& out_pool,
    ComPtr<HiveIGraphicsCaptureSession>& out_session,
    HiveSizeInt32& out_size
) {
    if (d3d_device == nullptr || capture_item == nullptr) {
        return false;
    }
    ComPtr<IDXGIDevice> dxgi_device;
    if (FAILED(d3d_device->QueryInterface(__uuidof(IDXGIDevice), dxgi_device.put_void())) || !dxgi_device) {
        return false;
    }

    HMODULE d3d11_mod = LoadLibraryW(L"d3d11.dll");
    if (d3d11_mod == nullptr) {
        return false;
    }
    using FnCreateDirect3D11DeviceFromDXGIDevice = HRESULT(WINAPI*)(IDXGIDevice*, IInspectable**);
    auto fn_create_d3d_winrt = reinterpret_cast<FnCreateDirect3D11DeviceFromDXGIDevice>(
        GetProcAddress(d3d11_mod, "CreateDirect3D11DeviceFromDXGIDevice")
    );
    ComPtr<IInspectable> winrt_device;
    HRESULT hr = (fn_create_d3d_winrt != nullptr)
        ? fn_create_d3d_winrt(dxgi_device.get(), winrt_device.put())
        : E_FAIL;
    FreeLibrary(d3d11_mod);
    if (FAILED(hr) || !winrt_device) {
        return false;
    }

    HiveSizeInt32 item_size{static_cast<int32_t>(fallback_width), static_cast<int32_t>(fallback_height)};
    ComPtr<HiveIGraphicsCaptureItem> typed_item;
    if (SUCCEEDED(capture_item->QueryInterface(kIidIGraphicsCaptureItem, typed_item.put_void())) && typed_item) {
        HiveSizeInt32 sz{};
        if (SUCCEEDED(typed_item->get_Size(&sz)) && sz.width > 0 && sz.height > 0) {
            item_size = sz;
        }
    }
    out_size = item_size;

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

    static constexpr wchar_t kPoolClass[] = L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
    HSTRING_HEADER header{};
    HSTRING hstr = nullptr;
    hr = fn_create_str(
        kPoolClass,
        static_cast<UINT32>((sizeof(kPoolClass) / sizeof(wchar_t)) - 1U),
        &header,
        &hstr
    );
    if (FAILED(hr)) {
        FreeLibrary(combase);
        return false;
    }

    ComPtr<HiveIDirect3D11CaptureFramePoolStatics2> statics2;
    hr = fn_get_factory(hstr, kIidIDirect3D11CaptureFramePoolStatics2, statics2.put_void());
    FreeLibrary(combase);
    if (FAILED(hr) || !statics2) {
        return false;
    }

    // 87 == DirectXPixelFormat::B8G8R8A8UIntNormalized
    hr = statics2->CreateFreeThreaded(winrt_device.get(), 87, 2, item_size, out_pool.put());
    if (FAILED(hr) || !out_pool) {
        return false;
    }

    hr = out_pool->CreateCaptureSession(capture_item, out_session.put());
    if (FAILED(hr) || !out_session) {
        out_pool.reset();
        return false;
    }

    try_configure_wgc_session_options(out_session.get());
    hr = out_session->StartCapture();
    if (FAILED(hr)) {
        out_session.reset();
        out_pool.reset();
        return false;
    }
    return true;
}

void close_winrt_object(IInspectable* obj) {
    if (obj == nullptr) {
        return;
    }
    ComPtr<HiveIClosable> closable;
    if (SUCCEEDED(obj->QueryInterface(kIidIClosable, closable.put_void())) && closable) {
        (void)closable->Close();
    }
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
            ComPtr<IInspectable> item;
            if (cfg.target_window_handle != 0ULL) {
                HWND target_hwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(cfg.target_window_handle));
                if (!create_wgc_window_item(target_hwnd, item)) {
                    return false;
                }
            } else {
                HMONITOR mon = resolve_monitor(cfg.display_index);
                if (!create_wgc_monitor_item(mon, item)) {
                    return false;
                }
            }
            ComPtr<IMFTransform> mft;
            bool is_hw = false;
            bool is_async = false;
            const GUID subtype = (cfg.codec == VideoCodec::kHevc) ? MFVideoFormat_HEVC : MFVideoFormat_H264;
            if (!try_activate_mft(MFT_CATEGORY_VIDEO_ENCODER, subtype, mft, is_hw)
                || !configure_mft_encoder(mft.get(), mgr.get(), cfg, is_async)) {
                return false;
            }
            out_encoder_backend = is_hw ? "mediafoundation-hw" : "mediafoundation-sw";
            ID3D11Device* dev_raw = dev.get();
            ID3D11DeviceContext* ctx_raw = ctx.get();
            IMFTransform* mft_raw = mft.get();
            IInspectable* item_raw = item.get();
            dev_raw->AddRef();
            ctx_raw->AddRef();
            mft_raw->AddRef();
            item_raw->AddRef();
            enc_thread_ = std::thread([this, dev_raw, ctx_raw, mft_raw, item_raw, is_async]() {
                ComPtr<ID3D11Device> d;
                d.reset(dev_raw);
                ComPtr<ID3D11DeviceContext> c;
                c.reset(ctx_raw);
                ComPtr<IMFTransform> m;
                m.reset(mft_raw);
                ComPtr<IInspectable> cap_item;
                cap_item.reset(item_raw);
                run_live_dxgi_encode_loop(std::move(d), std::move(c), std::move(m), std::move(cap_item), is_async);
            });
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
        dec_cfg_ = cfg;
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
                if (!cfg.dry_run) {
                    ComPtr<ID3D11Device> d;
                    ComPtr<ID3D11DeviceContext> c;
                    ComPtr<IMFDXGIDeviceManager> mgr;
                    UINT tok = 0;
                    bool is_async = false;
                    if (create_d3d11_and_dxgi_manager(d, c, mgr, tok)
                        && configure_mft_decoder(mft.get(), mgr.get(), cfg, is_async)) {
                        dec_mft_ = std::move(mft);
                        dec_mgr_ = std::move(mgr);
                        dec_is_async_ = is_async;
                        dec_event_gen_.reset();
                        if (dec_is_async_ && dec_mft_) {
                            (void)dec_mft_->QueryInterface(
                                __uuidof(IMFMediaEventGenerator), dec_event_gen_.put_void());
                        }
                    }
                }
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

        if (!dec_cfg_.dry_run && dec_mft_ && !au.annexb_bytes.empty()) {
            ComPtr<IMFMediaBuffer> in_buf;
            if (SUCCEEDED(MFCreateMemoryBuffer(static_cast<DWORD>(au.annexb_bytes.size()), in_buf.put())) && in_buf) {
                BYTE* dst = nullptr;
                if (SUCCEEDED(in_buf->Lock(&dst, nullptr, nullptr)) && dst != nullptr) {
                    std::memcpy(dst, au.annexb_bytes.data(), au.annexb_bytes.size());
                    (void)in_buf->Unlock();
                    (void)in_buf->SetCurrentLength(static_cast<DWORD>(au.annexb_bytes.size()));
                    ComPtr<IMFSample> in_sample;
                    if (SUCCEEDED(MFCreateSample(in_sample.put())) && in_sample) {
                        (void)in_sample->AddBuffer(in_buf.get());
                        (void)in_sample->SetSampleTime(static_cast<LONGLONG>(au.pts_us * 10ULL));
                        if (dec_is_async_ && dec_event_gen_) {
                            bool sent_input = false;
                            for (int spin = 0; spin < 32; ++spin) {
                                ComPtr<IMFMediaEvent> ev;
                                const HRESULT ev_hr = dec_event_gen_->GetEvent(MF_EVENT_FLAG_NO_WAIT, ev.put());
                                if (FAILED(ev_hr) || !ev) {
                                    if (sent_input) {
                                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                                        continue;
                                    }
                                    break;
                                }
                                MediaEventType met = MEUnknown;
                                (void)ev->GetType(&met);
                                if (met == METransformNeedInput && !sent_input) {
                                    sent_input = SUCCEEDED(dec_mft_->ProcessInput(0, in_sample.get(), 0));
                                } else if (met == METransformHaveOutput) {
                                    break;
                                }
                            }
                            if (!sent_input) {
                                (void)dec_mft_->ProcessInput(0, in_sample.get(), 0);
                            }
                        }
                        if ((dec_is_async_ && dec_event_gen_)
                            || SUCCEEDED(dec_mft_->ProcessInput(0, in_sample.get(), 0))) {
                            MFT_OUTPUT_DATA_BUFFER out_data{};
                            DWORD status = 0;
                            if (SUCCEEDED(dec_mft_->ProcessOutput(0, 1, &out_data, &status))
                                && out_data.pSample != nullptr) {
                                ComPtr<IMFMediaBuffer> out_buf;
                                ComPtr<IMFDXGIBuffer> dxgi_buf;
                                ComPtr<ID3D11Texture2D> tex;
                                uintptr_t surface_ptr = 0;
                                if (SUCCEEDED(out_data.pSample->GetBufferByIndex(0, out_buf.put())) && out_buf) {
                                    if (SUCCEEDED(out_buf->QueryInterface(__uuidof(IMFDXGIBuffer), dxgi_buf.put_void()))
                                        && dxgi_buf) {
                                        if (SUCCEEDED(dxgi_buf->GetResource(__uuidof(ID3D11Texture2D), tex.put_void()))
                                            && tex) {
                                            surface_ptr = reinterpret_cast<uintptr_t>(tex.get());
                                        }
                                    }
                                }
                                DecodedFrameInfo info;
                                info.width = au.width;
                                info.height = au.height;
                                info.pts_us = au.pts_us;
                                info.zero_copy_surface = (surface_ptr != 0);
                                info.native_surface = surface_ptr;
                                if (on_decoded_) {
                                    on_decoded_(info);
                                }
                                out_data.pSample->Release();
                                return true;
                            }
                        }
                    }
                }
            }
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
        dec_event_gen_.reset();
        dec_is_async_ = false;
        dec_mft_.reset();
        dec_mgr_.reset();
        has_param_sets_ = false;
        on_decoded_ = nullptr;
        on_dec_error_ = nullptr;
    }

private:
    void run_live_dxgi_encode_loop(
        ComPtr<ID3D11Device> dev,
        ComPtr<ID3D11DeviceContext> ctx,
        ComPtr<IMFTransform> mft,
        ComPtr<IInspectable> capture_item,
        bool is_async_mft
    ) {
        ScopedComInit com;
        ScopedMfInit mf;

        ComPtr<HiveIDirect3D11CaptureFramePool> frame_pool;
        ComPtr<HiveIGraphicsCaptureSession> capture_session;
        HiveSizeInt32 pool_size{};
        if (!create_wgc_frame_pool_and_session(
                dev.get(),
                capture_item.get(),
                enc_cfg_.width,
                enc_cfg_.height,
                frame_pool,
                capture_session,
                pool_size)) {
            if (on_enc_error_) {
                on_enc_error_();
            }
            return;
        }

        ComPtr<IMFMediaEventGenerator> event_gen;
        if (is_async_mft) {
            (void)mft->QueryInterface(__uuidof(IMFMediaEventGenerator), event_gen.put_void());
        }

        ComPtr<ID3D11VideoDevice> video_dev;
        ComPtr<ID3D11VideoContext> video_ctx;
        (void)dev->QueryInterface(__uuidof(ID3D11VideoDevice), video_dev.put_void());
        (void)ctx->QueryInterface(__uuidof(ID3D11VideoContext), video_ctx.put_void());

        D3D11_TEXTURE2D_DESC nv12_desc{};
        nv12_desc.Width = enc_cfg_.width;
        nv12_desc.Height = enc_cfg_.height;
        nv12_desc.MipLevels = 1;
        nv12_desc.ArraySize = 1;
        nv12_desc.Format = DXGI_FORMAT_NV12;
        nv12_desc.SampleDesc.Count = 1;
        nv12_desc.Usage = D3D11_USAGE_DEFAULT;
        nv12_desc.BindFlags = D3D11_BIND_RENDER_TARGET;

        ComPtr<ID3D11Texture2D> nv12_tex;
        if (FAILED(dev->CreateTexture2D(&nv12_desc, nullptr, nv12_tex.put())) || !nv12_tex) {
            close_winrt_object(capture_session.get());
            close_winrt_object(frame_pool.get());
            if (on_enc_error_) {
                on_enc_error_();
            }
            return;
        }

        ComPtr<ID3D11VideoProcessorEnumerator> vp_enum;
        ComPtr<ID3D11VideoProcessor> vp;
        ComPtr<ID3D11VideoProcessorOutputView> vp_out;
        if (video_dev && video_ctx) {
            D3D11_VIDEO_PROCESSOR_CONTENT_DESC cd{};
            cd.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
            cd.InputWidth = static_cast<UINT>(pool_size.width > 0 ? pool_size.width : enc_cfg_.width);
            cd.InputHeight = static_cast<UINT>(pool_size.height > 0 ? pool_size.height : enc_cfg_.height);
            cd.OutputWidth = enc_cfg_.width;
            cd.OutputHeight = enc_cfg_.height;
            cd.Usage = D3D11_VIDEO_USAGE_PLAYBACK_NORMAL;
            if (SUCCEEDED(video_dev->CreateVideoProcessorEnumerator(&cd, vp_enum.put())) && vp_enum) {
                (void)video_dev->CreateVideoProcessor(vp_enum.get(), 0, vp.put());
                D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC ovd{};
                ovd.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
                (void)video_dev->CreateVideoProcessorOutputView(nv12_tex.get(), vp_enum.get(), &ovd, vp_out.put());
            }
        }

        const auto frame_interval =
            std::chrono::microseconds(1000000ULL / static_cast<uint64_t>(enc_cfg_.fps));
        const auto start_tp = std::chrono::steady_clock::now();
        uint64_t idx = 0ULL;
        ComPtr<ID3D11Texture2D> last_captured_tex;

        auto drain_output = [&](uint64_t pts_us) {
            MFT_OUTPUT_STREAM_INFO osi{};
            (void)mft->GetOutputStreamInfo(0, &osi);
            MFT_OUTPUT_DATA_BUFFER out_buf{};
            ComPtr<IMFSample> out_sample;
            if ((osi.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) == 0) {
                if (SUCCEEDED(MFCreateSample(out_sample.put())) && out_sample) {
                    ComPtr<IMFMediaBuffer> ob;
                    (void)MFCreateMemoryBuffer(
                        osi.cbSize > 0 ? osi.cbSize : (enc_cfg_.width * enc_cfg_.height),
                        ob.put()
                    );
                    if (ob) {
                        (void)out_sample->AddBuffer(ob.get());
                        out_buf.pSample = out_sample.get();
                    }
                }
            }
            DWORD status = 0;
            if (SUCCEEDED(mft->ProcessOutput(0, 1, &out_buf, &status)) && out_buf.pSample != nullptr) {
                ComPtr<IMFMediaBuffer> cont;
                if (SUCCEEDED(out_buf.pSample->ConvertToContiguousBuffer(cont.put())) && cont) {
                    BYTE* data = nullptr;
                    DWORD len = 0;
                    if (SUCCEEDED(cont->Lock(&data, nullptr, &len)) && data != nullptr && len > 0) {
                        EncodedAccessUnit au;
                        au.codec = enc_cfg_.codec;
                        au.width = enc_cfg_.width;
                        au.height = enc_cfg_.height;
                        au.pts_us = pts_us;
                        au.is_keyframe = (idx == 0ULL) || ((idx % enc_cfg_.fps) == 0ULL);
                        au.annexb_bytes.assign(data, data + len);
                        (void)cont->Unlock();
                        if (on_encoded_) {
                            on_encoded_(std::move(au));
                        }
                    }
                }
                if ((osi.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0) {
                    out_buf.pSample->Release();
                }
            }
        };

        while (!enc_stop_.load(std::memory_order_acquire)) {
            ComPtr<HiveIDirect3D11CaptureFrame> wgc_frame;
            if (SUCCEEDED(frame_pool->TryGetNextFrame(wgc_frame.put())) && wgc_frame) {
                ComPtr<IInspectable> surface;
                if (SUCCEEDED(wgc_frame->get_Surface(surface.put())) && surface) {
                    ComPtr<HiveIDirect3DDxgiInterfaceAccess> access;
                    if (SUCCEEDED(surface->QueryInterface(kIidIDirect3DDxgiInterfaceAccess, access.put_void()))
                        && access) {
                        ComPtr<ID3D11Texture2D> cap_tex;
                        if (SUCCEEDED(access->GetInterface(__uuidof(ID3D11Texture2D), cap_tex.put_void()))
                            && cap_tex) {
                            last_captured_tex = std::move(cap_tex);
                            if (on_captured_) {
                                on_captured_();
                            }
                        }
                    }
                }
                close_winrt_object(wgc_frame.get());
            }

            if (last_captured_tex && vp && vp_out && vp_enum && video_dev && video_ctx) {
                D3D11_TEXTURE2D_DESC cap_desc{};
                last_captured_tex->GetDesc(&cap_desc);
                RECT src_rect{0, 0, static_cast<LONG>(cap_desc.Width), static_cast<LONG>(cap_desc.Height)};
                RECT dst_rect{0, 0, static_cast<LONG>(enc_cfg_.width), static_cast<LONG>(enc_cfg_.height)};
                video_ctx->VideoProcessorSetStreamSourceRect(vp.get(), 0, TRUE, &src_rect);
                video_ctx->VideoProcessorSetStreamDestRect(vp.get(), 0, TRUE, &dst_rect);
                video_ctx->VideoProcessorSetOutputTargetRect(vp.get(), TRUE, &dst_rect);

                ComPtr<ID3D11VideoProcessorInputView> vp_in;
                D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC ivd{};
                ivd.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
                if (SUCCEEDED(video_dev->CreateVideoProcessorInputView(
                        last_captured_tex.get(), vp_enum.get(), &ivd, vp_in.put())) && vp_in) {
                    D3D11_VIDEO_PROCESSOR_STREAM stream{};
                    stream.Enable = TRUE;
                    stream.pInputSurface = vp_in.get();
                    (void)video_ctx->VideoProcessorBlt(vp.get(), vp_out.get(), 0, 1, &stream);
                }

                ComPtr<IMFMediaBuffer> mf_buf;
                if (SUCCEEDED(MFCreateDXGISurfaceBuffer(
                        __uuidof(ID3D11Texture2D), nv12_tex.get(), 0, FALSE, mf_buf.put())) && mf_buf) {
                    ComPtr<IMFSample> sample;
                    if (SUCCEEDED(MFCreateSample(sample.put())) && sample) {
                        (void)sample->AddBuffer(mf_buf.get());
                        const uint64_t pts_us = (idx * 1000000ULL) / static_cast<uint64_t>(enc_cfg_.fps);
                        (void)sample->SetSampleTime(static_cast<LONGLONG>(pts_us * 10ULL));
                        (void)sample->SetSampleDuration(static_cast<LONGLONG>((10000000ULL) / enc_cfg_.fps));

                        if (is_async_mft && event_gen) {
                            bool fed = false;
                            for (int spin = 0; spin < 16; ++spin) {
                                ComPtr<IMFMediaEvent> ev;
                                if (FAILED(event_gen->GetEvent(MF_EVENT_FLAG_NO_WAIT, ev.put())) || !ev) {
                                    break;
                                }
                                MediaEventType met = MEUnknown;
                                (void)ev->GetType(&met);
                                if (met == METransformNeedInput && !fed) {
                                    fed = SUCCEEDED(mft->ProcessInput(0, sample.get(), 0));
                                } else if (met == METransformHaveOutput) {
                                    drain_output(pts_us);
                                }
                            }
                            if (!fed && SUCCEEDED(mft->ProcessInput(0, sample.get(), 0))) {
                                drain_output(pts_us);
                            }
                        } else if (SUCCEEDED(mft->ProcessInput(0, sample.get(), 0))) {
                            drain_output(pts_us);
                        }
                    }
                }
            }

            ++idx;
            const auto next_tp = start_tp + frame_interval * static_cast<int64_t>(idx);
            while (!enc_stop_.load(std::memory_order_acquire)
                   && std::chrono::steady_clock::now() < next_tp) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        }

        close_winrt_object(capture_session.get());
        close_winrt_object(frame_pool.get());
    }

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
    bool dec_is_async_ = false;
    VideoPipelineConfig dec_cfg_{};
    ComPtr<IMFTransform> dec_mft_;
    ComPtr<IMFMediaEventGenerator> dec_event_gen_;
    ComPtr<IMFDXGIDeviceManager> dec_mgr_;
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

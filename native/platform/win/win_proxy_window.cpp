#include "proxy_window.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <dcomp.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>

namespace hive::proxy::detail {

namespace {

constexpr uint64_t kWinDryRunBaseHandle = 0x57500001ULL;
constexpr uint64_t kWinLiveBaseHandle = 0x57508001ULL;
constexpr wchar_t kProxyWindowClassName[] = L"HiveBorderlessProxyWindow";

using DCompositionCreateDeviceFn = HRESULT(WINAPI*)(IDXGIDevice*, REFIID, void**);

struct LiveWinProxy {
    std::string window_id;
    std::string owner_node_id;
    HWND hwnd = nullptr;
    HMODULE dcomp_module = nullptr;
    IDCompositionDevice* dcomp_device = nullptr;
    IDCompositionTarget* dcomp_target = nullptr;
    IDCompositionVisual* dcomp_visual = nullptr;
    ID3D11Device* d3d_device = nullptr;
    ID3D11DeviceContext* d3d_context = nullptr;
    IDXGISwapChain1* swap_chain = nullptr;
    ID3D11VideoDevice* video_dev = nullptr;
    ID3D11VideoContext* video_ctx = nullptr;
    ID3D11VideoProcessorEnumerator* vp_enum = nullptr;
    ID3D11VideoProcessor* vp = nullptr;
    uint32_t vp_in_w = 0;
    uint32_t vp_in_h = 0;
    uint32_t width = 0;
    uint32_t height = 0;
};

std::wstring utf8_to_wide(std::string_view utf8) {
    if (utf8.empty()) {
        return {};
    }
    const int needed = MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), needed);
    return wide;
}

void release_d3d_and_vp(LiveWinProxy& proxy) {
    if (proxy.vp != nullptr) {
        proxy.vp->Release();
        proxy.vp = nullptr;
    }
    if (proxy.vp_enum != nullptr) {
        proxy.vp_enum->Release();
        proxy.vp_enum = nullptr;
    }
    if (proxy.video_ctx != nullptr) {
        proxy.video_ctx->Release();
        proxy.video_ctx = nullptr;
    }
    if (proxy.video_dev != nullptr) {
        proxy.video_dev->Release();
        proxy.video_dev = nullptr;
    }
    if (proxy.swap_chain != nullptr) {
        proxy.swap_chain->Release();
        proxy.swap_chain = nullptr;
    }
    if (proxy.d3d_context != nullptr) {
        proxy.d3d_context->Release();
        proxy.d3d_context = nullptr;
    }
    if (proxy.d3d_device != nullptr) {
        proxy.d3d_device->Release();
        proxy.d3d_device = nullptr;
    }
    if (proxy.dcomp_visual != nullptr) {
        proxy.dcomp_visual->Release();
        proxy.dcomp_visual = nullptr;
    }
    if (proxy.dcomp_target != nullptr) {
        proxy.dcomp_target->Release();
        proxy.dcomp_target = nullptr;
    }
    if (proxy.dcomp_device != nullptr) {
        proxy.dcomp_device->Release();
        proxy.dcomp_device = nullptr;
    }
}

void release_live_proxy(LiveWinProxy& proxy) {
    release_d3d_and_vp(proxy);
    if (proxy.hwnd != nullptr) {
        SetWindowLongPtrW(proxy.hwnd, GWLP_USERDATA, 0);
        DestroyWindow(proxy.hwnd);
        proxy.hwnd = nullptr;
    }
    if (proxy.dcomp_module != nullptr) {
        FreeLibrary(proxy.dcomp_module);
        proxy.dcomp_module = nullptr;
    }
}

bool bind_dcomp_to_device(LiveWinProxy& proxy, ID3D11Device* shared_dev) {
    if (proxy.hwnd == nullptr || proxy.dcomp_module == nullptr) {
        return false;
    }
    FARPROC raw_proc = GetProcAddress(proxy.dcomp_module, "DCompositionCreateDevice");
    if (raw_proc == nullptr) {
        return false;
    }
    DCompositionCreateDeviceFn create_fn =
        reinterpret_cast<DCompositionCreateDeviceFn>(reinterpret_cast<void*>(raw_proc));

    release_d3d_and_vp(proxy);

    if (shared_dev != nullptr) {
        shared_dev->AddRef();
        proxy.d3d_device = shared_dev;
        shared_dev->GetImmediateContext(&proxy.d3d_context);
    } else {
        const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1 };
        (void)D3D11CreateDevice(
            nullptr,
            D3D_DRIVER_TYPE_HARDWARE,
            nullptr,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
            levels,
            2,
            D3D11_SDK_VERSION,
            &proxy.d3d_device,
            nullptr,
            &proxy.d3d_context
        );
    }
    if (proxy.d3d_device == nullptr) {
        return false;
    }

    IDXGIDevice* dxgi_dev = nullptr;
    (void)proxy.d3d_device->QueryInterface(__uuidof(IDXGIDevice), reinterpret_cast<void**>(&dxgi_dev));
    if (dxgi_dev == nullptr) {
        return false;
    }

    bool ok = false;
    IDCompositionDevice* dev = nullptr;
    if (SUCCEEDED(create_fn(dxgi_dev, __uuidof(IDCompositionDevice), reinterpret_cast<void**>(&dev)))
        && dev != nullptr) {
        proxy.dcomp_device = dev;
        if (SUCCEEDED(dev->CreateTargetForHwnd(proxy.hwnd, TRUE, &proxy.dcomp_target))
            && proxy.dcomp_target != nullptr
            && SUCCEEDED(dev->CreateVisual(&proxy.dcomp_visual))
            && proxy.dcomp_visual != nullptr) {
            IDXGIAdapter* adapter = nullptr;
            IDXGIFactory2* factory2 = nullptr;
            if (SUCCEEDED(dxgi_dev->GetAdapter(&adapter)) && adapter != nullptr) {
                if (SUCCEEDED(adapter->GetParent(__uuidof(IDXGIFactory2), reinterpret_cast<void**>(&factory2)))
                    && factory2 != nullptr) {
                    DXGI_SWAP_CHAIN_DESC1 sc_desc{};
                    sc_desc.Width = std::max<UINT>(1U, proxy.width);
                    sc_desc.Height = std::max<UINT>(1U, proxy.height);
                    sc_desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
                    sc_desc.SampleDesc.Count = 1;
                    sc_desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
                    sc_desc.BufferCount = 2;
                    sc_desc.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
                    sc_desc.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
                    if (SUCCEEDED(factory2->CreateSwapChainForComposition(
                            proxy.d3d_device, &sc_desc, nullptr, &proxy.swap_chain))
                        && proxy.swap_chain != nullptr) {
                        (void)proxy.dcomp_visual->SetContent(proxy.swap_chain);
                        ok = true;
                    }
                    factory2->Release();
                }
                adapter->Release();
            }
            proxy.dcomp_target->SetRoot(proxy.dcomp_visual);
            dev->Commit();
        }
    }
    dxgi_dev->Release();
    return ok;
}

LRESULT CALLBACK proxy_wnd_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    auto* proxy = reinterpret_cast<LiveWinProxy*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (proxy != nullptr) {
        ProxyInputEvent ev;
        ev.window_id = proxy->window_id;
        ev.owner_node_id = proxy->owner_node_id;
        switch (msg) {
            case WM_MOUSEMOVE:
                ev.kind = "mouse_move";
                ev.x = static_cast<int16_t>(LOWORD(lparam));
                ev.y = static_cast<int16_t>(HIWORD(lparam));
                emit_proxy_event(ev);
                return 0;
            case WM_LBUTTONDOWN:
            case WM_LBUTTONUP:
                ev.kind = "mouse_button";
                ev.button = 1;
                ev.pressed = (msg == WM_LBUTTONDOWN);
                ev.x = static_cast<int16_t>(LOWORD(lparam));
                ev.y = static_cast<int16_t>(HIWORD(lparam));
                emit_proxy_event(ev);
                return 0;
            case WM_RBUTTONDOWN:
            case WM_RBUTTONUP:
                ev.kind = "mouse_button";
                ev.button = 2;
                ev.pressed = (msg == WM_RBUTTONDOWN);
                ev.x = static_cast<int16_t>(LOWORD(lparam));
                ev.y = static_cast<int16_t>(HIWORD(lparam));
                emit_proxy_event(ev);
                return 0;
            case WM_MBUTTONDOWN:
            case WM_MBUTTONUP:
                ev.kind = "mouse_button";
                ev.button = 3;
                ev.pressed = (msg == WM_MBUTTONDOWN);
                ev.x = static_cast<int16_t>(LOWORD(lparam));
                ev.y = static_cast<int16_t>(HIWORD(lparam));
                emit_proxy_event(ev);
                return 0;
            case WM_MOUSEWHEEL:
                ev.kind = "mouse_wheel";
                ev.wheel_delta = GET_WHEEL_DELTA_WPARAM(wparam);
                emit_proxy_event(ev);
                return 0;
            case WM_KEYDOWN:
            case WM_SYSKEYDOWN:
            case WM_KEYUP:
            case WM_SYSKEYUP:
                ev.kind = "key";
                ev.key_code = static_cast<uint32_t>(wparam);
                ev.scan_code = static_cast<uint32_t>((lparam >> 16) & 0xFF);
                ev.pressed = (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN);
                emit_proxy_event(ev);
                return 0;
            case WM_MOVE:
                ev.kind = "move";
                ev.x = static_cast<int16_t>(LOWORD(lparam));
                ev.y = static_cast<int16_t>(HIWORD(lparam));
                emit_proxy_event(ev);
                return 0;
            case WM_CLOSE:
                ev.kind = "close";
                emit_proxy_event(ev);
                return 0;
            default:
                break;
        }
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

void ensure_window_class_registered() {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &proxy_wnd_proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = kProxyWindowClassName;
    RegisterClassExW(&wc);
}

class WinProxyWindowBackend final : public ProxyWindowBackend {
public:
    ~WinProxyWindowBackend() override {
        run_on_win_ui_thread([this]() {
            for (auto& kv : active_windows_) {
                if (kv.second) {
                    release_live_proxy(*kv.second);
                }
            }
            active_windows_.clear();
        });
    }

    ProxyWindowCapabilities probe_capabilities() const override {
        ProxyWindowCapabilities caps;
        caps.platform = "Windows";
        caps.chroma444_shader_ready = true;
        caps.sip_safe = true;
        caps.max_proxy_windows = kMaxProxyWindows;

        HMODULE dcomp = LoadLibraryW(L"dcomp.dll");
        if (dcomp != nullptr) {
            caps.backend = "directcomposition";
            caps.gpu_compositor_available = true;
            caps.notes = "dcomp.dll available for WS_POPUP + WS_EX_NOREDIRECTIONBITMAP DirectComposition";
            FreeLibrary(dcomp);
        } else {
            caps.backend = "win32-popup";
            caps.gpu_compositor_available = false;
            caps.notes = "dcomp.dll unavailable; borderless WS_POPUP fallback";
        }
        return caps;
    }

    bool create_window(
        const ProxyWindowSpec& spec,
        uint64_t& out_handle_id,
        std::string& out_backend,
        std::string& out_err
    ) override {
        if (spec.dry_run) {
            out_handle_id = kWinDryRunBaseHandle + dry_run_seq_++;
            out_backend = "directcomposition-dryrun";
            return true;
        }

        auto proxy = std::make_unique<LiveWinProxy>();
        proxy->window_id = spec.window_id;
        proxy->owner_node_id = spec.owner_node_id;
        proxy->width = spec.width;
        proxy->height = spec.height;
        std::string backend_name = "win32-popup";
        bool created_ok = false;

        run_on_win_ui_thread([&]() {
            ensure_window_class_registered();
            const std::wstring title_w = utf8_to_wide(spec.title);
            const DWORD ex_style = WS_EX_NOREDIRECTIONBITMAP | WS_EX_TOOLWINDOW;
            const DWORD style = WS_POPUP;

            HWND hwnd = CreateWindowExW(
                ex_style,
                kProxyWindowClassName,
                title_w.c_str(),
                style,
                spec.x,
                spec.y,
                static_cast<int>(spec.width),
                static_cast<int>(spec.height),
                nullptr,
                nullptr,
                GetModuleHandleW(nullptr),
                nullptr
            );
            if (hwnd == nullptr) {
                out_err = "CreateWindowExW failed for borderless proxy window";
                return;
            }
            proxy->hwnd = hwnd;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(proxy.get()));

            HMODULE dcomp = LoadLibraryW(L"dcomp.dll");
            if (dcomp != nullptr) {
                proxy->dcomp_module = dcomp;
                if (bind_dcomp_to_device(*proxy, nullptr)) {
                    backend_name = "directcomposition";
                }
            }

            if (spec.visible) {
                ShowWindow(hwnd, spec.focused ? SW_SHOW : SW_SHOWNA);
            } else {
                ShowWindow(hwnd, SW_HIDE);
            }
            created_ok = true;
        });

        if (!created_ok) {
            return false;
        }

        const uint64_t handle = kWinLiveBaseHandle + live_seq_++;
        active_windows_[handle] = std::move(proxy);
        out_handle_id = handle;
        out_backend = backend_name;
        return true;
    }

    bool update_window(
        const ProxyWindowUpdate& upd,
        uint64_t native_handle_id,
        std::string& out_err
    ) override {
        auto it = active_windows_.find(native_handle_id);
        if (it == active_windows_.end() || !it->second) {
            return true;
        }
        LiveWinProxy* proxy = it->second.get();
        bool ok = true;
        run_on_win_ui_thread([&]() {
            HWND hwnd = proxy->hwnd;
            if (hwnd == nullptr) {
                out_err = "Invalid Win32 HWND handle";
                ok = false;
                return;
            }
            proxy->width = upd.width;
            proxy->height = upd.height;
            const UINT flags = SWP_NOZORDER | (upd.focused ? 0U : SWP_NOACTIVATE);
            SetWindowPos(
                hwnd,
                nullptr,
                upd.x,
                upd.y,
                static_cast<int>(upd.width),
                static_cast<int>(upd.height),
                flags
            );
            if (upd.visible) {
                ShowWindow(hwnd, upd.focused ? SW_SHOW : SW_SHOWNA);
            } else {
                ShowWindow(hwnd, SW_HIDE);
            }
            if (proxy->dcomp_device != nullptr) {
                proxy->dcomp_device->Commit();
            }
        });
        return ok;
    }

    bool present_surface(
        uint64_t native_handle_id,
        uintptr_t native_surface,
        uint32_t width,
        uint32_t height
    ) override {
        auto it = active_windows_.find(native_handle_id);
        if (it == active_windows_.end() || !it->second || native_surface == 0) {
            return false;
        }
        LiveWinProxy& proxy = *it->second;
        auto* src_tex = reinterpret_cast<ID3D11Texture2D*>(native_surface);
        ID3D11Device* src_dev = nullptr;
        src_tex->GetDevice(&src_dev);
        if (src_dev != nullptr && src_dev != proxy.d3d_device) {
            run_on_win_ui_thread([&]() {
                (void)bind_dcomp_to_device(proxy, src_dev);
            });
        }
        if (src_dev != nullptr) {
            src_dev->Release();
        }

        if (proxy.swap_chain == nullptr || proxy.d3d_device == nullptr || proxy.d3d_context == nullptr) {
            return false;
        }

        ID3D11Texture2D* back_buf = nullptr;
        if (FAILED(proxy.swap_chain->GetBuffer(0, __uuidof(ID3D11Texture2D), reinterpret_cast<void**>(&back_buf)))
            || back_buf == nullptr) {
            return false;
        }

        D3D11_TEXTURE2D_DESC src_desc{};
        src_tex->GetDesc(&src_desc);
        const uint32_t in_w = src_desc.Width > 0 ? src_desc.Width : std::max<uint32_t>(1U, width);
        const uint32_t in_h = src_desc.Height > 0 ? src_desc.Height : std::max<uint32_t>(1U, height);
        const uint32_t out_w = std::max<uint32_t>(1U, proxy.width);
        const uint32_t out_h = std::max<uint32_t>(1U, proxy.height);

        bool blitted = false;
        if (proxy.video_dev == nullptr) {
            (void)proxy.d3d_device->QueryInterface(
                __uuidof(ID3D11VideoDevice), reinterpret_cast<void**>(&proxy.video_dev));
        }
        if (proxy.video_ctx == nullptr) {
            (void)proxy.d3d_context->QueryInterface(
                __uuidof(ID3D11VideoContext), reinterpret_cast<void**>(&proxy.video_ctx));
        }
        if (proxy.video_dev != nullptr && proxy.video_ctx != nullptr) {
            if (proxy.vp == nullptr || proxy.vp_enum == nullptr
                || proxy.vp_in_w != in_w || proxy.vp_in_h != in_h) {
                if (proxy.vp != nullptr) {
                    proxy.vp->Release();
                    proxy.vp = nullptr;
                }
                if (proxy.vp_enum != nullptr) {
                    proxy.vp_enum->Release();
                    proxy.vp_enum = nullptr;
                }
                D3D11_VIDEO_PROCESSOR_CONTENT_DESC cd{};
                cd.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
                cd.InputWidth = in_w;
                cd.InputHeight = in_h;
                cd.OutputWidth = out_w;
                cd.OutputHeight = out_h;
                cd.Usage = D3D11_VIDEO_USAGE_PLAYBACK_NORMAL;
                if (SUCCEEDED(proxy.video_dev->CreateVideoProcessorEnumerator(&cd, &proxy.vp_enum))
                    && proxy.vp_enum != nullptr) {
                    (void)proxy.video_dev->CreateVideoProcessor(proxy.vp_enum, 0, &proxy.vp);
                    proxy.vp_in_w = in_w;
                    proxy.vp_in_h = in_h;
                }
            }
            if (proxy.vp != nullptr && proxy.vp_enum != nullptr) {
                ID3D11VideoProcessorInputView* vp_in = nullptr;
                ID3D11VideoProcessorOutputView* vp_out = nullptr;
                D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC ivd{};
                ivd.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
                D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC ovd{};
                ovd.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
                if (SUCCEEDED(proxy.video_dev->CreateVideoProcessorInputView(src_tex, proxy.vp_enum, &ivd, &vp_in))
                    && vp_in != nullptr
                    && SUCCEEDED(proxy.video_dev->CreateVideoProcessorOutputView(back_buf, proxy.vp_enum, &ovd, &vp_out))
                    && vp_out != nullptr) {
                    RECT src_r{0, 0, static_cast<LONG>(in_w), static_cast<LONG>(in_h)};
                    RECT dst_r{0, 0, static_cast<LONG>(out_w), static_cast<LONG>(out_h)};
                    proxy.video_ctx->VideoProcessorSetStreamSourceRect(proxy.vp, 0, TRUE, &src_r);
                    proxy.video_ctx->VideoProcessorSetStreamDestRect(proxy.vp, 0, TRUE, &dst_r);
                    proxy.video_ctx->VideoProcessorSetOutputTargetRect(proxy.vp, TRUE, &dst_r);
                    D3D11_VIDEO_PROCESSOR_STREAM stream{};
                    stream.Enable = TRUE;
                    stream.pInputSurface = vp_in;
                    blitted = SUCCEEDED(proxy.video_ctx->VideoProcessorBlt(proxy.vp, vp_out, 0, 1, &stream));
                }
                if (vp_in != nullptr) {
                    vp_in->Release();
                }
                if (vp_out != nullptr) {
                    vp_out->Release();
                }
            }
        }
        if (!blitted && src_desc.Format == DXGI_FORMAT_B8G8R8A8_UNORM) {
            D3D11_BOX src_box{};
            src_box.left = 0;
            src_box.top = 0;
            src_box.front = 0;
            src_box.right = std::min(in_w, out_w);
            src_box.bottom = std::min(in_h, out_h);
            src_box.back = 1;
            proxy.d3d_context->CopySubresourceRegion(back_buf, 0, 0, 0, 0, src_tex, 0, &src_box);
            blitted = true;
        }
        back_buf->Release();
        if (!blitted || FAILED(proxy.swap_chain->Present(0, 0))) {
            return false;
        }
        if (proxy.dcomp_device != nullptr) {
            proxy.dcomp_device->Commit();
        }
        return true;
    }

    void destroy_window(std::string_view window_id, uint64_t native_handle_id) override {
        (void)window_id;
        auto it = active_windows_.find(native_handle_id);
        if (it == active_windows_.end()) {
            return;
        }
        std::unique_ptr<LiveWinProxy> owned = std::move(it->second);
        active_windows_.erase(it);
        if (owned) {
            run_on_win_ui_thread([owned_ptr = owned.get()]() {
                release_live_proxy(*owned_ptr);
            });
        }
    }

private:
    uint64_t dry_run_seq_ = 0;
    uint64_t live_seq_ = 0;
    std::unordered_map<uint64_t, std::unique_ptr<LiveWinProxy>> active_windows_;
};

}  // namespace

std::unique_ptr<ProxyWindowBackend> create_platform_proxy_window_backend() {
    return std::make_unique<WinProxyWindowBackend>();
}

}  // namespace hive::proxy::detail

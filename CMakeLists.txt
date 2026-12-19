cmake_minimum_required(VERSION 3.22)
project(hive_engine VERSION 3.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

function(hive_apply_warnings target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /permissive-)
        target_compile_definitions(${target_name} PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
    else()
        target_compile_options(${target_name} PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wpedantic>
            $<$<COMPILE_LANGUAGE:OBJCXX>:-Wall -Wextra -fobjc-arc>
        )
    endif()
endfunction()

add_library(hive_core STATIC
    native/core/chacha20_poly1305.cpp
    native/core/hmac_sha256.cpp
    native/core/ipc_frame.cpp
    native/core/unix_ipc_client.cpp
)
target_include_directories(hive_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/native/core)
hive_apply_warnings(hive_core)
if(WIN32)
    target_link_libraries(hive_core PUBLIC ws2_32)
endif()

add_library(hive_hyprland STATIC
    native/linux/hyprland_ipc.cpp
)
target_include_directories(hive_hyprland PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/native/linux)
target_link_libraries(hive_hyprland PUBLIC hive_core)
hive_apply_warnings(hive_hyprland)

set(HIVE_INPUT_SOURCES
    native/input/game_guard.cpp
    native/input/hid_keymap.cpp
    native/input/input_event.cpp
    native/input/input_sink.cpp
    native/input/udp_input_channel.cpp
)
if(APPLE)
    list(APPEND HIVE_INPUT_SOURCES native/platform/mac/mac_input.cpp)
elseif(WIN32)
    list(APPEND HIVE_INPUT_SOURCES native/platform/win/win_input.cpp)
else()
    list(APPEND HIVE_INPUT_SOURCES native/platform/linux/linux_input.cpp)
endif()

add_library(hive_input STATIC
    ${HIVE_INPUT_SOURCES}
)
target_include_directories(hive_input PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/native/input)
target_link_libraries(hive_input PUBLIC hive_core)
hive_apply_warnings(hive_input)
if(APPLE)
    target_link_libraries(hive_input PUBLIC "-framework ApplicationServices" "-framework CoreGraphics" "-framework CoreFoundation")
elseif(WIN32)
    target_link_libraries(hive_input PUBLIC user32)
else()
    target_link_libraries(hive_input PUBLIC hive_hyprland)
endif()

set(HIVE_STREAM_SOURCES
    native/stream/rs_fec.cpp
    native/stream/media_packet.cpp
    native/stream/udp_media_channel.cpp
    native/stream/nal_format.cpp
    native/stream/video_pipeline.cpp
    native/stream/qoi_codec.cpp
    native/stream/dirty_tile_snap.cpp
    native/stream/chroma444.cpp
    native/stream/audio_codec.cpp
    native/stream/audio_pipeline.cpp
)
if(APPLE)
    enable_language(OBJCXX)
    set(CMAKE_OBJCXX_STANDARD 20)
    set(CMAKE_OBJCXX_STANDARD_REQUIRED ON)
    list(APPEND HIVE_STREAM_SOURCES
        native/platform/mac/mac_stream.mm
        native/platform/mac/mac_audio.mm
    )
elseif(WIN32)
    list(APPEND HIVE_STREAM_SOURCES
        native/platform/win/win_stream.cpp
        native/platform/win/win_audio.cpp
    )
else()
    list(APPEND HIVE_STREAM_SOURCES
        native/platform/linux/linux_stream.cpp
        native/platform/linux/linux_audio.cpp
    )
endif()

add_library(hive_stream STATIC
    ${HIVE_STREAM_SOURCES}
)
target_include_directories(hive_stream PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/native/stream)
target_link_libraries(hive_stream PUBLIC hive_core)
hive_apply_warnings(hive_stream)
if(APPLE)
    target_link_libraries(hive_stream PUBLIC
        "-framework ScreenCaptureKit"
        "-framework VideoToolbox"
        "-framework CoreMedia"
        "-framework CoreVideo"
        "-framework IOSurface"
        "-framework Foundation"
        "-framework CoreGraphics"
        "-framework AudioToolbox"
    )
elseif(WIN32)
    target_link_libraries(hive_stream PUBLIC d3d11 dxgi mfplat mfuuid ole32 mmdevapi)
else()
    target_link_libraries(hive_stream PUBLIC hive_hyprland)
endif()

set(HIVE_PROXY_SOURCES
    native/proxy/virtual_display.cpp
    native/proxy/teleport_state.cpp
    native/proxy/proxy_window.cpp
    native/proxy/popup_tree.cpp
    native/proxy/drm_guard.cpp
)
if(APPLE)
    list(APPEND HIVE_PROXY_SOURCES
        native/platform/mac/mac_virtual_display.mm
        native/platform/mac/mac_proxy_window.mm
        native/platform/mac/mac_drm_guard.mm
    )
elseif(WIN32)
    list(APPEND HIVE_PROXY_SOURCES
        native/platform/win/win_virtual_display.cpp
        native/platform/win/win_proxy_window.cpp
        native/platform/win/win_drm_guard.cpp
    )
else()
    list(APPEND HIVE_PROXY_SOURCES
        native/platform/linux/linux_virtual_display.cpp
        native/platform/linux/linux_proxy_window.cpp
        native/platform/linux/linux_drm_guard.cpp
    )
endif()

add_library(hive_proxy STATIC
    ${HIVE_PROXY_SOURCES}
)
target_include_directories(hive_proxy PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/native/proxy)
target_link_libraries(hive_proxy PUBLIC hive_core)
hive_apply_warnings(hive_proxy)
if(APPLE)
    target_link_libraries(hive_proxy PUBLIC
        "-framework AppKit"
        "-framework ApplicationServices"
        "-framework AVFoundation"
        "-framework CoreMedia"
        "-framework CoreVideo"
        "-framework QuartzCore"
        "-framework Metal"
        "-framework CoreGraphics"
        "-framework Foundation"
    )
elseif(WIN32)
    target_link_libraries(hive_proxy PUBLIC user32 d3d11 dxgi)
else()
    target_link_libraries(hive_proxy PUBLIC hive_hyprland)
endif()

set(HIVE_LAYOUT_SOURCES
    native/layout/bezier_curve.cpp
    native/layout/hive_conf.cpp
    native/layout/layout_engine.cpp
    native/layout/platform_tiler.cpp
)
if(APPLE)
    list(APPEND HIVE_LAYOUT_SOURCES native/platform/mac/mac_tiler.mm)
elseif(WIN32)
    list(APPEND HIVE_LAYOUT_SOURCES native/platform/win/win_tiler.cpp)
else()
    list(APPEND HIVE_LAYOUT_SOURCES native/platform/linux/linux_tiler.cpp)
endif()

add_library(hive_layout STATIC
    ${HIVE_LAYOUT_SOURCES}
)
target_include_directories(hive_layout PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/native/layout)
target_link_libraries(hive_layout PUBLIC hive_core)
hive_apply_warnings(hive_layout)
if(APPLE)
    target_link_libraries(hive_layout PUBLIC
        "-framework ApplicationServices"
        "-framework CoreGraphics"
        "-framework AppKit"
        "-framework Foundation"
    )
elseif(WIN32)
    target_link_libraries(hive_layout PUBLIC user32 dwmapi gdi32)
else()
    target_link_libraries(hive_layout PUBLIC hive_hyprland)
endif()

set(HIVE_TRANSFER_SOURCES
    native/transfer/virtual_file_stub.cpp
    native/transfer/virtual_fs_backend.cpp
)
if(APPLE)
    list(APPEND HIVE_TRANSFER_SOURCES native/platform/mac/mac_vfs.mm)
elseif(WIN32)
    list(APPEND HIVE_TRANSFER_SOURCES native/platform/win/win_vfs.cpp)
else()
    list(APPEND HIVE_TRANSFER_SOURCES native/platform/linux/linux_vfs.cpp)
endif()

add_library(hive_transfer STATIC
    ${HIVE_TRANSFER_SOURCES}
)
target_include_directories(hive_transfer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/native/transfer)
target_link_libraries(hive_transfer PUBLIC hive_core)
hive_apply_warnings(hive_transfer)
if(APPLE)
    target_link_libraries(hive_transfer PUBLIC "-framework Foundation")
endif()

add_library(hive_mobile STATIC
    native/platform/mobile/android_viewport.cpp
    native/platform/mobile/apple_usbmux.cpp
)
target_include_directories(hive_mobile PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/native/platform/mobile)
target_link_libraries(hive_mobile PUBLIC hive_core)
hive_apply_warnings(hive_mobile)

add_executable(hive-engine
    native/core/main.cpp
)
target_link_libraries(hive-engine PRIVATE hive_input hive_stream hive_proxy hive_layout hive_transfer hive_hyprland hive_mobile)
hive_apply_warnings(hive-engine)

enable_testing()
add_executable(hive_core_tests
    native/tests/test_core.cpp
)
target_link_libraries(hive_core_tests PRIVATE hive_core)
hive_apply_warnings(hive_core_tests)
add_test(NAME hive_core_tests COMMAND hive_core_tests)

add_executable(hive_input_tests
    native/tests/test_input.cpp
)
target_link_libraries(hive_input_tests PRIVATE hive_input)
hive_apply_warnings(hive_input_tests)
add_test(NAME hive_input_tests COMMAND hive_input_tests)

add_executable(hive_stream_tests
    native/tests/test_stream.cpp
)
target_link_libraries(hive_stream_tests PRIVATE hive_stream)
hive_apply_warnings(hive_stream_tests)
add_test(NAME hive_stream_tests COMMAND hive_stream_tests)

add_executable(hive_proxy_tests
    native/tests/test_proxy.cpp
)
target_link_libraries(hive_proxy_tests PRIVATE hive_proxy)
hive_apply_warnings(hive_proxy_tests)
add_test(NAME hive_proxy_tests COMMAND hive_proxy_tests)

add_executable(hive_layout_tests
    native/tests/test_layout.cpp
)
target_link_libraries(hive_layout_tests PRIVATE hive_layout)
hive_apply_warnings(hive_layout_tests)
add_test(NAME hive_layout_tests COMMAND hive_layout_tests)

add_executable(hive_transfer_tests
    native/tests/test_transfer.cpp
)
target_link_libraries(hive_transfer_tests PRIVATE hive_transfer)
hive_apply_warnings(hive_transfer_tests)
add_test(NAME hive_transfer_tests COMMAND hive_transfer_tests)

add_executable(hive_linux_tests
    native/tests/test_linux.cpp
)
target_link_libraries(hive_linux_tests PRIVATE hive_hyprland)
hive_apply_warnings(hive_linux_tests)
add_test(NAME hive_linux_tests COMMAND hive_linux_tests)

add_executable(hive_mobile_tests
    native/tests/test_mobile.cpp
)
target_link_libraries(hive_mobile_tests PRIVATE hive_mobile)
hive_apply_warnings(hive_mobile_tests)
add_test(NAME hive_mobile_tests COMMAND hive_mobile_tests)

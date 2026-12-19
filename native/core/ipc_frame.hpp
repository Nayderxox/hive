#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace hive::ipc {

inline constexpr uint32_t kIpcMagic = 0x48495043U;  // "HIPC"
inline constexpr size_t kHeaderLen = 12;
inline constexpr uint32_t kMaxPayloadBytes = 1024U * 1024U;

inline constexpr uint16_t kMsgAuthChallenge = 0x0001U;
inline constexpr uint16_t kMsgAuthResponse = 0x0002U;
inline constexpr uint16_t kMsgAuthOk = 0x0003U;
inline constexpr uint16_t kMsgPing = 0x0010U;
inline constexpr uint16_t kMsgPong = 0x0011U;
inline constexpr uint16_t kMsgSessionKeysPush = 0x0020U;
inline constexpr uint16_t kMsgSessionKeysAck = 0x0021U;
inline constexpr uint16_t kMsgShutdown = 0x0030U;
inline constexpr uint16_t kMsgInputEvent = 0x0040U;
inline constexpr uint16_t kMsgInputEdgeHit = 0x0041U;
inline constexpr uint16_t kMsgInputTargetSet = 0x0042U;
inline constexpr uint16_t kMsgInputTargetAck = 0x0043U;
inline constexpr uint16_t kMsgInputStatsReq = 0x0044U;
inline constexpr uint16_t kMsgInputStatsResp = 0x0045U;
inline constexpr uint16_t kMsgInputUdpConfigure = 0x0046U;
inline constexpr uint16_t kMsgInputGameGuardStatus = 0x0047U;
inline constexpr uint16_t kMsgStreamUdpConfigure = 0x0050U;
inline constexpr uint16_t kMsgStreamAck = 0x0051U;
inline constexpr uint16_t kMsgStreamSendFrame = 0x0052U;
inline constexpr uint16_t kMsgStreamStatsReq = 0x0053U;
inline constexpr uint16_t kMsgStreamStatsResp = 0x0054U;
inline constexpr uint16_t kMsgStreamCapabilitiesReq = 0x0055U;
inline constexpr uint16_t kMsgStreamCapabilitiesResp = 0x0056U;
inline constexpr uint16_t kMsgStreamPipelineStart = 0x0057U;
inline constexpr uint16_t kMsgStreamPipelineStop = 0x0058U;
inline constexpr uint16_t kMsgAudioPipelineStart = 0x0059U;
inline constexpr uint16_t kMsgAudioPipelineStop = 0x005AU;
inline constexpr uint16_t kMsgAudioRouteSet = 0x005BU;
inline constexpr uint16_t kMsgWindowDragEdgeEvent = 0x005BU;
inline constexpr uint16_t kMsgVDisplayCreate = 0x0060U;
inline constexpr uint16_t kMsgVDisplayDestroy = 0x0061U;
inline constexpr uint16_t kMsgVDisplayListReq = 0x0062U;
inline constexpr uint16_t kMsgVDisplayListResp = 0x0063U;
inline constexpr uint16_t kMsgProxyAck = 0x0064U;
inline constexpr uint16_t kMsgTeleportCommand = 0x0065U;
inline constexpr uint16_t kMsgTeleportStateReq = 0x0066U;
inline constexpr uint16_t kMsgTeleportStateResp = 0x0067U;
inline constexpr uint16_t kMsgProxyWindowCreate = 0x0068U;
inline constexpr uint16_t kMsgProxyWindowUpdate = 0x0069U;
inline constexpr uint16_t kMsgProxyWindowDestroy = 0x006AU;
inline constexpr uint16_t kMsgProxyWindowListReq = 0x006BU;
inline constexpr uint16_t kMsgProxyWindowListResp = 0x006CU;
inline constexpr uint16_t kMsgPopupSync = 0x006DU;
inline constexpr uint16_t kMsgDrmGuardCheckReq = 0x006EU;
inline constexpr uint16_t kMsgDrmGuardCheckResp = 0x006FU;
inline constexpr uint16_t kMsgLayoutConfigLoad = 0x0070U;
inline constexpr uint16_t kMsgLayoutMonitorSet = 0x0071U;
inline constexpr uint16_t kMsgLayoutWindowSync = 0x0072U;
inline constexpr uint16_t kMsgLayoutDispatch = 0x0073U;
inline constexpr uint16_t kMsgLayoutStateReq = 0x0074U;
inline constexpr uint16_t kMsgLayoutStateResp = 0x0075U;
inline constexpr uint16_t kMsgLayoutBezierEvalReq = 0x0076U;
inline constexpr uint16_t kMsgLayoutBezierEvalResp = 0x0077U;
inline constexpr uint16_t kMsgLayoutAck = 0x0078U;
inline constexpr uint16_t kMsgProxyInputEvent = 0x0079U;
inline constexpr uint16_t kMsgProxyWindowClosed = 0x007AU;
inline constexpr uint16_t kMsgVfsStubCreate = 0x0080U;
inline constexpr uint16_t kMsgVfsStubHydrate = 0x0081U;
inline constexpr uint16_t kMsgVfsStubMissingReq = 0x0082U;
inline constexpr uint16_t kMsgVfsStubRemove = 0x0083U;
inline constexpr uint16_t kMsgVfsListReq = 0x0084U;
inline constexpr uint16_t kMsgVfsListResp = 0x0085U;
inline constexpr uint16_t kMsgVfsAck = 0x0086U;
inline constexpr uint16_t kMsgHyprlandProbeReq = 0x0090U;
inline constexpr uint16_t kMsgHyprlandProbeResp = 0x0091U;
inline constexpr uint16_t kMsgHyprlandDispatchReq = 0x0092U;
inline constexpr uint16_t kMsgHyprlandMonitorsReq = 0x0093U;
inline constexpr uint16_t kMsgHyprlandAck = 0x0094U;
inline constexpr uint16_t kMsgAndroidViewportSet = 0x00A0U;
inline constexpr uint16_t kMsgAndroidViewportRemove = 0x00A1U;
inline constexpr uint16_t kMsgAndroidViewportListReq = 0x00A2U;
inline constexpr uint16_t kMsgAndroidViewportListResp = 0x00A3U;
inline constexpr uint16_t kMsgAndroidAck = 0x00A4U;
inline constexpr uint16_t kMsgAppleUsbmuxProbeReq = 0x00B0U;
inline constexpr uint16_t kMsgAppleUsbmuxProbeResp = 0x00B1U;
inline constexpr uint16_t kMsgAppleDeviceRegister = 0x00B2U;
inline constexpr uint16_t kMsgWebClientRegister = 0x00B3U;
inline constexpr uint16_t kMsgUniversalClientsListReq = 0x00B4U;
inline constexpr uint16_t kMsgUniversalClientsAck = 0x00B5U;
inline constexpr uint16_t kMsgError = 0x00FFU;

inline constexpr uint16_t kFlagAckRequired = 0x0001U;
inline constexpr uint16_t kFlagError = 0x0002U;
inline constexpr uint16_t kFlagEvent = 0x0004U;

struct IpcHeader {
    uint16_t type = 0;
    uint16_t flags = 0;
    uint32_t length = 0;
};

struct IpcFrame {
    uint16_t type = 0;
    uint16_t flags = 0;
    std::vector<uint8_t> payload;
};

void encode_header(uint16_t type, uint16_t flags, uint32_t length, uint8_t out[kHeaderLen]);

bool decode_header(const uint8_t in[kHeaderLen], IpcHeader& out);

bool serialize_frame(const IpcFrame& frame, std::vector<uint8_t>& out);

bool deserialize_frame(const std::vector<uint8_t>& bytes, IpcFrame& out);

}  // namespace hive::ipc

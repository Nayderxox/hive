#include "hmac_sha256.hpp"
#include "input_event.hpp"
#include "input_sink.hpp"
#include "ipc_frame.hpp"
#include "unix_ipc_client.hpp"

#include <array>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr std::string_view kAuthDomain = "HIVE-IPC-AUTH-V1";

std::string extract_json_string(std::string_view json, std::string_view key) {
    std::string pattern = "\"" + std::string(key) + "\"";
    size_t pos = json.find(pattern);
    if (pos == std::string_view::npos) {
        return {};
    }
    pos = json.find(':', pos + pattern.size());
    if (pos == std::string_view::npos) {
        return {};
    }
    pos = json.find('"', pos + 1);
    if (pos == std::string_view::npos) {
        return {};
    }
    size_t end = json.find('"', pos + 1);
    if (end == std::string_view::npos) {
        return {};
    }
    return std::string(json.substr(pos + 1, end - pos - 1));
}

bool extract_json_bool(std::string_view json, std::string_view key, bool fallback) {
    std::string pattern = "\"" + std::string(key) + "\"";
    size_t pos = json.find(pattern);
    if (pos == std::string_view::npos) {
        return fallback;
    }
    pos = json.find(':', pos + pattern.size());
    if (pos == std::string_view::npos) {
        return fallback;
    }
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) {
        ++pos;
    }
    if (json.substr(pos, 4) == "true") {
        return true;
    }
    if (json.substr(pos, 5) == "false") {
        return false;
    }
    return fallback;
}

}  // namespace

int main(int argc, char** argv) {
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif

    std::string ipc_socket;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--version") {
            std::cout << "hive-engine 3.0.0\n";
            return 0;
        }
        if (arg == "--ipc-socket" && i + 1 < argc) {
            ipc_socket = argv[++i];
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            return 2;
        }
    }

    if (ipc_socket.empty()) {
        std::cerr << "Missing --ipc-socket <path>\n";
        return 2;
    }

    std::string hex_line;
    if (!std::getline(std::cin, hex_line)) {
        std::cerr << "Failed to read IPC secret from stdin\n";
        return 3;
    }
    while (!hex_line.empty() && (hex_line.back() == '\r' || hex_line.back() == '\n')) {
        hex_line.pop_back();
    }

    std::array<uint8_t, 32> ipc_secret{};
    bool decoded = hive::ipc::hex_decode_32(hex_line, ipc_secret.data());
    hive::ipc::secure_zero(hex_line.data(), hex_line.size());
    hex_line.clear();
    if (!decoded) {
        hive::ipc::secure_zero(ipc_secret.data(), ipc_secret.size());
        std::cerr << "Invalid 64-hex IPC secret\n";
        return 3;
    }

    hive::ipc::UnixIpcClient client;
    if (!client.connect_unix(ipc_socket)) {
        hive::ipc::secure_zero(ipc_secret.data(), ipc_secret.size());
        std::cerr << "Failed to connect to AF_UNIX socket\n";
        return 4;
    }

    hive::ipc::IpcFrame challenge;
    if (!client.recv_frame(challenge, 2000)
        || challenge.type != hive::ipc::kMsgAuthChallenge
        || challenge.payload.size() != 32) {
        hive::ipc::secure_zero(ipc_secret.data(), ipc_secret.size());
        return 5;
    }

    std::vector<uint8_t> auth_msg;
    auth_msg.reserve(kAuthDomain.size() + challenge.payload.size());
    auth_msg.insert(auth_msg.end(), kAuthDomain.begin(), kAuthDomain.end());
    auth_msg.insert(auth_msg.end(), challenge.payload.begin(), challenge.payload.end());

    std::array<uint8_t, 32> mac{};
    hive::ipc::hmac_sha256(
        ipc_secret.data(),
        ipc_secret.size(),
        auth_msg.data(),
        auth_msg.size(),
        mac.data()
    );
    hive::ipc::secure_zero(ipc_secret.data(), ipc_secret.size());

    hive::ipc::IpcFrame auth_resp;
    auth_resp.type = hive::ipc::kMsgAuthResponse;
    auth_resp.flags = 0;
    auth_resp.payload.assign(mac.begin(), mac.end());
    hive::ipc::secure_zero(mac.data(), mac.size());

    if (!client.send_frame(auth_resp, 2000)) {
        return 5;
    }

    hive::ipc::IpcFrame auth_ok;
    if (!client.recv_frame(auth_ok, 2000) || auth_ok.type != hive::ipc::kMsgAuthOk) {
        return 6;
    }

    const uint32_t pid = hive::ipc::current_pid();
    hive::input::InputSink input_sink;
    while (true) {
        hive::ipc::IpcFrame req;
        if (!client.recv_frame(req, -1)) {
            break;
        }

        if (req.type == hive::ipc::kMsgShutdown) {
            break;
        }

        if (req.type == hive::ipc::kMsgPing) {
            if (req.payload.size() != 8) {
                hive::ipc::IpcFrame err;
                err.type = hive::ipc::kMsgError;
                err.flags = hive::ipc::kFlagError;
                const std::string msg = "PING requires 8-byte timestamp";
                err.payload.assign(msg.begin(), msg.end());
                if (!client.send_frame(err, 2000)) {
                    break;
                }
                continue;
            }
            hive::ipc::IpcFrame pong;
            pong.type = hive::ipc::kMsgPong;
            pong.flags = 0;
            pong.payload.resize(12);
            std::memcpy(pong.payload.data(), req.payload.data(), 8);
            pong.payload[8] = static_cast<uint8_t>((pid >> 24U) & 0xFFU);
            pong.payload[9] = static_cast<uint8_t>((pid >> 16U) & 0xFFU);
            pong.payload[10] = static_cast<uint8_t>((pid >> 8U) & 0xFFU);
            pong.payload[11] = static_cast<uint8_t>(pid & 0xFFU);
            if (!client.send_frame(pong, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgSessionKeysPush) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            std::string session_id = extract_json_string(json, "session_id");
            std::string media_key_hex = extract_json_string(json, "media_key_hex");
            std::string input_key_hex = extract_json_string(json, "input_key_hex");

            std::array<uint8_t, 32> media_key{};
            std::array<uint8_t, 32> input_key{};
            bool valid_media = hive::ipc::hex_decode_32(media_key_hex, media_key.data());
            bool valid_input = hive::ipc::hex_decode_32(input_key_hex, input_key.data());

            hive::ipc::secure_zero(media_key_hex.data(), media_key_hex.size());
            hive::ipc::secure_zero(input_key_hex.data(), input_key_hex.size());
            hive::ipc::secure_zero(media_key.data(), media_key.size());
            hive::ipc::secure_zero(input_key.data(), input_key.size());
            hive::ipc::secure_zero(req.payload.data(), req.payload.size());

            if (session_id.empty() || !valid_media || !valid_input) {
                hive::ipc::IpcFrame err;
                err.type = hive::ipc::kMsgError;
                err.flags = hive::ipc::kFlagError;
                const std::string msg = session_id.empty()
                    ? "Missing session_id"
                    : "Malformed media_key_hex or input_key_hex";
                err.payload.assign(msg.begin(), msg.end());
                if (!client.send_frame(err, 2000)) {
                    break;
                }
                continue;
            }
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgSessionKeysAck;
            ack.flags = 0;
            ack.payload.assign(session_id.begin(), session_id.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgInputTargetSet) {
            std::string_view json(reinterpret_cast<const char*>(req.payload.data()), req.payload.size());
            std::string target_node_id = extract_json_string(json, "target_node_id");
            std::string display_id = extract_json_string(json, "display_id");
            std::string mode_str = extract_json_string(json, "mode");
            bool dry_run = extract_json_bool(json, "dry_run", true);

            hive::input::InputMode mode = hive::input::InputMode::kIdle;
            if (!hive::input::parse_input_mode(mode_str, mode)) {
                hive::ipc::IpcFrame err;
                err.type = hive::ipc::kMsgError;
                err.flags = hive::ipc::kFlagError;
                const std::string msg = "Invalid input mode";
                err.payload.assign(msg.begin(), msg.end());
                if (!client.send_frame(err, 2000)) {
                    break;
                }
                continue;
            }

            input_sink.set_target(target_node_id, display_id, mode, dry_run);
            hive::ipc::IpcFrame ack;
            ack.type = hive::ipc::kMsgInputTargetAck;
            ack.flags = 0;
            const std::string ack_body = "{\"mode\":\"" + std::string(hive::input::input_mode_name(mode)) + "\"}";
            ack.payload.assign(ack_body.begin(), ack_body.end());
            if (!client.send_frame(ack, 2000)) {
                break;
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgInputEvent) {
            hive::input::InputEvent ev;
            if (!hive::input::deserialize_input_event(req.payload.data(), req.payload.size(), ev)) {
                hive::ipc::IpcFrame err;
                err.type = hive::ipc::kMsgError;
                err.flags = hive::ipc::kFlagError;
                const std::string msg = "Malformed input event frame";
                err.payload.assign(msg.begin(), msg.end());
                if (!client.send_frame(err, 2000)) {
                    break;
                }
                continue;
            }
            const bool ok = input_sink.inject(ev);
            if ((req.flags & hive::ipc::kFlagAckRequired) != 0U) {
                hive::ipc::IpcFrame ack;
                ack.type = hive::ipc::kMsgInputTargetAck;
                ack.flags = 0;
                const std::string body = ok ? "{\"injected\":true}" : "{\"injected\":false}";
                ack.payload.assign(body.begin(), body.end());
                if (!client.send_frame(ack, 2000)) {
                    break;
                }
            }
            continue;
        }

        if (req.type == hive::ipc::kMsgInputStatsReq) {
            const hive::input::InputStats st = input_sink.stats();
            const std::string body = "{\"mode\":\"" + std::string(hive::input::input_mode_name(st.mode))
                + "\",\"dry_run\":" + std::string(st.dry_run ? "true" : "false")
                + ",\"active_target\":\"" + st.active_target
                + "\",\"display_id\":\"" + st.display_id
                + "\",\"events_injected\":" + std::to_string(st.events_injected)
                + ",\"events_dropped\":" + std::to_string(st.events_dropped) + "}";
            hive::ipc::IpcFrame resp;
            resp.type = hive::ipc::kMsgInputStatsResp;
            resp.flags = 0;
            resp.payload.assign(body.begin(), body.end());
            if (!client.send_frame(resp, 2000)) {
                break;
            }
            continue;
        }

        hive::ipc::IpcFrame err;
        err.type = hive::ipc::kMsgError;
        err.flags = hive::ipc::kFlagError;
        const std::string msg = "Unsupported IPC message type";
        err.payload.assign(msg.begin(), msg.end());
        if (!client.send_frame(err, 2000)) {
            break;
        }
    }

    client.close_socket();
    return 0;
}

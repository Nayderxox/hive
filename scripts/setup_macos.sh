#!/usr/bin/env bash
# Download, verify (pinned SHA-256 + pre-copy Apple codesign Team ID), build Hive (Java 21), and install Hive's tools on macOS.
# Usage:
#   ./scripts/setup_macos.sh --mic-only
#   ./scripts/setup_macos.sh --full
#   ./scripts/setup_macos.sh --no-sudo-only   # installs Moonlight + Deskflow without sudo
set -euo pipefail

export PATH="/opt/homebrew/opt/openjdk@21/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export HOMEBREW_NO_ASK=1

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1; pwd)"
DESKFLOW_VERSION="v1.27.0"
DESKFLOW_TEAM_ID="5QCJCX8C37"
DESKFLOW_ARM64_URL="https://github.com/deskflow/deskflow/releases/download/${DESKFLOW_VERSION}/deskflow-1.27.0-macos-arm64.dmg"
DESKFLOW_ARM64_SHA256="dd21e79e566314394214906d3338c505d337af536fc580c022ee3fadffad0c97"
DESKFLOW_X64_URL="https://github.com/deskflow/deskflow/releases/download/${DESKFLOW_VERSION}/deskflow-1.27.0-macos-x86_64.dmg"
DESKFLOW_X64_SHA256="8aca3c77a1b16b9a3d6b8a380e5e38a0e6abf6d241bb32dcf3cf8b67abbff5d8"

usage() {
  echo "Usage: $0 [--mic-only | --full | --no-sudo-only | --firewall-guidance]"
}

print_firewall_guidance() {
  local java_bin="${1:-/opt/homebrew/opt/openjdk@21/bin/java}"
  echo ""
  echo "==> [Hive macOS] Network Exposure & Firewall Guidance"
  echo "    Required inbound ports on macOS:"
  echo "      - UDP 47820 : HIVE_V4 encrypted LAN discovery (wildcard *; disable with --no-broadcast)"
  echo "      - TCP 47821 : HIVE_V4 RPC server (default 0.0.0.0 with private-LAN filter; scope via --bind <LAN_IP>)"
  echo "      - TCP 47823 : HIVE_V4 Bench server (default 0.0.0.0 with private-LAN filter; scope via --bind <LAN_IP>)"
  echo "      - UDP 47824 : HIVE_V5 Native encrypted UDP KVM input (hive-engine)"
  echo "      - UDP 47825 : HIVE_V5 Native encrypted UDP media / window teleport (hive-engine)"
  echo "      - TCP 3240  : Longcable USB/IP (only when mic sharing is ON; restrict Longcable allowlist)"
  echo "      - TCP 22    : OpenSSH Remote Login (only for KVM SSH tunnel & remote boot; Deskflow is 127.0.0.1:24800)"
  echo ""
  echo "    Enable macOS Application Firewall + stealth mode and allow Java 21:"
  echo "      sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on"
  echo "      sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on"
  echo "      sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add \"${java_bin}\""
  echo "      sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp \"${java_bin}\""
  echo "      sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add \"${SCRIPT_DIR:-.}/native/build/hive-engine\""
  echo "      sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp \"${SCRIPT_DIR:-.}/native/build/hive-engine\""
  echo ""
  echo "    Note: macOS socketfilterfw is app-scoped (not subnet-scoped). On shared/untrusted Wi-Fi,"
  echo "    bind to a single LAN/Tailscale IP (--bind <IP> --no-broadcast) and restrict ports with pf (see SECURITY.md)."
}

MODE="mic-only"
for arg in "$@"; do
  case "$arg" in
    --full) MODE="full" ;;
    --mic-only) MODE="mic-only" ;;
    --no-sudo-only) MODE="no-sudo-only" ;;
    --firewall-guidance) MODE="firewall-guidance" ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $arg" >&2
      usage >&2
      exit 2
      ;;
  esac
done

TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/hive-setup.XXXXXX")"
cleanup() {
  if [ -d "$TMP_WORK/mnt" ]; then
    hdiutil detach "$TMP_WORK/mnt" -quiet 2>/dev/null || true
  fi
  rm -rf "$TMP_WORK"
}
trap cleanup EXIT

java_major_version() {
  local java_bin="$1"
  local raw
  raw="$("$java_bin" -version 2>&1 | awk -F'"' '!/^Picked up / && /^[A-Za-z0-9_.-]+[ \t]+version "/{print $2; exit}')"
  if [ -z "$raw" ]; then
    return 1
  fi
  printf '%s\n' "$raw" | sed -E 's/^([0-9]+).*/\1/'
}

find_java21() {
  local candidates=()
  if [ -n "${JAVA_HOME:-}" ]; then
    candidates+=("${JAVA_HOME%/}/bin/java")
  fi
  candidates+=(
    "/opt/homebrew/opt/openjdk@21/bin/java"
    "/opt/homebrew/opt/openjdk/bin/java"
    "/usr/local/opt/openjdk@21/bin/java"
    "/usr/local/opt/openjdk/bin/java"
    "$(command -v java || true)"
  )
  local c ver
  for c in "${candidates[@]}"; do
    if [ -n "$c" ] && [ -x "$c" ] && "$c" -version >/dev/null 2>&1; then
      ver="$(java_major_version "$c" || true)"
      if [[ "$ver" =~ ^[0-9]+$ ]] && [ "$ver" -ge 21 ]; then
        printf '%s\n' "$c"
        return 0
      fi
    fi
  done
  return 1
}

resolve_java_home() {
  local java_bin="$1"
  local home
  home="$("$java_bin" -XshowSettings:properties -version 2>&1 | awk '/^[ \t]*java\.home = /{sub(/^[ \t]*java\.home = /, ""); print; exit}')"
  if [ -n "$home" ] && [ -d "$home" ]; then
    printf '%s\n' "$home"
    return 0
  fi
  cd "$(dirname "$java_bin")/.." && pwd
}

verify_deskflow_signature() {
  local bundle_path="$1"
  echo "==> Verifying Apple Developer ID signature of ${bundle_path}..."
  codesign --verify --deep --strict "$bundle_path"
  local team
  team="$(codesign -dv "$bundle_path" 2>&1 | awk -F= '/^TeamIdentifier=/{print $2; exit}')"
  if [ "$team" != "$DESKFLOW_TEAM_ID" ]; then
    echo "ERROR: Unexpected Deskflow TeamIdentifier '${team}' (expected '${DESKFLOW_TEAM_ID}')." >&2
    exit 1
  fi
  echo "    Signature & TeamIdentifier (${team}) verified."
}

install_deskflow_dmg() {
  if [ -d "/Applications/Deskflow.app" ]; then
    echo "==> Deskflow.app already installed."
    verify_deskflow_signature "/Applications/Deskflow.app"
    return 0
  fi
  local url expected_sha
  if [ "$(uname -m)" = "arm64" ]; then
    url="$DESKFLOW_ARM64_URL"
    expected_sha="$DESKFLOW_ARM64_SHA256"
  else
    url="$DESKFLOW_X64_URL"
    expected_sha="$DESKFLOW_X64_SHA256"
  fi

  local tmp_dmg="$TMP_WORK/deskflow.dmg"
  local tmp_cdr="$TMP_WORK/deskflow.cdr"
  local mnt_dir="$TMP_WORK/mnt"

  echo "==> Downloading pinned Deskflow ${DESKFLOW_VERSION}..."
  curl -fsSL "$url" -o "$tmp_dmg"

  local actual_sha
  actual_sha="$(shasum -a 256 "$tmp_dmg" | awk '{print $1}')"
  if [ "$actual_sha" != "$expected_sha" ]; then
    echo "ERROR: Deskflow SHA-256 mismatch! Expected ${expected_sha}, got ${actual_sha}." >&2
    exit 1
  fi
  echo "    SHA-256 verified: ${actual_sha:0:16}..."

  hdiutil convert "$tmp_dmg" -format UDTO -o "$tmp_cdr" -quiet
  if [ ! -f "$tmp_cdr" ] && [ -f "${tmp_cdr}.cdr" ]; then
    tmp_cdr="${tmp_cdr}.cdr"
  fi
  mkdir -p "$mnt_dir"
  hdiutil attach "$tmp_cdr" -nobrowse -quiet -mountpoint "$mnt_dir"

  # Verify Apple codesign + Team ID BEFORE copying anything into /Applications
  verify_deskflow_signature "$mnt_dir/Deskflow.app"
  ditto "$mnt_dir/Deskflow.app" "/Applications/Deskflow.app"
  hdiutil detach "$mnt_dir" -quiet || true
  verify_deskflow_signature "/Applications/Deskflow.app"
  echo "==> Installed /Applications/Deskflow.app"
}

echo "==> [Hive macOS] Mode: $MODE"

JAVA_BIN="$(find_java21 || true)"
if [ "$MODE" = "firewall-guidance" ]; then
  print_firewall_guidance "${JAVA_BIN:-/opt/homebrew/opt/openjdk@21/bin/java}"
  exit 0
fi

if [ -z "$JAVA_BIN" ] || ! command -v mvn >/dev/null 2>&1; then
  if command -v brew >/dev/null 2>&1; then
    echo "==> Installing OpenJDK 21 + Maven via Homebrew..."
    brew install openjdk@21 maven
    JAVA_BIN="$(find_java21 || true)"
  else
    echo "ERROR: Java 21+ and Maven are required. Install Homebrew (https://brew.sh) or OpenJDK 21 + Maven." >&2
    exit 1
  fi
fi

if [ -z "$JAVA_BIN" ]; then
  echo "ERROR: Java 21+ executable not found after installation." >&2
  exit 1
fi

echo "==> Building Hive JAR (Java 21, zero runtime dependencies)..."
JAVA_HOME="$(resolve_java_home "$JAVA_BIN")" mvn -f "${REPO_ROOT}/pom.xml" -q package -DskipTests

if [ "$MODE" = "full" ] || [ "$MODE" = "no-sudo-only" ]; then
  if command -v brew >/dev/null 2>&1; then
    if [ ! -d "/Applications/Moonlight.app" ]; then
      echo "==> Installing Moonlight via Homebrew Cask (official homebrew/cask)..."
      brew install --cask moonlight
    else
      echo "==> Moonlight.app already installed."
    fi
  else
    echo "WARNING: Homebrew not found; install Moonlight manually from https://moonlight-stream.org/" >&2
  fi
  install_deskflow_dmg
fi

if [ "$MODE" = "mic-only" ] || [ "$MODE" = "full" ]; then
  if [ -d "/Applications/Longcable.app" ]; then
    echo "==> Longcable.app already installed."
  elif command -v brew >/dev/null 2>&1; then
    echo "==> Installing Longcable via third-party Homebrew tap (sapd/longcable, author-maintained; requires sudo once)..."
    echo "    Note: Third-party taps are not audited by Homebrew core; inspect https://github.com/Sapd/longcable if desired."
    brew install --cask sapd/longcable/longcable
  else
    echo "ERROR: Homebrew is required for automated Longcable installation." >&2
    echo "Install Homebrew (https://brew.sh) or inspect https://github.com/Sapd/longcable/releases manually." >&2
    exit 1
  fi
fi

echo ""
echo "macOS setup complete."
echo "1) Open Longcable -> toggle ON 'Share the Mac's microphone' (click Allow on Microphone + Local Network)."
echo "2) In System Settings -> Privacy & Security, grant hive-engine & Java/Terminal:"
echo "     - Accessibility (native input injection & AXUIElement window tiling)"
echo "     - Input Monitoring (CGEventTap low-latency KVM capture)"
echo "     - Screen Recording (ScreenCaptureKit window/display teleportation)"
echo "3) Pair without exposing tokens in shell history, then start:"
echo "     ./hive pair --role satellite"
echo "     ./hive satellite"
print_firewall_guidance "$JAVA_BIN"

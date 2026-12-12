#!/usr/bin/env bash
# Install OnePC underlying open-source tools on macOS (Satellite).
# Usage:
#   ./scripts/setup_macos.sh --mic-only
#   ./scripts/setup_macos.sh --full
#   ./scripts/setup_macos.sh --no-sudo-only   # installs Moonlight + Deskflow without sudo
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"

MODE="mic-only"
for arg in "$@"; do
  case "$arg" in
    --full) MODE="full" ;;
    --mic-only) MODE="mic-only" ;;
    --no-sudo-only) MODE="no-sudo-only" ;;
  esac
done

TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/onepc-setup.XXXXXX")"
cleanup() {
  if [ -d "$TMP_WORK/mnt" ]; then
    hdiutil detach "$TMP_WORK/mnt" -quiet 2>/dev/null || true
  fi
  rm -rf "$TMP_WORK"
}
trap cleanup EXIT

install_deskflow_dmg() {
  if [ -d "/Applications/Deskflow.app" ]; then
    echo "==> Deskflow.app already installed."
    return 0
  fi
  local arch_pat="macos-arm64.dmg"
  if [ "$(uname -m)" != "arm64" ]; then
    arch_pat="macos-x86_64.dmg"
  fi
  echo "==> Downloading latest Deskflow ($arch_pat) from official GitHub Releases..."
  local url
  url="$(curl -fsSL -H 'User-Agent: OnePC-Setup' https://api.github.com/repos/deskflow/deskflow/releases/latest | python3 -c "import json,sys; data=json.load(sys.stdin); print(next(a['browser_download_url'] for a in data['assets'] if '$arch_pat' in a['name']))")"
  case "$url" in
    https://github.com/deskflow/deskflow/releases/download/*) ;;
    *)
      echo "ERROR: Refusing unexpected Deskflow download URL: $url" >&2
      exit 1
      ;;
  esac
  local tmp_dmg="$TMP_WORK/deskflow.dmg"
  local tmp_cdr="$TMP_WORK/deskflow.cdr"
  local mnt_dir="$TMP_WORK/mnt"
  curl -fsSL "$url" -o "$tmp_dmg"
  hdiutil convert "$tmp_dmg" -format UDTO -o "$tmp_cdr" -quiet
  mkdir -p "$mnt_dir"
  hdiutil attach "$tmp_cdr" -nobrowse -quiet -mountpoint "$mnt_dir"
  cp -R "$mnt_dir/Deskflow.app" /Applications/
  hdiutil detach "$mnt_dir" -quiet || true
  echo "==> Installed /Applications/Deskflow.app"
}

echo "==> [OnePC macOS] Mode: $MODE"

if [ "$MODE" = "full" ] || [ "$MODE" = "no-sudo-only" ]; then
  if command -v brew >/dev/null 2>&1; then
    if [ ! -d "/Applications/Moonlight.app" ]; then
      echo "==> Installing Moonlight (extended Windows virtual display client)..."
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
    echo "==> Installing Longcable (native macOS USB/IP + Virtual Mic server; requires sudo once)..."
    brew install --cask sapd/longcable/longcable
  else
    echo "==> Installing Longcable via official release script (requires sudo once)..."
    curl -fsSL https://github.com/Sapd/longcable/releases/latest/download/install.sh | bash
  fi
fi

echo ""
echo "macOS setup complete."
echo "1) Open Longcable -> toggle ON 'Share the Mac's microphone' (click Allow on Microphone + Local Network)."
echo "2) In System Settings -> Privacy & Security -> Accessibility, enable Deskflow and Terminal (for KVM)."
echo "3) Start OnePC satellite:"
echo "     python3 onepc.py satellite --host <WINDOWS_LAN_IP> --token <PAIR_TOKEN>"

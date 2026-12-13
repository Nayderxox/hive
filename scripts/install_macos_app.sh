#!/usr/bin/env bash
# Install clickable /Applications/OnePC.app and Aqua LaunchAgent auto-start on macOS (zero sudo).
# Usage:
#   ./scripts/install_macos_app.sh
#   ./scripts/install_macos_app.sh --uninstall
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"

LABEL="com.onepc.satellite"
PLIST_PATH="$HOME/Library/LaunchAgents/${LABEL}.plist"
APP_DIR="/Applications/OnePC.app"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UID_NUM="$(id -u)"

if [ "${1:-}" = "--uninstall" ]; then
  launchctl bootout "gui/${UID_NUM}" "$PLIST_PATH" 2>/dev/null || launchctl unload -w "$PLIST_PATH" 2>/dev/null || true
  rm -f "$PLIST_PATH"
  rm -rf "$APP_DIR"
  echo "==> Uninstalled OnePC.app and LaunchAgent (${LABEL})."
  exit 0
fi

PYTHON_BIN=""
for candidate in /opt/homebrew/bin/python3 /usr/local/bin/python3 "$(command -v python3 || true)" /usr/bin/python3; do
  if [ -n "$candidate" ] && [ -x "$candidate" ]; then
    PYTHON_BIN="$candidate"
    break
  fi
done
if [ -z "$PYTHON_BIN" ]; then
  echo "ERROR: python3 not found." >&2
  exit 1
fi

echo "==> Ensuring vetted cryptography dependency is installed..."
"$PYTHON_BIN" -m pip install --user --quiet "cryptography>=42.0"

echo "==> Building clickable ${APP_DIR}..."
rm -rf "$APP_DIR"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"
if [ -f "${REPO_ROOT}/onepc/assets/onepc.icns" ]; then
  cp "${REPO_ROOT}/onepc/assets/onepc.icns" "${APP_DIR}/Contents/Resources/OnePC.icns"
fi

cat > "${APP_DIR}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>OnePC</string>
  <key>CFBundleDisplayName</key>
  <string>OnePC</string>
  <key>CFBundleIdentifier</key>
  <string>com.onepc.app</string>
  <key>CFBundleVersion</key>
  <string>0.3.0</string>
  <key>CFBundleShortVersionString</key>
  <string>0.3.0</string>
  <key>CFBundleExecutable</key>
  <string>OnePC</string>
  <key>CFBundleIconFile</key>
  <string>OnePC</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSUIElement</key>
  <true/>
</dict>
</plist>
EOF

cat > "${APP_DIR}/Contents/MacOS/OnePC" <<EOF
#!/usr/bin/env bash
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
export PYTHONPATH="${REPO_ROOT}\${PYTHONPATH:+:\$PYTHONPATH}"
exec "${PYTHON_BIN}" "${REPO_ROOT}/onepc.py" app
EOF
chmod +x "${APP_DIR}/Contents/MacOS/OnePC"
touch "${APP_DIR}"

echo "==> Installing Aqua LaunchAgent (${PLIST_PATH})..."
mkdir -p "$HOME/Library/LaunchAgents" "$HOME/.onepc/logs"
cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${PYTHON_BIN}</string>
    <string>${REPO_ROOT}/onepc.py</string>
    <string>satellite</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${REPO_ROOT}</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>PYTHONPATH</key>
    <string>${REPO_ROOT}</string>
    <key>HOME</key>
    <string>${HOME}</string>
  </dict>
  <key>StandardOutPath</key>
  <string>${HOME}/.onepc/logs/satellite-launchd.log</string>
  <key>StandardErrorPath</key>
  <string>${HOME}/.onepc/logs/satellite-launchd.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/${UID_NUM}" "$PLIST_PATH" 2>/dev/null || launchctl unload "$PLIST_PATH" 2>/dev/null || true
if ! launchctl bootstrap "gui/${UID_NUM}" "$PLIST_PATH" 2>/dev/null; then
  launchctl load -w "$PLIST_PATH"
fi

echo ""
echo "Done! OnePC auto-starts on login and can be opened anytime from Spotlight -> OnePC (/Applications/OnePC.app)."

#!/usr/bin/env bash
# Install clickable /Applications/Hive.app and Aqua LaunchAgent auto-start on macOS (zero sudo).
# Usage:
#   ./scripts/install_macos_app.sh
#   ./scripts/install_macos_app.sh --uninstall
set -euo pipefail

export PATH="/opt/homebrew/opt/openjdk@21/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

LABEL="com.hive.satellite"
PLIST_PATH="$HOME/Library/LaunchAgents/${LABEL}.plist"
APP_DIR="/Applications/Hive.app"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JAR_PATH="${REPO_ROOT}/target/hive.jar"
UID_NUM="$(id -u)"

if [ "${1:-}" = "--uninstall" ]; then
  launchctl bootout "gui/${UID_NUM}" "$PLIST_PATH" 2>/dev/null || launchctl unload -w "$PLIST_PATH" 2>/dev/null || true
  rm -f "$PLIST_PATH"
  rm -rf "$APP_DIR"
  echo "==> Uninstalled Hive.app and LaunchAgent (${LABEL})."
  exit 0
fi

JAVA_BIN=""
for candidate in \
  "${JAVA_HOME:-}/bin/java" \
  /opt/homebrew/opt/openjdk@21/bin/java \
  /opt/homebrew/opt/openjdk/bin/java \
  /usr/local/opt/openjdk@21/bin/java \
  /usr/local/opt/openjdk/bin/java \
  "$(command -v java || true)"; do
  if [ -n "$candidate" ] && [ -x "$candidate" ] && "$candidate" -version >/dev/null 2>&1; then
    ver="$("$candidate" -version 2>&1 | awk -F'"' '/version/{print $2}' | cut -d. -f1)"
    if [ -n "$ver" ] && [ "$ver" -ge 21 ] 2>/dev/null; then
      JAVA_BIN="$candidate"
      break
    fi
  fi
done
if [ -z "$JAVA_BIN" ]; then
  echo "ERROR: Java 21+ runtime not found. Install OpenJDK 21 (brew install openjdk@21)." >&2
  exit 1
fi

if [ ! -f "$JAR_PATH" ]; then
  if command -v mvn >/dev/null 2>&1; then
    echo "==> Building ${JAR_PATH}..."
    JAVA_HOME="$(cd "$(dirname "$JAVA_BIN")/.." && pwd)" mvn -f "${REPO_ROOT}/pom.xml" -q package -DskipTests
  else
    echo "ERROR: ${JAR_PATH} not found and Maven (mvn) is not installed." >&2
    exit 1
  fi
fi

echo "==> Building clickable ${APP_DIR}..."
rm -rf "$APP_DIR"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"
if [ -f "${REPO_ROOT}/src/main/resources/assets/hive.icns" ]; then
  cp "${REPO_ROOT}/src/main/resources/assets/hive.icns" "${APP_DIR}/Contents/Resources/Hive.icns"
fi

cat > "${APP_DIR}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>Hive</string>
  <key>CFBundleDisplayName</key>
  <string>Hive</string>
  <key>CFBundleIdentifier</key>
  <string>com.hive.app</string>
  <key>CFBundleVersion</key>
  <string>1.0.0</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0.0</string>
  <key>CFBundleExecutable</key>
  <string>Hive</string>
  <key>CFBundleIconFile</key>
  <string>Hive</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSUIElement</key>
  <true/>
</dict>
</plist>
EOF

cat > "${APP_DIR}/Contents/MacOS/Hive" <<EOF
#!/usr/bin/env bash
export PATH="/opt/homebrew/opt/openjdk@21/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
exec "${JAVA_BIN}" -Djava.awt.headless=true -jar "${JAR_PATH}" app
EOF
chmod +x "${APP_DIR}/Contents/MacOS/Hive"
touch "${APP_DIR}"

echo "==> Installing Aqua LaunchAgent (${PLIST_PATH})..."
mkdir -p "$HOME/Library/LaunchAgents" "$HOME/.hive/logs"
cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${JAVA_BIN}</string>
    <string>-Djava.awt.headless=true</string>
    <string>-jar</string>
    <string>${JAR_PATH}</string>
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
    <string>/opt/homebrew/opt/openjdk@21/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>HOME</key>
    <string>${HOME}</string>
  </dict>
  <key>StandardOutPath</key>
  <string>${HOME}/.hive/logs/satellite-launchd.log</string>
  <key>StandardErrorPath</key>
  <string>${HOME}/.hive/logs/satellite-launchd.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/${UID_NUM}" "$PLIST_PATH" 2>/dev/null || launchctl unload "$PLIST_PATH" 2>/dev/null || true
if ! launchctl bootstrap "gui/${UID_NUM}" "$PLIST_PATH" 2>/dev/null; then
  launchctl load -w "$PLIST_PATH"
fi

echo ""
echo "Done! Hive auto-starts on login and can be opened anytime from Spotlight -> Hive (/Applications/Hive.app)."

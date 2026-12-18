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
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1; pwd)"
JAR_PATH="${REPO_ROOT}/target/hive.jar"
UID_NUM="$(id -u)"

usage() {
  echo "Usage: $0 [--uninstall]"
}

UNINSTALL=0
for arg in "$@"; do
  case "$arg" in
    --uninstall) UNINSTALL=1 ;;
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

if [ "$UNINSTALL" -eq 1 ]; then
  launchctl bootout "gui/${UID_NUM}" "$PLIST_PATH" 2>/dev/null || launchctl unload -w "$PLIST_PATH" 2>/dev/null || true
  rm -f "$PLIST_PATH"
  rm -rf "$APP_DIR"
  echo "==> Uninstalled Hive.app and LaunchAgent (${LABEL})."
  exit 0
fi

java_major_version() {
  local java_bin="$1"
  local raw
  raw="$("$java_bin" -version 2>&1 | awk -F'"' '!/^Picked up / && /^[A-Za-z0-9_.-]+[ \t]+version "/{print $2; exit}')"
  if [ -z "$raw" ]; then
    return 1
  fi
  printf '%s\n' "$raw" | sed -E 's/^([0-9]+).*/\1/'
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

xml_escape() {
  printf '%s' "$1" | sed \
    -e 's/&/\&amp;/g' \
    -e 's/</\&lt;/g' \
    -e 's/>/\&gt;/g' \
    -e 's/"/\&quot;/g' \
    -e "s/'/\&apos;/g"
}

JAVA_BIN=""
JAVA_CANDIDATES=()
if [ -n "${JAVA_HOME:-}" ]; then
  JAVA_CANDIDATES+=("${JAVA_HOME%/}/bin/java")
fi
JAVA_CANDIDATES+=(
  /opt/homebrew/opt/openjdk@21/bin/java
  /opt/homebrew/opt/openjdk/bin/java
  /usr/local/opt/openjdk@21/bin/java
  /usr/local/opt/openjdk/bin/java
  "$(command -v java || true)"
)
for candidate in "${JAVA_CANDIDATES[@]}"; do
  if [ -n "$candidate" ] && [ -x "$candidate" ] && "$candidate" -version >/dev/null 2>&1; then
    ver="$(java_major_version "$candidate" || true)"
    if [[ "$ver" =~ ^[0-9]+$ ]] && [ "$ver" -ge 21 ]; then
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
    JAVA_HOME="$(resolve_java_home "$JAVA_BIN")" mvn -f "${REPO_ROOT}/pom.xml" -q package -DskipTests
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
  <string>3.0.0</string>
  <key>CFBundleShortVersionString</key>
  <string>3.0.0</string>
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

QUOTED_JAVA="$(printf '%q' "$JAVA_BIN")"
QUOTED_JAR="$(printf '%q' "$JAR_PATH")"
cat > "${APP_DIR}/Contents/MacOS/Hive" <<EOF
#!/usr/bin/env bash
export PATH="/opt/homebrew/opt/openjdk@21/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
exec ${QUOTED_JAVA} -Djava.awt.headless=true -jar ${QUOTED_JAR} app
EOF
chmod +x "${APP_DIR}/Contents/MacOS/Hive"
touch "${APP_DIR}"

XML_LABEL="$(xml_escape "$LABEL")"
XML_JAVA_BIN="$(xml_escape "$JAVA_BIN")"
XML_JAR_PATH="$(xml_escape "$JAR_PATH")"
XML_REPO_ROOT="$(xml_escape "$REPO_ROOT")"
XML_HOME="$(xml_escape "$HOME")"

echo "==> Installing Aqua LaunchAgent (${PLIST_PATH})..."
mkdir -p "$HOME/Library/LaunchAgents" "$HOME/.hive/logs"
cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${XML_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${XML_JAVA_BIN}</string>
    <string>-Djava.awt.headless=true</string>
    <string>-jar</string>
    <string>${XML_JAR_PATH}</string>
    <string>satellite</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${XML_REPO_ROOT}</string>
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
    <string>${XML_HOME}</string>
  </dict>
  <key>StandardOutPath</key>
  <string>${XML_HOME}/.hive/logs/satellite-launchd.log</string>
  <key>StandardErrorPath</key>
  <string>${XML_HOME}/.hive/logs/satellite-launchd.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/${UID_NUM}" "$PLIST_PATH" 2>/dev/null || launchctl unload "$PLIST_PATH" 2>/dev/null || true
if ! launchctl bootstrap "gui/${UID_NUM}" "$PLIST_PATH" 2>/dev/null; then
  launchctl load -w "$PLIST_PATH"
fi

echo ""
echo "Done! Hive auto-starts on login and can be opened anytime from Spotlight -> Hive (/Applications/Hive.app)."

#!/bin/zsh
set -euo pipefail

cd "$(dirname "$0")"

LABEL="com.autossh-desk.agent"
DOMAIN="gui/$(id -u)"
BIN_DIR="$HOME/.local/bin"
BIN="$BIN_DIR/autossh-desk"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG_DIR="$HOME/Library/Logs/AutoSSHDesk"

if [[ "$(uname -s)" != "Darwin" ]]; then
  print -u2 -- "install.sh 仅支持 macOS。"
  exit 1
fi

print -- "构建最新版本..."
./build.sh

print -- "安装可执行文件..."
mkdir -p "$BIN_DIR" "$LOG_DIR" "$(dirname "$PLIST")"
chmod 700 "$LOG_DIR"
install -m 755 dist/autossh-desk "$BIN"

temporary="$(mktemp "$PLIST.XXXXXX")"
trap 'rm -f "$temporary"' EXIT
cat > "$temporary" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${BIN}</string>
    <string>--foreground</string>
    <string>--no-browser</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${HOME}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>${LOG_DIR}/app.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR}/app.err.log</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>PYTHONUNBUFFERED</key>
    <string>1</string>
  </dict>
</dict>
</plist>
PLIST
plutil -lint "$temporary" >/dev/null
chmod 644 "$temporary"
mv "$temporary" "$PLIST"
trap - EXIT

print -- "停止现有服务..."
launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null || true
if ! "$BIN" stop; then
  print -u2 -- "无法停止现有 AutoSSH Desk 实例，部署中止。"
  exit 1
fi

print -- "加载 LaunchAgent..."
launchctl enable "$DOMAIN/$LABEL"
launchctl bootstrap "$DOMAIN" "$PLIST"

for attempt in {1..40}; do
  if status_output="$("$BIN" status 2>&1)"; then
    print -r -- "$status_output"
    print -r -- "日志目录: $LOG_DIR"
    print -r -- "部署完成。服务会在登录后自动启动。"
    exit 0
  fi
  sleep 0.5
done

print -u2 -- "服务未在 20 秒内就绪。查看日志: $LOG_DIR"
launchctl print "$DOMAIN/$LABEL" >&2 || true
exit 1

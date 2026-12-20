#!/bin/bash
# Set up security, Docker Desktop and Ollama logging for Wazuh on a Mac that already has the agent.
#   sudo bash install.sh [--user NAME] [--no-container-logs] [--uninstall]
# Copy this file and docker-logs.pl to the Mac together. Safe to run again.
set -euo pipefail
die() { echo "error: $*" >&2; exit 1; }
WHO=${SUDO_USER:-} OUTPUT= UNINSTALL=0
while [ $# -gt 0 ]; do case $1 in
  --user) [ $# -ge 2 ] || die "--user needs a name"; WHO=$2; shift ;;
  --no-container-logs) OUTPUT=--no-container-logs ;;
  --uninstall) UNINSTALL=1 ;;
  *) sed -n '2,4p' "$0"; exit 2 ;;
esac; shift; done
[ "$(uname)" = Darwin ] || die "this is for macOS; use linux/install.sh on Linux"
[ "$(id -u)" = 0 ] || die "run with sudo"
W=/Library/Ossec CONF=/Library/Ossec/etc/ossec.conf LOCAL=/Library/Ossec/etc/local_internal_options.conf
LABEL=com.wazuh.docker-logs PLIST=/Library/LaunchDaemons/com.wazuh.docker-logs.plist
APP="/Library/Application Support/wazuh-docker-logs" LOGS=/Library/Logs/wazuh-docker
BACKUP=/var/backups/wazuh-macos-$(date +%Y%m%d%H%M%S)
BEGIN='<!-- wazuh-ecs macos begin -->' END='<!-- wazuh-ecs macos end -->'
[ -f $CONF ] || die "install the Wazuh agent first"
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

stop_collector() {
  launchctl bootout system/$LABEL 2>/dev/null || return 0
  for _ in 1 2 3 4 5 6 7 8 9 10; do launchctl print system/$LABEL >/dev/null 2>&1 || return 0; sleep 0.5; done
}
# Everything this script adds sits between two markers, so running it again replaces it. Wazuh's
# own "macos" log entry is commented out while ours is there, and comes back on uninstall.
strip_ours() {
  perl -0pe 's/\Q'"$BEGIN"'\E.*?\Q'"$END"'\E\n?//s; s/<!-- wazuh-ecs stock (.*?) wazuh-ecs stock -->/$1/sg' "$CONF"
}
# Read the whole status first: with pipefail, "status | grep -q" fails when grep stops reading early
agent_ok() {
  local st; st=$($W/bin/wazuh-control status 2>/dev/null || true)
  [[ $st == *"wazuh-logcollector is running"* && $st == *"wazuh-agentd is running"* ]]
}
wait_agent() { for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do agent_ok && { sleep 3; agent_ok && return 0; }; sleep 2; done; return 1; }
apply() {  # new config file
  cmp -s "$1" $CONF && [ "${LOCAL_CHANGED:-0}" = 0 ] && { echo "wazuh: settings already current"; return; }
  mkdir -p -m 700 "$BACKUP"; cp -p $CONF "$BACKUP/"; cat "$1" > $CONF
  $W/bin/wazuh-control restart >/dev/null 2>&1 || true
  if ! wait_agent; then
    cat "$BACKUP/ossec.conf" > $CONF; $W/bin/wazuh-control restart >/dev/null 2>&1 || true
    grep -E 'ERROR|CRITICAL' $W/logs/ossec.log | tail -5 >&2 || true; die "the agent would not start with the new settings; put the old ones back"
  fi
  echo "wazuh: settings updated, agent restarted (backup: $BACKUP)"
}

if [ $UNINSTALL = 1 ]; then
  stop_collector; rm -f "$PLIST" "$APP/docker-logs.pl"; rmdir "$APP" 2>/dev/null || true
  strip_ours > "$TMP/conf"; apply "$TMP/conf"
  echo "Docker, Ollama and extra macOS collection are off. Collected files are still in $LOGS."; exit 0
fi

[ -n "$WHO" ] && [ "$WHO" != root ] && id "$WHO" >/dev/null 2>&1 || die "say which user runs Docker and Ollama: --user NAME"
HOMEDIR=$(dscl . -read "/Users/$WHO" NFSHomeDirectory | sed 's/^NFSHomeDirectory: //')
case $HOMEDIR in /*) ;; *) die "no home folder for $WHO" ;; esac

# ---------------------------------------------------------------- Docker Desktop
DOCKER=
for d in /usr/local/bin/docker /opt/homebrew/bin/docker /Applications/Docker.app/Contents/Resources/bin/docker; do [ -x $d ] && { DOCKER=$d; break; }; done
if [ -n "$DOCKER" ]; then
  [ -f "$HERE/docker-logs.pl" ] || die "copy docker-logs.pl next to this script"
  /usr/bin/perl -c "$HERE/docker-logs.pl" 2>/dev/null || die "docker-logs.pl is damaged"
  install -d -o root -g wheel -m 755 "$APP"; install -o root -g wheel -m 755 "$HERE/docker-logs.pl" "$APP/docker-logs.pl"
  install -d -o "$WHO" -g wheel -m 750 $LOGS
  # Runs as the Docker user, not root
  cat > "$TMP/plist" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>UserName</key><string>$WHO</string>
  <key>EnvironmentVariables</key><dict>
    <key>HOME</key><string>$HOMEDIR</string>
    <key>PATH</key><string>/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin</string>
  </dict>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/perl</string><string>$APP/docker-logs.pl</string><string>$LOGS</string><string>$DOCKER</string>${OUTPUT:+<string>$OUTPUT</string>}
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>$LOGS/collector.err</string>
</dict></plist>
PLIST_EOF
  plutil -lint -s "$TMP/plist" || die "bad service file"
  stop_collector; install -o root -g wheel -m 644 "$TMP/plist" "$PLIST"
  launchctl bootstrap system "$PLIST"; sleep 2
  [[ $(launchctl print system/$LABEL 2>/dev/null || true) == *'state = running'* ]] || die "the Docker collector did not start, see $LOGS/collector.err"
  echo "docker: collecting container activity${OUTPUT:+ (not container output)}"
else echo "docker: not installed, skipping"; fi

# ---------------------------------------------------------------- Wazuh
file() { printf '  <localfile>\n    <log_format>%s</log_format>\n    <location>%s</location>\n%s  </localfile>\n' "$1" "$2" "${3:-}"; }
{
  echo "$BEGIN"; echo "<ossec_config>"
  # Logins, sudo, screen lock, privacy permissions, screen sharing, package installs
  cat <<'QUERY_EOF'
  <localfile>
    <location>macos</location>
    <log_format>macos</log_format>
    <query type="log" level="info">(process == "sudo" AND eventMessage CONTAINS "COMMAND=") OR (process BEGINSWITH "sshd" AND (eventMessage BEGINSWITH "Accepted " OR eventMessage BEGINSWITH "Failed " OR eventMessage BEGINSWITH "Invalid user " OR eventMessage BEGINSWITH "Disconnected from " OR eventMessage CONTAINS "maximum authentication attempts")) OR (process == "sessionlogoutd" AND eventMessage CONTAINS "logout is complete.") OR (process == "loginwindow" AND eventMessage CONTAINS "sendBSDNotification" AND (eventMessage CONTAINS "screenIsLocked" OR eventMessage CONTAINS "screenIsUnlocked" OR eventMessage CONTAINS "sessionDidLogin")) OR (process == "tccd" AND eventMessage CONTAINS "Update Access Record") OR (process == "screensharingd" AND eventMessage CONTAINS "Authentication:") OR (process == "installd" AND eventMessage BEGINSWITH "Installed ")</query>
  </localfile>
QUERY_EOF
  if [ -n "$DOCKER" ]; then
    file json $LOGS/events.log
    [ -n "$OUTPUT" ] || file json "$LOGS/containers/*/*-json.log"
  fi
  if [ -d "$HOMEDIR/.ollama/logs" ]; then
    # Requests and server messages. Leaves out model-engine chatter and successful local status polls.
    file syslog "$HOMEDIR/.ollama/logs/server.log" '    <restrict type="PCRE2">^\[GIN\]|^time=|(?i)\b(error|panic|fatal)\b</restrict>
    <ignore type="PCRE2">\| 200 \|.*\| +(127\.0\.0\.1|::1) \| GET +"/api/(tags|ps|version)"</ignore>
'
  fi
  echo "  <syscheck>"
  echo "    <directories check_all=\"yes\">/Library/LaunchDaemons,/Library/LaunchAgents,$HOMEDIR/Library/LaunchAgents</directories>"
  echo "  </syscheck>"
  echo "</ossec_config>"; echo "$END"
} > "$TMP/ours"
strip_ours | perl -0pe 's{<localfile>(?:(?!</localfile>).)*<location>macos</location>.*?</localfile>}{<!-- wazuh-ecs stock $& wazuh-ecs stock -->}sg' > "$TMP/conf"
cat "$TMP/ours" >> "$TMP/conf"
[ ! -d "$HOMEDIR/.ollama/logs" ] || echo "ollama: reading $HOMEDIR/.ollama/logs/server.log"
LOCAL_CHANGED=0
if [ -n "$DOCKER" ] && ! grep -qs '^logcollector.vcheck_files=' $LOCAL; then
  mkdir -p -m 700 "$BACKUP"; [ ! -e $LOCAL ] || cp -p $LOCAL "$BACKUP/"
  printf '\n# Find new container logs quickly\nlogcollector.vcheck_files=5\n' >> $LOCAL; LOCAL_CHANGED=1
fi
apply "$TMP/conf"
echo "done on $(hostname)"

#!/bin/bash
# Set up auditd (Neo23x0 rules) and snoopy command logging on a Debian/Ubuntu Wazuh host.
#
#   sudo linux/install.sh [--no-audit] [--no-snoopy]
#
# NOTE: both record full command lines, including any password typed as an argument.
# snoopy is loaded into every process through /etc/ld.so.preload. Try a staging host first.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l

# Pinned, so an upstream change is never applied without review
RULES_COMMIT=6111069472c26c4120002933b67cef9855dfbad5
RULES_SHA256=922b43e7b7c4ce386749a0e63c3a228a13854277de2ef092eddb536a8fa4142e
RULES_URL=https://raw.githubusercontent.com/Neo23x0/auditd/$RULES_COMMIT/audit.rules

AUDIT=1 SNOOPY=1
for a in "$@"; do case $a in
  --no-audit) AUDIT=0 ;; --no-snoopy) SNOOPY=0 ;;
  *) echo "usage: $0 [--no-audit] [--no-snoopy]" >&2; exit 2 ;;
esac; done
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
OSSEC=/var/ossec/etc/ossec.conf
[ -f $OSSEC ] || { echo "install the Wazuh agent or manager first" >&2; exit 1; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
STAMP=$(date +%Y%m%d%H%M%S)
keep() { if [ -e "$1" ]; then cp -p "$1" "$1.bak-$STAMP"; fi; }

if [ $AUDIT = 1 ]; then
  if command -v curl >/dev/null; then curl -fsS -m 30 -o "$TMP/rules" "$RULES_URL"; else wget -q -T 30 -O "$TMP/rules" "$RULES_URL"; fi
  echo "$RULES_SHA256  $TMP/rules" | sha256sum -c --quiet -
  apt-get install -y -q auditd >/dev/null
  install -m 640 "$HERE/10-wazuh-exclusions.rules" /etc/audit/rules.d/10-wazuh-exclusions.rules
  install -m 640 "$TMP/rules" /etc/audit/rules.d/50-neo23x0.rules
  systemctl enable --now auditd >/dev/null 2>&1
  # Starting auditd can load rules in the background. Let that finish: two loads at once
  # interleave, and the exclusions then land after the rules they must come before.
  systemctl start audit-rules.service >/dev/null 2>&1 || true
  augenrules --load >"$TMP/load" 2>&1 || true   # rules for paths this host lacks are skipped
  auditctl -l > "$TMP/loaded"
  n=$(grep -c '^-' "$TMP/loaded" || true)
  [ "$n" -ge 100 ] || { echo "only $n audit rules loaded:" >&2; tail -20 "$TMP/load" >&2; exit 1; }
  skip=$(grep -n -m1 'exe=/var/ossec/bin/wazuh-syscheckd' "$TMP/loaded" | cut -d: -f1 || true)
  sock=$(grep -n -m1 'key=network_socket_created' "$TMP/loaded" | cut -d: -f1 || true)
  [ -n "$skip" ] && [ -n "$sock" ] && [ "$skip" -lt "$sock" ] || { echo "audit exclusions missing or loaded too late (exclusion at ${skip:-none}, socket rule at ${sock:-none})" >&2; exit 1; }
  echo "auditd: $n rules loaded"
fi

if [ $SNOOPY = 1 ]; then
  apt-get install -y -q snoopy >/dev/null   # does not touch ld.so.preload by itself
  LIB=$(dpkg -L snoopy | grep -m1 -E '/libsnoopy\.so$' || dpkg -L snoopy | grep -m1 -E '/libsnoopy\.so')
  if grep -qE '^\s*output\s*=\s*"?syslog' "$HERE/snoopy.ini"; then echo "refusing: output = syslog can hang a systemd host at boot" >&2; exit 1; fi
  keep /etc/snoopy.ini
  install -m 644 "$HERE/snoopy.ini" /etc/snoopy.ini
  # Prove it on one process before turning it on everywhere
  MARK=snoopy-selftest-$STAMP
  LD_PRELOAD=$LIB /bin/sh -c "exec /bin/echo $MARK" >/dev/null
  sleep 2
  journalctl -t snoopy --since -1min --no-pager 2>/dev/null | grep -q "cmdline=/bin/echo $MARK" || { echo "snoopy self-test did not reach the journal; not enabling it" >&2; exit 1; }
  if ! grep -qsF "$LIB" /etc/ld.so.preload; then
    keep /etc/ld.so.preload
    { cat /etc/ld.so.preload 2>/dev/null || true; echo "$LIB"; } > "$TMP/preload"
    install -m 644 "$TMP/preload" /etc/ld.so.preload.new && mv /etc/ld.so.preload.new /etc/ld.so.preload
    if ! { /bin/true && /bin/ls / >/dev/null && [ -z "$(/bin/true 2>&1)" ]; }; then
      if [ -e "/etc/ld.so.preload.bak-$STAMP" ]; then mv "/etc/ld.so.preload.bak-$STAMP" /etc/ld.so.preload; else rm -f /etc/ld.so.preload; fi
      echo "snoopy broke a basic command; rolled back" >&2; exit 1
    fi
  fi
  echo "snoopy: logging through $LIB"
fi

# Make the Wazuh agent/manager read both sources
add() { printf '\n<ossec_config>\n  <localfile>\n    <log_format>%s</log_format>\n    <location>%s</location>\n  </localfile>\n</ossec_config>\n' "$1" "$2" >> $OSSEC; CHANGED=1; }
CHANGED=0; cp -p $OSSEC "$TMP/ossec.conf"
[ $AUDIT = 0 ] || grep -q '<location>/var/log/audit/audit.log</location>' $OSSEC || add audit /var/log/audit/audit.log
[ $SNOOPY = 0 ] || grep -q '<log_format>journald</log_format>' $OSSEC || add journald journald
if [ $CHANGED = 1 ]; then
  cp -p "$TMP/ossec.conf" "$OSSEC.bak-$STAMP"
  if systemctl list-unit-files wazuh-manager.service 2>/dev/null | grep -q wazuh-manager; then U=wazuh-manager; else U=wazuh-agent; fi
  systemctl restart $U && echo "$U: restarted with the new log sources"
fi

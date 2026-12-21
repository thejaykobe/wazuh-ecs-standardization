#!/bin/bash
# Set up auditd and snoopy command logging on a Debian/Ubuntu/Proxmox host that already has
# a Wazuh agent (or manager), and make Wazuh read both. Self-contained; safe to run again.
#
#   sudo bash install.sh                  auditd + snoopy (Proxmox hosts: auditd only)
#   sudo bash install.sh --no-snoopy      auditd only
#   sudo bash install.sh --with-snoopy    include snoopy on a Proxmox host too
#   sudo bash install.sh --replace-rules  replace audit rules this host already has (backed up)
#   sudo bash install.sh --no-container-logs  on a Docker host, skip what containers print
#   sudo bash install.sh --uninstall      turn everything off again
#
# On Docker hosts it also collects container activity (docker events) and container output.
#
# Both tools record full command lines, INCLUDING PASSWORDS typed as arguments.
# snoopy is loaded into every process through /etc/ld.so.preload.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l

die() { echo "ERROR: $*" >&2; exit 1; }
SNOOPY=auto REPLACE=0 UNINSTALL=0 CONTAINER_LOGS=1
for a in "$@"; do case $a in
  --no-snoopy) SNOOPY=0 ;; --with-snoopy) SNOOPY=1 ;;
  --no-container-logs) CONTAINER_LOGS=0 ;;
  --replace-rules) REPLACE=1 ;; --uninstall) UNINSTALL=1 ;;
  *) die "unknown option $a" ;;
esac; done

[ "$(id -u)" = 0 ] || die "run as root"
command -v apt-get >/dev/null || die "this script only supports Debian, Ubuntu and Proxmox"
OSSEC=/var/ossec/etc/ossec.conf RULES_DIR=/etc/audit/rules.d RULES=/etc/audit/rules.d/50-wazuh-ecs.rules
EVENTS_UNIT=/etc/systemd/system/docker-events.service
PRELOAD=/etc/ld.so.preload STAMP=$(date +%Y%m%d%H%M%S)
BACKUP=/var/backups/wazuh-linux-$STAMP
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
keep() { if [ -e "$1" ]; then mkdir -p -m 700 "$BACKUP"; cp -p "$1" "$BACKUP/"; fi; }
# Replace the file in one step: every new process reads it
write_preload() { if [ -s "$1" ]; then install -m 644 "$1" $PRELOAD.new; mv $PRELOAD.new $PRELOAD; else rm -f $PRELOAD; fi; }

if [ $UNINSTALL = 1 ]; then
  if [ -e $PRELOAD ]; then keep $PRELOAD; grep -v '/libsnoopy\.so' $PRELOAD > "$TMP/p" || true; write_preload "$TMP/p"; fi
  if [ -e $RULES ]; then keep $RULES; rm -f $RULES; augenrules --load >/dev/null 2>&1 || true; fi
  if [ -e $EVENTS_UNIT ]; then systemctl disable --now docker-events.service >/dev/null 2>&1 || true; rm -f $EVENTS_UNIT; systemctl daemon-reload; fi
  systemctl unmask systemd-journald-audit.socket >/dev/null 2>&1 || true
  echo "snoopy, the audit rules and Docker event collection are off. Packages and Wazuh settings were left in place."
  exit 0
fi

[ -f $OSSEC ] || die "install the Wazuh agent first"
if [ $SNOOPY = auto ]; then
  if command -v pveversion >/dev/null; then SNOOPY=0; echo "Proxmox host: skipping snoopy (--with-snoopy to include it)"; else SNOOPY=1; fi
fi
apt-get update -q >/dev/null 2>&1 || echo "note: apt-get update had errors, continuing"

# ---------------------------------------------------------------- auditd
cat > "$TMP/rules" <<'RULES_EOF'
## Wazuh Linux audit rules: https://github.com/thejaykobe/wazuh-ecs-standardization
## A quiet subset in the style of Neo23x0/auditd, using its key names. Socket rules are left out on
## purpose: they were over 80% of audit volume on a file server and said very little.
-D
-b 8192
-f 1
## Skip rules for paths this host does not have
-i

## Commands run in a login session (SSH, console, sudo, cron). auid survives sudo and su.
-a always,exit -F arch=b64 -S execve,execveat -F auid!=unset -k process_creation
-a always,exit -F arch=b32 -S execve,execveat -F auid!=unset -k process_creation

## Accounts, sudo, PAM
-w /etc/passwd -p wa -k etcpasswd
-w /etc/shadow -p wa -k etcpasswd
-w /etc/nsswitch.conf -p wa -k etcpasswd
-w /etc/group -p wa -k etcgroup
-w /etc/gshadow -p wa -k etcgroup
-w /etc/sudoers -p wa -k actions
-w /etc/sudoers.d/ -p wa -k actions
-w /etc/pam.d/ -p wa -k pam
-w /etc/security/ -p wa -k pam

## Remote access
-w /etc/ssh/ -p wa -k sshd
-w /root/.ssh/ -p wa -k rootkey

## Ways to survive a reboot
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /etc/cron.hourly/ -p wa -k cron
-w /etc/cron.daily/ -p wa -k cron
-w /etc/cron.weekly/ -p wa -k cron
-w /etc/cron.monthly/ -p wa -k cron
-w /var/spool/cron/ -p wa -k cron
-w /etc/systemd/ -p wa -k systemd
-w /usr/local/lib/systemd/ -p wa -k systemd
-w /etc/rc.local -p wa -k init
-w /etc/init.d/ -p wa -k init
-w /etc/profile -p wa -k shell_profiles
-w /etc/profile.d/ -p wa -k shell_profiles
-w /etc/ld.so.preload -p wa -k systemwide_preloads
-w /etc/ld.so.conf -p wa -k libpath
-w /etc/ld.so.conf.d/ -p wa -k libpath

## Auditing itself
-w /etc/audit/ -p wa -k auditconfig
-w /etc/libaudit.conf -p wa -k auditconfig

## Kernel: modules, kexec, attaching to other processes
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -F auid!=unset -k modules
-a always,exit -F arch=b64 -S kexec_load,kexec_file_load -k KEXEC
-a always,exit -F arch=b64 -S ptrace -F auid!=unset -k tracing

## Network and package settings
-w /etc/hosts -p wa -k network_modifications
-w /etc/hostname -p wa -k network_modifications
-w /etc/netplan/ -p wa -k network_modifications
-w /etc/network/ -p wa -k network_modifications
-w /etc/apt/ -p wa -k software_mgmt

## DNS servers (whichever of these the host has)
-w /etc/bind/ -p wa -k dns
-w /etc/unbound/ -p wa -k dns
-w /etc/dnsmasq.conf -p wa -k dns
-w /etc/dnsmasq.d/ -p wa -k dns
-w /etc/pihole/ -p wa -k dns

## People being refused access to files
-a always,exit -F arch=b64 -S open,openat,openat2,creat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k file_access
-a always,exit -F arch=b64 -S open,openat,openat2,creat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k file_access
RULES_EOF

apt-get install -y -q auditd >"$TMP/apt" 2>&1 || { tail "$TMP/apt" >&2; die "could not install auditd"; }
# Some releases also copy every audit event into the journal. Wazuh would read each one twice,
# and the journal copy does not parse.
if systemctl is-active --quiet systemd-journald-audit.socket || systemctl is-enabled --quiet systemd-journald-audit.socket 2>/dev/null; then
  systemctl mask --now systemd-journald-audit.socket >/dev/null 2>&1
  systemctl restart systemd-journald
  echo "auditd: stopped the duplicate copy in the system journal"
fi
# Files an earlier version of this script installed
for f in 10-wazuh-exclusions.rules 50-neo23x0.rules; do if [ -e "$RULES_DIR/$f" ]; then keep "$RULES_DIR/$f"; rm -f "$RULES_DIR/$f"; fi; done
OTHER=$(grep -lE '^[[:space:]]*-[aAw][[:space:]]' $RULES_DIR/*.rules 2>/dev/null | grep -vxF "$RULES" || true)
if [ -n "$OTHER" ] && [ $REPLACE = 1 ]; then
  for f in $OTHER; do keep "$f"; rm -f "$f"; done; OTHER=
fi
if [ -n "$OTHER" ]; then
  echo "auditd: this host already has its own rules, left unchanged:"; printf '  %s\n' $OTHER
  echo "  (run again with --replace-rules to use this script's rules instead)"
else
  install -m 640 "$TMP/rules" $RULES
  systemctl enable --now auditd >/dev/null 2>&1 || die "auditd did not start"
  # Starting auditd can load rules in the background; let that finish so two loads don't interleave
  systemctl start audit-rules.service >/dev/null 2>&1 || true
  if auditctl -s | grep -q '^enabled 2'; then
    echo "auditd: rules are locked until reboot; the new ones load at the next boot"
  else
    augenrules --load >"$TMP/load" 2>&1 || true   # rules for paths this host lacks are skipped
    auditctl -l > "$TMP/loaded"
    grep -q 'key=process_creation' "$TMP/loaded" && grep -qE '(key=|-k )etcpasswd' "$TMP/loaded" || { tail -20 "$TMP/load" >&2; die "audit rules did not load"; }
    echo "auditd: $(grep -c '^-' "$TMP/loaded") rules loaded"
  fi
fi

# ---------------------------------------------------------------- snoopy
if [ $SNOOPY = 1 ]; then
  cat > "$TMP/snoopy.ini" <<'SNOOPY_EOF'
; Snoopy Logger configuration
; Deployed to /etc/snoopy.ini on Linux hosts.
; Logs every execve() to syslog so Wazuh can pick it up from the journal
; (or /var/log/auth.log, /var/log/secure on hosts without it).
;
; Docs: https://github.com/a2o/snoopy/blob/master/etc/snoopy.ini

[snoopy]

; Where to send log messages. "devlog" writes to /dev/log, so messages reach
; journald/rsyslog, which is what the Wazuh agent reads.
; NEVER use "syslog" here: on systemd hosts it can hang the machine at boot
; (snoopy's own warning), and Debian/Ubuntu builds leave it out.
output = devlog

; Syslog facility/level/ident. authpriv keeps command logs alongside other
; auth events, which is where Wazuh's default localfile config already looks.
syslog_facility = LOG_AUTHPRIV
syslog_level    = LOG_INFO
syslog_ident    = snoopy

; Message layout. Keep the key:value shape — it is what the Wazuh decoder
; parses. Add or remove datasources here and update the decoder to match.
message_format = "[%{datetime}] %{hostname} snoopy: uid=%{uid} pid=%{pid} currentdir=%{cwd} suser=%{login} duser=%{tty_username} domain=%{domain} ppid=%{ppid} cmdline=%{cmdline}"

; Snoopy's own internal errors (not command logs). Enable while debugging a
; rollout ("yes"), then set back to "no".
error_logging = no

; Filter chain — empty means log every command.
; Examples:
;   exclude_uid:0            ; skip root
;   only_uid:1000,1001       ; log only these users
;   exclude_spawns_of:cron   ; skip anything cron launches
filter_chain = ""
SNOOPY_EOF
  apt-get install -y -q snoopy >"$TMP/apt" 2>&1 || { tail "$TMP/apt" >&2; die "could not install snoopy"; }
  LIB=$(dpkg -L snoopy | grep -m1 -E '/libsnoopy\.so$' || dpkg -L snoopy | grep -m1 -E '/libsnoopy\.so') || die "libsnoopy.so not found"
  keep /etc/snoopy.ini
  install -m 644 "$TMP/snoopy.ini" /etc/snoopy.ini
  # Prove it on one process before turning it on for every process
  MARK=snoopy-selftest-$STAMP
  LD_PRELOAD=$LIB /bin/sh -c "exec /bin/echo $MARK" >/dev/null
  sleep 2
  journalctl -t snoopy --since -1min --no-pager 2>/dev/null | grep "cmdline=/bin/echo $MARK" >/dev/null || die "snoopy self-test did not reach the journal; not enabled"
  if ! grep -qsxF "$LIB" $PRELOAD; then
    keep $PRELOAD
    cat $PRELOAD > "$TMP/before" 2>/dev/null || : > "$TMP/before"
    { cat "$TMP/before"; echo "$LIB"; } > "$TMP/after"
    write_preload "$TMP/after"
    if [ -n "$(/bin/true 2>&1 || echo failed)" ] || ! /bin/ls / >/dev/null 2>&1 || { [ -x /usr/sbin/sshd ] && ! /usr/sbin/sshd -t 2>/dev/null; }; then
      write_preload "$TMP/before"; die "a basic command failed with snoopy loaded; rolled back"
    fi
  fi
  echo "snoopy: on"
fi

# ---------------------------------------------------------------- Docker
DOCKER_LOGS=
if command -v docker >/dev/null && ROOT=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null) && [ -n "$ROOT" ]; then
  # A plain service instead of Wazuh's docker-listener, whose Python library is too old for
  # current Docker versions on many distributions
  cat > $EVENTS_UNIT <<UNIT_EOF
[Unit]
Description=Stream Docker events to the journal for Wazuh
After=docker.service
PartOf=docker.service

[Service]
ExecStart=$(command -v docker) events --format '{"integration":"docker","docker":{{json .}}}'
SyslogIdentifier=docker-events
Restart=always
RestartSec=5

[Install]
WantedBy=docker.service
UNIT_EOF
  systemctl daemon-reload
  systemctl enable docker-events.service >/dev/null 2>&1
  systemctl restart docker-events.service
  sleep 1; systemctl is-active --quiet docker-events.service || die "docker-events.service did not start"
  echo "docker: collecting container activity"
  [ $CONTAINER_LOGS = 0 ] || DOCKER_LOGS="$ROOT/containers/*/*-json.log"
fi

# ---------------------------------------------------------------- Wazuh
CHANGED=0; cp -p $OSSEC "$TMP/ossec.conf"
add() { printf '\n<ossec_config>\n  <localfile>\n    <log_format>%s</log_format>\n    <location>%s</location>\n  </localfile>\n</ossec_config>\n' "$1" "$2" >> $OSSEC; CHANGED=1; echo "wazuh: now reading $2"; }
grep -q '<location>/var/log/audit/audit.log</location>' $OSSEC || add audit /var/log/audit/audit.log
grep -q '<log_format>journald</log_format>' $OSSEC || add journald journald   # snoopy, SSH logins, sudo
# fail2ban logs bans to its own file, not the journal
F2B_LOG=$(fail2ban-client get logtarget 2>/dev/null | sed -n 's/^`- //p')
case "$F2B_LOG" in /*) grep -qF "<location>$F2B_LOG</location>" $OSSEC || add syslog "$F2B_LOG" ;; esac
[ -z "$DOCKER_LOGS" ] || grep -qF "<location>$DOCKER_LOGS</location>" $OSSEC || add json "$DOCKER_LOGS"
# Wazuh looks for new files every 64s and starts at their end, so by default the first minute of
# every new container's output is lost
LOCAL=/var/ossec/etc/local_internal_options.conf
if [ -n "$DOCKER_LOGS" ] && ! grep -qs '^logcollector.vcheck_files=' $LOCAL; then
  keep $LOCAL; printf '\n# Find new container logs quickly\nlogcollector.vcheck_files=5\n' >> $LOCAL; CHANGED=1
fi
if [ -e /var/ossec/bin/wazuh-analysisd ]; then UNIT=wazuh-manager; else UNIT=wazuh-agent; fi
if [ $CHANGED = 1 ]; then
  mkdir -p -m 700 "$BACKUP"; cp -p "$TMP/ossec.conf" "$BACKUP/"
  if ! systemctl restart $UNIT; then
    cat "$TMP/ossec.conf" > $OSSEC; systemctl restart $UNIT || true
    die "$UNIT would not start with the new settings; put the old ones back"
  fi
fi
systemctl is-active --quiet $UNIT || die "$UNIT is not running"
[ ! -d "$BACKUP" ] || echo "backups: $BACKUP"
echo "done on $(hostname)"

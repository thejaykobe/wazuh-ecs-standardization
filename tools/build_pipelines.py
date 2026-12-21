#!/usr/bin/env python3
"""
Build the main Filebeat ingest pipelines (alerts + archives) from Wazuh's stock ones.

  python3 tools/build_pipelines.py [upstream/wazuh-4.14]

Takes upstream/<version>/{alerts,archives}-pipeline.json (copied from
/usr/share/filebeat/module/wazuh/<alerts|archives>/ingest/pipeline.json) and writes
  advanced/filebeat-7.10.2-wazuh-alerts-pipeline
  advanced/filebeat-7.10.2-wazuh-archives-pipeline

Changes to stock:
  1. Filebeat metadata removes (event, host, tags, ...) run BEFORE the sub-pipelines, so the
     ECS event.*, host.* and tags they write aren't deleted again.
  2. Routes each log source to its ECS sub-pipeline (SUB_PIPELINES below).
  3. alerts only: full_log is removed at the end (archives keep it as the raw event).
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DESC = "Wazuh {kind} pipeline - updated by thejaykobe https://github.com/thejaykobe/wazuh-ecs-standardization"

SUB_PIPELINES = [
    ("ctx.decoder?.name == 'auditd'", "wazuh-auditd"),
    ("ctx.decoder?.name == 'windows_eventchannel'", "wazuh-windows"),
    ("ctx.decoder?.name == 'wazuh'", "wazuh-wazuh"),
    ("ctx.predecoder?.program_name == 'snoopy'", "wazuh-snoopy"),
    ("ctx.decoder?.name == 'unifi-cef'", "wazuh-unifi"),
    ("ctx.decoder?.name == 'unifi-fw'", "wazuh-unifi-firewall"),
    ("ctx.decoder?.name == 'unifi-device'", "wazuh-unifi-device"),
    ("ctx.decoder?.name == 'docker' || ctx.data?.integration == 'docker' || "
     "(ctx.location != null && ctx.location.contains('/containers/') && ctx.location.endsWith('-json.log'))", "wazuh-docker"),
    ("ctx.decoder?.name == 'ollama-access' || ctx.decoder?.name == 'ollama-log' || "
     "(ctx.location != null && ctx.location.contains('/.ollama/logs/'))", "wazuh-ollama"),
    ("ctx.location == 'macos'", "wazuh-macos"),
    ("ctx.location != 'macos' && ['sshd', 'sudo', 'pam', 'su'].contains(ctx.decoder?.name)", "wazuh-auth"),
    ("ctx.decoder?.name == 'dnsmasq-dhcp'", "wazuh-dhcp"),
    ("ctx.decoder?.name == 'bind-dns'", "wazuh-bind"),
    ("ctx.decoder?.name == 'unifi-console'", "wazuh-unifi-console"),
    ("ctx.decoder?.name == 'fail2ban'", "wazuh-fail2ban"),
    ("ctx.decoder?.name == 'neuvector'", "wazuh-neuvector"),
    # Keep last: everything the pipelines above didn't handle
    ("ctx.event?.module == null && ctx.message == null", "wazuh-syslog"),
]


def build(stock, kind):
    procs = stock["processors"]
    removes = [p for p in procs if "remove" in p]
    others = [p for p in procs if "remove" not in p]
    routing = [{"pipeline": {"if": cond, "name": name, "ignore_failure": True}} for cond, name in SUB_PIPELINES]
    tail = []
    if kind == "alerts":
        tail.append({"remove": {"field": "full_log", "ignore_missing": True, "ignore_failure": True}})
    return {"description": DESC.format(kind=kind), "processors": others + removes + routing + tail}


def main():
    up = ROOT / (sys.argv[1] if len(sys.argv) > 1 else "upstream/wazuh-4.14")
    for kind in ("alerts", "archives"):
        stock = json.loads((up / f"{kind}-pipeline.json").read_text())
        out = ROOT / "advanced" / f"filebeat-7.10.2-wazuh-{kind}-pipeline"
        out.write_text(json.dumps(build(stock, kind), indent=2) + "\n")
        print(f"wrote {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

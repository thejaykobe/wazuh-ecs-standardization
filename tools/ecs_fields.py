#!/usr/bin/env python3
"""
ECS field tooling for wazuh-ecs-standardization.

Uses Elastic's ECS field list (generated/csv/fields.csv) as the source of truth:
  https://github.com/elastic/ecs/blob/main/generated/csv/fields.csv

  python3 tools/ecs_fields.py fetch       # download fields.csv to tools/ecs/fields.csv
  python3 tools/ecs_fields.py validate    # every field the pipelines write: ECS or a known custom namespace?
  python3 tools/ecs_fields.py template    # write ecs-template.json: typed mappings for every ECS field used

ecs-template.json is a legacy index template with a higher "order" than Wazuh's stock
template, so it adds ECS types (ip, long, date ...) on top of it without replacing it.
"""
import csv
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSV_URL = "https://raw.githubusercontent.com/elastic/ecs/main/generated/csv/fields.csv"
CSV_PATH = ROOT / "tools" / "ecs" / "fields.csv"
TEMPLATE_OUT = ROOT / "ecs-template.json"
PIPELINES = [ROOT / "ingest-template.json", *sorted((ROOT / "advanced").glob("*"))]

# Fields that are not ECS but are allowed on purpose (Wazuh's own model, or documented custom namespaces).
CUSTOM_PREFIXES = (
    "data.", "rule.", "decoder.", "predecoder.", "manager.", "agent.", "cluster.", "syscheck.",
    "GeoLocation", "location", "full_log", "previous_output", "previous_log", "timestamp", "id",
    "input.", "docker.", "ollama.", "macos.", "bind.", "unifi.", "unifi_kv", "tags", "neuvector.",
    "winlog.",  # not core ECS, but the namespace Elastic's own Windows integrations use
)

# ECS type -> OpenSearch (Wazuh indexer) type
TYPE_MAP = {
    "constant_keyword": "keyword",
    "wildcard": "keyword",
    "match_only_text": "text",
    "flattened": "flat_object",
}


def load_ecs():
    if not CSV_PATH.exists():
        fetch()
    with CSV_PATH.open(newline="") as f:
        return {row["Field"]: row for row in csv.DictReader(f)}


def fetch():
    CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(CSV_URL, timeout=30) as r:
        CSV_PATH.write_bytes(r.read())
    with CSV_PATH.open(newline="") as f:
        rows = list(csv.DictReader(f))
    print(f"fetched {len(rows)} ECS fields (ECS {rows[0]['ECS_Version']}) -> {CSV_PATH.relative_to(ROOT)}")


SCRIPT_ASSIGN = re.compile(r"ctx((?:\.[A-Za-z_@][A-Za-z0-9_]*)+)\s*=(?!=)")


def written_fields(pipeline_path):
    """Fields a pipeline writes: rename/set/convert/date/geoip/... targets and ctx.x = ... in scripts."""
    out = set()
    data = json.loads(pipeline_path.read_text())

    def walk(procs):
        for proc in procs:
            for kind, cfg in proc.items():
                if not isinstance(cfg, dict):
                    continue
                if kind in ("rename", "convert", "date", "geoip", "dissect", "grok", "kv", "json", "user_agent"):
                    t = cfg.get("target_field")
                    if t:
                        out.add(t)
                if kind in ("set", "lowercase", "uppercase", "append"):
                    if cfg.get("field"):
                        out.add(cfg["field"])
                if kind == "grok":
                    for pat in cfg.get("patterns", []):
                        out.update(re.findall(r"%\{[A-Z0-9_]+:([^}:]+)", pat))
                if kind == "dissect":
                    for f in re.findall(r"%\{([^}]*)\}", cfg.get("pattern", "")):
                        f = f.lstrip("+?*&").replace("->", "").split("/")[0]
                        if f:
                            out.add(f)
                if kind == "script":
                    for m in SCRIPT_ASSIGN.finditer(cfg.get("source", "")):
                        out.add(m.group(1).lstrip("."))
                if "on_failure" in cfg:
                    walk(cfg["on_failure"])

    walk(data.get("processors", []))
    return {f for f in out if f and not f.startswith("_")}


def is_custom(field):
    return any(field == p.rstrip(".") or field.startswith(p) for p in CUSTOM_PREFIXES)


def validate():
    ecs = load_ecs()
    ecs_objects = {f.rsplit(".", 1)[0] for f in ecs if "." in f}
    bad = 0
    for p in PIPELINES:
        fields = written_fields(p)
        problems = sorted(f for f in fields if f not in ecs and f not in ecs_objects and not is_custom(f))
        n_ecs = sum(1 for f in fields if f in ecs)
        print(f"{p.relative_to(ROOT)}: {len(fields)} fields written, {n_ecs} ECS"
              + (f", {len(problems)} NOT ECS:" if problems else ""))
        for f in problems:
            print(f"    - {f}")
        bad += len(problems)
    print("OK" if not bad else f"{bad} field(s) are neither ECS nor a known custom namespace")
    return 1 if bad else 0


def template():
    ecs = load_ecs()
    used = set()
    for p in PIPELINES:
        used |= {f for f in written_fields(p) if f in ecs}

    props = {}
    for field in sorted(used):
        row = ecs[field]
        es_type = TYPE_MAP.get(row["Type"], row["Type"])
        if es_type in ("object", "nested"):
            continue
        mapping = {"type": es_type}
        if es_type == "keyword":
            mapping["ignore_above"] = 1024
        if es_type == "scaled_float":
            mapping["scaling_factor"] = 1000
        node = props
        parts = field.split(".")
        for part in parts[:-1]:
            # Explicit "object" so this template wins the legacy-template merge
            # where Wazuh's stock template maps the same name as a leaf
            # (e.g. stock `host` is keyword; ECS host.* is an object).
            node = node.setdefault(part, {"type": "object", "properties": {}})["properties"]
        node[parts[-1]] = mapping

    # Not ECS. Text, so that phrases can be searched; .keyword for exact matches and charts.
    props.setdefault("docker", {"type": "object", "properties": {}})["properties"]["prompt"] = {
        "type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 8000}}}

    tpl = {
        "order": 1,
        "index_patterns": ["wazuh-alerts-4.x-*", "wazuh-archives-4.x-*"],
        "settings": {"index.mapping.total_fields.limit": 10000},
        "mappings": {
            "_meta": {"ecs_version": next(iter(ecs.values()))["ECS_Version"],
                      "source": "https://github.com/thejaykobe/wazuh-ecs-standardization"},
            "properties": props,
        },
    }
    TEMPLATE_OUT.write_text(json.dumps(tpl, indent=2) + "\n")
    print(f"wrote {TEMPLATE_OUT.relative_to(ROOT)} with {len(used)} ECS fields")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "validate"
    sys.exit({"fetch": fetch, "validate": validate, "template": template}[cmd]() or 0)

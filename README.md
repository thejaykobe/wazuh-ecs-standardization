The purpose of this project is to remap the Wazuh data model to align as much as possible with ECS format based on the csv provided by elastic found here: https://github.com/elastic/ecs/blob/main/generated/csv/fields.csv

### Supported Log Sources ###

Linux:
- Auditd
- Snoopy command logging
- Docker: container activity, container output and the Docker engine
- macOS: logins, sudo, screen lock, screen sharing and startup items, plus Docker Desktop
- Ollama: API requests and server messages
- DNS: BIND 9 requests, responses and blocklist hits
- DHCP: requests and leases from UniFi consoles and other dnsmasq servers
- Installers: [`linux/install.sh`](#linux-hosts) and [`macos/install.sh`](#macos)

Windows:
- Security event logs
- Sysmon event logs

Network:
- UniFi (Ubiquiti), with decoders, rules and ECS pipelines:
  - CEF events from UniFi OS, UniFi Network and UniFi Protect
  - gateway firewall logs
  - access points and switches (their own syslog)

**Setting up Wazuh 4.14?** Go to [Wazuh 4.14](#wazuh-414--wazuh-indexer-opensearch), then [Linux hosts](#linux-hosts) and [UniFi](#unifi). The Easy and Advanced sections are the original instructions for older versions.

### Example ###

![alt text](https://github.com/thejaykobe/wazuh-ecs-standardization/blob/main/Example-sysmon-event%20id%201.png?raw=true)

### NOTE ###

- Auditd was first tested with the full audit.rules from Neo23x0; `linux/install.sh` uses a quieter subset -> https://github.com/Neo23x0/auditd

- Sysmon was enabled with the sysmon.xml file from olafhartong using the "verbose-sysmonconfig-excludes-only" -> https://github.com/olafhartong/sysmon-modular

- Snoopy uses the `snoopy.ini` built into `linux/install.sh`. If you write your own, never set `output = syslog`: snoopy warns it can hang a systemd host at boot. Use `devlog`.

Snoopy can be found here ---> https://github.com/a2o/snoopy

---

It is recommended that you test these configs in a staging environment before deploying them to production.

Monitoring the elastic ingest nodes usage is highly recommended after these changes are made, the auditd, snoopy and UniFi pipelines in `advanced/` use short Painless scripts, so keep an eye on cpu usage on busy systems

You will have to close or delete your existing indexes for these changes to occur, otherwise the change will occur during the next index cycle usually at midnight unless you're using new index management

- The field "full_log" is removed from alerts to save space; if you wish to keep it, remove that step from the alerts pipeline. Archives keep it as the raw event.

### Easy Deployment ###

### Implementation for wazuh-alerts-* only ###

backup the original wazuh-template.json file (/etc/filebeat/wazuh-template.json)

add the wazuh-template.json file from this repo 

from here you can either implement the new index template via dev tools or via filebeat

backup the original ingest pipeline (/usr/share/filebeat/module/wazuh/alerts/ingest/pipeline.json)

add the ingest pipeline file from this repo (`ingest-template.json`; covers auditd, snoopy and Windows, not UniFi)

again you can implement via filebeat or dev tools

### Implementation for alerts and archived data ###

The same process will be for archives however you will be targeting the following file for ingest template

ls /usr/share/filebeat/module/wazuh/archives/ingest/pipeline.json

either use filebeat to update the ingest template or dev tools

### Advanced Deployment ###

If you want to specificy dedicated pipelines per log type there is the advanced folder

You will basically follow the steps from above, and you'll also need to add the following pipelines in dev tools or api like so:

- PUT _ingest/pipeline/wazuh-auditd
- PUT _ingest/pipeline/wazuh-windows
- PUT _ingest/pipeline/wazuh-wazuh
- PUT _ingest/pipeline/wazuh-snoopy
- PUT _ingest/pipeline/wazuh-unifi
- PUT _ingest/pipeline/wazuh-unifi-firewall
- PUT _ingest/pipeline/wazuh-unifi-device
- PUT _ingest/pipeline/wazuh-docker
- PUT _ingest/pipeline/wazuh-ollama
- PUT _ingest/pipeline/wazuh-unifi-console
- PUT _ingest/pipeline/wazuh-macos
- PUT _ingest/pipeline/wazuh-auth
- PUT _ingest/pipeline/wazuh-dhcp
- PUT _ingest/pipeline/wazuh-bind
- PUT _ingest/pipeline/wazuh-fail2ban
- PUT _ingest/pipeline/wazuh-neuvector
- PUT _ingest/pipeline/wazuh-syslog

Add these before the main pipelines, which route to them.

### Wazuh 4.14 / Wazuh indexer (OpenSearch) ###

Tested on Wazuh 4.14.11 all-in-one (Wazuh indexer = OpenSearch). The pipelines only use processors the indexer has (kv, rename, date, script, geoip ...).

Repo layout:

- `advanced/filebeat-7.10.2-wazuh-{alerts,archives}-pipeline`: main pipelines, generated from Wazuh's stock 4.14 pipelines (`upstream/wazuh-4.14/`) by `tools/build_pipelines.py`. They route each source to its ECS sub-pipeline. Filebeat's metadata removes (event, host, tags ...) now run *before* the sub-pipelines, so the ECS `event.*`, `host.*` and `tags` those write survive.
- `advanced/wazuh-*`: per-source ECS sub-pipelines (auditd, windows, wazuh, snoopy, unifi, unifi-firewall, unifi-device, docker, ollama, macos, auth, dhcp, bind, unifi-console, fail2ban, neuvector, and syslog for everything the others don't handle)
- `ecs-template.json`: legacy index template (order 1) that layers ECS types (ip, long, date ...) for every ECS field the pipelines write on top of Wazuh's stock template. Generated, don't edit by hand.
- `wazuh/decoders/`, `wazuh/rules/`: Wazuh manager decoders and rules (copy to `/var/ossec/etc/decoders/` and `/var/ossec/etc/rules/`)
- `linux/install.sh`: sets up auditd, snoopy and Docker logging on Linux hosts
- `ism/`: retention policies
- `ingest-template.json`, `wazuh-template.json`: the single-file versions for the Easy Deployment steps
- `tools/ecs_fields.py`: ECS tooling, with `fields.csv` from https://github.com/elastic/ecs/blob/main/generated/csv/fields.csv as the source of truth

```
python3 tools/ecs_fields.py fetch      # refresh tools/ecs/fields.csv
python3 tools/ecs_fields.py validate   # every field a pipeline writes must be ECS or a documented custom namespace
python3 tools/ecs_fields.py template   # regenerate ecs-template.json
python3 tools/build_pipelines.py       # regenerate the main pipelines from upstream/wazuh-4.14
```

Rule IDs used:

| File | IDs |
|---|---|
| `unifi_rules.xml` | 110000-110159 |
| `unifi_device_rules.xml` | 110160-110179 |
| `linux_rules.xml` | 110200-110229 |
| `docker_rules.xml` | 110230-110249 |
| `ollama_rules.xml` | 110250-110269 |
| `macos_rules.xml` | 110270-110289 |
| `bind_rules.xml` | 110290-110299 |
| `baseline_rules.xml` | 110302-110349 |
| `app_rules.xml` | 110350-110379 |
| `fail2ban_rules.xml` | 110380-110399 |
| `neuvector_rules.xml` | 110400-110429 |
| `zz_fallback_rules.xml` | 110300-110301 |

Deploy to the indexer (Dev Tools or curl), in this order:

```
PUT _template/wazuh-ecs                                  <- ecs-template.json
PUT _ingest/pipeline/wazuh-auditd | wazuh-windows | wazuh-wazuh | wazuh-snoopy | wazuh-unifi | wazuh-unifi-firewall | wazuh-unifi-device | wazuh-docker | wazuh-ollama | wazuh-macos | wazuh-auth | wazuh-dhcp | wazuh-bind | wazuh-unifi-console | wazuh-fail2ban | wazuh-neuvector | wazuh-syslog
PUT _ingest/pipeline/filebeat-7.10.2-wazuh-alerts-pipeline
PUT _ingest/pipeline/filebeat-7.10.2-wazuh-archives-pipeline
```

The template only applies to indices created after it's loaded (the next daily index). Before that happens, check it merges with Wazuh's stock template by creating and deleting a throwaway index. If the two conflict, every new daily index fails and Filebeat drops the events:

```
PUT    wazuh-alerts-4.x-template-test
DELETE wazuh-alerts-4.x-template-test
```

Deploy to the manager: copy the decoders and rules (owner `wazuh:wazuh`, mode 660), check them, then restart:

```
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager
```

To store every event and not only alerts:

1. Set `<logall_json>yes</logall_json>` in `/var/ossec/etc/ossec.conf` and restart the manager.
2. Set `archives: enabled: true` in the wazuh module in `/etc/filebeat/filebeat.yml` and restart Filebeat.
3. Create a `wazuh-archives-*` index pattern in the dashboard (time field `timestamp`).

Archives are much larger than alerts, so add the retention policies below.

### Retention (ISM) ###

The Wazuh indexer is OpenSearch, which uses Index State Management (ISM) instead of Elastic's ILM. `ism/` has three policies; their `ism_template` attaches them to new daily indices automatically:

- `wazuh-alerts-retention`: deletes `wazuh-alerts-*` indices 30 days after creation
- `wazuh-archives-retention`: deletes `wazuh-archives-*` indices 7 days after creation
- `wazuh-internal-retention`: deletes Wazuh's own `wazuh-monitoring-*` and `wazuh-statistics-*` indices 90 days after creation

```
PUT  _plugins/_ism/policies/wazuh-alerts-retention     <- ism/wazuh-alerts-retention.json
PUT  _plugins/_ism/policies/wazuh-archives-retention   <- ism/wazuh-archives-retention.json
PUT  _plugins/_ism/policies/wazuh-internal-retention   <- ism/wazuh-internal-retention.json
POST _plugins/_ism/add/wazuh-alerts-*   {"policy_id": "wazuh-alerts-retention"}     # indices that already exist
POST _plugins/_ism/add/wazuh-archives-* {"policy_id": "wazuh-archives-retention"}
POST _plugins/_ism/add/wazuh-monitoring-* {"policy_id": "wazuh-internal-retention"}
POST _plugins/_ism/add/wazuh-statistics-* {"policy_id": "wazuh-internal-retention"}
```

### Linux hosts ###

`linux/install.sh` sets up auditd and snoopy on a Debian, Ubuntu or Proxmox host that already has a Wazuh agent or manager. It's one self-contained file, so copy it over and run it:

```
sudo bash install.sh                  # auditd + snoopy (Proxmox hosts: auditd only)
sudo bash install.sh --no-snoopy      # auditd only
sudo bash install.sh --with-snoopy    # include snoopy on a Proxmox host too
sudo bash install.sh --replace-rules  # replace audit rules the host already has (backed up)
sudo bash install.sh --no-container-logs  # on a Docker host, skip what containers print
sudo bash install.sh --uninstall      # turn everything off again
```

Use `bash`, not `sh`: on Debian and Ubuntu `sh` stops with `Illegal option -o pipefail`.

- **auditd**: about 45 rules using Neo23x0 key names: commands run in login sessions, and changes to accounts, sudo, SSH, cron, systemd, kernel modules, DNS configs and auditing itself. The full Neo23x0 socket rules are left out because they were over 80% of the volume. A host that already has audit rules keeps them unless you pass `--replace-rules`.
- **snoopy**: tested on a single process before it's added to `/etc/ld.so.preload`, and rolled back if a basic command fails
- **Wazuh**: reads the audit log, the journal (SSH logins, sudo, snoopy) and, if fail2ban is installed, its log; the agent or manager restarts only if that changed
- **journal**: turns off `systemd-journald-audit.socket` where it is on, because it sends Wazuh a second, unparsed copy of every audit event
- Replaced files are saved in `/var/backups/wazuh-linux-<time>`. `--uninstall` does not put replaced audit rules back; copy them from there.

Before rolling it out:

- Both record full command lines, **including passwords typed as arguments**.
- snoopy loads into every process on the host. Try a staging host first, and open a second SSH session before closing the one you installed from.

Check a host with `sudo auditctl -l | wc -l` (about 46) and `journalctl -t snoopy -n 5`.

On the manager, install `wazuh/decoders/snoopy_decoders.xml` and `wazuh/rules/linux_rules.xml` (rule IDs 110200-110229). Every command is searchable in archives; alerts are limited to likely reverse shells, downloads piped to a shell, tampering with logging, and changes to sensitive files.

| auditd | ECS |
|---|---|
| `EXECVE` arguments, else `PROCTITLE` (hex decoded) | `process.command_line`, `process.args` |
| `comm` / `exe` / `cwd` | `process.name` / `process.executable` / `process.working_directory` |
| resolved `UID` name | `source.user.name` (the built-in ID table is only a fallback) |
| resolved `AUID` name (who logged in) | `data.audit.auid_name` |
| `SADDR` | `destination.ip` / `destination.port` |
| syscall, `success` / `res` | `event.action`, `event.outcome` |
| audit timestamp | `@timestamp` |

| snoopy | ECS |
|---|---|
| `cmdline` / `currentdir` | `process.command_line` / `process.working_directory` |
| `pid` / `ppid` | `process.pid` / `process.parent.pid` |
| `uid` / `suser` (login user) | `source.user.id` / `source.user.name` |
| `duser` (terminal owner) | `destination.user.name` |
| `datetime` | `event.created`, `@timestamp` |

SSH, sudo and session events from the journal go through the `wazuh-auth` pipeline:

| SSH, sudo, PAM | ECS |
|---|---|
| client address and port | `source.ip`, `source.port` |
| user, sudo target user | `user.name`, `user.effective.name` |
| sudo command and folder | `process.command_line`, `process.working_directory` |
| what happened | `event.action` (for example `ssh-login`, `session-opened`), `event.outcome` |

Also install `wazuh/decoders/sshd_decoders.xml`. Wazuh's stock decoder finds no address in `Connection closed by authenticating user ...`, the usual trace of password guessing against a real account. Rule 110204 alerts on each one, and 110205 (level 10) on eight from one address within five minutes.

Known gap: some of `apt`'s own download helpers log in snoopy's default format, so those events are stored but not split into fields.

### Rule descriptions and severity ###

Wazuh leaves the rule, and so its description, off any event that matches nothing or ends at a level 0 rule. `baseline_rules.xml` and `zz_fallback_rules.xml` give those events one, so every event in archives says what it is.

| Level | Used for | Alert? |
|---|---|---|
| 0 | groups only; a level 1 rule below it carries the description | no |
| 1 | routine: allowed traffic, commands run, DNS and DHCP, service messages | no |
| 2 | worth a look: messages mentioning an error, failed or blocked DNS lookups | no |
| 3-4 | normal but notable: logins, connections | yes |
| 5-7 | changes, blocked traffic, errors | yes |
| 8-9 | likely problem: rogue access point, failed device, out of memory | yes |
| 10+ | likely attack or tampering | yes |

Alerts start at `log_alert_level` (3 by default). Keep the `zz_` file name: Wazuh loads rule files alphabetically, and the fallback has to come last. If you filter on events having no rule, note that nearly every event now has one.

### System messages and applications ###

`wazuh-syslog` runs last and takes any event no other pipeline handled, so each one gets at least `message`, `process.name`, `process.pid` and `event.*`. Install `wazuh/decoders/app_decoders.xml` and `wazuh/rules/app_rules.xml` with it.

| Source | ECS | Alerts |
|---|---|---|
| Wazuh dashboard requests | `source.ip`, `http.*`, `url.*`, `user_agent.original`, `event.duration` | login (3), failed login (5), eight failed from one address in five minutes (10) |
| xrdp | `source.ip`, `source.port`, `user.name`, `log.level` | connection (3), failed login (5), repeated failures (10) |
| Python `logging` output, such as uvicorn | `log.level`, `log.logger`, `message` | `CRITICAL` (5) |
| AppArmor (journal and audit log) | `file.path`, `process.name`, `rule.name` (the profile), `event.outcome` | denied (3) |
| systemd, logind, cron | `event.action`, `service.name`, `user.name`, `process.command_line` | no |
| dpkg | `package.name`, `package.version`, `package.architecture` | Wazuh's own |
| smartd | `message` | disk errors (10) |
| Pi-hole, dnsmasq | `message` | could not start (7) |
| auditd | `message` | audit events lost (5) |

### fail2ban ###

fail2ban writes to its own file, not the journal. `linux/install.sh` adds that file to Wazuh when fail2ban is installed (rerun it on hosts set up before). On the manager, install `wazuh/decoders/fail2ban_decoders.xml` and `wazuh/rules/fail2ban_rules.xml`.

| Event | Level | ECS |
|---|---|---|
| failure counted (`Found`) | 2, no alert: the SSH or web failure is its own alert | `source.ip`, `rule.name` (jail), `event.outcome: failure` |
| ban | 5 | `source.ip`, `rule.name`, `event.type: denied` |
| 10 bans in 10 minutes | 10 | |
| unban | 2 | `event.type: allowed, end` |
| fail2ban error, or fail2ban stopped | 5 | `log.level`, `log.logger` |

fail2ban logs in the server's local time without a zone, so `@timestamp` is when Wazuh read the line.

### NeuVector ###

NeuVector's controller sends its events to Wazuh as syslog in JSON.

1. Wazuh manager: add a TCP syslog listener that allows your cluster nodes (pod traffic leaves through the node's address):

```
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>tcp</protocol>
  <allowed-ips>10.0.0.0/24</allowed-ips>   <!-- your Kubernetes nodes -->
</remote>
```

2. Copy `wazuh/decoders/neuvector_decoders.xml` and `wazuh/rules/neuvector_rules.xml` and restart the manager.
3. NeuVector: Settings > Configuration > SIEM. Set the syslog server to the manager, port 514, TCP, and turn on "in JSON". Choose the categories to send (events, violations, threats, incidents, audit/CVE reports) and the lowest level.

NeuVector sends RFC 5424 with the JSON after the header. Wazuh doesn't parse that header, so `neuvector_decoders.xml` matches it and Wazuh's JSON decoder reads the rest.

| Event | Level |
|---|---|
| NeuVector Info, Notice or Debug | 2, no alert |
| NeuVector Warning (includes network policy violations) | 7 |
| NeuVector Error | 10 |
| NeuVector Critical, Alert or Emergency | 12 |
| failed console login / login blocked | 5 / 8 |
| 6 failed logins from one address in 5 minutes | 10 |
| privilege escalation | 12 |
| suspicious process or tunnel | 10 |
| scan report with critical / high CVEs | 10 / 7 |
| scan that failed | 4 |
| compliance findings (CIS, file checks) | 5 |

ECS mapping (`advanced/wazuh-neuvector`):

- All events: `event.module: neuvector`, `event.dataset: neuvector.<kind>` (activity, event, violation, threat, incident, audit), `event.action` (the event name), `rule.name`, `log.level`, `event.severity` (syslog number), `orchestrator.cluster.name`, `orchestrator.namespace`, `host.name` (node), `container.*` and `service.name` (workload), `observer.product: NeuVector`
- Violations and threats: `source.*`, `destination.*`, `network.transport`, `network.protocol` (the application). `event.type` is `denied` when NeuVector blocked it
- Incidents: `process.*` (name, path, command line, user, parent), `file.*`
- Scan reports: `vulnerability.id` (the CVEs), `vulnerability.score`, `package.*`, `container.image.*`, `event.kind: state`. A failed scan has `event.outcome: failure` and the error in `event.reason`
- Logins and API calls: `user.name`, `user.roles`, `source.ip`, `http.request.method`, `url.original`
- Everything NeuVector sent is also kept under `neuvector.*`, except the captured packet

### UniFi detections ###

- Threat detections follow UniFi's risk rating: low is level 6, medium 10, high and critical 12. The signature is in `rule.name`.
- `event.type` is `allowed` when UniFi only reported the traffic and `denied` when it blocked it.
- Rule 110149 (level 8) reports a host that tries 30 or more others on remote access, file sharing or database ports within 60 seconds **when the firewall allows it**. It needs logging on your allow policies, and repeats at most once an hour. Network scanners and monitoring tools trigger it too.
- Rule 110145 (level 10) reports an internal host blocked on 20 or more ports within 60 seconds.

### Docker ###

On a host with Docker running, `linux/install.sh` also collects:

| Source | How | `event.dataset` |
|---|---|---|
| Container activity (start, stop, exec, pull ...) | `docker-events.service` streams `docker events` to the journal | `docker.events` |
| Container output | Wazuh reads `<docker root>/containers/*/*-json.log` (the default `json-file` log driver) | `docker.container` |
| Docker engine | the journal | `docker.daemon` |

On the manager, install `wazuh/decoders/docker_decoders.xml` and `wazuh/rules/docker_rules.xml`. The decoder feeds Wazuh's stock Docker rules (87900-87958). The extra rules quiet shell-style health checks and normal exits, and add out-of-memory and unhealthy containers.

| Docker | ECS |
|---|---|
| container ID / name / image | `container.id` / `container.name` / `container.image.name`, `container.image.tag` |
| type and action | `event.action` (for example `container-start`) |
| exec command, exit code | `process.command_line`, `process.exit_code`, `event.outcome` |
| container output | `message`, `log.level` (best guess from the text) |
| network, volume, image details | `docker.*` |
| JSON message fields | `docker.<field>`, for example `docker.service`; nested fields join with `_` |
| client IP and port, method, status, URL, user agent, level in JSON | `source.*`, `http.*`, `url.original`, `user_agent.original`, `log.level` |

- When a container prints a JSON object, each field becomes `docker.<field>` (up to 100), stored as text so that two apps using the same name differently can't get events rejected. `message` keeps the original. A field called `stream` becomes `docker.app_stream`.
- A `request_body` field, as a proxy in front of an LLM might log, is parsed too: `docker.request_body.model`, `docker.request_body.messages_content` and so on, or `docker.request_body.raw` if it isn't complete JSON. The newest user message goes to `docker.prompt`, which you can search by phrase. Prompts can contain passwords and private text, so limit who can read them.
- Container output has the container ID but not its name. Match it to the `docker.events` entry with the same `container.id`, or set `"log-opts": {"tag": "{{.Name}}"}` in `/etc/docker/daemon.json`, which applies to containers created after a Docker restart.
- **Container output can contain secrets and be very large.** Use `--no-container-logs` where that matters.
- Wazuh normally looks for new log files every 64 seconds and starts at their end, so it would miss each new container's first minute. The installer sets `logcollector.vcheck_files=5`, so up to the first 5 seconds or so can still be missed.
- `--uninstall` stops the events service. Container output is still read until you remove its `<localfile>` from `ossec.conf`.

### macOS ###

For a Mac that already has the Wazuh agent. Copy both files over and run the installer from the account that runs Docker and Ollama:

```
scp macos/install.sh macos/docker-logs.pl USER@MAC:
sudo bash install.sh                      # on the Mac
sudo bash install.sh --user NAME          # if another account runs Docker and Ollama
sudo bash install.sh --no-container-logs  # skip what containers print
sudo bash install.sh --uninstall
```

- **macOS log**: replaces Wazuh's default filter, which also sends a lot of framework chatter from `sshd`, with one for SSH logins, sudo, screen lock, privacy permissions, screen sharing and package installs
- **Startup items**: file monitoring of `LaunchDaemons` and `LaunchAgents`. Changes are found on Wazuh's scheduled scan (every 12 hours by default), not immediately.
- **Docker Desktop**: it keeps container logs inside its VM, so `docker-logs.pl` runs as a background service under your account, not root, and writes them to `/Library/Logs/wazuh-docker` in the same layout as Docker on Linux. Each file is capped at about 40 MB, and a container's files are deleted a minute after the container. A new container's first lines arrive about 12 seconds late, so that Wazuh has the file open in time to read them. Docker Desktop's own engine logs are not collected.
- **Ollama**: reads `~/.ollama/logs/server.log`
- The agent's old settings are saved in `/var/backups/wazuh-macos-<time>` and put back if the agent doesn't start

On the manager, install `macos_rules.xml`, plus the Docker and Ollama decoders and rules. SSH, sudo, screen lock and screen sharing alerts come from Wazuh's stock rules.

| macOS log | ECS |
|---|---|
| program, process ID | `process.name`, `process.pid` |
| user, sudo target user | `user.name`, `user.effective.name` |
| client address | `source.ip`, `source.port` |
| sudo command | `process.command_line`, `process.working_directory` |
| what happened | `event.action` (for example `ssh-login`, `screen-locked`), `event.outcome` |

### Ollama ###

On the manager, install `wazuh/decoders/ollama_decoders.xml` and `wazuh/rules/ollama_rules.xml`. The macOS installer sets up the agent side. **Prompts and answers are not in Ollama's log**, so they aren't collected.

| Ollama | ECS |
|---|---|
| client address | `source.ip` |
| method, path, status | `http.request.method`, `url.path`, `http.response.status_code` |
| time taken | `event.duration` (nanoseconds) |
| server message, level | `message`, `log.level` |

| Alert | Level |
|---|---|
| Request from an internet address | 12 |
| Model pulled, created, copied or deleted from another machine | 8 |
| 10 rejected requests from one address in a minute | 8 |
| Model changed locally, server errors, first request from a new address | 5 |

- Ollama has no login of its own. If it listens on `0.0.0.0`, anyone who can reach port 11434 can use it and delete models.
- A request that comes through a proxy shows the proxy's address. Anything that goes through a proxy on the same machine looks local.
- To cut volume, the installer leaves out the model engine's internal messages and successful status checks from the same machine.

### UniFi ###

1. Wazuh manager: add a syslog listener to `ossec.conf` (allow the console, and the network your APs and switches are on):

```
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <allowed-ips>192.168.1.1</allowed-ips>
  <allowed-ips>192.168.1.0/24</allowed-ips>   <!-- management network: APs and switches send their own syslog -->
</remote>
```

If a device isn't allowed, `ossec.log` says `(1213): Message from '<ip>' not allowed. Cannot find the ID of the agent`. That looks like an agent problem, but it also covers syslog senders.

2. Copy `wazuh/decoders/unifi*_decoders.xml` and `wazuh/rules/unifi*_rules.xml` (rule IDs 110000-110199) and restart the manager.
3. UniFi: point the console's syslog/SIEM server at the Wazuh manager, port 514.
4. Firewall logs: turn on logging for each firewall policy you want. Built-in policies can only be changed in the UniFi UI, not through the API. Logging allowed traffic creates a lot of events.

ECS mapping (`advanced/wazuh-unifi`):

| UniFi / CEF | ECS |
|---|---|
| CEF vendor / product / version | `observer.vendor` / `observer.product` / `observer.version` |
| CEF signature id / name / severity | `event.code` / `event.action` / `event.severity` |
| `msg` | `event.reason` |
| `UNIFIhost` / `UNIFIdeviceName` | `observer.hostname` / `observer.name` |
| `UNIFIdeviceIp` / `UNIFIdeviceMac` / `UNIFIdeviceVersion` | `observer.ip` / `observer.mac` / `observer.os.version` |
| `UNIFIdeviceModel` | `device.model.identifier` |
| `UNIFIutcTime`, Protect `timestamp` (epoch ms) | `@timestamp` |
| `eventId` | `event.id` |
| `src` / `spt` / `smac`, `dst` / `dpt` / `dmac` | `source.*`, `destination.*` |
| `proto` | `network.transport` |
| `in` / `out` | `observer.ingress.interface.name` / `observer.egress.interface.name` |
| `UNIFIclientIp` / `UNIFIclientMac` / `UNIFIclientHostname` | `client.ip` / `client.mac` / `client.domain` |
| `UNIFIadmin` | `user.name` |
| `UNIFInetworkName`, `UNIFIwifiName` / `UNIFInetworkVlan` | `network.name` / `network.vlan.id` |
| product + category + name | `event.kind`, `event.category`, `event.type`, `event.outcome`, `event.module: unifi`, `event.dataset: unifi.<product>` |

Keys with no ECS equivalent are kept under the custom `unifi.cef.*` namespace.

Firewall (iptables LOG) lines, `advanced/wazuh-unifi-firewall`:

| UniFi | ECS |
|---|---|
| `DESCR` (firewall policy name) | `rule.description` (replaces the Wazuh rule description for these events). Scan alerts (110145, 110146, 110149) keep their own description, with the policy in `unifi.firewall.policy` |
| `[SRC_ZONE_DST_ZONE-...]` | `observer.ingress.zone` / `observer.egress.zone` |
| `IN` / `OUT` | `observer.ingress.interface.name` / `observer.egress.interface.name` |
| `SRC` / `SPT`, `DST` / `DPT` | `source.ip` / `source.port`, `destination.ip` / `destination.port` |
| `MAC` (dst 6 bytes + src 6 bytes + ethertype) | `destination.mac`, `source.mac` |
| `PROTO` | `network.transport` |
| action A / D / R | `event.action` allow / drop / reject, `event.type`, `event.outcome` |
| zones (WAN or not) | `network.direction` inbound / outbound / internal / external |

`LEN`, `TTL`, TCP flags and the policy index stay under `unifi.firewall.*`. `unifi.category`, `unifi.subcategory` and `unifi.event_type` are kept as-is.

Access points and switches, `advanced/wazuh-unifi-device`:

| UniFi | ECS |
|---|---|
| syslog hostname / sender / MAC prefix | `observer.name` / `observer.ip` / `observer.mac` |
| model, firmware | `observer.product`, `observer.os.version`, `observer.type` |
| daemon (`mcad`, `stahtd`, `kernel` ...) | `process.name` |
| message | `message`, `event.action` |
| `sta=` / `"mac"` / `[STA: ..]` | `client.mac` |

Signal, radio, VAP, anomalies and similar go to `unifi.device.*`. Checked against live logs from U6/U7 access points: client anomalies, DNS timeouts, radio scans. The rules for client connect/disconnect, Wi-Fi auth failures, SSH logins and link changes follow the usual hostapd/dropbear wording but haven't been seen live yet, and no switch logs have been either.

### DNS (BIND 9) ###

BIND must write its `queries`, `rpz` and (9.20+, with `responselog yes;`) `responses` log categories to files, with `print-time iso8601-utc` and `print-category yes`.

Install `wazuh/decoders/bind_decoders.xml` and `wazuh/rules/bind_rules.xml` on the manager. Then have the agent read each file and label its lines, either in the agent's `ossec.conf` or in a group's `agent.conf` on the manager:

```
<localfile>
  <log_format>syslog</log_format>
  <location>/path/to/query.log</location>
  <out_format>$(timestamp) $(hostname) bind-dns: $(log)</out_format>
</localfile>
```

**The `out_format` line is required.** Without it, Wazuh misreads BIND's timestamp and no decoder matches.

| BIND | ECS |
|---|---|
| name, type, class | `dns.question.name`, `dns.question.type`, `dns.question.class` |
| result (`NOERROR`, `NXDOMAIN` ...) | `dns.response_code`, `event.outcome` |
| client | `source.ip`, `source.port` |
| request, response, blocked by RPZ | `event.action`: `dns-query`, `dns-response`, `dns-blocked` |
| number of answers, RPZ action | `bind.answers`, `bind.policy` |
| answers, if logged | `dns.answers`, `dns.resolved_ip` |

- BIND's own response log says how many answers there were but not what they were. A dnstap build of BIND records them. Append them to each response line as `answers: CNAME=example.com. A=192.0.2.10` and the pipeline fills in `dns.answers` and `dns.resolved_ip`.
- There are no alerts; everything is searchable in archives.
- This is a record of every site each device looks up, so limit who can read it.

### DHCP ###

Links IP addresses to devices. UniFi consoles send these lines with their syslog; any other dnsmasq server works too. Install `wazuh/decoders/dhcp_decoders.xml` on the manager. The rules in `baseline_rules.xml` describe each message (refused addresses at level 2), and none raise alerts.

| dnsmasq | ECS |
|---|---|
| address, MAC, device name (if sent) | `client.ip`, `client.mac`, `client.domain` |
| message type | `event.action` (for example `dhcp-ack`), `event.outcome` |
| reason for a refusal | `event.reason` |
| interface, server | `observer.ingress.interface.name`, `observer.name` |

To see which device had an address, search for `event.action: dhcp-ack` and the `client.ip`.

### To Do ###

- Continue to refine existing fields
- Add more advanced event information
- UniFi: check switch logs and the Wi-Fi connect, disconnect and login rules against real events

### Additions not "ECS" ###

Auditd:
- added support for user id to translate into source.user.name
- `data.audit.auid_name`: the user who originally logged in, even after sudo or su

UniFi:
- `unifi.*`: values with no ECS field

Sysmon:
- Added a source or destination machine accounts value in the tags field

ECS corrections (the auditd ones are in `advanced/wazuh-auditd` only):
- auditd: `process.command_line` held only the truncated program name; `process.executable` could contain quotes; events with no uid aborted the pipeline
- snoopy: `event.created` kept its brackets, so the date field rejected the event
- snoopy: `currentdir` was `file.path` -> `process.working_directory`
- snoopy: `destination.hostname` (not ECS) -> `host.hostname`
- windows: `process.binary` (not ECS) -> `process.executable`
- windows: `event.time` (not ECS) -> `@timestamp` (Sysmon UtcTime)
- windows: `event.hashes` (not ECS) -> split into `process.hash.md5/sha1/sha256` and `process.pe.imphash`
- windows: `observer.process.pid` (not ECS) -> `winlog.process.pid` (Elastic's own Windows integration namespace)

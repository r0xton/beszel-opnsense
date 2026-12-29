<div align="center">

**English** · [Deutsch](README.de.md)

# 🧱 Beszel OPNsense Collector

**Security metrics of your OPNsense firewall as charts in [Beszel](https://beszel.dev): access from the internet, origin by country, blocked packets, logins. Read-only, no extra port, IP addresses only on request.**

![Version](https://img.shields.io/badge/version-0.3.0-5b8def?style=flat-square)
![Python](https://img.shields.io/badge/python-%E2%89%A53.9-3776ab?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib)-3fbfa0?style=flat-square)
![OPNsense](https://img.shields.io/badge/OPNsense-26.7-d94f00?style=flat-square)
![Tests](https://img.shields.io/badge/tests-18%20passed-3fbf7f?style=flat-square)
![Beszel](https://img.shields.io/badge/Beszel-Custom%20Metrics%20(PR%20%232562)-e0a33a?style=flat-square)

<img src="docs/mockup.en.svg" alt="Mockup: four firewall line charts in the Beszel custom metrics style" width="100%">

<sub>Mockup with sample data in the style of the custom charts from PR #2562: 4 of the 15 charts, with the titles and legends the collector writes with <code>--lang en</code> (<code>--lang de</code> for German). Interface and rule names come from your firewall; the ones shown are OPNsense defaults and an example. Requires a Beszel build with custom metrics (see <a href="#2-beszel-agent-with-custom-metrics">section 2</a>).</sub>

</div>

---

## ✨ Features

| | |
|---|---|
| 🌐 **Access from the internet** | New connections and distinct source IPs through your logged pass rules (port forwards), plus currently active connections |
| 🌍 **Origin by country** | Source IPs by country, resolved locally with DB-IP Lite; nothing is sent to third parties |
| 🚫 **Blocked traffic** | Blocked packets by origin (internet, local network on the WAN side, each internal interface), per block rule with your rule names, and by destination port for traffic from internal networks, the early warning sign for a compromised host in a DMZ |
| 🔑 **Logins** | Successful and failed logins to the web GUI, SSH and the console, from the audit log |
| 📈 **pf state table** | Current states and state mismatches |
| 🔒 **Read-only and hardened** | Reads `pfctl` and logs, changes nothing, opens no connection; only counts in the metrics file, no addresses or user names |
| ⚙️ **Chart config included** | Keeps the Beszel agent config up to date (titles, legends with your rule and interface names, country names) |
| 📦 **No dependencies** | Python standard library only, with a built-in reader for the GeoIP database, so nothing needs to be installed on the firewall |

## 🧭 Architecture

```text
┌───────────────────────────── OPNsense ─────────────────────────────┐
│  pfctl -si / -ss ─────┐                                            │
│  /var/log/filter ─────┼──▶ beszel-opnsense.py (rc.d daemon, root)  │
│  /var/log/audit ──────┤        │ writes atomically, every 30 s     │
│  /tmp/rules.debug ────┘        ▼                                   │
│  /conf/config.xml     /var/db/beszel-opnsense/metrics.prom         │
│                       /var/db/beszel-opnsense/agent-config.yml     │
│                                │ reads                             │
│                                ▼                                   │
│                  Beszel agent (user beszel) ───────────┐           │
└────────────────────────────────────────────────────────│───────────┘
                                                         │ WebSocket
                                                         ▼
                                                    Beszel hub
```

- The collector is the only part running as root: `pfctl` and the logs are only readable by root. It writes nothing but its own directory, which only root can write to.
- The agent stays unprivileged and only reads two files. It connects to the hub itself, so the firewall opens no port.
- The monthly GeoIP update runs separately as a configd action, scheduled in the OPNsense cron GUI.

## 📌 Status

> [!NOTE]
> As of 2026-12-13: stable Beszel version 0.21.2. The custom metrics PR [henrygd/beszel#2562](https://github.com/henrygd/beszel/pull/2562) is still open. Metrics can already be collected; **charts require a compatible agent AND hub.** This package contains no Beszel binaries.

- 18 Python tests with simulated data; a 19th compares the GeoIP reader with the `maxminddb` library on the real database (set `TEST_MMDB`).
- Tested end-to-end on 2026-12-13 on OPNsense 26.7.11p1 (FreeBSD 15.1, Python 3.13): collector → agent of PR #2562 (commit 9e25d0f) compiled for FreeBSD → hub of the same build.

<details>
<summary><b>Changes per version</b></summary>

- **v0.3.0:** Source IPs of let-through connections on request (`--show-sources`).
- **v0.2.1:** Blocked packets and connections of the last 60 minutes, a chart that shows waves of attacks.
- **v0.2.0:** Sums for 24 hours, 7 days and since counting began that survive restarts; blocked packets from the internet by country, destination port and rule; known sources counted separately (`--known-alias`).
- **v0.1.0:** First version.

</details>

## 🚀 Quick start

As root on the OPNsense firewall, inside the repository directory:

```sh
python3 -m unittest -v test_collector
sh ./install.sh                  # LANG_CHARTS=de sh ./install.sh for German charts
```

Then add `CONFIG=/var/db/beszel-opnsense/agent-config.yml` to the Beszel agent's environment and restart the agent.

Details and prerequisites are in the sections below.

## 📚 Contents

1. [Install the collector](#1-install-the-collector)
2. [Beszel agent with custom metrics](#2-beszel-agent-with-custom-metrics)
3. [Log the rules you want to count](#3-log-the-rules-you-want-to-count)
4. [GeoIP database](#4-geoip-database)
5. [Metrics and their meaning](#5-metrics-and-their-meaning)
6. [Security](#6-security)
7. [Limits](#7-limits)
8. [Uninstall](#8-uninstall)

---

## 1. Install the collector

You need a root shell on the firewall: enable SSH under System → Settings → Administration (for the installation only, if you like) or use the console. Copy this directory to the firewall and review the code first.

```sh
python3 -m unittest -v test_collector
sh ./install.sh
```

The installer:

1. runs one collection against the live system and stops if it fails, before installing anything,
2. installs `beszel-opnsense.py` and `geoip-update.sh` to `/usr/local/libexec/beszel-opnsense/`, the start script to `/usr/local/etc/rc.d/beszel_opnsense` and the configd action to `/usr/local/opnsense/service/conf/actions.d/actions_beszelopnsense.conf`,
3. enables the service in `/etc/rc.conf.d/beszel_opnsense` (OPNsense starts it at boot),
4. downloads the GeoIP database once and starts the collector.

Options go into `beszel_opnsense_args` in `/etc/rc.conf.d/beszel_opnsense`:

| Option | Default | Meaning |
|---|---|---|
| `--lang en\|de` | `en` | Language of chart titles and legends |
| `--window N` | `15` | Window for event counts, minutes |
| `--interval N` | `30` | Seconds between cycles |
| `--known-alias NAME` | – | OPNsense alias whose addresses count as known sources, e.g. your own connection; repeatable |
| `--state PATH` | `/var/db/beszel-opnsense/state.json` | File with the hourly counts behind the sums |
| `--show-sources` | off | Show the IP addresses of let-through connections (last 7 days, without known sources). They are then stored in the metrics file, the state file and the Beszel hub |

Run once by hand, without the service: `python3 -I -B /usr/local/libexec/beszel-opnsense/beszel-opnsense.py --once --output /tmp/m.prom --agent-config /tmp/a.yml`. Errors go to the system log (tag `beszel_opnsense`).

## 2. Beszel agent with custom metrics

> [!WARNING]
> The open PR is not an official release. Test it in a separate instance before you rely on it.

There is no FreeBSD package of the PR build. Build the agent from the PR branch with Go on any machine, for example in Docker:

```sh
git clone --branch custom-metrics --single-branch https://github.com/juliolins/beszel.git beszel-cm
cd beszel-cm && git rev-parse --short HEAD
docker run --rm -v "$PWD":/app -w /app -e CGO_ENABLED=0 -e GOOS=freebsd -e GOARCH=amd64 \
  -e GOFLAGS=-buildvcs=false golang:1.27-alpine go build -ldflags "-w -s" -o beszel-agent-freebsd-amd64 ./internal/cmd/agent
```

The hub must come from the same PR; a Dockerfile and Compose template for it are in [beszel-fail2ban](https://github.com/r0xton/beszel-fail2ban#3a-custom-build-as-a-docker-test-instance-v04-tested).

On the firewall, install the binary as `/usr/local/bin/beszel-agent`, create a user `beszel` (`pw useradd beszel -d /var/db/beszel-agent -s /usr/sbin/nologin`) and run it from an rc.d script with `daemon -f -r -u beszel`. The agent's environment needs, besides `HUB_URL`, `KEY` and `TOKEN`:

```sh
CONFIG=/var/db/beszel-opnsense/agent-config.yml
DISABLE_SSH=true        # the agent connects to the hub via WebSocket, no listening port
SYSTEM_NAME=firewall    # optional: name in the hub instead of the hostname
```

The agent reloads the config when it changes; the collector rewrites it when rules, interfaces or the GeoIP database change.

> [!TIP]
> If the hub sits behind a reverse proxy that only admits your local network, allow the firewall's address for the path `/api/beszel/agent-connect` only.

## 3. Log the rules you want to count

The collector only sees what pf logs:

- **Access from the internet** counts packets that opened a connection through a **pass rule with "Log" enabled** on the WAN interface, from public addresses. Enable "Log" on the pass rules of your port forwards (Firewall → Rules → WAN). That is one log line per new connection.
- **Blocked packets** count block rules with "Log" enabled. OPNsense logs its default deny rule by default; enable "Log" on your own block rules, for example the last rule of a DMZ.

Broadcast, multicast and link-local destinations are left out of the blocked counts: on a typical home network mDNS and SSDP make up almost all blocked packets on the WAN side and would drown everything else.

## 4. GeoIP database

Countries are looked up locally in the "IP to Country Lite" database by DB-IP (`/var/db/beszel-opnsense/geoip/dbip-country-lite.mmdb`, CC BY 4.0). The installer downloads it once. For monthly updates, add a cron job under System → Settings → Cron with the command **"beszel-opnsense: update GeoIP country database (DB-IP Lite)"**, for example on the 3rd at 04:17. The job runs `geoip-update.sh` through configd: download from download.db-ip.com, validation with the collector's own reader, atomic swap. Manually: `configctl beszelopnsense geoip-update`.

Without the database everything else works; only the country chart stays empty and `opnsense_geoip_available` is 0.

## 5. Metrics and their meaning

Event counts are gauges over a sliding window (default 15 minutes), so they do not depend on how often the agent collects.

| Metric | Meaning |
|---|---|
| `opnsense_collection_success` | 1 after a complete cycle, 0 on a detected error (then nothing else is written), missing if the file is stale |
| `opnsense_geoip_available` | 1 if the country database is loaded |
| `opnsense_inbound_connections` | New connections from public addresses through logged pass rules on WAN, in the window |
| `opnsense_inbound_sources` | Distinct public source addresses of these connections |
| `opnsense_inbound_active` | pf states opened from public addresses, right now |
| `opnsense_inbound_sources_by_country{country="US"}` | Source addresses by country: top 10 individually, the rest as `other`, unresolvable as `unknown` |
| `opnsense_blocked_packets{zone="internet"}` | Blocked packets by origin: `internet` and `wan_local` (public/private source on WAN), otherwise the internal interface (`lan`, `opt1` …) |
| `opnsense_blocked_by_rule{rule="<label>"}` | Blocked packets per logged block rule; rules with the same description form one line |
| `opnsense_blocked_internal_by_port{port="tcp_25"}` | Packets from internal interfaces blocked, by protocol and destination port: top 8, the rest as `other` |
| `opnsense_auth{service="webgui",result="failed"}` | Logins by service (`webgui`, `sshd`, `login`, `other`) and result |
| `opnsense_pf_states` | Current entries of the pf state table |
| `opnsense_pf_state_mismatch_total` | Packets that did not match their state (charted as increase per interval) |
| `opnsense_log_skipped_bytes_total` | Log bytes skipped by the flood guard (see [section 6](#6-security)) |

**Sums (since v0.2.0)**, only traffic from public addresses on the WAN side:

| Metric | Meaning |
|---|---|
| `opnsense_internet_1h{kind="…"}`, `opnsense_internet_24h`, `opnsense_internet_7d`, `opnsense_internet_all` | Blocked packets (`blocked`) and new connections let through from other (`passed`) and known sources (`passed_known`) |
| `opnsense_internet_passed_by_source{source="…"}` | Only with `--show-sources`: connections let through in the last 7 days by source IP, top 15, without known sources |
| `opnsense_internet_blocked_by_country{country="US"}` | Blocked packets of the last 24 hours by country, top 10 |
| `opnsense_internet_blocked_by_port{port="tcp_443"}` | Blocked packets of the last 24 hours by protocol and destination port, top 8 |
| `opnsense_internet_blocked_by_rule{rule="<label>"}` | Blocked packets of the last 24 hours per logged block rule |

The last 60 minutes are exact. The longer sums use full hours, so "24 hours" is the current hour and the 23 before it. On the first start the collector fills the counts from the daily logs still on disk. After that they are kept in `state.json` (counts only; with `--show-sources` also the IP addresses of let-through connections) and caught up from the logs after a pause. Packets and connections are not directly comparable: one attempt often causes several packets.

Blocked packets from the internet include late packets of connections that were already closed, which the default deny rule catches as "state violation".

## 6. Security

- **Read-only:** the collector runs `/sbin/pfctl -si` and `-ss` with fixed paths, a minimal environment and a 10-second timeout, never through a shell. It reads the logs, `/tmp/rules.debug` and `/conf/config.xml`. It changes nothing and opens no network connection.
- **No addresses or names in the output:** the metrics file contains counts only; IP addresses of let-through connections are added only if you set `--show-sources`. Labels are limited to validated values: rule labels, interface names from the configuration, protocol/port, fixed service names, ISO country codes.
- **Untrusted log content:** log lines may contain values an attacker influences. Fields are parsed strictly (IP addresses with `ipaddress`, ports as numbers up to 65535, names against fixed patterns); everything else is dropped.
- **Bounded resources:** at most 32 MiB per log and cycle (anything beyond is skipped and counted in `opnsense_log_skipped_bytes_total`), lines up to 4 KiB, at most 200,000 events per kind in the window, at most 24 block rules.
- **Atomic, root-owned output:** files are written to a temporary file and renamed, mode 0644, in `/var/db/beszel-opnsense` (root, 0755). The agent gets read access only.
- **Isolated Python:** started as `python3 -I -B`: no user site packages, no environment variables, no bytecode files.
- **Honest values:** on an error the file contains only `opnsense_collection_success 0`, never invented zeros.

## 7. Limits

- If the firewall sits behind another router (for example a consumer router doing NAT), only what that router forwards reaches it. Port scans from the internet then end at that router and do not show up here.
- Only logged rules are counted (see [section 3](#3-log-the-rules-you-want-to-count)).
- Gateway latency is not collected.
- The files live outside OPNsense packages. Minor updates keep them; check after a major upgrade that the service still runs.
- `pfctl -ss` lists every state; on firewalls with a very large state table this cycle gets correspondingly longer.

## 8. Uninstall

As root on the firewall:

```sh
service beszel_opnsense stop
rm /etc/rc.conf.d/beszel_opnsense /usr/local/etc/rc.d/beszel_opnsense
rm /usr/local/opnsense/service/conf/actions.d/actions_beszelopnsense.conf
service configd restart
rm -rf /usr/local/libexec/beszel-opnsense /var/db/beszel-opnsense
```

> [!TIP]
> Remove the cron job under System → Settings → Cron and `CONFIG` from the agent's environment, then restart the agent. Firewall rules and logs stay unchanged.

---

<div align="center"><sub>IP Geolocation by <a href="https://db-ip.com">DB-IP</a> (CC BY 4.0) · MIT License · Not an official Beszel or OPNsense project</sub></div>

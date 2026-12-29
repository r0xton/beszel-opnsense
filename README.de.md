<div align="center">

[English](README.md) · **Deutsch**

# 🧱 Beszel OPNsense Collector

**Sicherheitskennzahlen deiner OPNsense-Firewall als Diagramme in [Beszel](https://beszel.dev): Zugriffe aus dem Internet, Herkunft nach Land, gesperrte Pakete, Anmeldungen. Nur lesend, kein zusätzlicher Port, IP-Adressen nur auf Wunsch.**

![Version](https://img.shields.io/badge/version-0.3.0-5b8def?style=flat-square)
![Python](https://img.shields.io/badge/python-%E2%89%A53.9-3776ab?style=flat-square&logo=python&logoColor=white)
![Abhängigkeiten](https://img.shields.io/badge/Abh%C3%A4ngigkeiten-keine%20(stdlib)-3fbfa0?style=flat-square)
![OPNsense](https://img.shields.io/badge/OPNsense-26.7-d94f00?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-18%20bestanden-3fbf7f?style=flat-square)
![Beszel](https://img.shields.io/badge/Beszel-Custom%20Metrics%20(PR%20%232562)-e0a33a?style=flat-square)

<img src="docs/mockup.de.svg" alt="Mockup: vier Liniendiagramme der Firewall im Stil der Beszel-Custom-Metrics" width="100%">

<sub>Mockup mit Beispieldaten im Stil der Custom-Diagramme aus PR #2562: 4 der 15 Diagramme, mit den Titeln und Legenden, die der Collector mit <code>--lang de</code> schreibt. Schnittstellen- und Regelnamen stammen aus deiner Firewall; gezeigt sind OPNsense-Standardnamen und ein Beispiel. Setzt einen Beszel-Build mit Custom Metrics voraus (siehe <a href="#2-beszel-agent-mit-custom-metrics">Abschnitt 2</a>).</sub>

</div>

---

## ✨ Funktionen

| | |
|---|---|
| 🌐 **Zugriffe aus dem Internet** | Neue Verbindungen und verschiedene Quell-IPs über deine protokollierten Pass-Regeln (Port-Weiterleitungen), dazu die gerade aktiven Verbindungen |
| 🌍 **Herkunft nach Land** | Quell-IPs nach Land, lokal mit DB-IP Lite aufgelöst; nichts geht an Dritte |
| 🚫 **Gesperrter Verkehr** | Gesperrte Pakete nach Herkunft (Internet, lokales Netz auf der WAN-Seite, jede interne Schnittstelle), je Sperrregel mit deinen Regelnamen und nach Ziel-Port für Verkehr aus internen Netzen – das Frühwarnsignal für einen kompromittierten Rechner in einer DMZ |
| 🔑 **Anmeldungen** | Erfolgreiche und fehlgeschlagene Anmeldungen an Web-GUI, SSH und Konsole, aus dem Audit-Log |
| 📈 **pf-Zustandstabelle** | Aktuelle Verbindungen und ungültige Pakete (state-mismatch) |
| 🔒 **Nur lesend und gehärtet** | Liest `pfctl` und Logs, ändert nichts, baut keine Verbindung auf; in der Metrikdatei nur Zählwerte, keine Adressen oder Benutzernamen |
| ⚙️ **Diagramm-Konfiguration inklusive** | Hält die Konfiguration des Beszel-Agents aktuell (Titel, Legenden mit deinen Regel- und Schnittstellennamen, Ländernamen) |
| 📦 **Keine Abhängigkeiten** | Nur Python-Standardbibliothek mit eingebautem Leser für die GeoIP-Datenbank; auf der Firewall muss nichts installiert werden |

## 🧭 Aufbau

```text
┌───────────────────────────── OPNsense ─────────────────────────────┐
│  pfctl -si / -ss ─────┐                                            │
│  /var/log/filter ─────┼──▶ beszel-opnsense.py (rc.d-Dienst, root)  │
│  /var/log/audit ──────┤        │ schreibt atomar, alle 30 s        │
│  /tmp/rules.debug ────┘        ▼                                   │
│  /conf/config.xml     /var/db/beszel-opnsense/metrics.prom         │
│                       /var/db/beszel-opnsense/agent-config.yml     │
│                                │ liest                             │
│                                ▼                                   │
│                  Beszel-Agent (Benutzer beszel) ───────┐           │
└────────────────────────────────────────────────────────│───────────┘
                                                         │ WebSocket
                                                         ▼
                                                    Beszel-Hub
```

- Nur der Collector läuft als root, denn `pfctl` und die Logs sind nur für root lesbar. Er schreibt ausschließlich in sein eigenes Verzeichnis, das nur root beschreiben kann.
- Der Agent bleibt unprivilegiert und liest nur zwei Dateien. Er verbindet sich selbst zum Hub, die Firewall öffnet also keinen Port.
- Das monatliche GeoIP-Update läuft getrennt als configd-Aktion, geplant über die Cron-Oberfläche von OPNsense.

## 📌 Stand

> [!NOTE]
> Stand 13.12.2026: stabile Beszel-Version 0.21.2. Der Custom-Metrics-PR [henrygd/beszel#2562](https://github.com/henrygd/beszel/pull/2562) ist noch offen. Kennzahlen lassen sich schon erfassen; **für Diagramme braucht es einen passenden Agent UND Hub.** Dieses Paket enthält keine Beszel-Programme.

- 18 Python-Tests mit simulierten Daten; ein 19. vergleicht den GeoIP-Leser auf der echten Datenbank mit der Bibliothek `maxminddb` (`TEST_MMDB` setzen).
- Durchgängig getestet am 13.12.2026 auf OPNsense 26.7.11p1 (FreeBSD 15.1, Python 3.13): Collector → für FreeBSD kompilierter Agent aus PR #2562 (Commit 9e25d0f) → Hub aus demselben Build.

<details>
<summary><b>Änderungen je Version</b></summary>

- **v0.3.0:** Auf Wunsch die Quell-IPs der durchgelassenen Verbindungen (`--show-sources`).
- **v0.2.1:** Abgewehrte Pakete und Verbindungen der letzten 60 Minuten, als Diagramm, das Angriffswellen zeigt.
- **v0.2.0:** Summen für 24 Stunden, 7 Tage und seit Beginn der Zählung, die Neustarts überstehen; abgewehrte Pakete aus dem Internet nach Land, Ziel-Port und Regel; bekannte Quellen getrennt (`--known-alias`).
- **v0.1.0:** Erste Version.

</details>

## 🚀 Schnellstart

Als root auf der OPNsense-Firewall, im Verzeichnis des Repos:

```sh
python3 -m unittest -v test_collector
LANG_CHARTS=de sh ./install.sh   # ohne LANG_CHARTS=de englische Diagramme
```

Danach `CONFIG=/var/db/beszel-opnsense/agent-config.yml` in die Umgebung des Beszel-Agents eintragen und den Agent neu starten.

Details und Voraussetzungen stehen in den Abschnitten unten.

## 📚 Inhalt

1. [Collector installieren](#1-collector-installieren)
2. [Beszel-Agent mit Custom Metrics](#2-beszel-agent-mit-custom-metrics)
3. [Zu zählende Regeln protokollieren](#3-zu-zählende-regeln-protokollieren)
4. [GeoIP-Datenbank](#4-geoip-datenbank)
5. [Kennzahlen und ihre Bedeutung](#5-kennzahlen-und-ihre-bedeutung)
6. [Sicherheit](#6-sicherheit)
7. [Grenzen](#7-grenzen)
8. [Deinstallieren](#8-deinstallieren)

---

## 1. Collector installieren

Du brauchst eine root-Shell auf der Firewall: SSH unter System → Einstellungen → Verwaltung einschalten (gern nur für die Installation) oder die Konsole nutzen. Dieses Verzeichnis auf die Firewall kopieren und den Code vorher ansehen.

```sh
python3 -m unittest -v test_collector
LANG_CHARTS=de sh ./install.sh
```

Das Installationsskript:

1. führt eine Erfassung gegen das laufende System aus und bricht ab, wenn sie fehlschlägt, bevor es etwas installiert,
2. installiert `beszel-opnsense.py` und `geoip-update.sh` nach `/usr/local/libexec/beszel-opnsense/`, das Startskript nach `/usr/local/etc/rc.d/beszel_opnsense` und die configd-Aktion nach `/usr/local/opnsense/service/conf/actions.d/actions_beszelopnsense.conf`,
3. aktiviert den Dienst in `/etc/rc.conf.d/beszel_opnsense` (OPNsense startet ihn beim Booten),
4. lädt die GeoIP-Datenbank einmal herunter und startet den Collector.

Optionen gehören nach `beszel_opnsense_args` in `/etc/rc.conf.d/beszel_opnsense`:

| Option | Standard | Bedeutung |
|---|---|---|
| `--lang en\|de` | `en` | Sprache der Diagrammtitel und Legenden |
| `--window N` | `15` | Zeitfenster für Ereigniszählungen, Minuten |
| `--interval N` | `30` | Sekunden zwischen zwei Durchläufen |
| `--known-alias NAME` | – | OPNsense-Alias, dessen Adressen als bekannte Quellen zählen, z. B. der eigene Anschluss; mehrfach möglich |
| `--state PFAD` | `/var/db/beszel-opnsense/state.json` | Datei mit den Stundenzählern für die Summen |
| `--show-sources` | aus | IP-Adressen der durchgelassenen Verbindungen anzeigen (letzte 7 Tage, ohne bekannte Quellen). Sie stehen dann in der Metrikdatei, der Zählerdatei und im Beszel-Hub |

Einmal von Hand, ohne Dienst: `python3 -I -B /usr/local/libexec/beszel-opnsense/beszel-opnsense.py --once --output /tmp/m.prom --agent-config /tmp/a.yml`. Fehler landen im Systemlog (Kennung `beszel_opnsense`).

## 2. Beszel-Agent mit Custom Metrics

> [!WARNING]
> Der offene PR ist kein offizielles Release. Teste ihn in einer getrennten Instanz, bevor du dich darauf verlässt.

Für den PR-Build gibt es kein FreeBSD-Paket. Den Agent aus dem PR-Zweig mit Go auf einem beliebigen Rechner bauen, zum Beispiel in Docker:

```sh
git clone --branch custom-metrics --single-branch https://github.com/juliolins/beszel.git beszel-cm
cd beszel-cm && git rev-parse --short HEAD
docker run --rm -v "$PWD":/app -w /app -e CGO_ENABLED=0 -e GOOS=freebsd -e GOARCH=amd64 \
  -e GOFLAGS=-buildvcs=false golang:1.27-alpine go build -ldflags "-w -s" -o beszel-agent-freebsd-amd64 ./internal/cmd/agent
```

Der Hub muss aus demselben PR stammen; Dockerfile und Compose-Vorlage dafür liegen in [beszel-fail2ban](https://github.com/r0xton/beszel-fail2ban/blob/main/README.de.md).

Auf der Firewall die Datei als `/usr/local/bin/beszel-agent` installieren, einen Benutzer `beszel` anlegen (`pw useradd beszel -d /var/db/beszel-agent -s /usr/sbin/nologin`) und den Agent über ein rc.d-Skript mit `daemon -f -r -u beszel` starten. Die Umgebung des Agents braucht neben `HUB_URL`, `KEY` und `TOKEN`:

```sh
CONFIG=/var/db/beszel-opnsense/agent-config.yml
DISABLE_SSH=true        # der Agent verbindet sich per WebSocket zum Hub, kein lauschender Port
SYSTEM_NAME=firewall    # optional: Name im Hub statt des Hostnamens
```

Der Agent lädt die Konfiguration neu, sobald sie sich ändert; der Collector schreibt sie neu, wenn sich Regeln, Schnittstellen oder die GeoIP-Datenbank ändern.

> [!TIP]
> Steht der Hub hinter einem Reverse Proxy, der nur das lokale Netz durchlässt, gib die Adresse der Firewall nur für den Pfad `/api/beszel/agent-connect` frei.

## 3. Zu zählende Regeln protokollieren

Der Collector sieht nur, was pf protokolliert:

- **Zugriffe aus dem Internet** zählen Pakete, die über eine **Pass-Regel mit aktiviertem „Protokollieren“** auf der WAN-Schnittstelle eine Verbindung von einer öffentlichen Adresse geöffnet haben. Schalte „Protokollieren“ bei den Pass-Regeln deiner Port-Weiterleitungen ein (Firewall → Regeln → WAN). Das ergibt eine Logzeile pro neuer Verbindung.
- **Gesperrte Pakete** zählen Sperrregeln mit aktiviertem „Protokollieren“. Die Standard-Sperrregel protokolliert OPNsense von sich aus; bei eigenen Sperrregeln „Protokollieren“ einschalten, etwa bei der letzten Regel einer DMZ.

Ziele mit Broadcast-, Multicast- und Link-Local-Adressen zählen bei den Sperren nicht mit: In einem typischen Heimnetz machen mDNS und SSDP fast alle gesperrten Pakete auf der WAN-Seite aus und würden alles andere überdecken.

## 4. GeoIP-Datenbank

Länder werden lokal in der Datenbank „IP to Country Lite“ von DB-IP nachgeschlagen (`/var/db/beszel-opnsense/geoip/dbip-country-lite.mmdb`, CC BY 4.0). Das Installationsskript lädt sie einmal herunter. Für monatliche Updates unter System → Einstellungen → Cron einen Auftrag mit dem Befehl **„beszel-opnsense: update GeoIP country database (DB-IP Lite)“** anlegen, zum Beispiel am 3. um 04:17 Uhr. Der Auftrag startet `geoip-update.sh` über configd: Download von download.db-ip.com, Prüfung mit dem Leser des Collectors, atomarer Austausch. Von Hand: `configctl beszelopnsense geoip-update`.

Ohne Datenbank funktioniert alles andere; nur das Länderdiagramm bleibt leer, und `opnsense_geoip_available` ist 0.

## 5. Kennzahlen und ihre Bedeutung

Ereigniszählungen sind Momentwerte über ein gleitendes Zeitfenster (Standard 15 Minuten). Sie hängen also nicht davon ab, wie oft der Agent abfragt.

| Kennzahl | Bedeutung |
|---|---|
| `opnsense_collection_success` | 1 nach einem vollständigen Durchlauf, 0 bei einem erkannten Fehler (dann steht sonst nichts in der Datei), fehlt, wenn die Datei veraltet ist |
| `opnsense_geoip_available` | 1, wenn die Länderdatenbank geladen ist |
| `opnsense_inbound_connections` | Neue Verbindungen von öffentlichen Adressen über protokollierte Pass-Regeln auf WAN im Zeitfenster |
| `opnsense_inbound_sources` | Verschiedene öffentliche Quelladressen dieser Verbindungen |
| `opnsense_inbound_active` | pf-Verbindungen, die von öffentlichen Adressen geöffnet wurden, jetzt |
| `opnsense_inbound_sources_by_country{country="US"}` | Quelladressen nach Land: die Top 10 einzeln, der Rest als `other`, nicht auflösbare als `unknown` |
| `opnsense_blocked_packets{zone="internet"}` | Gesperrte Pakete nach Herkunft: `internet` und `wan_local` (öffentliche/private Quelle auf WAN), sonst die interne Schnittstelle (`lan`, `opt1` …) |
| `opnsense_blocked_by_rule{rule="<label>"}` | Gesperrte Pakete je protokollierter Sperrregel; Regeln mit gleicher Beschreibung ergeben eine Linie |
| `opnsense_blocked_internal_by_port{port="tcp_25"}` | Gesperrte Pakete aus internen Schnittstellen nach Protokoll und Ziel-Port: die Top 8, der Rest als `other` |
| `opnsense_auth{service="webgui",result="failed"}` | Anmeldungen nach Dienst (`webgui`, `sshd`, `login`, `other`) und Ergebnis |
| `opnsense_pf_states` | Aktuelle Einträge der pf-Zustandstabelle |
| `opnsense_pf_state_mismatch_total` | Pakete, die zu keiner Verbindung passten (als Zuwachs je Intervall dargestellt) |
| `opnsense_log_skipped_bytes_total` | Vom Flutschutz übersprungene Log-Bytes (siehe [Abschnitt 6](#6-sicherheit)) |

**Summen (ab v0.2.0)**, nur Verkehr von öffentlichen Adressen auf der WAN-Seite:

| Kennzahl | Bedeutung |
|---|---|
| `opnsense_internet_1h{kind="…"}`, `opnsense_internet_24h`, `opnsense_internet_7d`, `opnsense_internet_all` | Abgewehrte Pakete (`blocked`) und neue durchgelassene Verbindungen von fremden (`passed`) und bekannten Quellen (`passed_known`) |
| `opnsense_internet_passed_by_source{source="…"}` | Nur mit `--show-sources`: durchgelassene Verbindungen der letzten 7 Tage nach Quell-IP, Top 15, ohne bekannte Quellen |
| `opnsense_internet_blocked_by_country{country="US"}` | Abgewehrte Pakete der letzten 24 Stunden nach Land, Top 10 |
| `opnsense_internet_blocked_by_port{port="tcp_443"}` | Abgewehrte Pakete der letzten 24 Stunden nach Protokoll und Ziel-Port, Top 8 |
| `opnsense_internet_blocked_by_rule{rule="<label>"}` | Abgewehrte Pakete der letzten 24 Stunden je protokollierter Sperrregel |

Die letzten 60 Minuten sind genau. Bei den längeren Summen wird in vollen Stunden gezählt, „24 Stunden“ umfasst also die laufende und die 23 Stunden davor. Beim ersten Start füllt der Collector die Zähler aus den noch vorhandenen Tageslogs. Danach stehen sie in `state.json` (nur Zählwerte, mit `--show-sources` auch die IP-Adressen durchgelassener Verbindungen) und werden nach einer Pause aus den Logs ergänzt. Pakete und Verbindungen sind nicht direkt vergleichbar: Ein Versuch erzeugt oft mehrere Pakete.

Gesperrte Pakete aus dem Internet enthalten auch Nachzügler bereits geschlossener Verbindungen, die die Standard-Sperrregel als „state violation“ abfängt.

## 6. Sicherheit

- **Nur lesend:** Der Collector ruft `/sbin/pfctl -si` und `-ss` mit festen Pfaden, minimaler Umgebung und 10 Sekunden Zeitlimit auf, nie über eine Shell. Er liest die Logs, `/tmp/rules.debug` und `/conf/config.xml`. Er ändert nichts und baut keine Netzverbindung auf.
- **Keine Adressen oder Namen in der Ausgabe:** Die Metrikdatei enthält nur Zählwerte; IP-Adressen durchgelassener Verbindungen kommen nur mit `--show-sources` dazu. Labels sind auf geprüfte Werte beschränkt: Regel-Labels, Schnittstellennamen aus der Konfiguration, Protokoll/Port, feste Dienstnamen, ISO-Ländercodes.
- **Logs als nicht vertrauenswürdige Eingabe:** Logzeilen können Werte enthalten, die ein Angreifer beeinflusst. Felder werden streng geprüft (IP-Adressen mit `ipaddress`, Ports als Zahlen bis 65535, Namen gegen feste Muster); alles andere wird verworfen.
- **Begrenzte Ressourcen:** höchstens 32 MiB je Log und Durchlauf (darüber hinaus wird übersprungen und in `opnsense_log_skipped_bytes_total` gezählt), Zeilen bis 4 KiB, höchstens 200.000 Ereignisse je Art im Zeitfenster, höchstens 24 Sperrregeln.
- **Atomare Ausgabe, root gehörend:** Dateien werden als temporäre Datei geschrieben und umbenannt, Rechte 0644, in `/var/db/beszel-opnsense` (root, 0755). Der Agent bekommt nur Leserechte.
- **Isoliertes Python:** Start mit `python3 -I -B`: keine Site-Pakete des Benutzers, keine Umgebungsvariablen, keine Bytecode-Dateien.
- **Ehrliche Werte:** Bei einem Fehler steht in der Datei nur `opnsense_collection_success 0`, nie erfundene Nullwerte.

## 7. Grenzen

- Steht die Firewall hinter einem weiteren Router (etwa einem Heimrouter mit NAT), erreicht sie nur, was dieser weiterleitet. Port-Scans aus dem Internet enden dann am Router und tauchen hier nicht auf.
- Gezählt werden nur protokollierte Regeln (siehe [Abschnitt 3](#3-zu-zählende-regeln-protokollieren)).
- Gateway-Latenzen werden nicht erfasst.
- Die Dateien liegen außerhalb der OPNsense-Pakete. Kleine Updates behalten sie; nach einem großen Upgrade prüfen, ob der Dienst noch läuft.
- `pfctl -ss` listet jede Verbindung; bei sehr großer Zustandstabelle dauert ein Durchlauf entsprechend länger.

## 8. Deinstallieren

Als root auf der Firewall:

```sh
service beszel_opnsense stop
rm /etc/rc.conf.d/beszel_opnsense /usr/local/etc/rc.d/beszel_opnsense
rm /usr/local/opnsense/service/conf/actions.d/actions_beszelopnsense.conf
service configd restart
rm -rf /usr/local/libexec/beszel-opnsense /var/db/beszel-opnsense
```

> [!TIP]
> Den Cron-Auftrag unter System → Einstellungen → Cron und `CONFIG` aus der Umgebung des Agents entfernen, dann den Agent neu starten. Firewall-Regeln und Logs bleiben unverändert.

---

<div align="center"><sub>IP Geolocation by <a href="https://db-ip.com">DB-IP</a> (CC BY 4.0) · MIT-Lizenz · Kein offizielles Beszel- oder OPNsense-Projekt</sub></div>

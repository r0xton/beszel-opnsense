#!/usr/local/bin/python3
"""Read-only OPNsense security metrics for Beszel custom metrics.

Runs on the firewall as a small daemon. Every cycle it reads pf statistics,
the new lines of the firewall log and the audit log, and atomically rewrites a
Prometheus text file that the Beszel agent reads (PR henrygd/beszel#2562).
It also keeps the agent's chart config (display names for rules, zones and
countries) up to date.

Hourly counts are kept in a state file, so the 24 h, 7 day and overall sums survive
restarts; on the first start they are filled from the daily logs still on disk.

Only counts are written: no user names, and no IP addresses unless --show-sources
asks for the addresses of connections that were let through. The collector never
changes the firewall and opens no network connection.
"""
import argparse
import collections
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

VERSION = '0.3.0'

STATE_DIR = Path('/var/db/beszel-opnsense')
METRICS_PATH = STATE_DIR / 'metrics.prom'
AGENT_CONFIG_PATH = STATE_DIR / 'agent-config.yml'
STATE_PATH = STATE_DIR / 'state.json'
GEOIP_DB = STATE_DIR / 'geoip' / 'dbip-country-lite.mmdb'
FILTER_LOG = Path('/var/log/filter/latest.log')
AUDIT_LOG = Path('/var/log/audit/latest.log')
RULES_DEBUG = Path('/tmp/rules.debug')
CONFIG_XML = Path('/conf/config.xml')
PFCTL = '/sbin/pfctl'

INTERVAL = 30            # seconds between cycles
WINDOW = 15 * 60         # sliding window for event counts, seconds
BACKFILL_BYTES = 16 << 20    # read at most this much of a log on start
MAX_READ_BYTES = 32 << 20    # per log and cycle; more is skipped (flood guard)
MAX_LINE = 4096
MAX_EVENTS = 200_000     # per event kind kept in the window
MAX_RULES = 24           # block rules charted
GEOIP_TOP = 10
PORT_TOP = 8
SOURCE_TOP = 15
PFCTL_TIMEOUT = 10
HOURS_KEPT = 7 * 24      # hourly buckets kept for the sums
MAX_KEYS = 256           # countries/ports/rules per hourly bucket; the rest is "other"
MAX_CATCHUP_BYTES = 256 << 20    # per daily log when catching up after a start
STATE_INTERVAL = 300     # seconds between writes of the state file
KNOWN_INTERVAL = 600     # seconds between reads of the known-source tables
MAX_KNOWN = 10_000       # networks read per known-source table

AUTH_SERVICES = ('webgui', 'sshd', 'login')
# Common ports get display names; others show as their series key.
NAMED_PORTS = {
    'tcp': (20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587,
            636, 853, 993, 995, 1433, 1883, 2049, 3306, 3389, 5432, 5900, 6379, 8000,
            8080, 8443, 9000, 9090, 9100, 22000, 27017),
    'udp': (53, 67, 68, 69, 123, 137, 138, 161, 443, 500, 514, 853, 1194, 1900, 3478,
            4500, 5353, 21027, 22000, 51820),
}

TEXT = {
    'en': {
        'collector': ('Firewall collector', '1 = statistics and logs read, GeoIP database loaded'),
        'success': 'Collected', 'geoip': 'GeoIP database',
        'inbound': ('Firewall – access from the internet',
                    'Last {w} min: new connections and source IPs; active connections now'),
        'inbound_connections': 'New connections', 'inbound_sources': 'Source IPs',
        'inbound_active': 'Active connections',
        'countries': ('Firewall – internet sources by country',
                      'Distinct source IPs of the last {w} min, top {n}. IP Geolocation by DB-IP (CC BY 4.0)'),
        'zones': ('Firewall – blocked packets',
                  'Last {w} min, by where they came from; broadcast and multicast are left out'),
        'zone_internet': 'Internet', 'zone_wan_local': 'Local network (WAN side)',
        'rules': ('Firewall – blocked packets per rule', 'Last {w} min, logged block rules'),
        'ports': ('Firewall – blocked from internal networks',
                  'Last {w} min, by destination port: packets from networks behind the firewall that a rule stopped'),
        'sum_1h': 'Firewall – internet, last 60 minutes',
        'sum_24h': 'Firewall – internet, last 24 hours',
        'sum_7d': 'Firewall – internet, last 7 days',
        'sum_all': 'Firewall – internet, since counting began',
        'sum': 'Sums: blocked packets and new connections let through (packets and connections are not directly comparable)',
        'sum_blocked': 'Blocked packets', 'sum_passed': 'Let through: other sources',
        'sum_passed_known': 'Let through: known sources',
        'sources': ('Firewall – let through: other source IPs',
                    'New connections of the last 7 days, top {s}, without known sources. IP Geolocation by DB-IP (CC BY 4.0)'),
        'other_sources': 'Other IPs',
        'blocked_countries': ('Firewall – blocked from the internet by country',
                              'Packets of the last 24 hours, top {n}. IP Geolocation by DB-IP (CC BY 4.0)'),
        'blocked_ports': ('Firewall – blocked from the internet by port', 'Packets of the last 24 hours, by destination port'),
        'blocked_rules': ('Firewall – blocked from the internet per rule', 'Packets of the last 24 hours, logged block rules'),
        'auth': ('Firewall – logins', 'Last {w} min, from the audit log'),
        'auth_ok': '{s}: successful', 'auth_fail': '{s}: failed',
        'pf': ('Firewall – pf state table', 'Current states; packets that did not match their state'),
        'pf_states': 'States', 'pf_mismatch': 'State mismatches',
        'other_ports': 'Other ports', 'other': 'Other countries', 'unknown': 'Unknown/private',
        'service': {'webgui': 'Web GUI', 'sshd': 'SSH', 'login': 'Console', 'other': 'Other'},
    },
    'de': {
        'collector': ('Firewall-Collector', '1 = Statistik und Logs gelesen, GeoIP-Datenbank geladen'),
        'success': 'Erfolg', 'geoip': 'GeoIP-Datenbank',
        'inbound': ('Firewall – Zugriffe aus dem Internet',
                    'Letzte {w} Min.: neue Verbindungen und Quell-IPs; aktive Verbindungen jetzt'),
        'inbound_connections': 'Neue Verbindungen', 'inbound_sources': 'Quell-IPs',
        'inbound_active': 'Aktive Verbindungen',
        'countries': ('Firewall – Quellen aus dem Internet nach Land',
                      'Verschiedene Quell-IPs der letzten {w} Min., Top {n}. IP Geolocation by DB-IP (CC BY 4.0)'),
        'zones': ('Firewall – Gesperrte Pakete',
                  'Letzte {w} Min., nach Herkunft; Broadcast und Multicast nicht mitgezählt'),
        'zone_internet': 'Internet', 'zone_wan_local': 'Lokales Netz (WAN-Seite)',
        'rules': ('Firewall – Gesperrte Pakete je Regel', 'Letzte {w} Min., protokollierte Sperrregeln'),
        'ports': ('Firewall – Gesperrt aus internen Netzen',
                  'Letzte {w} Min., nach Ziel-Port: Pakete aus Netzen hinter der Firewall, die eine Regel gestoppt hat'),
        'sum_1h': 'Firewall – Internet, letzte 60 Minuten',
        'sum_24h': 'Firewall – Internet, letzte 24 Stunden',
        'sum_7d': 'Firewall – Internet, letzte 7 Tage',
        'sum_all': 'Firewall – Internet, seit Beginn der Zählung',
        'sum': 'Summen: abgewehrte Pakete und durchgelassene neue Verbindungen (Pakete und Verbindungen sind nicht direkt vergleichbar)',
        'sum_blocked': 'Abgewehrte Pakete', 'sum_passed': 'Durchgelassen: fremde Quellen',
        'sum_passed_known': 'Durchgelassen: bekannte Quellen',
        'sources': ('Firewall – Durchgelassen: fremde Quell-IPs',
                    'Neue Verbindungen der letzten 7 Tage, Top {s}, ohne bekannte Quellen. IP Geolocation by DB-IP (CC BY 4.0)'),
        'other_sources': 'Andere IPs',
        'blocked_countries': ('Firewall – Abgewehrt aus dem Internet nach Land',
                              'Pakete der letzten 24 Stunden, Top {n}. IP Geolocation by DB-IP (CC BY 4.0)'),
        'blocked_ports': ('Firewall – Abgewehrt aus dem Internet nach Ziel-Port', 'Pakete der letzten 24 Stunden'),
        'blocked_rules': ('Firewall – Abgewehrt aus dem Internet je Regel', 'Pakete der letzten 24 Stunden, protokollierte Sperrregeln'),
        'auth': ('Firewall – Anmeldungen', 'Letzte {w} Min., aus dem Audit-Log'),
        'auth_ok': '{s}: erfolgreich', 'auth_fail': '{s}: fehlgeschlagen',
        'pf': ('Firewall – pf-Zustandstabelle', 'Aktuelle Verbindungen; Pakete, die zu keiner Verbindung passten'),
        'pf_states': 'Verbindungen', 'pf_mismatch': 'Ungültige Pakete (state-mismatch)',
        'other_ports': 'Andere Ports', 'other': 'Andere Länder', 'unknown': 'Unbekannt/privat',
        'service': {'webgui': 'Web-GUI', 'sshd': 'SSH', 'login': 'Konsole', 'other': 'Andere'},
    },
}

LOG_LINE = re.compile(r'^<\d{1,3}>1 (\S{19,35}) \S+ (\S+) \d+ - \[[^\]]*\] (.*)$')
TABLE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,31}$')
RID = re.compile(r'^[0-9a-f]{32}$|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
IFNAME = re.compile(r'^[a-z][a-z0-9_.]{0,15}$')
RULE_LINE = re.compile(r'^\s*block\b.*\blog\b.*\blabel "([0-9a-f-]{32,36})"\s*#\s*(.*)$')
AUTH_OK = re.compile(r'\buser \S{1,128} authenticated successfully for (\w{1,32}) ')
AUTH_FAIL = re.compile(r'\buser \S{1,128} could not authenticate for (\w{1,32})[.,]')
STATE_LINE = re.compile(r'^\S+ \S+ (\S+)(?: \(\S+\))? <- (\S+) ')

# --- MaxMind DB reader (OPNsense's Python has no maxminddb module) -----------

METADATA_MARKER = b'\xab\xcd\xefMaxMind.com'


class InvalidDatabaseError(ValueError):
    pass

class Reader:
    def __init__(self, path):
        with open(path, 'rb') as f:
            self._buf = f.read()
        start = self._buf.rfind(METADATA_MARKER, max(0, len(self._buf) - 128 * 1024))
        if start < 0:
            raise InvalidDatabaseError('No MaxMind DB metadata found')
        start += len(METADATA_MARKER)
        meta, _ = _Decoder(self._buf, start).decode(start)
        if not isinstance(meta, dict):
            raise InvalidDatabaseError('Invalid metadata')
        self.metadata = meta
        try:
            self._nodes = int(meta['node_count'])
            self._record_size = int(meta['record_size'])
            self._ip_version = int(meta['ip_version'])
        except (KeyError, TypeError, ValueError) as exc:
            raise InvalidDatabaseError(f'Incomplete metadata: {exc}') from None
        if self._record_size not in (24, 28, 32):
            raise InvalidDatabaseError(f'Unsupported record size {self._record_size}')
        self._node_bytes = self._record_size * 2 // 8
        tree_size = self._node_bytes * self._nodes
        self._data_start = tree_size + 16
        if self._data_start > start:
            raise InvalidDatabaseError('Search tree larger than file')
        self._decoder = _Decoder(self._buf, self._data_start)
        self._ipv4_start = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self._buf = b''

    @property
    def database_type(self):
        return str(self.metadata.get('database_type', ''))

    def _record(self, node, bit):
        b = self._buf
        if self._record_size == 24:
            off = node * 6 + bit * 3
            return int.from_bytes(b[off:off + 3], 'big')
        if self._record_size == 28:
            base = node * 7
            if bit == 0:
                return ((b[base + 3] & 0xF0) << 20) | int.from_bytes(b[base:base + 3], 'big')
            return ((b[base + 3] & 0x0F) << 24) | int.from_bytes(b[base + 4:base + 7], 'big')
        off = node * 8 + bit * 4
        return int.from_bytes(b[off:off + 4], 'big')

    def _start_node(self, bits):
        if self._ip_version == 6 and bits == 32:
            if self._ipv4_start is None:
                node = 0
                for _ in range(96):
                    if node >= self._nodes:
                        break
                    node = self._record(node, 0)
                self._ipv4_start = node
            return self._ipv4_start
        return 0

    def _resolve(self, pointer):
        offset = pointer - self._nodes - 16
        if offset < 0 or self._data_start + offset >= len(self._buf):
            raise InvalidDatabaseError('Invalid data pointer in search tree')
        return self._decoder.decode(self._data_start + offset)[0]

    def get(self, ip):
        """Return the record for an IP address (str or ipaddress object), or None."""
        addr = ipaddress.ip_address(ip)
        if addr.version == 6 and self._ip_version == 4:
            raise ValueError('IPv6 address in an IPv4-only database')
        bits = addr.max_prefixlen
        value = int(addr)
        node = self._start_node(bits)
        for i in range(bits):
            if node >= self._nodes:
                break
            node = self._record(node, (value >> (bits - 1 - i)) & 1)
        if node == self._nodes:
            return None
        if node > self._nodes:
            return self._resolve(node)
        raise InvalidDatabaseError('Search tree ended inside a node')

    def records(self):
        """Yield every distinct data record (walks the whole tree; takes seconds)."""
        seen = set()
        stack = [0]
        visited = set()
        while stack:
            node = stack.pop()
            if node in visited:
                continue
            visited.add(node)
            for bit in (0, 1):
                child = self._record(node, bit)
                if child < self._nodes:
                    stack.append(child)
                elif child > self._nodes and child not in seen:
                    seen.add(child)
                    yield self._resolve(child)


class _Decoder:
    def __init__(self, buf, base):
        self._buf = buf
        self._base = base  # pointers are relative to the section start

    def _uint(self, offset, size):
        return int.from_bytes(self._buf[offset:offset + size], 'big'), offset + size

    def decode(self, offset):
        buf = self._buf
        if offset >= len(buf):
            raise InvalidDatabaseError('Data offset out of range')
        ctrl = buf[offset]
        offset += 1
        kind = ctrl >> 5
        if kind == 1:  # pointer
            ss = (ctrl >> 3) & 0x3
            vvv = ctrl & 0x7
            if ss == 0:
                p = (vvv << 8) | buf[offset]
                offset += 1
            elif ss == 1:
                p = ((vvv << 16) | int.from_bytes(buf[offset:offset + 2], 'big')) + 2048
                offset += 2
            elif ss == 2:
                p = ((vvv << 24) | int.from_bytes(buf[offset:offset + 3], 'big')) + 526336
                offset += 3
            else:
                p = int.from_bytes(buf[offset:offset + 4], 'big')
                offset += 4
            value, _ = self.decode(self._base + p)
            return value, offset
        if kind == 0:  # extended type
            kind = 7 + buf[offset]
            offset += 1
        size = ctrl & 0x1F
        if size == 29:
            size = 29 + buf[offset]
            offset += 1
        elif size == 30:
            size = 285 + int.from_bytes(buf[offset:offset + 2], 'big')
            offset += 2
        elif size == 31:
            size = 65821 + int.from_bytes(buf[offset:offset + 3], 'big')
            offset += 3
        if kind == 2:
            return buf[offset:offset + size].decode('utf-8'), offset + size
        if kind == 3:
            return struct.unpack('>d', buf[offset:offset + 8])[0], offset + 8
        if kind == 4:
            return bytes(buf[offset:offset + size]), offset + size
        if kind in (5, 6, 9, 10):
            return self._uint(offset, size)
        if kind == 7:
            result = {}
            for _ in range(size):
                key, offset = self.decode(offset)
                result[key], offset = self.decode(offset)
            return result, offset
        if kind == 8:
            raw = buf[offset:offset + size].rjust(4, b'\0')
            return struct.unpack('>i', raw)[0], offset + size
        if kind == 11:
            items = []
            for _ in range(size):
                item, offset = self.decode(offset)
                items.append(item)
            return items, offset
        if kind == 14:
            return bool(size), offset
        if kind == 15:
            return struct.unpack('>f', buf[offset:offset + 4])[0], offset + 4
        raise InvalidDatabaseError(f'Unsupported data type {kind}')


# --- helpers -----------------------------------------------------------------

def metric(name, kind, help_text, samples):
    return [f'# HELP {name} {help_text}', f'# TYPE {name} {kind}', *samples]


def series_key(name, label_value):
    # Mirrors the agent's seriesKey(): label values become [\w]+ runs joined by "_".
    value = re.sub(r'[^\w]+', '_', label_value).strip('_')
    return f'{name}_{value}' if value else name


def parse_ip(text):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def parse_time(text):
    try:
        return datetime.datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def publish(path, data, mode=0o644):
    """Atomically replace path (in a root-owned directory) with data, mode 0644."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.tmp-', delete=False) as f:
            temp = Path(f.name)
            f.write(data)
            os.fchmod(f.fileno(), mode)
        os.replace(temp, path)
        temp = None
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def run(args):
    return subprocess.run(args, check=True, capture_output=True, text=True,
                          timeout=PFCTL_TIMEOUT, env={'PATH': '/sbin:/bin:/usr/sbin:/usr/bin', 'LC_ALL': 'C'}).stdout


# --- configuration of the firewall (read-only) -------------------------------

class Interfaces:
    """Interface roles from config.xml: device -> (id, description, networks)."""

    def __init__(self, path=None):
        path = CONFIG_XML if path is None else path
        self.by_device = {}
        self.wan_devices = set()
        self.broadcasts = {ipaddress.ip_address('255.255.255.255')}
        root = ET.parse(path).getroot()
        section = root.find('interfaces')
        for node in (section if section is not None else ()):
            ident = node.tag
            device = (node.findtext('if') or '').strip()
            if not IFNAME.match(ident) or not IFNAME.match(device) or re.match(r'^(lo|pflog|enc)\d', device):
                continue
            descr = (node.findtext('descr') or ident.upper()).strip()[:40] or ident.upper()
            self.by_device[device] = (ident, descr)
            if ident == 'wan':
                self.wan_devices.add(device)
            addr, bits = (node.findtext('ipaddr') or '').strip(), (node.findtext('subnet') or '').strip()
            try:
                net = ipaddress.ip_network(f'{addr}/{bits}', strict=False)
            except ValueError:
                continue
            if net.version == 4 and net.prefixlen < 31:
                self.broadcasts.add(net.broadcast_address)

    def zone(self, device, src):
        """Where a blocked packet came from: internet, wan_local or an internal interface id."""
        if device in self.wan_devices:
            return 'internet' if src.is_global else 'wan_local'
        entry = self.by_device.get(device)
        return entry[0] if entry else None

    def internal_zones(self):
        return {ident: descr for dev, (ident, descr) in self.by_device.items()
                if dev not in self.wan_devices}

    def is_noise(self, dst):
        return dst.is_multicast or dst in self.broadcasts or dst.is_link_local


def block_rules(path=None):
    """Logged block rules from the generated pf ruleset.

    Returns (charted, alias): charted maps one label per description to that
    description; alias maps every label to its charted label, so pf rules that
    OPNsense generates twice (IPv4/IPv6, several interfaces) form one line.
    """
    charted, alias, by_descr = {}, {}, {}
    with open(RULES_DEBUG if path is None else path, encoding='utf-8', errors='replace') as f:
        for line in f:
            if line.lstrip().startswith('#'):
                continue
            m = RULE_LINE.match(line)
            if not m or not RID.match(m.group(1)) or m.group(1) in alias:
                continue
            rid, descr = m.group(1), m.group(2).strip()[:60] or m.group(1)
            if descr not in by_descr:
                if len(charted) >= MAX_RULES:
                    continue
                by_descr[descr] = rid
                charted[rid] = descr
            alias[rid] = by_descr[descr]
    return charted, alias


# --- log following -----------------------------------------------------------

class LogFollower:
    """Yields new complete lines of a log behind a symlink that rotates daily."""

    def __init__(self, path, backfill=BACKFILL_BYTES):
        self.path = path
        self.file = None
        self.ident = None
        self.backfill = backfill
        self.skipped = 0
        self._partial = b''

    def close(self):
        if self.file is not None:
            self.file.close()
            self.file = None

    def _open(self, start_at_end):
        target = self.path.resolve(strict=True)
        f = open(target, 'rb')
        st = os.fstat(f.fileno())
        if start_at_end is None:
            f.seek(max(0, st.st_size - self.backfill))
            if f.tell():
                f.readline()  # drop the partial first line
        elif start_at_end:
            f.seek(st.st_size)
        self.file, self.ident, self._partial = f, (st.st_dev, st.st_ino), b''

    def lines(self):
        first = self.file is None
        if first:
            self._open(None)
        out = list(self._read())
        try:
            st = os.stat(self.path)
        except OSError:
            return out
        if (st.st_dev, st.st_ino) != self.ident:  # rotated: finish the old file, start the new one
            out += self._read()
            self.file.close()
            self._open(False)
            out += self._read()
        return out

    def _read(self):
        f = self.file
        size = os.fstat(f.fileno()).st_size
        if size < f.tell():  # truncated
            f.seek(0)
            self._partial = b''
        if size - f.tell() > MAX_READ_BYTES:
            self.skipped += size - f.tell()
            f.seek(size)
            self._partial = b''
            return []
        data = self._partial + f.read(MAX_READ_BYTES)
        lines = data.split(b'\n')
        self._partial = lines.pop()
        if len(self._partial) > MAX_LINE:
            self._partial = b''
        return [l.decode('utf-8', 'replace') for l in lines if 0 < len(l) <= MAX_LINE]


def parse_filter_line(line):
    """Return (ts, device, action, direction, rid, proto, src, dst, dport) or None."""
    m = LOG_LINE.match(line)
    if not m or m.group(2) != 'filterlog':
        return None
    ts = parse_time(m.group(1))
    f = m.group(3).split(',')
    if ts is None or len(f) < 10:
        return None
    rid, device, action, direction, version = f[3], f[4], f[6], f[7], f[8]
    if action not in ('pass', 'block') or direction not in ('in', 'out') or not IFNAME.match(device):
        return None
    if version == '4' and len(f) >= 20:
        proto, src, dst, rest = f[16], f[18], f[19], f[20:]
    elif version == '6' and len(f) >= 17:
        proto, src, dst, rest = f[12], f[15], f[16], f[17:]
    else:
        return None
    src_ip, dst_ip = parse_ip(src), parse_ip(dst)
    if src_ip is None or dst_ip is None or not re.fullmatch(r'[a-z0-9-]{1,16}', proto):
        return None
    dport = None
    if proto in ('tcp', 'udp') and len(rest) >= 2 and rest[1].isdigit() and int(rest[1]) <= 65535:
        dport = int(rest[1])
    return ts, device, action, direction, rid if RID.match(rid) else None, proto, src_ip, dst_ip, dport


def parse_audit_line(line):
    """Return (ts, service, ok) for login lines of the audit log, or None."""
    m = LOG_LINE.match(line)
    if not m:
        return None
    ts = parse_time(m.group(1))
    if ts is None:
        return None
    for pattern, ok in ((AUTH_OK, True), (AUTH_FAIL, False)):
        a = pattern.search(m.group(3))
        if a:
            service = a.group(1).lower()
            return ts, service if service in AUTH_SERVICES else 'other', ok
    return None


# --- pf ----------------------------------------------------------------------

def pf_info(text):
    states = re.search(r'^\s*current entries\s+(\d+)', text, re.M)
    mismatch = re.search(r'^\s*state-mismatch\s+(\d+)', text, re.M)
    if not states or not mismatch:
        raise ValueError('Unexpected pfctl -si output')
    return int(states.group(1)), int(mismatch.group(1))


def address_of(endpoint):
    """IP of 'a.b.c.d:port' or 'v6addr[port]' as printed by pfctl -ss."""
    if '[' in endpoint:
        return parse_ip(endpoint.split('[', 1)[0])
    return parse_ip(endpoint.rsplit(':', 1)[0] if endpoint.count(':') == 1 else endpoint)


def inbound_states(text):
    """Count states of connections that came in from public addresses."""
    count = 0
    for line in text.splitlines():
        m = STATE_LINE.match(line)
        if m:
            ip = address_of(m.group(2))
            if ip is not None and ip.is_global:
                count += 1
    return count


# --- sums --------------------------------------------------------------------

class Tally:
    """Hourly counts of internet traffic and overall totals, kept across restarts."""

    KINDS = ('blocked', 'passed', 'passed_known')
    GROUPS = ('country', 'port', 'rule', 'source')   # source: let through, the others: blocked

    def __init__(self):
        self.until = 0.0     # newest log time counted so far
        self.total = dict.fromkeys(self.KINDS, 0)
        self.hours = {}      # hour number -> {kind: n, group: {key: n}}

    def add(self, ts, kind, **groups):
        self.until = max(self.until, ts)
        self.total[kind] += 1
        hour = int(ts // 3600)
        bucket = self.hours.setdefault(hour, {})
        bucket[kind] = bucket.get(kind, 0) + 1
        for group, key in groups.items():
            if key is None:
                continue
            counts = bucket.setdefault(group, {})
            if key not in counts and len(counts) >= MAX_KEYS:
                key = 'other'
            counts[key] = counts.get(key, 0) + 1

    def expire(self, now):
        limit = int(now // 3600) - HOURS_KEPT
        for hour in [h for h in self.hours if h <= limit]:
            del self.hours[hour]

    def _recent(self, now, hours):
        first = int(now // 3600) - hours
        return [b for h, b in self.hours.items() if h > first]

    def sums(self, now, hours):
        recent = self._recent(now, hours)
        return {k: sum(b.get(k, 0) for b in recent) for k in self.KINDS}

    def group(self, now, hours, name):
        counts = collections.Counter()
        for b in self._recent(now, hours):
            counts.update(b.get(name, {}))
        return counts

    def dump(self):
        return json.dumps({'version': 1, 'until': self.until, 'total': self.total,
                           'hours': {str(h): b for h, b in sorted(self.hours.items())}}, separators=(',', ':')) + '\n'

    @classmethod
    def load(cls, path):
        """Read the state file; raises ValueError if it is damaged."""
        def count(n):
            if type(n) is not int or n < 0:
                raise ValueError('bad count')
            return n
        tally = cls()
        try:
            data = json.loads(Path(path).read_text(encoding='utf-8'))
            if data['version'] != 1:
                raise ValueError('unknown version')
            tally.until = float(data['until'])
            tally.total = {k: count(data['total'][k]) for k in cls.KINDS}
            for hour, b in data['hours'].items():
                bucket = {k: count(b[k]) for k in cls.KINDS if k in b}
                for g in cls.GROUPS:
                    if g in b:
                        # Keys end up as metric labels: accept only what add() can have written.
                        bucket[g] = {k: count(n) for k, n in b[g].items()
                                     if (k == 'other' or parse_ip(k) is not None if g == 'source'
                                         else re.fullmatch(r'[A-Za-z0-9_-]{1,40}', k))}
                tally.hours[int(hour)] = bucket
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError(f'damaged state file: {exc!r}') from exc
        return tally


def known_networks(tables):
    """Networks of the pf tables (OPNsense aliases) whose sources count as known."""
    nets = []
    for table in tables:
        try:
            out = run([PFCTL, '-t', table, '-T', 'show'])
        except subprocess.SubprocessError as exc:
            print(f'Cannot read alias {table}: {exc}', file=sys.stderr)
            continue
        for token in out.split()[:MAX_KNOWN]:
            try:
                nets.append(ipaddress.ip_network(token, strict=False))
            except ValueError:
                pass   # e.g. negated entries
    return nets


def top(counts, limit):
    """The largest entries, the rest summed as "other"."""
    ranked = sorted((k for k in counts if k != 'other'), key=lambda k: (-counts[k], k))
    result = {k: counts[k] for k in ranked[:limit]}
    rest = counts.get('other', 0) + sum(counts[k] for k in ranked[limit:])
    if rest:
        result['other'] = rest
    return result


# --- collector ---------------------------------------------------------------

class Collector:
    def __init__(self, lang='de', window=WINDOW, geoip_path=GEOIP_DB, known=(), state_path=None,
                 show_sources=False):
        self.lang = lang
        self.t = TEXT[lang]
        self.window = window
        self.geoip_path = Path(geoip_path)
        self.filter_log = LogFollower(FILTER_LOG)
        self.audit_log = LogFollower(AUDIT_LOG)
        self.inbound = collections.deque(maxlen=MAX_EVENTS)    # (ts, src, dport)
        self.blocked = collections.deque(maxlen=MAX_EVENTS)    # (ts, zone, rid, portkey|None)
        self.auth = collections.deque(maxlen=MAX_EVENTS)       # (ts, service, ok)
        self.internet = collections.deque(maxlen=MAX_EVENTS)   # (ts, kind) of the last 60 minutes
        self.interfaces = None
        self.rules, self.rule_alias = {}, {}
        self._sources = {}   # path -> mtime, to reload config.xml/rules.debug
        self.reader = None
        self._geoip_mtime = None
        self.countries = {}
        self.known_tables = tuple(known)
        self.known = []
        self._known_read = None
        self.state_path = state_path
        self.show_sources = show_sources
        self.tally = None        # loaded with the first logs
        self._counted_until = 0.0
        self._state_saved = None
        self.read_only = False

    def close(self):
        self.filter_log.close()
        self.audit_log.close()

    def _changed(self, path):
        try:
            mtime = os.stat(path).st_mtime_ns
        except OSError:
            return False
        if self._sources.get(path) == mtime:
            return False
        self._sources[path] = mtime
        return True

    def refresh_config(self):
        changed = False
        if self._changed(CONFIG_XML) or self.interfaces is None:
            self.interfaces = Interfaces()
            changed = True
        if self._changed(RULES_DEBUG):
            self.rules, self.rule_alias = block_rules()
            changed = True
        try:
            mtime = os.stat(self.geoip_path).st_mtime_ns
        except OSError:
            mtime = None
        if mtime != self._geoip_mtime:
            self._geoip_mtime = mtime
            self.reader, self.countries = None, {}
            if mtime is not None:
                try:
                    reader = Reader(self.geoip_path)
                    if 'Country' not in reader.database_type and 'country' not in reader.database_type.lower():
                        raise InvalidDatabaseError(reader.database_type)
                    self.countries = country_names(reader, self.lang)
                    self.reader = reader
                except (OSError, ValueError) as exc:
                    print(f'GeoIP database not usable: {exc}', file=sys.stderr)
            changed = True
        return changed

    def refresh_known(self):
        now = time.monotonic()
        if self.known_tables and (self._known_read is None or now - self._known_read >= KNOWN_INTERVAL):
            self._known_read = now
            self.known = known_networks(self.known_tables)

    def _classify(self, line):
        """Return (kind, event) for a line that counts, else None."""
        e = parse_filter_line(line)
        if e is None or e[3] != 'in':
            return None
        ts, device, action, _, rid, proto, src, dst, dport = e
        if action == 'pass':
            if device in self.interfaces.wan_devices and src.is_global:
                return 'inbound', (ts, src, dport)
            return None
        if self.interfaces.is_noise(dst):
            return None
        zone = self.interfaces.zone(device, src)
        if zone is None:
            return None
        return 'blocked', (ts, zone, self.rule_alias.get(rid), f'{proto}_{dport}' if dport is not None else proto, src)

    def _internet_kind(self, kind, event):
        """The Tally kind of an event from the internet, None for local traffic."""
        if kind == 'inbound':
            return 'passed_known' if any(event[1] in net for net in self.known) else 'passed'
        return 'blocked' if event[1] == 'internet' else None

    def _count(self, kind, event):
        """Add an event from the internet to the hourly sums."""
        ts, name = event[0], self._internet_kind(kind, event)
        if name in ('passed', 'passed_known'):
            show = self.show_sources and name == 'passed'
            self.tally.add(ts, name, source=str(event[1]) if show else None)
        elif name == 'blocked':
            _, _, rule, port, src = event
            country = country_of(self.reader, src) if self.reader is not None else 'unknown'
            self.tally.add(ts, 'blocked', country=country, port=port, rule=rule)

    def _start_tally(self):
        """Load the saved sums and count what the daily logs gained since then."""
        self.tally = Tally()
        if self.state_path is not None:
            try:
                self.tally = Tally.load(self.state_path)
            except FileNotFoundError:
                pass
            except (OSError, ValueError) as exc:
                print(f'Sums start again from the logs: {exc}', file=sys.stderr)
        if not self.show_sources:
            for bucket in self.tally.hours.values():
                bucket.pop('source', None)
        since = self.tally.until
        # The daily files, plus latest.log in case it is not a link to one of them.
        files = {}
        for path in [*FILTER_LOG.parent.glob('filter_*.log'), FILTER_LOG]:
            try:
                real = path.resolve(strict=True)
                files[real] = os.stat(real).st_mtime
            except OSError:
                continue
        for path, mtime in sorted(files.items(), key=lambda f: f[1]):
            if mtime < since:
                continue
            with open(path, 'rb') as f:
                size = os.fstat(f.fileno()).st_size
                if size > MAX_CATCHUP_BYTES:
                    f.seek(size - MAX_CATCHUP_BYTES)
                    f.readline()
                for raw in f:
                    if len(raw) > MAX_LINE or b',in,' not in raw or not raw.endswith(b'\n'):
                        continue
                    found = self._classify(raw.decode('utf-8', 'replace').rstrip('\n'))
                    if found and found[1][0] > since:
                        self._count(*found)
        self._counted_until = self.tally.until

    def save_state(self, force=False):
        now = time.monotonic()
        if self.read_only or self.state_path is None or self.tally is None:
            return
        if force or self._state_saved is None or now - self._state_saved >= STATE_INTERVAL:
            publish(self.state_path, self.tally.dump(), 0o600)
            self._state_saved = now

    def read_logs(self):
        if self.tally is None:
            self._start_tally()
        for line in self.filter_log.lines():
            found = self._classify(line)
            if found is None:
                continue
            kind, event = found
            # The first read overlaps with what _start_tally has counted.
            if event[0] > self._counted_until:
                self._count(kind, event)
            name = self._internet_kind(kind, event)
            if name:
                self.internet.append((event[0], name))
            if kind == 'inbound':
                self.inbound.append(event)
            else:
                ts, zone, rule, port, _ = event
                self.blocked.append((ts, zone, rule, None if zone in ('internet', 'wan_local') else port))
        self._counted_until = 0.0
        for line in self.audit_log.lines():
            e = parse_audit_line(line)
            if e is not None:
                self.auth.append(e)

    def _expire(self, now):
        limit = now - self.window
        for q in (self.inbound, self.blocked, self.auth):
            while q and q[0][0] < limit:
                q.popleft()
        while self.internet and self.internet[0][0] < now - 3600:
            self.internet.popleft()

    def collect(self, now=None):
        now = time.time() if now is None else now
        self.refresh_config()
        self.refresh_known()
        self.read_logs()
        self._expire(now)
        self.tally.expire(now)
        self.save_state()
        states, mismatch = pf_info(run([PFCTL, '-si']))
        active = inbound_states(run([PFCTL, '-ss']))
        return self.render(states, mismatch, active, now)

    def render(self, states, mismatch, active, now=None):
        now = time.time() if now is None else now
        lines = health(True)
        lines += metric('opnsense_geoip_available', 'gauge', 'Whether the GeoIP country database is loaded.',
                        [f'opnsense_geoip_available {int(self.reader is not None)}'])
        sources = {src for _, src, _ in self.inbound}
        lines += metric('opnsense_inbound_connections', 'gauge',
                        'New connections from public addresses through logged pass rules in the window.',
                        [f'opnsense_inbound_connections {len(self.inbound)}'])
        lines += metric('opnsense_inbound_sources', 'gauge', 'Distinct public source addresses in the window.',
                        [f'opnsense_inbound_sources {len(sources)}'])
        lines += metric('opnsense_inbound_active', 'gauge', 'Current pf states opened from public addresses.',
                        [f'opnsense_inbound_active {active}'])
        if self.reader is not None and sources:
            geo = country_counts(sources, self.reader)
            lines += metric('opnsense_inbound_sources_by_country', 'gauge',
                            'Distinct public source addresses per country in the window (DB-IP Lite).',
                            [f'opnsense_inbound_sources_by_country{{country="{c}"}} {n}' for c, n in geo.items()])
        zones = collections.Counter(z for _, z, _, _ in self.blocked)
        zone_names = ['internet', 'wan_local', *sorted(self.interfaces.internal_zones())]
        lines += metric('opnsense_blocked_packets', 'gauge', 'Blocked packets in the window by origin.',
                        [f'opnsense_blocked_packets{{zone="{z}"}} {zones.get(z, 0)}' for z in zone_names])
        by_rule = collections.Counter(r for _, _, r, _ in self.blocked if r)
        lines += metric('opnsense_blocked_by_rule', 'gauge', 'Blocked packets in the window per logged block rule.',
                        [f'opnsense_blocked_by_rule{{rule="{r}"}} {by_rule.get(r, 0)}' for r in self.rules])
        ports = collections.Counter(p for _, _, _, p in self.blocked if p)
        ranked = sorted(ports, key=lambda p: (-ports[p], p))
        samples = [f'opnsense_blocked_internal_by_port{{port="{p}"}} {ports[p]}' for p in ranked[:PORT_TOP]]
        if ranked[PORT_TOP:]:
            samples.append(f'opnsense_blocked_internal_by_port{{port="other"}} {sum(ports[p] for p in ranked[PORT_TOP:])}')
        lines += metric('opnsense_blocked_internal_by_port', 'gauge',
                        'Packets from internal networks blocked in the window, by protocol and destination port.',
                        samples or ['opnsense_blocked_internal_by_port{port="none"} 0'])
        last_hour = collections.Counter(k for _, k in self.internet)
        for name, text, sums in (
                ('1h', 'in the last 60 minutes', last_hour),
                ('24h', 'in the last 24 hours', self.tally.sums(now, 24)),
                ('7d', 'in the last 7 days', self.tally.sums(now, 7 * 24)),
                ('all', 'since counting began', self.tally.total)):
            lines += metric(f'opnsense_internet_{name}', 'gauge',
                            f'Blocked packets and passed connections from public addresses {text}.',
                            [f'opnsense_internet_{name}{{kind="{k}"}} {sums[k]}' for k in Tally.KINDS])
        for group, limit in (('country', GEOIP_TOP), ('port', PORT_TOP), ('rule', MAX_RULES)):
            if group == 'country' and self.reader is None:
                continue
            counts = top(self.tally.group(now, 24, group), limit)
            if counts:
                name = f'opnsense_internet_blocked_by_{group}'
                lines += metric(name, 'gauge', f'Blocked packets from public addresses in the last 24 hours, by {group}.',
                                [f'{name}{{{group}="{k}"}} {n}' for k, n in counts.items()])
        if self.show_sources:
            counts = top(self.tally.group(now, 7 * 24, 'source'), SOURCE_TOP)
            if counts:
                lines += metric('opnsense_internet_passed_by_source', 'gauge',
                                'New connections let through in the last 7 days, by source address, without known sources.',
                                [f'opnsense_internet_passed_by_source{{source="{ip}"}} {n}' for ip, n in counts.items()])
        auth = collections.Counter((s, ok) for _, s, ok in self.auth)
        lines += metric('opnsense_auth', 'gauge', 'Logins in the window by service and result.',
                        [f'opnsense_auth{{service="{s}",result="{"ok" if ok else "failed"}"}} {auth.get((s, ok), 0)}'
                         for s in (*AUTH_SERVICES, 'other') for ok in (True, False)])
        lines += metric('opnsense_pf_states', 'gauge', 'Current entries of the pf state table.',
                        [f'opnsense_pf_states {states}'])
        lines += metric('opnsense_pf_state_mismatch_total', 'counter', 'Packets that did not match their state.',
                        [f'opnsense_pf_state_mismatch_total {mismatch}'])
        skipped = self.filter_log.skipped + self.audit_log.skipped
        lines += metric('opnsense_log_skipped_bytes_total', 'counter',
                        'Log bytes skipped because a cycle had too much to read (flood guard).',
                        [f'opnsense_log_skipped_bytes_total {skipped}'])
        return '\n'.join(lines) + '\n'

    # --- agent config --------------------------------------------------------

    def source_names(self):
        """Legend names of the addresses counted in the last 7 days: "192.0.2.1 (DE)"."""
        names = {'other': self.t['other_sources']}
        for ip in {ip for b in self.tally.hours.values() for ip in b.get('source', {})} - {'other'}:
            country = country_of(self.reader, ip) if self.reader is not None else 'unknown'
            names[ip] = ip if country == 'unknown' else f'{ip} ({country})'
        return {series_key('opnsense_internet_passed_by_source', ip): n for ip, n in sorted(names.items())}

    def agent_config(self, metrics_path=METRICS_PATH):
        t, w = self.t, self.window // 60
        q = lambda s: json.dumps(s, ensure_ascii=False)  # JSON strings are valid YAML scalars
        svc = t['service']
        charts = [
            (['opnsense_collection_success', 'opnsense_geoip_available'], t['collector'], None,
             {'opnsense_collection_success': t['success'], 'opnsense_geoip_available': t['geoip']}),
            (['opnsense_inbound_connections', 'opnsense_inbound_sources', 'opnsense_inbound_active'],
             t['inbound'], None,
             {'opnsense_inbound_connections': t['inbound_connections'],
              'opnsense_inbound_sources': t['inbound_sources'], 'opnsense_inbound_active': t['inbound_active']}),
            (['opnsense_inbound_sources_by_country'], t['countries'], None,
             {series_key('opnsense_inbound_sources_by_country', c): n for c, n in sorted(
                 {**self.countries, 'other': t['other'], 'unknown': t['unknown']}.items())}),
            *(([f'opnsense_internet_{p}'], (t[f'sum_{p}'], t['sum']), None,
               {series_key(f'opnsense_internet_{p}', k): t[f'sum_{k}'] for k in Tally.KINDS})
              for p in ('1h', '24h', '7d', 'all')),
            *([(['opnsense_internet_passed_by_source'], t['sources'], None, self.source_names())]
              if self.show_sources else []),
            (['opnsense_internet_blocked_by_country'], t['blocked_countries'], None,
             {series_key('opnsense_internet_blocked_by_country', c): n for c, n in sorted(
                 {**self.countries, 'other': t['other'], 'unknown': t['unknown']}.items())}),
            (['opnsense_internet_blocked_by_port'], t['blocked_ports'], None,
             port_names(t, 'opnsense_internet_blocked_by_port')),
            (['opnsense_internet_blocked_by_rule'], t['blocked_rules'], None,
             {series_key('opnsense_internet_blocked_by_rule', r): d for r, d in self.rules.items()}),
            (['opnsense_blocked_packets'], t['zones'], None,
             {series_key('opnsense_blocked_packets', z): n for z, n in
              [('internet', t['zone_internet']), ('wan_local', t['zone_wan_local']),
               *sorted(self.interfaces.internal_zones().items())]}),
            (['opnsense_blocked_by_rule'], t['rules'], None,
             {series_key('opnsense_blocked_by_rule', r): d for r, d in self.rules.items()}),
            (['opnsense_blocked_internal_by_port'], t['ports'], None, port_names(t)),
            (['opnsense_auth'], t['auth'], None,
             {series_key(series_key('opnsense_auth', 'ok' if ok else 'failed'), s):
              (t['auth_ok'] if ok else t['auth_fail']).format(s=svc[s])
              for s in (*AUTH_SERVICES, 'other') for ok in (True, False)}),
            (['opnsense_pf_states', 'opnsense_pf_state_mismatch_total'], t['pf'], 'delta',
             {'opnsense_pf_states': t['pf_states'], 'opnsense_pf_state_mismatch_total': t['pf_mismatch']}),
        ]
        out = [f'# Generated by beszel-opnsense {VERSION}; rewritten when rules, interfaces or GeoIP change.',
               '# Beszel custom metrics (PR henrygd/beszel#2562).', 'metrics:',
               '  max_series: 192', '  sources:']
        for names, (title, description), counters, display in charts:
            out += [f'    - path: {q(str(metrics_path))}', '      max_age: 120s',
                    f'      include: [{", ".join(names)}]']
            if counters:
                out.append(f'      counters: {counters}')
            out += ['      chart:', f'        title: {q(title)}',
                    f'        description: {q(description.format(w=w, n=GEOIP_TOP, s=SOURCE_TOP))}']
            if display:
                out.append('      display_names:')
                out += [f'        {q(k)}: {q(v)}' for k, v in display.items()]
        return '\n'.join(out) + '\n'


def health(ok):
    return metric('opnsense_collection_success', 'gauge',
                  'Whether pf statistics and logs were read successfully.',
                  [f'opnsense_collection_success {int(ok)}'])


def port_names(t, metric_name='opnsense_blocked_internal_by_port'):
    names = {}
    for proto, ports in NAMED_PORTS.items():
        for port in ports:
            names[series_key(metric_name, f'{proto}_{port}')] = f'{proto.upper()} {port}'
    for proto in ('icmp', 'ipv6-icmp', 'igmp', 'gre', 'esp'):
        names[series_key(metric_name, proto)] = proto.upper()
    names[f'{metric_name}_other'] = t['other_ports']
    names[f'{metric_name}_none'] = '–'
    return names


def country_of(reader, ip):
    try:
        record = reader.get(ip)
    except ValueError:
        return 'unknown'
    code = ((record or {}).get('country') or {}).get('iso_code')
    return code if isinstance(code, str) and re.fullmatch(r'[A-Z]{2}', code) else 'unknown'


def country_counts(ips, reader, top=GEOIP_TOP):
    counts = collections.Counter(country_of(reader, ip) for ip in ips)
    ranked = sorted((c for c in counts if c not in ('other', 'unknown')), key=lambda c: (-counts[c], c))
    result = {c: counts[c] for c in ranked[:top]}
    if ranked[top:]:
        result['other'] = sum(counts[c] for c in ranked[top:])
    if counts.get('unknown'):
        result['unknown'] = counts['unknown']
    return result


def country_names(reader, lang='de'):
    names = {}
    for record in reader.records():
        country = (record or {}).get('country') or {}
        code, n = country.get('iso_code'), country.get('names') or {}
        if isinstance(code, str) and re.fullmatch(r'[A-Z]{2}', code) and code not in names:
            names[code] = str(n.get(lang) or n.get('en') or code)[:64]
    return names


# --- main --------------------------------------------------------------------

def check_geoip(path):
    """Exit status 0 if path is a usable country database (used by the updater)."""
    try:
        with Reader(path) as r:
            assert 'country' in r.database_type.lower(), r.database_type
            assert country_of(r, '8.8.8.8') == 'US'
            assert country_of(r, '192.168.0.1') == 'unknown'
    except (OSError, ValueError, AssertionError) as exc:
        print(f'Invalid GeoIP database: {exc}', file=sys.stderr)
        return 1
    return 0


def daemon(args):
    collector = Collector(args.lang, args.window * 60, args.geoip_db, args.known_alias, args.state,
                          args.show_sources)
    collector.read_only = args.once
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    last_config = None
    while not stop:
        started = time.monotonic()
        try:
            data = collector.collect()
            config = collector.agent_config(args.output)
            if config != last_config:
                publish(args.agent_config, config)
                last_config = config
        except (OSError, ValueError, subprocess.SubprocessError, ET.ParseError) as exc:
            print(f'Collection failed: {exc}', file=sys.stderr)
            # Never publish fabricated zero counts or keep old counts on a known failure.
            data = '\n'.join(health(False)) + '\n'
        try:
            publish(args.output, data)
        except OSError as exc:
            print(f'Cannot publish metrics: {exc}', file=sys.stderr)
        if args.once:
            return 0   # a test run leaves the state file alone
        while not stop and time.monotonic() - started < args.interval:
            time.sleep(1)
    try:
        collector.save_state(force=True)
    except OSError as exc:
        print(f'Cannot save sums: {exc}', file=sys.stderr)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--output', type=Path, default=METRICS_PATH, help='Metrics file (atomically replaced)')
    parser.add_argument('--agent-config', type=Path, default=AGENT_CONFIG_PATH,
                        help='Beszel agent config.yml to keep up to date (point the agent\'s CONFIG here)')
    parser.add_argument('--geoip-db', type=Path, default=GEOIP_DB, help='DB-IP/MaxMind country database (.mmdb)')
    parser.add_argument('--state', type=Path, default=STATE_PATH, help='File that keeps the sums across restarts')
    parser.add_argument('--known-alias', action='append', default=[], metavar='ALIAS',
                        help='OPNsense alias whose addresses count as known sources (repeatable)')
    parser.add_argument('--show-sources', action='store_true',
                        help='Write the IP addresses of let-through connections (not the known sources) to the metrics')
    parser.add_argument('--lang', choices=sorted(TEXT), default='en', help='Language of chart titles and names')
    parser.add_argument('--window', type=int, default=WINDOW // 60, help='Window for event counts, minutes')
    parser.add_argument('--interval', type=int, default=INTERVAL, help='Seconds between cycles')
    parser.add_argument('--once', action='store_true', help='Run one cycle and exit')
    parser.add_argument('--check-geoip', type=Path, metavar='MMDB', help='Validate a country database and exit')
    parser.add_argument('--version', action='version', version=VERSION)
    args = parser.parse_args(argv)
    if args.check_geoip:
        return check_geoip(args.check_geoip)
    if not 1 <= args.window <= 1440 or not 5 <= args.interval <= 3600:
        parser.error('window must be 1-1440 minutes, interval 5-3600 seconds')
    if not all(TABLE.match(a) for a in args.known_alias):
        parser.error('invalid alias name')
    os.umask(0o022)
    return daemon(args)


if __name__ == '__main__':
    sys.exit(main())

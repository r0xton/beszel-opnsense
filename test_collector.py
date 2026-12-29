#!/usr/bin/env python3
"""Tests for beszel-opnsense (python3 -m unittest -v test_collector.py).

Public addresses are well-known public DNS resolvers (the collector only counts
global addresses as internet sources); the rest are documentation or private ranges.
"""
import contextlib
import importlib.util
import io
import ipaddress
import os
from pathlib import Path
import tempfile
import unittest
import unittest.mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('bo', HERE / 'beszel-opnsense.py')
bo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bo)

HDR = '<134>1 2026-12-13T08:58:42+00:00 fw.example filterlog 32023 - [meta sequenceId="1"] '
PASS_IN = HDR + ('85,,,3f1c2b7a-5d4e-4a6b-9c8d-1e2f3a4b5c6d,vtnet0,match,pass,in,4,0x0,,53,14244,0,DF,6,tcp,60,'
                 '9.9.9.9,10.20.30.40,43242,443,0,S,703705620,,62727,,mss')
BLOCK_DMZ = HDR + ('90,,,7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d,vtnet1,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,'
                   '10.20.30.40,198.51.100.9,40000,25,0,S,1,,64240,,mss')
BLOCK_MDNS = HDR + ('4,,,02f4bab031b57d1e30553ce08e0ec131,vtnet0,match,block,in,4,0x0,,255,1,0,none,17,udp,77,'
                    '192.168.1.3,224.0.0.251,5353,5353,57')
BLOCK_INET = HDR + ('4,,,02f4bab031b57d1e30553ce08e0ec131,vtnet0,match,block,in,4,0x0,,50,0,0,none,6,tcp,40,'
                    '8.8.8.8,10.20.30.40,47761,80,0,R,1,,0,,')
BLOCK_V6 = HDR + ('4,,,02f4bab031b57d1e30553ce08e0ec131,vtnet0,match,block,in,6,0x00,0x00000,255,udp,17,68,'
                  '2001:4860:4860::8888,2001:db8::2,5000,53,40')

CONFIG_XML = """<?xml version="1.0"?>
<opnsense><interfaces>
  <wan><if>vtnet0</if><descr>WAN</descr><ipaddr>192.168.1.2</ipaddr><subnet>24</subnet></wan>
  <lan><if>vtnet1</if><descr>DMZ</descr><ipaddr>10.20.30.1</ipaddr><subnet>24</subnet></lan>
  <lo0><if>lo0</if><descr>Loopback</descr><ipaddr>127.0.0.1</ipaddr><subnet>8</subnet></lo0>
</interfaces></opnsense>
"""

RULES = """# block in log quick inet6 from {any} to {any} label "92c36e7dd6e900eff9263c0c36eaa001" # Block all IPv6
block in log inet from {any} to {any} label "02f4bab031b57d1e30553ce08e0ec131" # Default deny / state violation rule
block in log inet6 from {any} to {any} label "02f4bab031b57d1e30553ce08e0ec131" # Default deny / state violation rule
block in log quick proto tcp from <sshlockout> to (self) port 22 label "8b59cf89872747f657c42f9e93dd52e0" # sshlockout
block in log quick proto tcp from <sshlockout> to (self) port 443 label "27ad7dee30c19305dc0187bf0e87cd4e" # sshlockout
pass in log quick on vtnet0 inet proto tcp from {any} to $webserver port $web_ports keep state label "3f1c2b7a-5d4e-4a6b-9c8d-1e2f3a4b5c6d" # WAN: Web
block in quick on vtnet1 inet from {any} to {any} label "aaaaaaaabbbbccccddddeeeeeeeeeeee" # not logged
block in log quick on vtnet1 inet from {any} to {any} label "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d" # DMZ: everything else blocked
"""


def build_mmdb():
    """A tiny IPv4 country database: 1.0.0.0/8 -> DE, everything else empty."""
    node_count = 8
    tree = b''
    for i in range(node_count):
        child = i + 1 if i < 7 else node_count + 16  # data offset 0
        left, right = (node_count, child) if i == 7 else (child, node_count)
        tree += left.to_bytes(3, 'big') + right.to_bytes(3, 'big')
    data = b'\xe1' + b'\x47country' + b'\xe1' + b'\x48iso_code' + b'\x42DE'
    meta = (b'\xe4' + b'\x4anode_count' + b'\xa1\x08' + b'\x4brecord_size' + b'\xa1\x18'
            + b'\x4aip_version' + b'\xa1\x04' + b'\x4ddatabase_type' + b'\x4cTest-Country')
    return tree + b'\0' * 16 + data + bo.METADATA_MARKER + meta


class ParseTests(unittest.TestCase):
    def test_pass_in_v4(self):
        ts, dev, action, direction, rid, proto, src, dst, dport = bo.parse_filter_line(PASS_IN)
        self.assertEqual((dev, action, direction, proto, dport), ('vtnet0', 'pass', 'in', 'tcp', 443))
        self.assertEqual(str(src), '9.9.9.9')
        self.assertEqual(rid, '3f1c2b7a-5d4e-4a6b-9c8d-1e2f3a4b5c6d')
        self.assertEqual(ts, 1797152322.0)

    def test_block_v6(self):
        e = bo.parse_filter_line(BLOCK_V6)
        self.assertEqual((e[5], str(e[6]), e[8]), ('udp', '2001:4860:4860::8888', 53))

    def test_rejects_garbage(self):
        for line in ('', 'nonsense', HDR + '1,2,3', PASS_IN.replace('9.9.9.9', '9.9.9.9;rm'),
                     PASS_IN.replace(',pass,', ',allow,'), PASS_IN.replace('vtnet0', 'VT NET'),
                     PASS_IN.replace('filterlog', 'sshd')):
            self.assertIsNone(bo.parse_filter_line(line), line)

    def test_bad_port_and_rid_are_dropped(self):
        e = bo.parse_filter_line(PASS_IN.replace(',443,', ',99999,'))
        self.assertIsNone(e[8])
        e = bo.parse_filter_line(PASS_IN.replace('3f1c2b7a-5d4e-4a6b-9c8d-1e2f3a4b5c6d', '../../etc'))
        self.assertIsNone(e[4])

    def test_audit(self):
        h = '<37>1 2026-12-13T08:41:57+00:00 fw.example audit 63404 - [meta sequenceId="51"] '
        self.assertEqual(bo.parse_audit_line(h + 'user root authenticated successfully for WebGui [using x + y] at 192.168.1.5')[1:],
                         ('webgui', True))
        self.assertEqual(bo.parse_audit_line(h + 'user admin could not authenticate for sshd. [using x + y] at 192.168.1.5')[1:],
                         ('sshd', False))
        self.assertEqual(bo.parse_audit_line(h + 'user x could not authenticate for Weird, foo')[1:], ('other', False))
        self.assertIsNone(bo.parse_audit_line(h + 'action allowed system.status for user root'))

    def test_pf(self):
        text = 'State Table  Total  Rate\n  current entries   188\nCounters\n  state-mismatch   5243   0.0/s\n'
        self.assertEqual(bo.pf_info(text), (188, 5243))
        with self.assertRaises(ValueError):
            bo.pf_info('garbage')
        states = '\n'.join([
            'all tcp 10.20.30.40:443 (192.168.1.2:443) <- 9.9.9.9:50000       ESTABLISHED:ESTABLISHED',
            'all tcp 10.20.30.40:22000 (192.168.1.2:22000) <- 192.168.1.50:22000       ESTABLISHED:ESTABLISHED',
            'all tcp 8.8.4.4:443 <- 10.20.30.40:40100       ESTABLISHED:ESTABLISHED',
            'all tcp 192.168.1.2:47000 (10.20.30.40:40100) -> 8.8.4.4:443       ESTABLISHED:ESTABLISHED',
            'all udp 2001:db8::5[53] <- 2001:db8::7[5000]       MULTIPLE:SINGLE',
        ])
        self.assertEqual(bo.inbound_states(states), 1)


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_interfaces(self):
        (self.dir / 'config.xml').write_text(CONFIG_XML)
        ifs = bo.Interfaces(self.dir / 'config.xml')
        self.assertEqual(ifs.wan_devices, {'vtnet0'})
        self.assertEqual(ifs.internal_zones(), {'lan': 'DMZ'})
        ip = ipaddress.ip_address
        self.assertEqual(ifs.zone('vtnet0', ip('1.1.1.1')), 'internet')
        self.assertEqual(ifs.zone('vtnet0', ip('192.168.1.5')), 'wan_local')
        self.assertEqual(ifs.zone('vtnet1', ip('10.20.30.40')), 'lan')
        self.assertIsNone(ifs.zone('lo0', ip('127.0.0.1')))
        for noise in ('224.0.0.251', '255.255.255.255', '192.168.1.255', 'ff02::fb', 'fe80::1'):
            self.assertTrue(ifs.is_noise(ip(noise)), noise)
        self.assertFalse(ifs.is_noise(ip('192.168.1.2')))

    def test_block_rules(self):
        (self.dir / 'rules.debug').write_text(RULES)
        charted, alias = bo.block_rules(self.dir / 'rules.debug')
        self.assertEqual(list(charted.values()),
                         ['Default deny / state violation rule', 'sshlockout', 'DMZ: everything else blocked'])
        self.assertEqual(alias['27ad7dee30c19305dc0187bf0e87cd4e'], '8b59cf89872747f657c42f9e93dd52e0')
        self.assertNotIn('aaaaaaaabbbbccccddddeeeeeeeeeeee', alias)
        self.assertNotIn('92c36e7dd6e900eff9263c0c36eaa001', alias)


class FollowerTests(unittest.TestCase):
    def test_rotation_partial_lines_and_flood_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / 'a.log').write_text('old\n')
            link = d / 'latest.log'
            link.symlink_to(d / 'a.log')
            f = bo.LogFollower(link, backfill=1024)
            self.assertEqual(f.lines(), ['old'])
            with open(d / 'a.log', 'a') as fh:
                fh.write('one\ntw')
            self.assertEqual(f.lines(), ['one'])
            with open(d / 'a.log', 'a') as fh:
                fh.write('o\n')
            (d / 'b.log').write_text('three\n')
            link.unlink()
            link.symlink_to(d / 'b.log')
            self.assertEqual(f.lines(), ['two', 'three'])
            old = bo.MAX_READ_BYTES
            bo.MAX_READ_BYTES = 10
            try:
                with open(d / 'b.log', 'a') as fh:
                    fh.write('x' * 50 + '\n')
                self.assertEqual(f.lines(), [])
                self.assertEqual(f.skipped, 51)
            finally:
                bo.MAX_READ_BYTES = old
                f.close()


class MmdbTests(unittest.TestCase):
    def test_tiny_database(self):
        with tempfile.NamedTemporaryFile(suffix='.mmdb', delete=False) as fh:
            fh.write(build_mmdb())
        try:
            with bo.Reader(fh.name) as r:
                self.assertEqual(r.database_type, 'Test-Country')
                self.assertEqual(r.get('1.2.3.4'), {'country': {'iso_code': 'DE'}})
                self.assertIsNone(r.get('2.2.3.4'))
                self.assertEqual(bo.country_of(r, ipaddress.ip_address('1.9.9.9')), 'DE')
                self.assertEqual(bo.country_of(r, '9.9.9.9'), 'unknown')
                self.assertEqual(list(r.records()), [{'country': {'iso_code': 'DE'}}])
        finally:
            os.unlink(fh.name)

    def test_rejects_non_database(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(b'not a database' * 100)
        try:
            with self.assertRaises(bo.InvalidDatabaseError):
                bo.Reader(fh.name)
        finally:
            os.unlink(fh.name)

    @unittest.skipUnless(os.environ.get('TEST_MMDB'), 'set TEST_MMDB=/path/to/dbip-country-lite.mmdb')
    def test_against_maxminddb(self):
        import random
        import maxminddb
        ref = maxminddb.open_database(os.environ['TEST_MMDB'])
        r = bo.Reader(os.environ['TEST_MMDB'])
        rnd = random.Random(1)
        for _ in range(5000):
            ip = str(ipaddress.IPv4Address(rnd.getrandbits(32)))
            self.assertEqual(r.get(ip), ref.get(ip), ip)


class TallyTests(unittest.TestCase):
    NOW = 1797152400.0   # shortly after the sample log lines

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.dir = Path(self.tmp.name)
        (d / 'config.xml').write_text(CONFIG_XML)
        (d / 'rules.debug').write_text(RULES)
        (d / 'audit.log').write_text('')
        (d / 'filter_20261212.log').write_text(BLOCK_INET.replace('12-13T', '12-12T') + '\n')
        (d / 'filter_20261213.log').write_text(PASS_IN + '\n' + BLOCK_INET + '\n' + BLOCK_MDNS + '\n')
        (d / 'latest.log').symlink_to(d / 'filter_20261213.log')
        saved = {k: getattr(bo, k) for k in ('CONFIG_XML', 'RULES_DEBUG', 'FILTER_LOG', 'AUDIT_LOG')}
        self.addCleanup(lambda: [setattr(bo, k, v) for k, v in saved.items()])
        bo.CONFIG_XML, bo.RULES_DEBUG = d / 'config.xml', d / 'rules.debug'
        bo.FILTER_LOG, bo.AUDIT_LOG = d / 'latest.log', d / 'audit.log'

    def collector(self):
        c = bo.Collector('en', geoip_path=self.dir / 'missing.mmdb', state_path=self.dir / 'state.json')
        self.addCleanup(c.close)
        c.refresh_config()
        return c

    def append(self, line):
        with open(self.dir / 'filter_20261213.log', 'a') as f:
            f.write(line + '\n')

    def test_backfill_restart_and_no_double_counting(self):
        c = self.collector()
        c.read_logs()
        self.assertEqual(c.tally.total, {'blocked': 2, 'passed': 1, 'passed_known': 0})
        self.assertEqual(c.tally.sums(self.NOW, 24)['blocked'], 1)
        self.assertEqual(c.tally.sums(self.NOW, 168)['blocked'], 2)
        self.assertEqual(c.tally.group(self.NOW, 24, 'port'), {'tcp_80': 1})
        self.append(BLOCK_INET)      # same second as before, but a new line
        c.read_logs()
        self.assertEqual(c.tally.total['blocked'], 3)
        c.save_state(force=True)
        self.append(BLOCK_INET.replace('08:58:42', '08:59:00'))    # while the collector is down
        c = self.collector()
        c.read_logs()
        self.assertEqual(c.tally.total, {'blocked': 4, 'passed': 1, 'passed_known': 0})
        # The last 60 minutes are complete right after a restart, too.
        c._expire(self.NOW)
        out = c.render(1, 1, 1, self.NOW)
        self.assertIn('opnsense_internet_1h{kind="blocked"} 3\n', out)
        self.assertIn('opnsense_internet_1h{kind="passed"} 1\n', out)
        c._expire(self.NOW + 3600)
        self.assertIn('opnsense_internet_1h{kind="blocked"} 0\n', c.render(1, 1, 1, self.NOW + 3600))
        text = (self.dir / 'state.json').read_text()
        for addr in ('8.8.8.8', '9.9.9.9', '10.20.30'):
            self.assertNotIn(addr, text)

    def test_show_sources(self):
        c = self.collector()
        c.show_sources = True
        c.read_logs()
        c.save_state(force=True)
        self.assertIn('opnsense_internet_passed_by_source{source="9.9.9.9"} 1\n', c.render(1, 1, 1, self.NOW))
        self.assertIn('"opnsense_internet_passed_by_source_9_9_9_9": "9.9.9.9"', c.agent_config())
        self.assertEqual((self.dir / 'state.json').stat().st_mode & 0o777, 0o600)
        c = self.collector()    # switched off again: the saved addresses are dropped
        c.read_logs()
        self.assertNotIn('9.9.9.9', c.tally.dump() + c.render(1, 1, 1, self.NOW) + c.agent_config())
        self.assertEqual(c.tally.total['passed'], 1)

    def test_known_sources(self):
        c = self.collector()
        c.known = [ipaddress.ip_network('9.9.9.0/24')]
        c.read_logs()
        self.assertEqual((c.tally.total['passed'], c.tally.total['passed_known']), (0, 1))

    def test_damaged_state_is_rebuilt(self):
        for text in ('', '[]', '{"version":1}', '{"version":1,"until":0,"total":{"blocked":-1,"passed":0,"passed_known":0},"hours":{}}'):
            (self.dir / 'state.json').write_text(text)
            c = self.collector()
            with contextlib.redirect_stderr(io.StringIO()):
                c.read_logs()
            self.assertEqual(c.tally.total['blocked'], 2, text)

    def test_expire_and_key_limit(self):
        t = bo.Tally()
        for port in range(bo.MAX_KEYS + 5):
            t.add(self.NOW, 'blocked', port=f'tcp_{port}')
        self.assertEqual(t.group(self.NOW, 24, 'port')['other'], 5)
        t.expire(self.NOW + 8 * 86400)
        self.assertEqual((t.hours, t.total['blocked']), ({}, bo.MAX_KEYS + 5))
        self.assertEqual(bo.top({'a': 3, 'b': 2, 'c': 1, 'other': 4}, 1), {'a': 3, 'other': 7})

    def test_once_leaves_state_alone(self):
        with unittest.mock.patch.object(bo, 'run', return_value='current entries 1\nstate-mismatch 2\n'):
            bo.main(['--once', '--output', str(self.dir / 'm.prom'), '--agent-config', str(self.dir / 'a.yml'),
                     '--state', str(self.dir / 'state.json'), '--geoip-db', str(self.dir / 'none')])
        self.assertIn('opnsense_collection_success 1\n', (self.dir / 'm.prom').read_text())
        self.assertFalse((self.dir / 'state.json').exists())


class CollectorTests(unittest.TestCase):
    def test_counts_and_no_addresses_in_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / 'config.xml').write_text(CONFIG_XML)
            (d / 'rules.debug').write_text(RULES)
            (d / 'filter.log').write_text('\n'.join([PASS_IN, PASS_IN, BLOCK_DMZ, BLOCK_MDNS, BLOCK_INET, BLOCK_V6]) + '\n')
            (d / 'audit.log').write_text(
                '<37>1 2026-12-13T08:41:57+00:00 fw audit 1 - [meta sequenceId="5"] '
                'user root could not authenticate for WebGui. [using x + y] at 192.168.1.5\n')
            saved = {k: getattr(bo, k) for k in ('CONFIG_XML', 'RULES_DEBUG', 'FILTER_LOG', 'AUDIT_LOG')}
            bo.CONFIG_XML, bo.RULES_DEBUG = d / 'config.xml', d / 'rules.debug'
            bo.FILTER_LOG, bo.AUDIT_LOG = d / 'filter.log', d / 'audit.log'
            try:
                c = bo.Collector('en', window=10 ** 9, geoip_path=d / 'missing.mmdb')
                c.refresh_config()
                c.read_logs()
                out = c.render(states=10, mismatch=3, active=1)
                config = c.agent_config(d / 'metrics.prom')
                c.close()
            finally:
                for k, v in saved.items():
                    setattr(bo, k, v)
        self.assertIn('opnsense_inbound_connections 2\n', out)
        self.assertIn('opnsense_inbound_sources 1\n', out)
        self.assertIn('opnsense_blocked_packets{zone="internet"} 2\n', out)   # v4 + v6, mDNS left out
        self.assertIn('opnsense_blocked_packets{zone="lan"} 1\n', out)
        self.assertIn('opnsense_blocked_internal_by_port{port="tcp_25"} 1\n', out)
        self.assertIn('opnsense_blocked_by_rule{rule="7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d"} 1\n', out)
        self.assertIn('opnsense_auth{service="webgui",result="failed"} 1\n', out)
        self.assertIn('opnsense_internet_all{kind="blocked"} 2\n', out)
        self.assertIn('opnsense_internet_all{kind="passed"} 2\n', out)
        self.assertIn('"opnsense_internet_24h_passed_known": "Let through: known sources"', config)
        self.assertIn('"opnsense_internet_blocked_by_port_tcp_443": "TCP 443"', config)
        self.assertIn('opnsense_geoip_available 0\n', out)
        for addr in ('9.9.9.9', '8.8.8.8', '2001:4860', '198.51.100', '192.168.1', '10.20.30', '2001:db8', 'root'):
            self.assertNotIn(addr, out)
        self.assertIn('"opnsense_blocked_internal_by_port_tcp_25": "TCP 25"', config)
        self.assertIn('"opnsense_auth_failed_webgui": "Web GUI: failed"', config)
        self.assertIn('"opnsense_blocked_by_rule_7a8b9c0d_1e2f_4a3b_8c4d_5e6f7a8b9c0d": "DMZ: everything else blocked"', config)
        self.assertIn('"opnsense_blocked_packets_lan": "DMZ"', config)


if __name__ == '__main__':
    unittest.main()

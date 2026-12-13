#!/usr/bin/env python3
"""Generate the README mockups docs/mockup.en.svg and docs/mockup.de.svg.

The mockups imitate the custom metric charts of Beszel PR #2562 (line charts with
title, description and legend only). Titles, descriptions and legend names are
read from beszel-opnsense.py (--lang en / --lang de), so they match what the
collector writes into the agent config. Interface and rule names come from the
firewall's own configuration; the ones used here are OPNsense defaults or examples.
Sample data is random but consistent: countries sum to source IPs, source IPs never
exceed new connections, and blocked packets per rule sum to blocked packets per origin.

Usage: python3 docs/make_mockups.py   (from the repository root or anywhere)
Changing the image content? Rename the files, GitHub caches images by path.
"""
import importlib.util
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('bo', ROOT / 'beszel-opnsense.py')
bo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bo)

COUNTRIES = {'de': ['Vereinigte Staaten', 'Deutschland', 'Niederlande', 'China', 'Frankreich'],
             'en': ['United States', 'Germany', 'Netherlands', 'China', 'France']}
RULES = ['Default deny / state violation rule', 'sshlockout', 'LAN: block everything else']
N = 145  # 12 hours of 5-minute points
COLORS = ['#4f8ef7', '#e5534b', '#e8a03c', '#4cc9c0', '#a96ee8', '#5fbf6a']
W, H, CW, CH, GAP = 1400, 780, 677, 362, 16


def sample_data(seed=7):
    rnd = random.Random(seed)

    def walk(start, lo, hi, p=0.3, up=0.5, step=1):
        v = [start]
        for _ in range(N - 1):
            x = v[-1]
            if rnd.random() < p:
                x += step if rnd.random() < up else -step
            v.append(min(hi, max(lo, x)))
        return v

    countries = [walk(14, 8, 22), walk(7, 3, 11), walk(5, 2, 8), walk(4, 1, 7), walk(3, 0, 6)]
    sources = [sum(c[i] for c in countries) for i in range(N)]
    connections = [s + x for s, x in zip(sources, walk(30, 15, 55, .4, .5, 3))]
    active = walk(6, 2, 12, .35)
    internet = walk(9, 3, 18, .35)
    wan_local = walk(4, 1, 8, .3)
    lan = [0] * 60 + walk(0, 0, 6, .4, .6)[:20] + [0] * (N - 80)
    sshlockout = [min(i, x) for i, x in zip(internet, walk(1, 0, 3, .2))]
    default_deny = [i + w - s for i, w, s in zip(internet, wan_local, sshlockout)]
    return {'countries': countries, 'sources': sources, 'connections': connections, 'active': active,
            'zones': [internet, wan_local, lan], 'rules': [default_deny, sshlockout, lan]}


def charts(lang, d):
    t = bo.TEXT[lang]
    fmt = dict(w=bo.WINDOW // 60, n=bo.GEOIP_TOP)
    title = lambda key: (t[key][0], t[key][1].format(**fmt))
    return [
        (title('inbound'), list(zip([t['inbound_connections'], t['inbound_sources'], t['inbound_active']],
                                    (d['connections'], d['sources'], d['active'])))),
        (title('countries'), list(zip(COUNTRIES[lang], d['countries']))),
        (title('zones'), list(zip([t['zone_internet'], t['zone_wan_local'], 'LAN'], d['zones']))),
        (title('rules'), list(zip(RULES, d['rules']))),
    ]


def step_for(maximum):
    for s in (1, 2, 4, 5, 10, 15, 20, 25, 50, 100):
        if maximum / s <= 4:
            return s
    return 200


def render(lang, d):
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
         'font-family="-apple-system,Segoe UI,Helvetica,Arial,sans-serif">',
         f'<rect width="{W}" height="{H}" rx="14" fill="#18181a"/>']
    for k, ((title, desc), lines) in enumerate(charts(lang, d)):
        x0, y0 = GAP + (k % 2) * (CW + GAP), GAP + (k // 2) * (CH + GAP)
        o.append(f'<rect x="{x0}" y="{y0}" width="{CW}" height="{CH}" rx="12" fill="#1f2023" stroke="#333539"/>')
        o.append(f'<text x="{x0 + 24}" y="{y0 + 42}" fill="#f4f4f5" font-size="23" font-weight="700" '
                 f'letter-spacing="-.3">{title}</text>')
        o.append(f'<text x="{x0 + 24}" y="{y0 + 66}" fill="#c4c4c8" font-size="13.5">{desc}</text>')
        mx = max(max(v) for _, v in lines)
        st = step_for(mx)
        top = st * (int(mx / st) + 1)
        px0, px1, py0, py1 = x0 + 64, x0 + CW - 24, y0 + 98, y0 + CH - 86
        for tick in range(0, top + 1, st):
            y = py1 - (py1 - py0) * tick / top
            o.append(f'<line x1="{px0}" x2="{px1}" y1="{y:.1f}" y2="{y:.1f}" stroke="#36383c"/>')
            o.append(f'<text x="{px0 - 12}" y="{y + 4:.1f}" fill="#c4c4c8" font-size="12" '
                     f'text-anchor="end">{tick}</text>')
        for hour in range(8, 20, 2):
            x = px0 + (px1 - px0) * (hour - 7.5) / 12
            o.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{py1}" y2="{py1 + 5}" stroke="#55585e"/>')
            o.append(f'<text x="{x:.1f}" y="{py1 + 21}" fill="#c4c4c8" font-size="12" '
                     f'text-anchor="middle">{hour:02d}:00</text>')
        for j, (_, v) in enumerate(lines):
            pts = ' '.join(f'{px0 + (px1 - px0) * i / (N - 1):.1f},{py1 - (py1 - py0) * val / top:.1f}'
                           for i, val in enumerate(v))
            o.append(f'<polyline points="{pts}" fill="none" stroke="{COLORS[j]}" stroke-width="1.6" '
                     'stroke-linejoin="round"/>')
        widths = [len(name) * 6.6 + 30 for name, _ in lines]
        lx, ly = x0 + CW / 2 - sum(widths) / 2, py1 + 52
        for j, (name, _) in enumerate(lines):
            o.append(f'<rect x="{lx:.1f}" y="{ly - 9}" width="9" height="9" rx="1.5" fill="{COLORS[j]}"/>')
            o.append(f'<text x="{lx + 15:.1f}" y="{ly}" fill="#e4e4e7" font-size="12">{name}</text>')
            lx += widths[j]
    o.append('</svg>')
    return '\n'.join(o) + '\n'


def main():
    data = sample_data()
    out = Path(__file__).resolve().parent
    for lang in ('en', 'de'):
        (out / f'mockup.{lang}.svg').write_text(render(lang, data), encoding='utf-8')
        print(f'wrote {out / f"mockup.{lang}.svg"}')


if __name__ == '__main__':
    main()

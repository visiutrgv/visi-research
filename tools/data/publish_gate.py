#!/usr/bin/env python3
"""Offline publish gate for the public data (data/).

    python3 tools/data/publish_gate.py data              every folder, each with its own profile
    python3 tools/data/publish_gate.py data/opencti      one folder (profile from its name)
    python3 tools/data/publish_gate.py --no-unmarked data also fail on unmarked OpenCTI objects

Re-reads every JSON file and fails (exit 1, one line per problem) when any of
the public site's rules is broken. Profiles:

  opencti  every rule below
  intel    every string rule; "description" allowed (ATT&CK text, with attribution)
  attack   every string rule; descriptions and procedure text allowed (ATT&CK terms of use)
  kev      every string rule; descriptions allowed (CISA, U.S. public domain)
  misp     every string rule, no descriptions at all

Rules:

  - every OpenCTI record is marked TLP:CLEAR (records carry "marking"), with a
    marking_source of TLP:CLEAR or unmarked (--no-unmarked: TLP:CLEAR only)
  - no e-mail address anywhere (plain or defanged)
  - no private, loopback, link-local or reserved IP address anywhere
  - no URL carrying credentials (user:pass@ or user@ in the host part)
  - no images: no data: URIs, no <img>, no URL anywhere pointing at an image file
  - meta.json names no internal account or group
  - descriptions: none, except an "excerpt" of one sentence under 25 words
    with an "excerpt_attribution" naming MITRE
  - every URL, domain, host name and IP indicator value is defanged

Standard library only; runs on Windows (python) and pve (python3).
"""

import ipaddress
import json
import os
import re
import sys

EXCERPT_WORDS = 25
PROFILES = {
    'opencti': {'records': True, 'text_ok': set()},
    'intel': {'records': False, 'text_ok': {'description'}},
    'attack': {'records': False, 'text_ok': {'description', 'procedure'}},
    'kev': {'records': False, 'text_ok': {'description'}},
    'misp': {'records': False, 'text_ok': set()},
}
URL_IN_TEXT = re.compile(r'\bh[tx]{2}ps?://[^\s"\'<>]+', re.I)
# "firmware through 10.0.0.50" is a version number, not an address.
VERSION_CTX = re.compile(r'(firmware|version|versions|through|before|prior to|build|release|\bv)\s*$', re.I)
INTERNAL_META = re.compile(r'publisher_account|publisher_group|Control Center|VISI Publisher|not visible to the publisher', re.I)
LINK_KEYS = {'url', 'otx_url'}
TEXT_KEYS_FORBIDDEN = {'description', 'content', 'x_opencti_description', 'note', 'opinion'}
EMAIL = re.compile(r'[A-Za-z0-9._%+-]+(@|\[@\]|\(at\)|\[at\])[A-Za-z0-9-]+((\.|\[\.\])[A-Za-z0-9-]+)*(\.|\[\.\])[A-Za-z]{2,}')
IPV4 = re.compile(r'(?<![\w.\]])(\d{1,3})(?:\.|\[\.\])(\d{1,3})(?:\.|\[\.\])(\d{1,3})(?:\.|\[\.\])(\d{1,3})(?![\d\[]|\.\d)')
CRED_URL = re.compile(r'\b(h[tx]{2}ps?|ftp)://[^/\s@]*@', re.I)
IMAGE = re.compile(r'\.(png|jpe?g|gif|webp|svg|bmp|ico|tiff?)(\?|#|$)', re.I)
DEFANG_TYPES = {'Url', 'Domain-Name', 'Hostname', 'IPv4-Addr', 'IPv6-Addr'}


def bad_ipv4(m):
    parts = [int(x) for x in m.groups()]
    if any(p > 255 for p in parts):
        return False
    ip = ipaddress.ip_address('.'.join(map(str, parts)))
    return not ip.is_global


def check_strings(where, obj, problems, text_ok=frozenset()):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in TEXT_KEYS_FORBIDDEN and v and k not in text_ok:
                problems.append('%s.%s: description text is not published' % (where, k))
            if k in LINK_KEYS and isinstance(v, str):
                if not re.match(r'^https?://', v):
                    problems.append('%s.%s: not an http(s) link: %.80s' % (where, k, v))
                if IMAGE.search(v.split('?')[0]):
                    problems.append('%s.%s: image link: %.80s' % (where, k, v))
            check_strings('%s.%s' % (where, k), v, problems, text_ok)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            check_strings('%s[%d]' % (where, i), v, problems, text_ok)
    elif isinstance(obj, str):
        if EMAIL.search(obj):
            problems.append('%s: e-mail address: %.80s' % (where, obj))
        if 'data:image' in obj.lower() or re.search(r'<img\b', obj, re.I):
            problems.append('%s: image: %.80s' % (where, obj))
        if CRED_URL.search(obj):
            problems.append('%s: URL with credentials: %.80s' % (where, obj))
        for u in URL_IN_TEXT.findall(obj):
            if IMAGE.search(re.split(r'[?#]', u)[0]):
                problems.append('%s: image link: %.80s' % (where, u))
                break
        for m in IPV4.finditer(obj):
            if bad_ipv4(m) and not VERSION_CTX.search(obj[max(0, m.start() - 25):m.start()]):
                problems.append('%s: private/reserved IP: %.80s' % (where, obj))
                break


def check_record(where, r, problems, no_unmarked=False):
    if not isinstance(r, dict):
        problems.append('%s: not an object' % where)
        return
    if r.get('marking') != 'TLP:CLEAR':
        problems.append('%s: marking is %r, not TLP:CLEAR' % (where, r.get('marking')))
    ms = r.get('marking_source', 'TLP:CLEAR')
    if ms not in ('TLP:CLEAR', 'unmarked') or (no_unmarked and ms != 'TLP:CLEAR'):
        problems.append('%s: marking_source is %r' % (where, ms))
    if 'excerpt' in r and r['excerpt']:
        e = r['excerpt']
        if len(e.split()) >= EXCERPT_WORDS:
            problems.append('%s.excerpt: %d words (limit %d)' % (where, len(e.split()), EXCERPT_WORDS - 1))
        if re.search(r'[.!?]\s+\S', e):
            problems.append('%s.excerpt: more than one sentence' % where)
        if 'MITRE' not in (r.get('excerpt_attribution') or '') or not re.match(r'^(the )?mitre', r.get('created_by') or '', re.I):
            problems.append('%s.excerpt: only MITRE text may be excerpted, with attribution' % where)
    if 'type' in r and 'value' in r and r.get('type') in DEFANG_TYPES:
        v = r['value']
        if re.search(r'https?://', v, re.I) or ('.' in v.replace('[.]', '')):
            problems.append('%s.value: not defanged: %.80s' % (where, v))
        if r['type'] == 'IPv6-Addr':
            try:
                if not ipaddress.ip_address(v.replace('[.]', '.')).is_global:
                    problems.append('%s.value: private/reserved IPv6' % where)
            except ValueError:
                pass
    if r.get('type') == 'Email-Addr':
        problems.append('%s: Email-Addr indicator' % where)


def check_file(path, problems, profile='opencti', no_unmarked=False, label=None):
    with open(path, encoding='utf-8') as fh:
        data = json.load(fh)
    name = label or os.path.basename(path)
    prof = PROFILES[profile]
    if os.path.basename(path) == 'meta.json':
        text = json.dumps(data, ensure_ascii=False)
        if INTERNAL_META.search(text):
            problems.append('%s: names an internal account or group' % name)
        check_strings(name, data, problems, prof['text_ok'] | {'notes'})
        return 0
    if isinstance(data, dict) and data.get('sharded'):
        return 0
    if not prof['records']:
        check_strings(name, data, problems, prof['text_ok'])
        return len(data) if isinstance(data, list) else 1
    if not isinstance(data, list):
        problems.append('%s: expected a list' % name)
        return 0
    for i, r in enumerate(data):
        w = '%s[%d]' % (name, i)
        check_record(w, r, problems, no_unmarked)
        check_strings(w, r, problems, prof['text_ok'])
    return len(data)


def check_dir(root, profile=None, no_unmarked=False):
    """One folder with one profile (default: the folder's name, else opencti)."""
    root = os.path.normpath(root)
    profile = profile or (os.path.basename(root) if os.path.basename(root) in PROFILES else 'opencti')
    problems = []
    n = 0
    for dirpath, _, files in os.walk(root):
        for f in sorted(files):
            if f.endswith('.json'):
                path = os.path.join(dirpath, f)
                n += check_file(path, problems, profile, no_unmarked, os.path.relpath(path, root).replace(os.sep, '/'))
    if n == 0:
        problems.append('%s: no records found' % root)
    return problems


def check_data(root, no_unmarked=False):
    """data/: every known folder with its own profile; unknown folders are an error."""
    problems = []
    subs = sorted(d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d)))
    for d in subs:
        if d not in PROFILES:
            problems.append('%s: no publish profile for this folder' % d)
            continue
        problems += ['%s/%s' % (d, p) for p in check_dir(os.path.join(root, d), d, no_unmarked)]
    return problems


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    no_unmarked = '--no-unmarked' in sys.argv[1:]
    if len(args) != 1:
        sys.exit('usage: publish_gate.py [--no-unmarked] <data dir | one data folder>')
    root = args[0]
    is_data = any(os.path.isdir(os.path.join(root, d)) for d in PROFILES) and os.path.basename(os.path.normpath(root)) not in PROFILES
    problems = check_data(root, no_unmarked) if is_data else check_dir(root, None, no_unmarked)
    for p in problems:
        print(p)
    print('%d problem(s)' % len(problems), file=sys.stderr)
    sys.exit(1 if problems else 0)


if __name__ == '__main__':
    main()

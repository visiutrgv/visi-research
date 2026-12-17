#!/usr/bin/env python3
"""Public export of VISI's OpenCTI for visiutrgv.org/research/intel/.

Runs on pve (python3, standard library only) with the "VISI Publisher"
account's token in the environment:

    set -a; . /root/visi-platform/secrets/opencti/cti-publisher.env; set +a
    python3 opencti_export.py --out /root/visi-research-data/out [--days 90] [--abuse-ch exclude|include]

The export is built in <out>.tmp, checked by publish_gate.py, and only then
swapped in for <out>; a failed gate leaves <out> untouched (exit 2). Actor and
malware names that look like file names, companies or cut-off text are held
back unless names-review.json (next to this script) allows them; held and
denied names are listed in <out>.review.json, which is not for publishing.

Writes JSON files to --out:

    actors.json           every Intrusion-Set
    malware.json          every Malware
    targeting.json        Intrusion-Set/Malware "targets" Country/Region/Sector/Organization, with evidence
    uses.json             "uses" Intrusion-Set/Malware -> Attack-Pattern/Malware/Tool, with evidence
    reports.json          TLP:CLEAR reports: title, vendor, date, link, ids of what they name (no text)
    vulnerabilities.json  CVEs tied to an actor or malware (targets, uses, or a shared report) or in CISA KEV
    indicators.json       what the daily IoC digests publish (VISI score >= 55), last --days days, defanged
    meta.json             export time, OpenCTI version, counts, publisher group, gate results

Public site rules applied here (and re-checked offline by publish_gate.py):
TLP:CLEAR only (objects and relationships with any other TLP are dropped;
unmarked ones are kept as the digests do, recorded as "TLP:CLEAR" with
marking_source "unmarked" and counted in meta.json); no
descriptions from vendors or AlienVault (a description is kept only when its
author is MITRE, cut to one sentence under 25 words, with attribution); no
e-mail addresses; no private, loopback or reserved IPs; no URLs carrying
credentials; no images; every indicator value defanged.

The indicator selection is the daily digest's (range-access worker
src/worker/ctidigest.mjs: dailyWindow, dailyFilters, visiScore, MIN_SCORE),
replicated day by day. Two differences, both for the public site: Email-Addr
indicators and any value containing "@" are left out, and values are defanged.
abuse.ch indicators (URLhaus, ThreatFox, MalwareBazaar) are left out by default
until abuse.ch permits redistribution (--abuse-ch include to keep them).
"""

import argparse
import concurrent.futures
import datetime as dt
import http.client
import ipaddress
import json
import os
import re
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from zoneinfo import ZoneInfo

PAGE = 500
UA = 'visi-research-export/1'
SHARD_BYTES = 20 * 1024 * 1024
EXCERPT_WORDS = 25
CLEAR = 'TLP:CLEAR'
MIN_SCORE = 55  # ctidigest.mjs MIN_SCORE
IOC_TYPES = ['Url', 'Domain-Name', 'Hostname', 'IPv4-Addr', 'IPv6-Addr', 'StixFile', 'Email-Addr', 'Cryptocurrency-Wallet']
PUBLIC_IOC_TYPES = [t for t in IOC_TYPES if t != 'Email-Addr']
CENTRAL = ZoneInfo('America/Chicago')
DIGEST_HOUR = 7
TARGET_TYPES = ['Country', 'Region', 'Sector', 'Organization']
USES_TO = ['Attack-Pattern', 'Malware', 'Tool']
THREAT_TYPES = ['Intrusion-Set', 'Malware']
MITRE_AUTHORS = re.compile(r'^(the )?mitre( corporation)?$', re.I)

# --------------------------------------------------------------- GraphQL


class Client:
    def __init__(self, url, token, timeout=120, retries=5):
        self.url = url.rstrip('/') + '/graphql'
        self.token = token
        self.timeout = timeout
        self.retries = retries
        self.calls = 0

    def q(self, query, variables=None):
        body = json.dumps({'query': query, 'variables': variables or {}}).encode()
        last = None
        for attempt in range(self.retries):
            req = urllib.request.Request(self.url, data=body, headers={
                'Authorization': 'Bearer ' + self.token, 'content-type': 'application/json', 'User-Agent': UA})
            try:
                self.calls += 1
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    data = json.load(r)
                if data.get('errors'):
                    msg = str(data['errors'][0].get('message', ''))[:300]
                    if not TRANSIENT.search(msg):
                        # A query or permission error: retrying will not help.
                        raise RuntimeError('opencti: ' + msg)
                    raise TransientError(msg)
                return data['data']
            except (urllib.error.URLError, TimeoutError, ConnectionError, json.JSONDecodeError,
                    http.client.IncompleteRead, http.client.HTTPException, TransientError) as e:
                last = e
                if isinstance(e, urllib.error.HTTPError) and e.code < 500 and e.code != 429:
                    raise RuntimeError('opencti: HTTP %s' % e.code)
                time.sleep(min(60, 2 ** attempt * 2))
        raise RuntimeError('opencti: gave up after %d tries: %s' % (self.retries, last))

    def pages(self, field, query, variables=None, first=PAGE):
        """Every node of a connection; query takes $first and $after."""
        after = None
        while True:
            d = self.q(query, {**(variables or {}), 'first': first, 'after': after})[field]
            for e in d['edges']:
                yield e['node']
            if not d['pageInfo']['hasNextPage']:
                return
            after = d['pageInfo']['endCursor']


class TransientError(Exception):
    """A GraphQL error worth retrying (search backend timeouts, overload)."""


# GraphQL errors that come from a busy or restarting backend, not from the query.
TRANSIENT = re.compile(r'timed? ?out|timeout|search_phase_execution|circuit_breaking|too_many_requests|too many requests|'
                       r'no_shard_available|unavailable|ECONNRESET|ECONNREFUSED|socket hang up|lock|DatabaseError', re.I)


def F(*filters, groups=None, mode='and'):
    return {'mode': mode, 'filterGroups': groups or [], 'filters': list(filters)}


# --------------------------------------------------------------- helpers

def tlp_of(node):
    """The node's TLP marking(s): None when it has none."""
    t = [m.get('definition') for m in (node or {}).get('objectMarking') or [] if m.get('definition_type') == 'TLP']
    return t


def marking_source(*nodes):
    """'TLP:CLEAR' when every node carries TLP:CLEAR, else 'unmarked' (kept as the digests keep it)."""
    return CLEAR if all(tlp_of(n) for n in nodes) else 'unmarked'


def only_clear(node):
    """ctidigest.mjs onlyClear: no TLP marking other than TLP:CLEAR (statements are fine)."""
    return all(t == CLEAR for t in tlp_of(node))


def real_date(s):
    """OpenCTI's placeholder dates (1970-01-01, year 5138) mean unknown."""
    if not s:
        return None
    if s.startswith('1970-01-01') or s[:4] >= '5000':
        return None
    return s


def author(node):
    return ((node or {}).get('createdBy') or {}).get('name')


def refs(node):
    return [e['node'] for e in ((node or {}).get('externalReferences') or {}).get('edges') or [] if e.get('node')]


def safe_url(u):
    """An http(s) URL without credentials, or None."""
    if not u or not re.match(r'^https?://', u, re.I):
        return None
    try:
        p = urllib.parse.urlsplit(u)
    except ValueError:
        return None
    if p.username or p.password or '@' in p.netloc:
        return None
    if re.search(r'\.(png|jpe?g|gif|webp|svg|bmp|ico|tiff?)(\?|#|$)', p.path, re.I):
        return None
    return u


def link_of(report):
    """ctidigest.mjs linkOf: the original article, preferring one off OTX."""
    urls = [safe_url(r.get('url')) for r in refs(report)]
    urls = [u for u in urls if u]
    off = [u for u in urls if not re.match(r'^https?://otx\.alienvault\.com/', u, re.I)]
    return (off or urls or [None])[0]


def otx_link(report):
    for r in refs(report):
        u = safe_url(r.get('url'))
        if u and re.match(r'^https?://otx\.alienvault\.com/', u, re.I):
            return u
    return None


def vendor_of(report):
    """ctidigest.mjs sourceOf: the author, else the outlet its link names."""
    a = author(report)
    if a:
        return a
    for r in refs(report):
        if r.get('source_name') and r['source_name'] != report.get('name'):
            return r['source_name']
    return None


def host_of(url):
    try:
        h = urllib.parse.urlsplit(url).hostname or ''
    except ValueError:
        return None
    return h[4:] if h.startswith('www.') else (h or None)


def mitre_refs(node, prefix):
    out = []
    for r in refs(node):
        eid = r.get('external_id') or ''
        if (r.get('source_name') or '').lower() in ('mitre-attack', 'mitre attack') or re.match(r'^%s\d{4}$' % prefix, eid):
            out.append({'id': eid or None, 'url': safe_url(r.get('url'))})
    return out


def excerpt(text, max_words=EXCERPT_WORDS):
    """First sentence, at most max_words - 1 words, no Markdown links or citations."""
    if not text:
        return None
    t = re.sub(r'\(Citation:[^)]*\)', '', text)
    t = re.sub(r'\[([^\]]+)\]\([^)]*\)', r'\1', t)
    t = re.sub(r'\s+', ' ', t).strip()
    m = re.match(r'(.+?[.!?])(\s|$)', t)
    s = m.group(1) if m else t
    words = s.split(' ')
    if len(words) >= max_words:
        s = ' '.join(words[:max_words - 2]).rstrip(',;:') + '...'
    return s


# Countries whose OpenCTI aliases carry no two-letter code.
ISO2_BY_NAME = {'Bolivia, Plurinational State of': 'BO', 'Hong Kong': 'HK', 'Iran, Islamic Republic of': 'IR',
                'Venezuela, Bolivarian Republic of': 'VE', 'Taiwan': 'TW', 'Korea, Republic of': 'KR',
                "Korea, Democratic People's Republic of": 'KP', 'Russian Federation': 'RU', 'Viet Nam': 'VN',
                'Macao': 'MO', 'Palestine, State of': 'PS', 'Kosovo': 'XK'}


def iso2(country):
    for a in country.get('x_opencti_aliases') or []:
        if isinstance(a, str) and re.fullmatch(r'[A-Z]{2}', a):
            return a
    return ISO2_BY_NAME.get(country.get('name'))


# The daily digest's helpers (ctidigest.mjs), in Python.

NOT_FAMILY = set(x.lower() for x in [
    'exe', 'elf', 'dll', 'zip', 'rar', 'js', 'vbs', 'ps1', 'msi', 'apk', 'doc', 'docx', 'xls', 'xlsx', 'pdf', 'lnk', 'iso', 'hta', 'bat', 'sh',
    '32-bit', '64-bit', 'x86', 'x64', 'x86-64', 'arm', 'arm7', 'mips', 'mipsel', 'powerpc', 'sparc', 'm68k', 'sh4', 'github', 'gitlab',
    'discord', 'dropbox', 'google drive', 'onedrive', 'telegram', 'botnet_cc', 'payload_delivery', 'payload', 'malware_download', 'c2',
    'cc', 'opendir', 'ascii', 'encrypted', 'dropped-by', 'signed', 'unsigned', 'ua-wget', 'ua-curl', 'geofenced', 'censys', 'shodan', 'modat', 'py', 'python',
    'k-12', 'higher-ed', 'texas', 'rgv', 'edtech', 'publish', 'duplicate', 'mozi-like', 'none', 'malware', 'dropper', 'loader', 'rat',
    'stealer', 'infostealer', 'trojan', 'backdoor', 'ransomware', 'phishing', 'miner', 'coinminer', 'botnet', 'iot', 'encoded', 'cowrie',
    'honeypot', 'scanner', 'exploit', 'webshell', 'c&c', 'unknown', 'download',
    'aof', 'offensive-agency', 'jpcert',
    'zapret', 'vscode', 'visual studio code', 'downloader', 'cracked', 'crack', 'keygen', 'installer', 'setup', 'update', 'fake',
    'ssh', 'crypto', 'cloudflare', 'r2', 'bitbucket', 'mediafire', 'mega', 'archive', 'script', 'powershell', 'python', 'bash', 'linux', 'windows', 'android', 'macos'])


def families(i):
    out = []
    for l in i.get('objectLabel') or []:
        v = str(l.get('value') or '').strip()
        if (not v or v.lower() in NOT_FAMILY or re.match(r'^(tlp|pap):', v, re.I) or re.match(r'^pw-', v, re.I)
                or re.match(r'^dropped-by-', v, re.I) or re.match(r'^\d', v) or '.' in v):
            continue
        if v not in out:
            out.append(v)
    return out


FEEDS = [(re.compile(r'urlhaus|^abuse\.ch$', re.I), 'URLhaus'), (re.compile(r'threat ?fox', re.I), 'ThreatFox'),
         (re.compile(r'alienvault|otx', re.I), 'AlienVault')]
FEED_ORG = {'URLhaus': 'Abuse.ch', 'ThreatFox': 'Abuse.ch', 'AlienVault': 'LevelBlue'}
ABUSE_CH = re.compile(r'urlhaus|threat ?fox|malware ?bazaar|abuse\.ch|feodo|sslbl', re.I)


def feed_of(name):
    for rx, f in FEEDS:
        if rx.search(str(name or '')):
            return f
    return str(name or '')


def feeds_of(i):
    names = [author(i)] + [r.get('source_name') for r in refs(i)]
    return sorted(set(feed_of(n) for n in names if n))


def visi_score(i):
    feed = str(author(i) or '')
    if re.search(r'threat ?fox', feed, re.I):
        c = i.get('confidence')
        s = 30 + 0.4 * (c if isinstance(c, (int, float)) else 50)
    elif re.fullmatch(r'abuse\.ch', feed, re.I):
        s = 70
    else:
        s = 50
    if families(i):
        s += 10
    if len(set(FEED_ORG.get(f, f) for f in feeds_of(i))) > 1:
        s += 15
    # Math.round rounds .5 up.
    return max(0, min(100, int(s + 0.5)))


def defang(v):
    """ctipublish.mjs defang."""
    # Unlike ctipublish.mjs, every scheme in the value, not only the leading one
    # (URLs that carry another URL in their path or query).
    s = re.sub(r'\bhttp(s?)://', lambda m: 'hxxp%s://' % m.group(1), str(v or ''), flags=re.I)
    return s.replace('.', '[.]').replace('@', '[@]')


def daily_window(date):
    """ctidigest.mjs dailyWindow: the 24 hours ending 07:00 Central on date."""
    end = dt.datetime.combine(date, dt.time(DIGEST_HOUR), tzinfo=CENTRAL).astimezone(dt.timezone.utc)
    start = end - dt.timedelta(hours=24)
    z = lambda t: t.strftime('%Y-%m-%dT%H:%M:%S.000Z')
    return z(start), z(end)


def bad_ip(s):
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return not ip.is_global


# --------------------------------------------------------------- name review

# Names that are almost never a threat actor or malware family: file names,
# company names and text the AlienVault parser cut off. They are held back
# until names-review.json allows them; names-review.json also denies or renames
# names by hand. Held and denied names go to the review file, never to --out.
FILE_NAME = re.compile(r'\.(dll|exe|sys|so|ocx|drv|tmp|dat|bin|js|vbs|ps1|bat|cmd|msi|zip|rar|7z|lnk|py|sh|jar|apk|elf|inc|php|aspx?)$', re.I)
COMPANY = re.compile(r'(^|\s)(co|co\.,? ltd|ltd|inc|llc|l\.l\.c|spa|s\.p\.a|gmbh|ag|corp|corporation|s\.a|plc|limited|pte|bv|b\.v)\.?$', re.I)
DESCRIPTIVE = re.compile(r'\b(linked|affiliated|government|group of|unknown|unidentified)\b|^the group$', re.I)


def unbalanced(name):
    return name.count('(') != name.count(')') or name.count('[') != name.count(']')


class NameReview:
    def __init__(self, path):
        self.path = path
        data = {}
        if path and os.path.exists(path):
            with open(path, encoding='utf-8') as fh:
                data = json.load(fh)
        self.data = data
        self.log = []

    def _list(self, kind, key):
        return {k.lower(): v for k, v in ((self.data.get(kind) or {}).get(key) or {}).items()}

    def decide(self, kind, name):
        """('keep', None, name) | ('rename', reason, new) | ('deny'|'hold', reason, None)."""
        n = (name or '').strip()
        low = n.lower()
        deny, allow, rename = self._list(kind, 'deny'), self._list(kind, 'allow'), self._list(kind, 'rename')
        if low in deny:
            return 'deny', deny[low], None
        if low in rename:
            r = rename[low]
            return 'rename', r.get('reason'), r['name']
        if low in allow:
            return 'keep', None, n
        if FILE_NAME.search(n):
            return 'hold', 'looks like a file name', None
        if COMPANY.search(n):
            return 'hold', 'looks like a company name', None
        if unbalanced(n):
            return 'hold', 'cut-off name (unbalanced brackets)', None
        if DESCRIPTIVE.search(n):
            return 'hold', 'a description, not a name', None
        if len(n) < 3:
            return 'hold', 'too short to be a name', None
        return 'keep', None, n

    def extra_aliases(self, kind, name):
        return list((self._list(kind, 'rename').get((name or '').strip().lower()) or {}).get('aliases') or [])

    def note(self, kind, node, decision, reason, new=None):
        self.log.append({'kind': kind, 'id': node.get('id'), 'name': node.get('name'), 'decision': decision,
                         'reason': reason, 'created_by': author(node), **({'renamed_to': new} if new else {})})


# --------------------------------------------------------------- VISI's own reports

VISI_SITE = 'https://visiutrgv.org'
VISI_REPORT = re.compile(r'^(IoC digest|Weekly threat (report|brief))\b', re.I)


def visi_candidates(name):
    m = re.match(r'^IoC digest (\d{4}-\d\d-\d\d)$', name or '')
    out = ['/assets/threat-intel/ioc-digest-%s.pdf' % m.group(1)] if m else []
    m = re.match(r'^Weekly threat report (\d{4}-\d\d-\d\d)$', name or '')
    out += ['/assets/threat-intel/weekly-%s.pdf' % m.group(1)] if m else []
    return [VISI_SITE + p for p in out + ['/research/threat-intelligence/', '/threat-intelligence/']]


def url_ok(url, cache={}):
    if url not in cache:
        try:
            req = urllib.request.Request(url, method='HEAD', headers={'User-Agent': UA})
            with urllib.request.urlopen(req, timeout=20) as r:
                cache[url] = 200 <= r.status < 300
        except Exception:
            cache[url] = False
    return cache[url]


def visi_link(name):
    for u in visi_candidates(name):
        if url_ok(u):
            return u
    return VISI_SITE + '/threat-intelligence/'


# --------------------------------------------------------------- export

class Exporter:
    def __init__(self, cl, out, days, workers, log, review=None, abuse_ch='exclude'):
        self.cl, self.out, self.days, self.workers, self.log = cl, out, days, workers, log
        self.dropped = Counter()
        self.review = review or NameReview(None)
        self.abuse_ch = abuse_ch
        self.held = set()  # ids of actors and malware held back by the name review
        self.renamed = {}  # id -> corrected name
        self.unmarked = Counter()

    # ---- entities

    def threats(self, field, gql_type, extra, prefix):
        nodes = list(self.cl.pages(field, '''query($first: Int, $after: ID) { %s(first: $first, after: $after) {
            pageInfo { hasNextPage endCursor } edges { node {
              id standard_id name aliases description first_seen last_seen created modified %s
              createdBy { name } objectMarking { definition definition_type }
              externalReferences(first: 50) { edges { node { source_name external_id url } } } } } } }''' % (field, extra)))
        out = []
        kind = 'actors' if gql_type == 'Intrusion-Set' else 'malware'
        for n in nodes:
            if not only_clear(n):
                self.dropped[gql_type + ' not TLP:CLEAR'] += 1
                continue
            decision, reason, name = self.review.decide(kind, n['name'])
            if decision in ('deny', 'hold'):
                self.held.add(n['id'])
                self.review.note(kind, n, decision, reason)
                self.dropped['%s held back by the name review (%s)' % (gql_type, decision)] += 1
                continue
            if decision == 'rename':
                self.review.note(kind, n, decision, reason, name)
                self.renamed[n['id']] = name
            ms = marking_source(n)
            self.unmarked[kind] += ms != CLEAR
            o = {
                'id': n['id'], 'standard_id': n['standard_id'], 'name': name,
                'aliases': list(dict.fromkeys((n.get('aliases') or []) + self.review.extra_aliases(kind, n['name']))),
                'first_seen': real_date(n.get('first_seen')), 'last_seen': real_date(n.get('last_seen')),
                'created': n.get('created'), 'updated': n.get('modified'), 'created_by': author(n),
                'mitre': mitre_refs(n, prefix), 'marking': CLEAR, 'marking_source': ms,
            }
            if MITRE_AUTHORS.match(author(n) or '') and n.get('description'):
                o['excerpt'] = excerpt(n['description'])
                o['excerpt_attribution'] = 'MITRE ATT&CK, used under the ATT&CK Terms of Use (attack.mitre.org)'
            for k in ('resource_level', 'primary_motivation', 'secondary_motivations', 'goals', 'is_family', 'malware_types', 'implementation_languages', 'architecture_execution_envs'):
                if k in n and n[k] not in (None, [], ''):
                    o[k] = n[k]
            out.append(o)
        return out

    # ---- relationships

    REL_QUERY = '''query($first: Int, $after: ID, $f: FilterGroup) { stixCoreRelationships(first: $first, after: $after, filters: $f) {
        pageInfo { hasNextPage endCursor } edges { node {
          id standard_id relationship_type fromType toType confidence start_time stop_time created modified createdBy { name }
          objectMarking { definition definition_type }
          from { ... on BasicObject { id entity_type } ... on StixCoreObject { objectMarking { definition definition_type } }
                 ... on IntrusionSet { name } ... on Malware { name } }
          to { ... on BasicObject { id entity_type } ... on StixCoreObject { objectMarking { definition definition_type } }
               ... on Country { name x_opencti_aliases } ... on Region { name } ... on Sector { name } ... on Organization { name x_opencti_organization_type }
               ... on AttackPattern { name x_mitre_id } ... on Malware { name } ... on Tool { name } ... on Vulnerability { name } ... on Location { name } }
          reports(first: 20) { pageInfo { globalCount } edges { node { id } } }
          externalReferences(first: 10) { edges { node { source_name url } } } } } } }'''

    def relationships(self, rtype, from_types, to_types):
        f = F({'key': ['relationship_type'], 'values': [rtype]}, {'key': ['fromTypes'], 'values': from_types},
              {'key': ['toTypes'], 'values': to_types})
        out = []
        for n in self.cl.pages('stixCoreRelationships', self.REL_QUERY, {'f': f}):
            if not (n.get('from') and n.get('to')):
                self.dropped['%s %s->%s: end not shared for publishing' % (rtype, n.get('fromType'), n.get('toType'))] += 1
                continue
            if n['from'].get('id') in self.held or n['to'].get('id') in self.held:
                self.dropped['%s relationship to a name held back by the review' % rtype] += 1
                continue
            if not (only_clear(n) and only_clear(n.get('from')) and only_clear(n.get('to'))):
                self.dropped['%s relationship not TLP:CLEAR' % rtype] += 1
                continue
            if not (n.get('from') or {}).get('name') or not (n.get('to') or {}).get('name'):
                self.dropped['%s relationship with a restricted end' % rtype] += 1
                continue
            got = n['reports']['edges']
            if n['reports']['pageInfo']['globalCount'] > len(got):
                n['reports']['edges'] = got + [{'node': {'id': i}} for i in self.more_rel_reports(n['id'], {e['node']['id'] for e in got})]
            out.append(n)
        return out

    def more_rel_reports(self, rid, have):
        """Every report containing a relationship (the first page holds 20)."""
        q = '''query($id: String!, $first: Int, $after: ID) { stixCoreRelationship(id: $id) { reports(first: $first, after: $after) {
            pageInfo { hasNextPage endCursor } edges { node { id } } } } }'''
        out, after = [], None
        while True:
            d = self.cl.q(q, {'id': rid, 'first': PAGE, 'after': after})['stixCoreRelationship']['reports']
            out += [e['node']['id'] for e in d['edges'] if e.get('node') and e['node']['id'] not in have]
            if not d['pageInfo'].get('hasNextPage'):
                return out
            after = d['pageInfo']['endCursor']

    def end(self, e):
        o = {'id': e['id'], 'type': e['entity_type'], 'name': self.renamed.get(e['id'], e['name'])}
        if e['entity_type'] == 'Country':
            o['iso2'] = iso2(e)
        if e.get('x_mitre_id'):
            o['mitre_id'] = e['x_mitre_id']
        if e.get('x_opencti_organization_type'):
            o['organization_type'] = e['x_opencti_organization_type']
        return o

    def evidence(self, rel, reports_by_id, contains):
        """Reports naming the relationship, else reports naming both its ends."""
        ids = [e['node']['id'] for e in rel['reports']['edges']]
        how = 'report contains relationship'
        if not ids:
            ids = sorted(contains.get(rel['from']['id'], set()) & contains.get(rel['to']['id'], set()))
            how = 'report names both'
        ev, seen = [], set()
        for rid in ids:
            r = reports_by_id.get(rid)
            if r and r.get('duplicate_of'):  # the same article ingested twice (OTX and RSS): count it once
                r = reports_by_id.get(r['duplicate_of'])
            if r and r['id'] not in seen:  # not in reports.json means not TLP:CLEAR or not shared: not evidence
                seen.add(r['id'])
                ev.append({'report_id': r['id'], 'name': r['name'], 'vendor': r['vendor'], 'published': r['published'], 'url': r['url']})
        ev.sort(key=lambda x: x['published'] or '', reverse=True)
        return ev, (how if ev else None), rel['reports']['pageInfo']['globalCount']

    def rel_record(self, rel, reports_by_id, contains):
        ev, how, total = self.evidence(rel, reports_by_id, contains)
        return {
            'id': rel['id'], 'standard_id': rel['standard_id'], 'type': rel['relationship_type'],
            'from': self.end(rel['from']), 'to': self.end(rel['to']),
            'start_time': real_date(rel.get('start_time')), 'stop_time': real_date(rel.get('stop_time')),
            'first_seen': real_date(rel.get('start_time')) or (ev[-1]['published'] if ev else None),
            'last_seen': real_date(rel.get('stop_time')) or (ev[0]['published'] if ev else None),
            'created': rel.get('created'), 'updated': rel.get('modified'), 'created_by': author(rel),
            'confidence': rel.get('confidence'), 'marking': CLEAR, 'marking_source': marking_source(rel),
            'evidence': ev, 'evidence_basis': how, 'reports_total': total,
        }

    # ---- reports

    OBJ_TYPES = ['Intrusion-Set', 'Malware', 'Country', 'Region', 'Sector', 'Organization', 'Vulnerability', 'Attack-Pattern', 'Tool']

    def reports(self):
        q = '''query($first: Int, $after: ID) { reports(first: $first, after: $after, orderBy: published, orderMode: desc) {
            pageInfo { hasNextPage endCursor } edges { node {
              id standard_id name published created report_types confidence createdBy { name }
              objectMarking { definition definition_type }
              externalReferences(first: 20) { edges { node { source_name url } } }
              objects(first: 500, types: %s) { pageInfo { hasNextPage globalCount } edges { node {
                ... on BasicObject { id entity_type } ... on StixCoreObject { objectMarking { definition definition_type } } } } } } } } }''' % json.dumps(self.OBJ_TYPES)
        out, truncated = [], 0
        for n in self.cl.pages('reports', q, first=100):
            if not only_clear(n):
                self.dropped['Report not TLP:CLEAR'] += 1
                continue
            objs = [e['node'] for e in n['objects']['edges'] if e.get('node') and e['node'].get('id')]
            if n['objects']['pageInfo']['hasNextPage']:
                truncated += 1
                objs += self.more_objects(n['id'])
            by = defaultdict(list)
            for o in objs:
                if only_clear(o) and o['id'] not in self.held and o['id'] not in by[o['entity_type']]:
                    by[o['entity_type']].append(o['id'])
            url, vendor = link_of(n), vendor_of(n)
            own = not vendor and not author(n) and bool(VISI_REPORT.match(n.get('name') or ''))
            if own:
                vendor, url = 'VISI', visi_link(n['name'])
            ms = marking_source(n)
            self.unmarked['reports'] += ms != CLEAR
            out.append({
                'id': n['id'], 'standard_id': n['standard_id'], 'name': n['name'], 'vendor': vendor, 'visi_report': own,
                'via': 'AlienVault OTX' if otx_link(n) and re.search(r'alienvault|otx', author(n) or '', re.I) else None,
                'published': n.get('published'), 'url': url, 'url_host': host_of(url) if url else None, 'otx_url': otx_link(n),
                'url_kind': 'google-news-redirect' if url and host_of(url) == 'news.google.com' else None,
                'report_types': n.get('report_types') or [], 'marking': CLEAR, 'marking_source': ms,
                'objects': {k: by.get(k, []) for k in self.OBJ_TYPES if by.get(k)},
            })
        if truncated:
            self.log('reports with over 500 objects (paged): %d' % truncated)
        # One article ingested twice (OTX pulse and RSS) shares a link: the earliest
        # published copy is canonical, the others point at it.
        first_by_url = {}
        for r in sorted(out, key=lambda r: (r['published'] or '9', r['id'])):
            if not r['url'] or r['visi_report']:
                continue
            if r['url'] in first_by_url:
                r['duplicate_of'] = first_by_url[r['url']]
            else:
                first_by_url[r['url']] = r['id']
        return out

    def more_objects(self, rid):
        q = '''query($id: String!, $first: Int, $after: ID) { report(id: $id) { objects(first: $first, after: $after, types: %s) {
            pageInfo { hasNextPage endCursor } edges { node { ... on BasicObject { id entity_type }
            ... on StixCoreObject { objectMarking { definition definition_type } } } } } } }''' % json.dumps(self.OBJ_TYPES)
        out, after = [], None
        while True:
            d = self.cl.q(q, {'id': rid, 'first': PAGE, 'after': after})['report']['objects']
            out += [e['node'] for e in d['edges'] if e.get('node') and e['node'].get('id')]
            if not d['pageInfo'].get('hasNextPage'):
                return out
            after = d['pageInfo']['endCursor']

    # ---- vulnerabilities

    VULN_FIELDS = '''id standard_id name created modified x_opencti_cvss_base_score x_opencti_cvss_base_severity
        x_opencti_epss_score x_opencti_epss_percentile x_opencti_cisa_kev createdBy { name } objectMarking { definition definition_type }'''

    def vulnerabilities(self, ids, threats_by_vuln):
        nodes = {}
        q = 'query($first: Int, $after: ID, $f: FilterGroup) { vulnerabilities(first: $first, after: $after, filters: $f) { pageInfo { hasNextPage endCursor } edges { node { %s } } } }' % self.VULN_FIELDS
        for n in self.cl.pages('vulnerabilities', q, {'f': F({'key': ['x_opencti_cisa_kev'], 'values': ['true']})}):
            nodes[n['id']] = n
        rest = [i for i in ids if i not in nodes]
        for k in range(0, len(rest), 200):
            for n in self.cl.pages('vulnerabilities', q, {'f': F({'key': ['id'], 'values': rest[k:k + 200]})}):
                nodes[n['id']] = n
        out = []
        for n in nodes.values():
            if not only_clear(n):
                self.dropped['Vulnerability not TLP:CLEAR'] += 1
                continue
            t = threats_by_vuln.get(n['id'], {})
            out.append({
                'id': n['id'], 'standard_id': n['standard_id'], 'name': n['name'],
                'cisa_kev': bool(n.get('x_opencti_cisa_kev')),
                'cvss': n.get('x_opencti_cvss_base_score'), 'cvss_severity': n.get('x_opencti_cvss_base_severity'),
                'epss': n.get('x_opencti_epss_score'), 'epss_percentile': n.get('x_opencti_epss_percentile'),
                'created': n.get('created'), 'updated': n.get('modified'), 'created_by': author(n), 'marking': CLEAR,
                'marking_source': marking_source(n),
                'targeted_by': sorted(x for x in t.get('targets', []) if x not in self.held),
                'reported_with': sorted(x for x in t.get('reports', []) if x not in self.held),
            })
        out.sort(key=lambda v: v['name'])
        return out

    # ---- indicators

    IND_QUERY = '''query($first: Int, $after: ID, $f: FilterGroup) { indicators(first: $first, after: $after, orderBy: created_at, orderMode: asc, filters: $f) {
        pageInfo { hasNextPage endCursor } edges { node {
          id standard_id name pattern_type valid_from valid_until created confidence x_opencti_score x_opencti_main_observable_type
          createdBy { name } externalReferences(first: 10) { edges { node { source_name } } } objectLabel { value }
          objectMarking { definition definition_type } } } } }'''

    def clear_group(self):
        d = self.cl.q('query($f: FilterGroup) { markingDefinitions(first: 5, filters: $f) { edges { node { id definition } } } }',
                      {'f': F({'key': ['definition'], 'values': [CLEAR]})})
        cid = next(e['node']['id'] for e in d['markingDefinitions']['edges'] if e['node']['definition'] == CLEAR)
        return F({'key': ['objectMarking'], 'values': [cid]}, {'key': ['objectMarking'], 'values': [], 'operator': 'nil'}, mode='or')

    def day_indicators(self, date, clear):
        start, end = daily_window(date)
        f = F({'key': ['valid_from'], 'values': [start], 'operator': 'gt'},
              {'key': ['valid_from'], 'values': [end], 'operator': 'lte'},
              {'key': ['valid_until'], 'values': [end], 'operator': 'gt'},
              {'key': ['created_at'], 'values': [end], 'operator': 'lte'},
              {'key': ['revoked'], 'values': ['false']},
              {'key': ['x_opencti_main_observable_type'], 'values': IOC_TYPES}, groups=[clear])
        out, seen, dropped = [], 0, Counter()
        for n in self.cl.pages('indicators', self.IND_QUERY, {'f': f}):
            seen += 1
            if not only_clear(n):
                continue
            s = visi_score(n)
            if s < MIN_SCORE:
                continue
            out.append((n, s))
        return date, seen, out

    def indicators(self, malware_names, actor_names):
        clear = self.clear_group()
        today = dt.datetime.now(CENTRAL).date()
        # The digest for a date exists from 07:00 Central that day.
        last = today if dt.datetime.now(CENTRAL).hour >= DIGEST_HOUR else today - dt.timedelta(days=1)
        dates = [last - dt.timedelta(days=k) for k in range(self.days)]
        rows, per_day, scanned = [], {}, 0
        with concurrent.futures.ThreadPoolExecutor(self.workers) as ex:
            for date, seen, got in ex.map(lambda d: self.day_indicators(d, clear), dates):
                scanned += seen
                kept = 0
                for n, s in got:
                    r = self.indicator_row(n, s, date, malware_names, actor_names)
                    if r:
                        rows.append(r)
                        kept += 1
                if got:
                    per_day[date.isoformat()] = {'digest_count': len(got), 'published': kept}
        rows.sort(key=lambda r: (r['digest_date'], -r['score'], r['value']), reverse=False)
        return rows, per_day, scanned

    def indicator_row(self, n, score, date, malware_names, actor_names):
        t = n.get('x_opencti_main_observable_type')
        v = n.get('name') or ''
        if t == 'Email-Addr':
            self.dropped['indicator Email-Addr (digest counts it, site leaves it out)'] += 1
            return None
        if '@' in v:
            self.dropped['indicator value containing @ (credentials or e-mail)'] += 1
            return None
        if t in ('IPv4-Addr', 'IPv6-Addr') and bad_ip(v):
            self.dropped['indicator private/reserved IP'] += 1
            return None
        if t == 'Url':
            host = host_of(v) or ''
            if bad_ip(host.strip('[]')):
                self.dropped['indicator URL on private/reserved IP'] += 1
                return None
        feeds = feeds_of(n)
        src = author(n)
        abuse = any(ABUSE_CH.search(x or '') for x in [src] + feeds + [r.get('source_name') for r in refs(n)])
        if abuse and self.abuse_ch == 'exclude':
            self.dropped['indicator from abuse.ch feeds (held until abuse.ch permits redistribution)'] += 1
            return None
        fam = families(n)
        ms = marking_source(n)
        self.unmarked['indicators'] += ms != CLEAR
        return {
            'value': defang(v) if t in ('Url', 'Domain-Name', 'Hostname', 'IPv4-Addr', 'IPv6-Addr') else v,
            'type': t, 'score': score, 'feed_score': n.get('x_opencti_score'),
            'digest_date': date.isoformat(), 'first_seen': n.get('valid_from'), 'valid_until': n.get('valid_until'),
            'source': src, 'feeds': feeds, 'source_terms': 'abuse.ch' if abuse else None,
            'malware': [x for x in fam if x.lower() in malware_names] or fam[:1],
            'actors': [x for x in fam if x.lower() in actor_names],
            'labels_family': fam, 'standard_id': n.get('standard_id'), 'marking': CLEAR, 'marking_source': ms,
        }

    # ---- run

    def run(self):
        t0 = time.time()
        about = self.cl.q('{ about { version } }')
        self.log('OpenCTI %s' % about['about']['version'])

        actors = self.threats('intrusionSets', 'Intrusion-Set', 'resource_level primary_motivation secondary_motivations goals', 'G')
        self.log('actors %d' % len(actors))
        malware = self.threats('malwares', 'Malware', 'is_family malware_types implementation_languages architecture_execution_envs', 'S')
        self.log('malware %d' % len(malware))
        reports = self.reports()
        self.log('reports %d' % len(reports))
        reports_by_id = {r['id']: r for r in reports}
        contains = defaultdict(set)
        for r in reports:
            for ids in r['objects'].values():
                for i in ids:
                    contains[i].add(r['id'])

        targets = [self.rel_record(r, reports_by_id, contains) for r in self.relationships('targets', THREAT_TYPES, TARGET_TYPES)]
        self.log('targeting %d' % len(targets))
        uses = [self.rel_record(r, reports_by_id, contains) for r in self.relationships('uses', THREAT_TYPES, USES_TO)]
        self.log('uses %d' % len(uses))
        located = self.relationships('located-at', ['Intrusion-Set'], ['Country', 'Region'])
        vuln_rels = self.relationships('targets', THREAT_TYPES, ['Vulnerability'])

        threat_ids = {x['id'] for x in actors} | {x['id'] for x in malware}
        threats_by_vuln = defaultdict(lambda: defaultdict(set))
        for r in vuln_rels:
            if r['from']['id'] in threat_ids:
                threats_by_vuln[r['to']['id']]['targets'].add(r['from']['id'])
        for r in reports:
            th = r['objects'].get('Intrusion-Set', []) + r['objects'].get('Malware', [])
            for v in r['objects'].get('Vulnerability', []):
                for t in th:
                    threats_by_vuln[v]['reports'].add(t)
        vulns = self.vulnerabilities(sorted(threats_by_vuln), threats_by_vuln)
        self.log('vulnerabilities %d' % len(vulns))

        # Counts and links on actors and malware.
        for coll in (actors, malware):
            by = {x['id']: x for x in coll}
            for x in coll:
                x['counts'] = {'reports': len(contains.get(x['id'], ())), 'targets_countries': 0, 'targets_sectors': 0,
                               'targets_other': 0, 'uses': 0, 'cves': 0}
            for r in targets:
                x = by.get(r['from']['id'])
                if x:
                    k = {'Country': 'targets_countries', 'Sector': 'targets_sectors'}.get(r['to']['type'], 'targets_other')
                    x['counts'][k] += 1
            for r in uses:
                if r['from']['id'] in by:
                    by[r['from']['id']]['counts']['uses'] += 1
            for v in vulns:
                for t in set(v['targeted_by']) | set(v['reported_with']):
                    if t in by:
                        by[t]['counts']['cves'] += 1
        a_by = {x['id']: x for x in actors}
        for r in located:
            a = a_by.get(r['from']['id'])
            if a is not None:
                a.setdefault('located_at', []).append(self.end(r['to']))

        inds, per_day, scanned = self.indicators({m['name'].lower() for m in malware} | {a.lower() for m in malware for a in m['aliases']},
                                                 {a['name'].lower() for a in actors} | {x.lower() for a in actors for x in a['aliases']})
        self.log('indicators %d (scanned %d)' % (len(inds), scanned))

        files = {'actors': actors, 'malware': malware, 'targeting': targets, 'uses': uses, 'reports': reports,
                 'vulnerabilities': vulns, 'indicators': inds}
        written = {}
        for name, rows in files.items():
            written[name] = write_list(self.out, name, rows, shard_key=(lambda r: r['digest_date']) if name == 'indicators' else None)

        # Unmarked objects are published as TLP:CLEAR, as the daily digests do;
        # marking_source on each record says which ones carried no marking.
        unmarked = {k: sum(1 for r in v if r.get('marking_source') == 'unmarked') for k, v in files.items()}
        meta = {
            'exported_at': dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'opencti_version': about['about']['version'],
            'counts': {k: len(v) for k, v in files.items()},
            'unmarked': unmarked,
            'name_review': dict(Counter('%s %s' % (x['kind'], x['decision']) for x in self.review.log)),
            'duplicate_reports': sum(1 for r in reports if r.get('duplicate_of')),
            'files': written,
            'indicator_selection': {
                'rule': 'daily IoC digest (ctidigest.mjs): 24 h window ending 07:00 America/Chicago, valid_from in window, valid_until after its end, created by its end, not revoked, TLP:CLEAR or unmarked, VISI score >= %d' % MIN_SCORE,
                'days': self.days, 'scanned': scanned, 'per_day': per_day,
                'site_differences': 'Email-Addr indicators and values containing @ are left out; URL, domain and IP values are defanged',
                'abuse_ch': self.abuse_ch,
            },
            'dropped': dict(self.dropped),
            'graphql_calls': self.cl.calls,
            'seconds': round(time.time() - t0, 1),
            'license_notes': {
                'reports': 'Titles, vendor names, dates and links only; no report text.',
                'mitre': 'Text from MITRE ATT&CK, where present, is used under the ATT&CK Terms of Use.',
                'alienvault': 'Actors, targeting and most malware come from AlienVault OTX pulses (LevelBlue); see https://otx.alienvault.com/ and LevelBlue terms. Facts and links only, no pulse text.',
                'abuse_ch': 'URLhaus, ThreatFox and MalwareBazaar indicators are %s (abuse.ch terms of use, https://abuse.ch/terms-of-use/).' % ('left out until abuse.ch permits redistribution' if self.abuse_ch == 'exclude' else 'included'),
                'feeds': 'Every indicator names its feeds (feeds, source, source_terms).',
            },
        }
        problems = gate_dir(self.out, meta)
        meta['gate'] = {'problems': len(problems), 'examples': problems[:20]}
        with open(os.path.join(self.out, 'meta.json'), 'w') as fh:
            json.dump(meta, fh, indent=1, ensure_ascii=False)
            fh.write('\n')
        return meta, problems


def write_list(out, name, rows, shard_key=None):
    """name.json, or when over SHARD_BYTES and shard_key is given, name/<key>.json plus name.json as an index."""
    text = json.dumps(rows, ensure_ascii=False, separators=(',', ':'))
    if len(text.encode()) <= SHARD_BYTES or not shard_key:
        with open(os.path.join(out, name + '.json'), 'w') as fh:
            fh.write(text + '\n')
        return {'path': name + '.json', 'bytes': len(text.encode()) + 1}
    os.makedirs(os.path.join(out, name), exist_ok=True)
    groups = defaultdict(list)
    for r in rows:
        groups[shard_key(r)].append(r)
    index = []
    for k in sorted(groups):
        t = json.dumps(groups[k], ensure_ascii=False, separators=(',', ':'))
        with open(os.path.join(out, name, k + '.json'), 'w') as fh:
            fh.write(t + '\n')
        index.append({'shard': k, 'path': '%s/%s.json' % (name, k), 'count': len(groups[k]), 'bytes': len(t.encode()) + 1})
    with open(os.path.join(out, name + '.json'), 'w') as fh:
        json.dump({'sharded': True, 'shards': index}, fh, indent=1)
        fh.write('\n')
    return {'path': name + '.json', 'sharded': index}


def gate_dir(out, meta=None):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import publish_gate
    return publish_gate.check_dir(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--out', required=True)
    ap.add_argument('--days', type=int, default=90)
    ap.add_argument('--workers', type=int, default=4)
    ap.add_argument('--abuse-ch', choices=['exclude', 'include'], default='exclude',
                    help='abuse.ch (URLhaus, ThreatFox, MalwareBazaar) indicators; excluded until abuse.ch permits redistribution')
    ap.add_argument('--review', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'names-review.json'),
                    help='hand-reviewed allow/deny/rename lists for actor and malware names')
    ap.add_argument('--review-out', help='where held and denied names are listed (default: <out>.review.json, outside --out)')
    a = ap.parse_args()
    url, token = os.environ.get('OPENCTI_URL'), os.environ.get('OPENCTI_TOKEN')
    if not url or not token:
        sys.exit('OPENCTI_URL and OPENCTI_TOKEN must be set (cti-publisher.env)')
    if not os.path.exists(a.review):
        sys.exit('name review file missing: %s' % a.review)
    out = os.path.abspath(a.out.rstrip('/\\'))
    # Build in a fresh sibling directory and swap it in only when the gate passes:
    # no stale shards, and a failed run never replaces the last good export.
    tmp = out + '.tmp'
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    log = lambda m: print('[%s] %s' % (time.strftime('%H:%M:%S'), m), file=sys.stderr, flush=True)
    review = NameReview(a.review)
    meta, problems = Exporter(Client(url, token), tmp, a.days, a.workers, log, review, a.abuse_ch).run()
    with open(a.review_out or out + '.review.json', 'w', encoding='utf-8') as fh:
        json.dump(review.log, fh, indent=1, ensure_ascii=False)
        fh.write('\n')
    print(json.dumps({'counts': meta['counts'], 'seconds': meta['seconds'], 'dropped': meta['dropped'], 'gate_problems': len(problems)}, indent=1))
    if problems:
        for p in problems[:30]:
            print('GATE: ' + p, file=sys.stderr)
        print('gate failed: %s left in place for inspection, %s unchanged' % (tmp, out), file=sys.stderr)
        sys.exit(2)
    old = out + '.old'
    shutil.rmtree(old, ignore_errors=True)
    if os.path.exists(out):
        os.rename(out, old)
    os.rename(tmp, out)
    shutil.rmtree(old, ignore_errors=True)


if __name__ == '__main__':
    main()

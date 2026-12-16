// Checks the OpenCTI public export in data/opencti/ (tools/data/opencti_export.py)
// against the public site's rules, the same ones tools/data/publish_gate.py
// enforces: TLP:CLEAR only, no e-mail addresses, no private IPs, no URLs with
// credentials, no images, no description text, defanged indicator values.
// Skips when the export is not present.

import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { isIP } from 'node:net';
import { join } from 'node:path';
import { test } from 'node:test';

const DIR = new URL('../data/opencti/', import.meta.url);
const ROOT = DIR.pathname.replace(/^\/([A-Za-z]:)/, '$1');
const present = existsSync(join(ROOT, 'meta.json'));
const LISTS = ['actors', 'malware', 'targeting', 'uses', 'reports', 'vulnerabilities', 'indicators'];

const read = (p) => JSON.parse(readFileSync(join(ROOT, p), 'utf8'));

/** A list file's records, following an index of shards. */
function records(name) {
  const d = read(`${name}.json`);

  return Array.isArray(d) ? d : d.shards.flatMap((s) => read(s.path));
}

function* strings(v) {
  if (typeof v === 'string') yield v;
  else if (Array.isArray(v)) for (const x of v) yield* strings(x);
  else if (v && typeof v === 'object') for (const x of Object.values(v)) yield* strings(x);
}

const EMAIL = /[\w.%+-]+(@|\[@\])[\w-]+((\.|\[\.\])[\w-]+)*(\.|\[\.\])[A-Za-z]{2,}/;
const IPV4 = /(?<![\w.\]])(\d{1,3})(?:\.|\[\.\])(\d{1,3})(?:\.|\[\.\])(\d{1,3})(?:\.|\[\.\])(\d{1,3})(?![\d[]|\.\d)/g;

function privateV4(a, b) {
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
}

test('export present with meta and every list', { skip: !present && 'data/opencti not exported' }, () => {
  const meta = read('meta.json');

  assert.match(meta.exported_at, /^\d{4}-\d\d-\d\dT/);
  assert.ok(meta.opencti_version);
  for (const n of LISTS) assert.equal(records(n).length, meta.counts[n], n);
  if (meta.unmarked) for (const n of LISTS) assert.equal(records(n).filter((r) => r.marking_source === 'unmarked').length, meta.unmarked[n], `unmarked ${n}`);
});

test('meta.json names no internal account or group', { skip: !present && 'data/opencti not exported' }, () => {
  assert.doesNotMatch(readFileSync(join(ROOT, 'meta.json'), 'utf8'), /publisher_account|publisher_group|Control Center|VISI Publisher|not visible to the publisher/i);
});

test('abuse.ch indicators are left out unless the export says they are included', { skip: !present && 'data/opencti not exported' }, () => {
  const meta = read('meta.json');

  if (meta.indicator_selection?.abuse_ch !== 'include') assert.equal(records('indicators').filter((r) => r.source_terms === 'abuse.ch').length, 0);
  for (const r of records('indicators')) assert.ok(r.feeds?.length || r.source, `indicator without a named feed: ${r.value}`);
});

test('reports: duplicates point at an exported canonical copy; VISI reports link to visiutrgv.org', { skip: !present && 'data/opencti not exported' }, () => {
  const reports = records('reports');
  const byId = new Map(reports.map((r) => [r.id, r]));

  for (const r of reports) {
    if (r.duplicate_of) {
      assert.ok(byId.has(r.duplicate_of) && !byId.get(r.duplicate_of).duplicate_of, r.id);
      assert.equal(byId.get(r.duplicate_of).url, r.url);
    }
    if (r.visi_report) assert.match(r.url, /^https:\/\/visiutrgv\.org\//);
  }
  const dupIds = new Set(reports.filter((r) => r.duplicate_of).map((r) => r.id));

  for (const t of [...records('targeting'), ...records('uses')]) for (const e of t.evidence) assert.ok(!dupIds.has(e.report_id), e.report_id);
});

test('every record is TLP:CLEAR and carries no description text', { skip: !present && 'data/opencti not exported' }, () => {
  for (const n of LISTS) {
    for (const r of records(n)) {
      assert.equal(r.marking, 'TLP:CLEAR', `${n} ${r.id ?? r.value}`);
      if ('marking_source' in r) assert.ok(['TLP:CLEAR', 'unmarked'].includes(r.marking_source), `${n} ${r.id ?? r.value}`);
      assert.equal(r.description, undefined, `${n} ${r.id}`);
      if (r.excerpt) {
        assert.ok(r.excerpt.split(/\s+/).length < 25, r.excerpt);
        assert.match(r.excerpt_attribution, /MITRE/);
      }
    }
  }
});

test('no e-mails, private IPs, credential URLs or images', { skip: !present && 'data/opencti not exported' }, () => {
  for (const n of LISTS) {
    for (const r of records(n)) {
      for (const s of strings(r)) {
        assert.doesNotMatch(s, EMAIL, `${n}: ${s}`);
        assert.doesNotMatch(s, /\b(h[tx]{2}ps?|ftp):\/\/[^/\s@]*@/i, `${n}: ${s}`);
        assert.doesNotMatch(s, /data:image|<img\b/i, `${n}: ${s}`);
        for (const m of s.matchAll(IPV4)) {
          const [a, b, c, d] = m.slice(1).map(Number);

          if (Math.max(a, b, c, d) <= 255) assert.ok(!privateV4(a, b), `${n}: ${s}`);
        }
      }
      for (const k of ['url', 'otx_url']) if (r[k]) assert.doesNotMatch(r[k], /\.(png|jpe?g|gif|webp|svg)(\?|#|$)/i);
    }
  }
});

test('indicator values are defanged and have a score of 55 or more', { skip: !present && 'data/opencti not exported' }, () => {
  for (const r of records('indicators')) {
    assert.ok(r.score >= 55, r.value);
    assert.notEqual(r.type, 'Email-Addr');
    if (['Url', 'Domain-Name', 'Hostname', 'IPv4-Addr', 'IPv6-Addr'].includes(r.type)) {
      assert.doesNotMatch(r.value, /https?:\/\//i, r.value);
      assert.ok(!r.value.replace(/\[\.\]/g, '').includes('.'), r.value);
      assert.equal(isIP(r.value), r.type === 'IPv6-Addr' ? 6 : 0, r.value);
    }
    if (r.source_terms) assert.equal(r.source_terms, 'abuse.ch');
  }
});

test('targeting evidence points at exported reports', { skip: !present && 'data/opencti not exported' }, () => {
  const reports = new Set(records('reports').map((r) => r.id));

  for (const t of records('targeting')) {
    assert.ok(['Country', 'Region', 'Sector', 'Organization'].includes(t.to.type));
    for (const e of t.evidence) assert.ok(reports.has(e.report_id), e.report_id);
  }
});

test('no single file over 20 MB', { skip: !present && 'data/opencti not exported' }, () => {
  const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]));

  for (const f of walk(ROOT)) assert.ok(statSync(f).size <= 20 * 1024 * 1024, f);
});

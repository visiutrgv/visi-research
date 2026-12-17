import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { equalEarth, MAP_H, MAP_W, mapCountries, pathData, topoFeatures, wrapRing } from '../src/geo.mjs';
import { featureIso2, NUMERIC_TO_ISO2 } from '../src/iso-numeric.mjs';
import {
  actorTechniques,
  attackIndex,
  canonicalReports,
  countryName,
  dataAsOf,
  defang,
  heatBuckets,
  isActorId,
  isIso2,
  isTechId,
  jaccard,
  kevIndex,
  kevShortName,
  kevStats,
  loadIntel,
  rulesByTechnique,
  sectorSlug,
  similarActors,
  slimIndex,
} from '../src/intel.mjs';

const FIX = fileURLToPath(new URL('./fixtures/', import.meta.url));
const readJson = (p) => JSON.parse(readFileSync(new URL(`./fixtures/${p}`, import.meta.url), 'utf8'));

describe('heatBuckets', () => {
  test('0 for missing or zero, 1..5 otherwise, monotonic in the value', () => {
    const h = heatBuckets({ a: 1, b: 2, c: 3, d: 4, e: 5, f: 50, z: 0 });

    assert.equal(h.level('missing'), 0);
    assert.equal(h.level('z'), 0);
    const order = ['a', 'b', 'c', 'd', 'e', 'f'].map((k) => h.level(k));

    for (let i = 1; i < order.length; i++) assert.ok(order[i] >= order[i - 1], `not monotonic: ${order}`);
    assert.equal(order[0], 1);
    assert.equal(order.at(-1), 5);
    assert.ok(order.every((b) => b >= 1 && b <= 5));
  });

  test('equal values share one bucket, and the legend has its range', () => {
    const h = heatBuckets(new Map([['a', 7], ['b', 7], ['c', 7]]));

    assert.deepEqual(['a', 'b', 'c'].map((k) => h.level(k)), [1, 1, 1]);
    assert.deepEqual(h.legend, [[7, 7], null, null, null, null]);
  });

  test('legend ranges cover the values in order', () => {
    const values = Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`k${i}`, i + 1]));
    const h = heatBuckets(values);

    assert.deepEqual(h.legend, [[1, 2], [3, 4], [5, 6], [7, 8], [9, 10]]);
  });
});

describe('similar actors', () => {
  const S = (...xs) => new Set(xs);

  test('jaccard', () => {
    assert.equal(jaccard(S(1, 2, 3), S(2, 3, 4)), 0.5);
    assert.equal(jaccard(S(), S()), 0);
    assert.equal(jaccard(S(1), S(2)), 0);
  });

  test('needs 5 shared techniques and Jaccard 0.2; sorted by overlap, then name', () => {
    const base = ['a', 'b', 'c', 'd', 'e'];
    const actors = [
      { id: 'x', name: 'X', techniques: S(...base) },
      { id: 'twin', name: 'Twin', techniques: S(...base) },
      { id: 'also', name: 'Also', techniques: S(...base) },
      { id: 'four', name: 'Four', techniques: S('a', 'b', 'c', 'd') },
      { id: 'wide', name: 'Wide', techniques: S(...base, ...Array.from({ length: 30 }, (_, i) => `w${i}`)) },
      { id: 'near', name: 'Near', techniques: S(...base, 'f', 'g') },
    ];
    const sim = similarActors(actors).get('x');

    assert.deepEqual(sim.map((s) => s.id), ['also', 'twin', 'near']);
    assert.equal(sim[0].shared, 5);
    assert.equal(sim[0].jaccard, 1);
    assert.ok(!sim.some((s) => s.id === 'four'), 'only 4 shared');
    assert.ok(!sim.some((s) => s.id === 'wide'), 'Jaccard under 0.2');
  });

  test('at most five', () => {
    const t = S('a', 'b', 'c', 'd', 'e');
    const actors = Array.from({ length: 9 }, (_, i) => ({ id: `a${i}`, name: `A${i}`, techniques: t }));

    assert.equal(similarActors(actors).get('a0').length, 5);
  });
});

describe('canonicalReports', () => {
  const reports = new Map(
    [
      { id: 'r1', name: 'One', vendor: 'V', published: '2026-12-01T00:00:00Z', url: 'https://example.com/1', url_host: 'example.com' },
      { id: 'r2', name: 'One again', published: '2026-12-05T00:00:00Z', url: 'https://example.com/1b', duplicate_of: 'r1' },
      { id: 'r3', name: 'Script', published: '2026-11-01T00:00:00Z', url: 'javascript:alert(1)' },
      { id: 'r4', name: 'Plain http', published: '2026-12-09T00:00:00Z', url: 'http://example.com/4' },
      { id: 'r5', name: 'Abuse', published: '2026-12-10T00:00:00Z', url: 'https://urlhaus.abuse.ch/x', url_host: 'urlhaus.abuse.ch' },
      { id: 'r6', name: 'Abuse, no host field', published: '2026-12-10T00:00:00Z', url: 'https://bazaar.abuse.ch/x' },
      { id: 'loop1', name: 'Loop', published: '2026-01-01T00:00:00Z', duplicate_of: 'loop2' },
      { id: 'loop2', name: 'Loop 2', published: '2026-01-02T00:00:00Z', duplicate_of: 'loop1' },
    ].map((r) => [r.id, r]),
  );

  test('follows duplicates, dedupes, drops abuse.ch, newest first', () => {
    const r = canonicalReports(['r2', 'r1', 'r3', 'r4', 'r5', 'r6', 'missing'], reports);

    assert.deepEqual(r.items.map((x) => x.id), ['r4', 'r1', 'r3']);
    assert.equal(r.total, 3);
  });

  test('only https URLs survive', () => {
    const r = canonicalReports(['r3', 'r4', 'r1'], reports);
    const byId = Object.fromEntries(r.items.map((x) => [x.id, x]));

    assert.equal(byId.r3.url, null);
    assert.equal(byId.r4.url, null);
    assert.equal(byId.r1.url, 'https://example.com/1');
  });

  test('limit and total', () => {
    const r = canonicalReports(['r1', 'r3', 'r4'], reports, { limit: 2 });

    assert.equal(r.items.length, 2);
    assert.equal(r.total, 3);
  });

  test('a duplicate loop ends', () => {
    assert.equal(canonicalReports(['loop1'], reports).total, 1);
  });
});

describe('validators and names', () => {
  test('sector slugs', () => {
    assert.equal(sectorSlug('Agriculture and agribusiness'), 'agriculture-and-agribusiness');
    assert.equal(sectorSlug('Education'), 'education');
    assert.equal(sectorSlug('..'), null);
    assert.equal(sectorSlug('  '), null);
    assert.equal(sectorSlug('../etc'), 'etc');
  });

  test('ISO2, technique ids and actor ids', () => {
    assert.ok(isIso2('US'));
    assert.ok(!isIso2('us'));
    assert.ok(!isIso2('..'));
    assert.ok(!isIso2('U S'));
    assert.ok(isTechId('T1059'));
    assert.ok(isTechId('T1059.006'));
    assert.ok(!isTechId('T1059.6'));
    assert.ok(!isTechId('t1059'));
    assert.ok(!isTechId('T1059/../x'));
    assert.ok(isActorId('apt29-g0016'));
    assert.ok(!isActorId('APT29'));
    assert.ok(!isActorId('..'));
    assert.ok(!isActorId('bad name'));
  });

  test('countryName falls back to the data name', () => {
    assert.equal(countryName('US'), 'United States');
    assert.equal(countryName('XK'), 'Kosovo');
    assert.equal(countryName('ZZ', 'Somewhere'), 'Somewhere');
    assert.equal(countryName('zz', 'Lower'), 'Lower');
  });
});

describe('rules and techniques', () => {
  const rules = [
    { slug: 'sub_rule', rule: { title: 'Sub rule', tags: ['attack.execution', 'attack.t1059.006'] } },
    { slug: 'parent_rule', rule: { title: 'Parent rule', tags: ['attack.t1566'] } },
  ];
  const map = rulesByTechnique(rules, ['T1059', 'T1059.006', 'T1059.001', 'T1566', 'T1566.001']);

  test('exact matches', () => {
    assert.deepEqual(map.get('T1059.006'), [{ slug: 'sub_rule', title: 'Sub rule', match: 'exact' }]);
    assert.deepEqual(map.get('T1566'), [{ slug: 'parent_rule', title: 'Parent rule', match: 'exact' }]);
  });

  test('a sub-technique rule counts for its parent, and a parent rule for its subs', () => {
    assert.deepEqual(map.get('T1059'), [{ slug: 'sub_rule', title: 'Sub rule', match: 'parent' }]);
    assert.deepEqual(map.get('T1566.001'), [{ slug: 'parent_rule', title: 'Parent rule', match: 'parent' }]);
    assert.equal(map.get('T1059.001'), undefined, 'a sibling sub-technique is not covered');
  });

  test('actorTechniques splits retired ids', () => {
    const techById = new Map([['T1027', { id: 'T1027', name: 'Obfuscated Files or Information', tactics: ['stealth'], url: 'https://attack.mitre.org/techniques/T1027' }]]);
    const r = actorTechniques({ techniques: [{ id: 'T1562.001', name: null }, { id: 'T1027' }, { id: 'T1027' }, { id: '../x' }] }, techById);

    assert.deepEqual(r.resolved.map((t) => t.id), ['T1027']);
    assert.deepEqual(r.retired, ['T1562.001']);
  });
});

describe('geo', () => {
  const mini = readJson('geo-mini.json');

  test('topoFeatures decodes the mini topology', () => {
    const f = topoFeatures(mini);

    assert.equal(f.length, 4);
    const us = f.find((x) => x.id === '840');

    assert.deepEqual(us.polygons[0][0].map(([x, y]) => [Math.round(x), Math.round(y)]), [[-100, 30], [-90, 30], [-90, 40], [-100, 40], [-100, 30]]);
    assert.equal(f.find((x) => x.name === 'Kosovo').polygons.length, 1);
  });

  test('reversed arcs and multi-arc rings', () => {
    const topo = { arcs: [[[0, 0], [1, 0], [1, 1]], [[1, 1], [0, 1], [0, 0]]], objects: { countries: { geometries: [{ type: 'Polygon', arcs: [[0, 1]] }, { type: 'Polygon', arcs: [[~1, ~0]] }] } } };
    const [a, b] = topoFeatures(topo);

    assert.deepEqual(a.polygons[0][0], [[0, 0], [1, 0], [1, 1], [0, 1], [0, 0]]);
    assert.deepEqual(b.polygons[0][0], [[0, 0], [0, 1], [1, 1], [1, 0], [0, 0]]);
  });

  test('Equal Earth: 0,0 is the center of the viewBox, everything finite and inside', () => {
    assert.deepEqual(equalEarth([0, 0]), [MAP_W / 2, MAP_H / 2]);
    for (const p of [[180, 0], [-180, 0], [0, 90], [0, -90], [180, 85], [-180, -85]]) {
      const [x, y] = equalEarth(p);

      assert.ok(Number.isFinite(x) && Number.isFinite(y));
      assert.ok(x >= -0.01 && x <= MAP_W + 0.01 && y >= 0 && y <= MAP_H, `${p} -> ${x},${y}`);
    }
  });

  test('ISO numeric table, Kosovo by name', () => {
    assert.equal(NUMERIC_TO_ISO2['840'], 'US');
    assert.equal(featureIso2('840'), 'US');
    assert.equal(featureIso2(250), 'FR');
    assert.equal(featureIso2(undefined, 'Kosovo'), 'XK');
    assert.equal(featureIso2(undefined, 'Somaliland'), null);
    assert.deepEqual(mapCountries(mini).map((c) => c.iso2).sort(), ['FR', 'RU', 'US', 'XK']);
  });

  test('path data uses only numbers and drops repeated points', () => {
    const d = pathData(topoFeatures(mini)[0].polygons);

    assert.match(d, /^M[\d. -]+(l[\d. -]+)+z$/);
  });

  test('a ring across the antimeridian is drawn twice, never across the map', () => {
    const ring = [[179, 10], [-179, 10], [-179, 12], [179, 12], [179, 10]];
    const copies = wrapRing(ring);

    assert.equal(copies.length, 2);
    for (const c of copies) for (let i = 1; i < c.length; i++) assert.ok(Math.abs(c[i][0] - c[i - 1][0]) < 180);
    assert.equal(wrapRing([[0, 0], [1, 0], [1, 1]]).length, 1);
  });
});

describe('loadIntel', () => {
  test('refuses both fixture flags', () => {
    assert.throws(() => loadIntel(`${FIX}intel-fixture-flag/fixture-true`), /fixture/);
    assert.throws(() => loadIntel(`${FIX}intel-fixture-flag/opencti-fixture`), /fixture/);
  });

  test('a folder without the join is not loaded, with a warning', () => {
    const r = loadIntel(`${FIX}detections`);

    assert.equal(r.loaded, false);
    assert.ok(r.warnings.some((w) => w.includes('no intel/ join')));
  });

  test('loads the fixture, skips unusable ids, blocks abuse.ch malware', () => {
    const intel = loadIntel(`${FIX}intel-data`);

    assert.equal(intel.loaded, true);
    assert.deepEqual(intel.actors.map((a) => a.id).sort(), ['fixture-group-g0001', 'hostile-panda', 'old-bear', 'school-spider']);
    assert.ok(intel.warnings.some((w) => w.includes('Bad Name')));
    assert.ok(intel.blockedMalware.has('oc-mal-abuse'));
    assert.ok(intel.blockedMalware.has('abuseonlymalwarex'));
    assert.deepEqual(intel.tacticsInOrder.map((t) => t.shortname), ['initial-access', 'execution', 'stealth']);
    assert.deepEqual(intel.countries.map((c) => c.iso2).sort(), ['CN', 'FR', 'RU', 'US']);
    assert.deepEqual(intel.sectors.map((s) => s.slug), ['education']);
    assert.ok(intel.countriesByIso.get('US').malware.every((m) => m.name !== 'AbuseOnlyMalwareX'));
    assert.deepEqual(intel.actorsById.get('old-bear').tech.retired, ['T1562.001']);
  });

  test('slimIndex has no blocked malware and stays slim', () => {
    const intel = loadIntel(`${FIX}intel-data`);
    const files = slimIndex(intel);

    assert.deepEqual(Object.keys(files).sort(), ['actors.json', 'kev.json', 'meta.json', 'targets.json', 'techniques.json']);
    for (const text of Object.values(files)) {
      assert.ok(!text.includes('AbuseOnlyMalwareX'));
      assert.ok(!text.includes('evilfixture'));
    }
    const actors = JSON.parse(files['actors.json']);
    const spider = actors.find((a) => a.i === 'school-spider');

    assert.deepEqual(spider.c, [['US', 4], ['FR', 1]]);
    assert.equal(spider.v, 1);
    assert.ok(!actors.some((a) => 'description' in a));
    const meta = JSON.parse(files['meta.json']);

    assert.equal(meta.data_as_of, '2026-12-16T00:00:00.000Z');
    assert.equal(slimIndex(loadIntel(`${FIX}intel-data`))['meta.json'], files['meta.json'], 'the same inputs give the same file');
    assert.equal(meta.files['actors.json'].records, 4);
    assert.equal(meta.files['actors.json'].bytes, Buffer.byteLength(files['actors.json']));
    assert.equal(meta.misp.license, 'CC0-1.0 OR BSD-2-Clause');
  });
});

describe('ATT&CK matrix helpers', () => {
  const T = (id, name, tactics, parent = null) => ({ id, name, tactics, parent, url: `https://attack.mitre.org/techniques/${id.replace('.', '/')}` });
  const techs = [T('T1059', 'Command', ['execution']), T('T1059.001', 'PowerShell', ['execution'], 'T1059'), T('T1059.006', 'Python', ['execution'], 'T1059'), T('T1566', 'Phishing', ['initial-access']), T('T1027', 'Obfuscation', ['stealth', 'defense-impairment']), T('T1036', 'Masquerading', ['stealth'])];
  const techById = new Map(techs.map((t) => [t.id, t]));
  const tacticsInOrder = [
    { shortname: 'initial-access', name: 'Initial Access', order: 2 },
    { shortname: 'execution', name: 'Execution', order: 3 },
    { shortname: 'stealth', name: 'Stealth', order: 6 },
    { shortname: 'defense-impairment', name: 'Defense Impairment', order: 7 },
  ];
  const groups = [{ id: 'G0001', name: 'One' }, { id: 'G0002', name: 'Two' }, { id: 'G0003', name: 'Three' }];
  const relationships = [
    { from: 'G0001', rel: 'uses', to: 'T1059.001', procedure: 'One ran PowerShell.' },
    { from: 'G0002', rel: 'uses', to: 'T1059.006' },
    { from: 'G0002', rel: 'uses', to: 'T1059' },
    { from: 'G0003', rel: 'uses', to: 'T1566' },
    { from: 'G0003', rel: 'uses', to: 'T9999' },
    { from: 'S0001', rel: 'uses', to: 'T1566' },
    { from: 'C0001', rel: 'uses', to: 'T1566' },
  ];
  const rulesByTech = new Map([['T1036', [{ slug: 'r1', title: 'R1', match: 'exact' }, { slug: 'r2', title: 'R2', match: 'exact' }]]]);
  const A = attackIndex({ techById, tacticsInOrder, groups, software: [{ id: 'S0001', name: 'Tool' }], campaigns: [{ id: 'C0001', name: 'Op' }], relationships, rulesByTech });

  test('a parent counts its sub-techniques\' groups once each', () => {
    assert.equal(A.groupCount.get('T1059'), 2);
    assert.equal(A.groupCount.get('T1059.001'), 1);
    assert.equal(A.groupCount.get('T1027'), 0);
    assert.equal(A.groupsByTech.get('T1059.001').get('G0001'), 'One ran PowerShell.');
    assert.ok(!A.groupsByTech.has('T9999'), 'unknown techniques are ignored');
    assert.deepEqual(A.softwareByTech.get('T1566'), [{ id: 'S0001', name: 'Tool' }]);
    assert.deepEqual(A.campaignsByTech.get('T1566'), [{ id: 'C0001', name: 'Op' }]);
  });

  test('pages: used by a group or covered by a rule, plus parents', () => {
    assert.deepEqual([...A.pages].sort(), ['T1036', 'T1059', 'T1059.001', 'T1059.006', 'T1566']);
  });

  test('columns follow tactic order; parents by name; a technique sits under each of its tactics', () => {
    assert.deepEqual(A.columns.map((c) => c.tactic.shortname), ['initial-access', 'execution', 'stealth', 'defense-impairment']);
    assert.deepEqual(A.columns[2].techs.map((x) => x.tech.id), ['T1036', 'T1027']);
    assert.deepEqual(A.columns[3].techs.map((x) => x.tech.id), ['T1027']);
    assert.deepEqual(A.columns[1].techs[0].subs.map((s) => s.id), ['T1059.001', 'T1059.006']);
  });

  test('heat: groups and detections bucketed separately', () => {
    assert.equal(A.hg.level('T1027'), 0);
    assert.ok(A.hg.level('T1059') > A.hg.level('T1566'));
    assert.equal(A.hd.level('T1036'), 1, 'one non-zero value lands in the first bucket');
    assert.equal(A.ruleCount.get('T1036'), 2);
  });
});

describe('KEV helpers', () => {
  const actor = { id: 'school-spider', name: 'School Spider' };
  const entries = [
    { cve: 'CVE-2025-0003', vendor: 'Example', product: 'Server', name: 'Example Server Bad Vulnerability', added: '2025-06-01', due: '2025-06-22', ransomware: false, cwes: ['CWE-20'] },
    { cve: 'CVE-2026-0001', vendor: 'Microsoft', product: 'Windows', name: 'Microsoft Windows Fixture Vulnerability', added: '2026-12-15', due: '2026-12-31', ransomware: true, cwes: ['CWE-20', 'CWE-787', 'javascript:x'] },
    { cve: 'CVE-2026-0002', vendor: 'Fixture', product: 'Router', name: 'Other words', added: 'not a date', ransomware: false },
  ];
  const vulns = [{ name: 'CVE-2026-0001', targeted_by: ['oc-1', 'oc-mal', 'oc-blocked'] }];
  const rows = kevIndex(entries, vulns, { actorByOpenctiId: new Map([['oc-1', actor]]), malwareById: new Map([['oc-mal', 'FixtureLoader']]) });

  test('newest first, joined to actors and unblocked malware by CVE', () => {
    assert.deepEqual(rows.map((r) => r.cve), ['CVE-2026-0001', 'CVE-2025-0003', 'CVE-2026-0002']);
    assert.deepEqual(rows[0].actors, [actor]);
    assert.deepEqual(rows[0].malware, ['FixtureLoader']);
    assert.deepEqual(rows[0].cwes, ['CWE-20', 'CWE-787']);
    assert.equal(rows[2].added, '', 'a bad date is dropped');
  });

  test('short names drop the vendor and product only when they lead', () => {
    assert.equal(kevShortName(entries[0]), 'Bad Vulnerability');
    assert.equal(kevShortName(entries[2]), 'Other words');
    assert.equal(kevShortName({ vendor: 'A', product: 'B', name: 'A B ' }), 'A B ');
  });

  test('stats count against the given clock, not the real one', () => {
    const st = kevStats(rows, { now: new Date('2026-12-16T00:00:00Z') });

    assert.equal(st.total, 3);
    assert.equal(st.ransomware, 1);
    assert.equal(st.recent, 1);
    assert.equal(st.visi, 1);
    assert.deepEqual(st.years, [['2026', 1], ['2025', 1]]);
    assert.deepEqual(st.cwes[0], ['CWE-20', 2]);
    assert.equal(kevStats(rows, { now: new Date('2027-06-01T00:00:00Z') }).recent, 0);
  });

  test('loadIntel joins the fixture KEV and keeps blocked malware out', () => {
    const intel = loadIntel(`${FIX}intel-data`);
    const k = intel.kevRows.find((r) => r.cve === 'CVE-2026-0001');

    assert.deepEqual(k.actors.map((a) => a.id), ['school-spider']);
    assert.deepEqual(k.malware, ['FixtureLoader']);
    assert.deepEqual(intel.kevRows.find((r) => r.cve === 'CVE-2026-0002').malware, []);
    assert.deepEqual([...intel.techPages].sort(), ['T1059', 'T1059.006', 'T1566']);
  });
});

describe('defang', () => {
  test('hosts get [.] for every dot, IPv4 for its last; code and words stay', () => {
    assert.equal(defang('mail-newyorker.com and news12.com.recover-session-service.site'), 'mail-newyorker[.]com and news12[.]com[.]recover-session-service[.]site');
    assert.equal(defang('from 10.0.0.1:443 and wsexamples.com,'), 'from 10.0.0[.]1:443 and wsexamples[.]com,');
    assert.equal(defang('x@evil.ru, sub.example.co.uk'), 'x@evil[.]ru, sub[.]example[.]co[.]uk');
    for (const keep of ['cmd.exe', 'Node.js', 'ASP.NET', 'asp.net', '.NET', 'Finder.app', 'libc.so', 'run.sh', 'e.g. this', 'i.e. that', 'version 2.0.1', 'Microsoft.Office.Interop', 'evil[.]com', 'hxxp://bad[.]site']) {
      assert.equal(defang(keep), keep, keep);
    }
    assert.equal(defang(null), '');
  });
});

describe('loadIntel with sparse or badly typed actor fields', () => {
  test('skips bad values instead of failing the build', () => {
    const dir = mkdtempSync(join(tmpdir(), 'visi-intel-bad-'));

    try {
      cpSync(join(FIX, 'intel-data'), dir, { recursive: true });
      const actors = JSON.parse(readFileSync(join(dir, 'intel', 'actors.json'), 'utf8'));

      Object.assign(actors[0], {
        aliases: 'Fancy Bear',
        software: 'S0001',
        campaigns: { id: 'C0001' },
        description: { text: 'not a string' },
        origin: 'RU',
        reference_targeting: { victims: 'United States', categories: null },
        targeting: { regions: [null, 7, { reports: 'r1' }], countries: [null, { iso2: 'US', count: 1, reports: null }], sectors: [null] },
      });
      writeFileSync(join(dir, 'intel', 'actors.json'), JSON.stringify(actors));
      const intel = loadIntel(dir);
      const a = intel.actorsById.get(actors[0].id);

      assert.deepEqual(a.aliases, []);
      assert.deepEqual(a.software, []);
      assert.deepEqual(a.campaigns, []);
      assert.equal(a.description, null);
      assert.equal(a.origin, null);
      assert.deepEqual(a.reference_targeting.victims, []);
      assert.deepEqual(a.reportIds, []);
      assert.deepEqual(a.countries.map((c) => c.iso2), ['US']);
      // and the slim JSON and pages that walk these lists still work
      assert.ok(JSON.parse(slimIndex(intel)['actors.json']).some((x) => x.i === a.id));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('dataAsOf', () => {
  test('the newest input date, or null', () => {
    assert.equal(dataAsOf({ intel: { generated: '2026-12-16T04:25:42.198Z' }, kev: { date_released: '2026-12-15T17:48:53.3599Z' } }), '2026-12-16T04:25:42.198Z');
    assert.equal(dataAsOf({ intel: { generated: 'yesterday' }, kev: { date_released: '2026-12-15' } }), '2026-12-15T00:00:00.000Z');
    assert.equal(dataAsOf({}), null);
  });
});

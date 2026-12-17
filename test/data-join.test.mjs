// tools/data/join.mjs: OpenCTI x ATT&CK x MISP. All names here are made up.

import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import {
  FIXTURE, FIXTURE_EXPORT, countryIso2, insideDir, joinActors, loadNamesReview, loadOpenCti, loadOpenCtiExport, normalizeOpenCti, pickOpenCti, reviewName,
} from '../tools/data/join.mjs';

const attack = {
  meta: { version: '99.1', sha256: 'h', attribution: 'MITRE' },
  groups: [
    { id: 'G9001', name: 'Fixture Group Alpha', aliases: ['Fixture Bear', 'Fixture Sofa'], description: 'Alpha is a group.', url: 'https://attack.mitre.org/groups/G9001' },
    { id: 'G9002', name: 'Fixture Spider', aliases: ['Fixture Tempest'], description: 'Spider.', url: null },
    { id: 'G9003', name: 'Fixture Sandstorm Team', aliases: ['Fixture Voodoo'], description: '', url: null },
    { id: 'G9004', name: 'Fixture Star', aliases: ['Fixture Seaborg'], description: '', url: null },
    { id: 'G9005', name: 'Fixture Axiom', aliases: [], description: '', url: null },
    { id: 'G9006', name: 'Fixture APT17', aliases: [], description: '', url: null },
    { id: 'G0100', name: 'Shared One', aliases: ['Dup'], description: '', url: null },
    { id: 'G0101', name: 'Shared Two', aliases: ['Dup'], description: '', url: null },
  ],
  techniques: [
    { id: 'T1566.001', name: 'Spearphishing Attachment', tactics: ['initial-access'] },
    { id: 'T1110.003', name: 'Password Spraying', tactics: ['credential-access'] },
    { id: 'T1078', name: 'Valid Accounts', tactics: ['initial-access'] },
  ],
  software: [{ id: 'S0001', name: 'BadThing', aliases: [] }, { id: 'S9001', name: 'Fixture Rat', aliases: [] }, { id: 'S9002', name: 'Fixture Loader', aliases: [] }],
  campaigns: [{ id: 'C0001', name: 'Op One' }],
  relationships: [
    { from: 'G9001', rel: 'uses', to: 'T1566.001', procedure: 'p' },
    { from: 'G9001', rel: 'uses', to: 'S0001' },
    { from: 'C0001', rel: 'attributed-to', to: 'G9001' },
    { from: 'G9002', rel: 'uses', to: 'T1078' },
  ],
};

const M = (uuid, name, more = {}) => ({ uuid, name, synonyms: [], attack_ids: [], country: null, country_name: null, state_sponsor: null, attribution_confidence: null, victims: [], target_categories: [], incident_type: null, refs: [], ...more });
const misp = {
  meta: { commit: 'abc', license: 'CC0-1.0 OR BSD-2-Clause' },
  actors: [
    M('m-alpha', 'Fixture Group Alpha', { synonyms: ['Fixture Pawn', 'Fixture Bear'], attack_ids: ['G9001'], country: 'RU', country_name: 'Russia', state_sponsor: 'Russian Federation', attribution_confidence: 50, victims: ['Georgia'], target_categories: ['Government'] }),
    M('m-spider', 'Fixture Spider', { synonyms: ['UNC0000'] }),
    M('m-border', 'Border Crew', { synonyms: ['Fixture Border Crew'], country: 'MX', country_name: 'Mexico' }),
    M('m-sand', 'Fixture Sandstorm', { synonyms: ['Fixture Iron'], attack_ids: ['G9003'], country: 'RU', country_name: 'Russia' }),
    M('m-cold', 'Fixture Coldriver', { synonyms: ['Fixture Callisto', 'Fixture Star'], country: 'RU', country_name: 'Russia' }),
    M('m-troop', 'Fixture Trooper', { synonyms: ['Fixture Lynx'], country: 'KZ', country_name: 'Kazakhstan' }),
    M('m-force', 'Fixture Force', { country: 'MY', country_name: 'Malaysia', refs: ['https://example.org/hacktivist-groups-defacements'] }),
    M('m-17', 'Fixture APT17', { attack_ids: ['G9005', 'G9006'], country: 'CN', country_name: 'China' }),
  ],
};

// The repo's names-review.json plus a deny for the fixture's MISP clash test.
function review(extra = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'visi-review-'));
  const file = join(dir, 'review.json');
  const base = JSON.parse(readFileSync(new URL('../tools/data/names-review.json', import.meta.url), 'utf8'));

  writeFileSync(file, JSON.stringify({ ...base, ...extra }));

  return loadNamesReview(file);
}

const single = loadOpenCti({
  actors: [
    { id: 'o1', name: 'Fixture Bear', x_mitre_id: 'G9001', report_count: 3, countries: [{ name: 'United States', count: 3 }, { iso2: 'MX', count: 1 }, { iso2: 'IO', count: 1 }], sectors: [{ name: 'Education', count: 2 }], techniques: [{ id: 'T1566.001', count: 2 }, 'T1110.003'], first_seen: '2026-03-01', last_seen: '2026-11-20' },
    { id: 'o2', name: 'Fixture Sofa', report_count: 1, targets: { countries: ['US'], sectors: ['Government'] }, last_seen: '2026-12-01' },
    { id: 'o3', name: 'Fixture Tempest', targeted_countries: ['Mexico'] },
    { id: 'o4', name: 'Fixture Border Crew', countries: ['Mexico', 'Atlantis'] },
    { id: 'o5', name: 'Dup' },
    { id: 'o6', name: 'Amber One', tlp: 'TLP:AMBER', countries: ['US'] },
  ],
});

const run = (opencti = single, r = review()) => joinActors({ attack, misp, opencti, openctiSource: 'test', review: r });
const find = (out, name) => out.actors.find((a) => a.name === name);
const exportRun = () => {
  const r = review();
  const list = loadOpenCtiExport(FIXTURE_EXPORT, r);

  return { list, out: run(list, r) };
};

test('OpenCTI normalisation: tolerant shapes, TLP:CLEAR only, IO dropped', () => {
  assert.equal(single.length, 5);
  assert.equal(normalizeOpenCti({ name: 'x', marking: 'TLP:GREEN' }), null);
  assert.ok(normalizeOpenCti({ name: 'x', tlp: 'tlp:clear' }));
  assert.equal(countryIso2('United States of America'), 'US');
  assert.equal(countryIso2('mx'), 'MX');
  assert.equal(countryIso2('Russian Federation'), 'RU');
  assert.equal(countryIso2('Bolivia, Plurinational State of'), 'BO');
  assert.equal(countryIso2('Atlantis'), null);
  assert.ok(!single[0].countries.some((c) => c.iso2 === 'IO'));
});

test('single-file shape: joins by G-id and alias, merging two OpenCTI records for one group', () => {
  const out = run();
  const a = find(out, 'Fixture Group Alpha');

  assert.equal(a.ids.attack, 'G9001');
  assert.deepEqual(a.ids.opencti, ['o1', 'o2']);
  assert.equal(a.ids.misp, 'm-alpha');
  assert.equal(a.id, 'fixture-group-alpha-g9001');
  // No report ids in this shape, so counts add up.
  assert.deepEqual(a.targeting.countries, [{ iso2: 'US', name: 'United States', count: 4 }, { iso2: 'MX', name: 'Mexico', count: 1 }]);
  assert.deepEqual(a.targeting.sectors, [{ name: 'Education', count: 2 }, { name: 'Government', count: 1 }]);
  assert.equal(a.targeting.evidence, 4);
  assert.equal(a.first_seen, '2026-03-01');
  assert.equal(a.last_seen, '2026-12-01');
  assert.ok(a.aliases.includes('Fixture Pawn') && a.aliases.includes('Fixture Sofa'));
  assert.equal(new Set(a.aliases.map((x) => x.toLowerCase())).size, a.aliases.length);
});

test('origin comes from MISP, labelled attributed origin with its basis; MISP victims stay out of targeting', () => {
  const a = find(run(), 'Fixture Group Alpha');

  assert.deepEqual(a.origin, { iso2: 'RU', country: 'Russia', label: 'attributed origin', source: 'MISP Galaxy', basis: 'attack_id', state_sponsor: 'Russian Federation', confidence: 50 });
  assert.deepEqual(a.reference_targeting, { source: 'MISP Galaxy (CFR)', victims: ['Georgia'], categories: ['Government'] });
  assert.ok(!a.targeting.countries.some((c) => c.name === 'Georgia'));
});

test('techniques merge ATT&CK and VISI with sources and counts; software and campaigns attached', () => {
  const a = find(run(), 'Fixture Group Alpha');

  assert.deepEqual(a.techniques, [
    { id: 'T1110.003', name: 'Password Spraying', tactics: ['credential-access'], sources: ['visi'], visi_count: 1 },
    { id: 'T1566.001', name: 'Spearphishing Attachment', tactics: ['initial-access'], sources: ['attack', 'visi'], visi_count: 2 },
  ]);
  assert.deepEqual(a.software, [{ id: 'S0001', name: 'BadThing' }]);
  assert.deepEqual(a.campaigns, [{ id: 'C0001', name: 'Op One' }]);
});

test('MISP-only match by synonym, ambiguous aliases are not guessed, unresolved countries reported', () => {
  const out = run();
  const bc = find(out, 'Border Crew');

  assert.equal(bc.ids.attack, null);
  assert.equal(bc.ids.misp, 'm-border');
  assert.equal(bc.origin.iso2, 'MX');
  assert.equal(bc.origin.basis, 'name');
  assert.deepEqual(bc.targeting.countries.map((c) => c.iso2), ['MX']);
  const dup = find(out, 'Dup');

  assert.equal(dup.ids.attack, null);
  assert.ok(out.meta.ambiguous_aliases.some((s) => s.startsWith('Dup -> G0100, G0101')));
  assert.deepEqual(out.meta.unresolved_countries, ['Atlantis']);
});

test('ATT&CK groups without VISI evidence are still listed, with empty VISI targeting', () => {
  const out = run();

  assert.equal(find(out, 'Fixture Spider').in_visi_evidence, true); // via the Fixture Tempest alias
  const shared = find(out, 'Shared One');

  assert.equal(shared.in_visi_evidence, false);
  assert.deepEqual(shared.targeting.countries, []);
  assert.equal(out.actors[0].in_visi_evidence, true); // evidence-backed actors sort first
  assert.equal(out.meta.counts.opencti_actors, 5);
  assert.equal(new Set(out.actors.map((a) => a.id)).size, out.actors.length);
});

test('the single-file fixture loads and drops its TLP:AMBER actor', () => {
  const list = loadOpenCti(JSON.parse(readFileSync(FIXTURE, 'utf8')));

  assert.equal(list.length, 4);
  assert.ok(!list.some((a) => a.name === 'Fixture Amber Actor'));
  assert.ok(list.every((a) => a.name.startsWith('Fixture')), 'fixtures use made-up names only');
});

test('export layout: shards followed, report-backed only, distinct reports, organisations ignored, IO dropped', () => {
  const { list, out } = exportRun();
  const bear = list.find((a) => a.name === 'Fixture Bear');

  assert.equal(bear.attack_id, 'G9001');
  assert.deepEqual(bear.countries, [{ iso2: 'US', name: 'United States', count: 2, reports: ['r1', 'r2'] }, { iso2: 'MX', name: 'Mexico', count: 1, reports: ['r3'] }]);
  assert.deepEqual(bear.techniques, [{ id: 'T1566.001', count: 2, reports: ['r1', 'r2'] }, { id: 'T1110.003', count: 0, reports: [] }]);
  // t3 has no evidence, t16's only report is not exported; t6 is an organisation.
  assert.equal(list.skipped.targeting_without_evidence, 2);
  assert.equal(list.skipped.targeting_other, 1);
  assert.equal(list.skipped.uses_without_evidence, 1);
  assert.deepEqual(list.dropped_countries, { IO: 1 });
  assert.equal(out.meta.dropped_countries.IO.links, 1);

  const a = find(out, 'Fixture Group Alpha');

  assert.equal(a.in_visi_evidence, true);
  assert.equal(a.targeting.evidence, 3); // r1, r2, r3: distinct reports, not a sum of links
  assert.ok(!a.targeting.countries.some((c) => c.iso2 === 'UA' || c.iso2 === 'IO'));
  assert.deepEqual(a.techniques.find((t) => t.id === 'T1110.003').sources, ['opencti']);
  assert.deepEqual(a.techniques.find((t) => t.id === 'T1566.001').sources, ['attack', 'visi']);
  assert.deepEqual(find(out, 'Fixture Spider').targeting.regions, [{ name: 'Latin America', count: 1, reports: ['r4'] }]);
  assert.deepEqual(out.meta.opencti_skipped, list.skipped);
});

test('the same group is one actor: re-keyed to ATT&CK through MISP G-ids and MISP synonyms', () => {
  const { out } = exportRun();
  const sand = find(out, 'Fixture Sandstorm Team');

  assert.equal(sand.ids.attack, 'G9003');
  assert.deepEqual(sand.ids.opencti, ['is-4']);
  assert.equal(sand.ids.misp, 'm-sand');
  assert.ok(!find(out, 'Fixture Sandstorm'));
  const star = find(out, 'Fixture Star'); // OpenCTI "Fixture Callisto" -> MISP Coldriver -> synonym "Fixture Star" -> G9004

  assert.deepEqual(star.ids.opencti, ['is-5']);
  assert.equal(star.ids.misp, 'm-cold');
  assert.equal(out.meta.counts.attack_via_misp, 2);
});

test('two OpenCTI actors with one MISP actor and no ATT&CK group merge, counting distinct reports', () => {
  const { out } = exportRun();
  const t = find(out, 'Fixture Trooper');

  assert.deepEqual(t.ids.opencti.sort(), ['is-6', 'is-7']);
  assert.deepEqual(t.targeting.countries, [{ iso2: 'KZ', name: 'Kazakhstan', count: 2, reports: ['r4', 'r5'] }]); // r4 twice, counted once
  assert.ok(!find(out, 'Fixture Lynx'));
});

test('no two actors share a MISP actor, except ATT&CK groups MISP itself lists together', () => {
  for (const out of [run(), exportRun().out]) {
    const owners = new Map();

    for (const a of out.actors) if (a.ids.misp) owners.set(a.ids.misp, [...(owners.get(a.ids.misp) ?? []), a]);
    for (const [uuid, list] of owners) {
      if (list.length < 2) continue;
      const m = misp.actors.find((x) => x.uuid === uuid);

      assert.ok(list.every((a) => a.ids.attack && m.attack_ids.includes(a.ids.attack) && a.origin?.basis === 'attack_id'), `${uuid} shared by ${list.map((a) => a.name)}`);
    }
  }
  const out = run();

  assert.equal(find(out, 'Fixture Axiom').ids.misp, 'm-17');
  assert.equal(find(out, 'Fixture APT17').ids.misp, 'm-17');
});

test('name collisions: a hacktivist MISP actor is refused for a name VISI knows as malware; deny list works', () => {
  const { out } = exportRun();
  const f = find(out, 'Fixture Force');

  assert.equal(f.ids.misp, null);
  assert.equal(f.origin, null);
  assert.ok(out.meta.misp_refused.some((x) => x.actor === 'Fixture Force'));

  const r = review({ misp: { deny: { 'Fixture Border Crew': { misp_name: 'Border Crew', reason: 'test' } }, force: {} } });
  const bc = find(run(single, r), 'Fixture Border Crew');

  assert.equal(bc.origin, null);
});

test('name review: junk, company and file names never reach the output', () => {
  const r = review();

  assert.equal(reviewName(r, 'actors', 'Ltd.').decision, 'deny');
  assert.equal(reviewName(r, 'actors', 'Acme Widgets Co.').decision, 'hold');
  assert.equal(reviewName(r, 'malware', 'evil.exe').decision, 'hold');
  assert.equal(reviewName(r, 'actors', 'Black Owl (BO Team').name, 'Black Owl');
  assert.equal(reviewName(r, 'actors', 'Fixture Owl (FO Team').decision, 'hold');
  const { list, out } = exportRun();
  const names = JSON.stringify([out.actors.map((a) => a.name), out.targeting]);

  for (const bad of ['Ltd.', 'rsaenh.dll', 'Fixture Owl']) assert.ok(!names.includes(bad), bad);
  assert.equal(list.skipped.name_review, 3);
});

test('targeting.json: per country the actors and malware, distinct report counts, duplicates folded', () => {
  const { out } = exportRun();
  const us = out.targeting.countries.find((c) => c.iso2 === 'US');

  assert.equal(us.reports, 3); // r1, r2 (Alpha), r1 again (Loader, r6 is r1's copy), r5 (Fixture Force)
  assert.deepEqual(us.actors.map((a) => [a.name, a.count]), [['Fixture Group Alpha', 2], ['Fixture Force', 1]]);
  assert.deepEqual(us.malware.map((m) => [m.name, m.count, m.attack_id]), [['Fixture Loader', 1, 'S9002']]);
  const mx = out.targeting.countries.find((c) => c.iso2 === 'MX');

  assert.deepEqual([mx.actors.length, mx.malware.length, mx.reports], [1, 1, 1]);
  assert.ok(!out.targeting.countries.some((c) => c.iso2 === 'IO'));
  const edu = out.targeting.sectors.find((s) => s.name === 'Education');

  assert.deepEqual(edu.malware.map((m) => [m.name, m.attack_id]), [['Fixture Rat', 'S9001']]);
  assert.equal(out.actors.find((a) => a.name === 'Fixture Group Alpha').id, us.actors[0].id);
});

test('fixture: never a quiet fallback, labelled FIXTURE, never written under data/', () => {
  const missing = mkdtempSync(join(tmpdir(), 'visi-no-export-'));

  assert.throws(() => pickOpenCti(undefined, missing), /no OpenCTI export/);
  const f = pickOpenCti(undefined, missing, { fixture: true });

  assert.match(f.source, /^FIXTURE/);
  assert.equal(joinActors({ attack, misp, opencti: f.opencti, openctiSource: f.source, review: review() }).meta.fixture, true);
  assert.ok(insideDir(join('data', 'intel'), 'data'));
  assert.ok(!insideDir(tmpdir(), 'data'));
});

test('an OpenCTI actor with no report-backed evidence is listed but not marked as VISI evidence', () => {
  const out = run(loadOpenCti([{ id: 'x', name: 'Shared One' }]));
  const a = find(out, 'Shared One');

  assert.equal(a.in_opencti, true);
  assert.equal(a.in_visi_evidence, false);
});

const INTEL = new URL('../data/intel/', import.meta.url);
const intelPresent = existsSync(new URL('meta.json', INTEL));

test('built data/intel: not a fixture, one MISP owner, no IO, targeting covers malware', { skip: !intelPresent && 'data/intel not built' }, () => {
  const meta = JSON.parse(readFileSync(new URL('meta.json', INTEL), 'utf8'));
  const actors = JSON.parse(readFileSync(new URL('actors.json', INTEL), 'utf8'));
  const targeting = JSON.parse(readFileSync(new URL('targeting.json', INTEL), 'utf8'));
  const mispActors = JSON.parse(readFileSync(new URL('../data/misp/actors.json', import.meta.url), 'utf8'));
  const mispById = new Map(mispActors.map((m) => [m.uuid, m]));

  assert.equal(meta.fixture, false);
  assert.doesNotMatch(String(meta.inputs.opencti), /FIXTURE/);
  const owners = new Map();

  for (const a of actors) if (a.ids.misp) owners.set(a.ids.misp, [...(owners.get(a.ids.misp) ?? []), a]);
  for (const [uuid, list] of owners) {
    if (list.length > 1) assert.ok(list.every((a) => a.ids.attack && mispById.get(uuid).attack_ids.includes(a.ids.attack)), `${uuid}: ${list.map((a) => a.name)}`);
  }
  assert.equal(new Set(actors.map((a) => a.id)).size, actors.length);
  assert.ok(!targeting.countries.some((c) => c.iso2 === 'IO'));
  assert.ok(targeting.countries.some((c) => c.malware.length));
  for (const c of targeting.countries) assert.ok(c.reports >= Math.max(0, ...c.actors.map((a) => a.count), ...c.malware.map((m) => m.count)), c.iso2);
});

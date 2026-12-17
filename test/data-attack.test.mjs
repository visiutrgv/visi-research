import assert from 'node:assert/strict';
import { test } from 'node:test';

import { newerVersion, transformAttack } from '../tools/data/attack.mjs';
import { firstParagraph, redactEmails, sha256, stringifyLines, trimText, verifySha256 } from '../tools/data/lib.mjs';

const ref = (id, kind) => ({ source_name: 'mitre-attack', external_id: id, url: `https://attack.mitre.org/${kind}/${id.replace('.', '/')}` });

const bundle = {
  type: 'bundle',
  objects: [
    { type: 'x-mitre-collection', id: 'x-mitre-collection--1', x_mitre_version: '99.1', modified: '2026-11-05T00:00:00Z' },
    { type: 'x-mitre-matrix', id: 'x-mitre-matrix--1', tactic_refs: ['x-mitre-tactic--ia', 'x-mitre-tactic--ex'] },
    { type: 'x-mitre-tactic', id: 'x-mitre-tactic--ex', name: 'Execution', x_mitre_shortname: 'execution', external_references: [ref('TA0002', 'tactics')] },
    { type: 'x-mitre-tactic', id: 'x-mitre-tactic--ia', name: 'Initial Access', x_mitre_shortname: 'initial-access', external_references: [ref('TA0001', 'tactics')] },
    {
      type: 'attack-pattern', id: 'attack-pattern--phish', name: 'Phishing', x_mitre_platforms: ['Windows'],
      kill_chain_phases: [{ kill_chain_name: 'mitre-attack', phase_name: 'initial-access' }],
      description: 'Adversaries may send [phishing](https://attack.mitre.org/techniques/T1566) messages.(Citation: Vendor 2020)\n\nSecond paragraph that must not appear.',
      external_references: [ref('T1566', 'techniques')],
    },
    {
      type: 'attack-pattern', id: 'attack-pattern--spear', name: 'Spearphishing Attachment', x_mitre_is_subtechnique: true,
      kill_chain_phases: [{ kill_chain_name: 'mitre-attack', phase_name: 'initial-access' }], external_references: [ref('T1566.001', 'techniques')],
    },
    { type: 'attack-pattern', id: 'attack-pattern--old', name: 'Old', x_mitre_deprecated: true, external_references: [ref('T9999', 'techniques')] },
    { type: 'attack-pattern', id: 'attack-pattern--rev', name: 'Revoked', revoked: true, external_references: [ref('T9998', 'techniques')] },
    { type: 'intrusion-set', id: 'intrusion-set--g1', name: 'Group One', aliases: ['Group One', 'G1 Alias'], description: 'Group One is a group.(Citation: X)', external_references: [ref('G0001', 'groups')], created: '2020-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z' },
    { type: 'intrusion-set', id: 'intrusion-set--gold', name: 'Gone', revoked: true, external_references: [ref('G0002', 'groups')] },
    { type: 'malware', id: 'malware--s1', name: 'BadThing', x_mitre_aliases: ['BadThing', 'BT'], external_references: [ref('S0001', 'software')] },
    { type: 'campaign', id: 'campaign--c1', name: 'Op One', first_seen: '2024-01-01T00:00:00Z', last_seen: '2024-03-01T00:00:00Z', external_references: [ref('C0001', 'campaigns')] },
    { type: 'relationship', id: 'r1', relationship_type: 'uses', source_ref: 'intrusion-set--g1', target_ref: 'attack-pattern--spear', description: `[Group One](https://attack.mitre.org/groups/G0001) sent ${'very '.repeat(100)}long lures.(Citation: Y)` },
    { type: 'relationship', id: 'r2', relationship_type: 'uses', source_ref: 'intrusion-set--g1', target_ref: 'malware--s1' },
    { type: 'relationship', id: 'r3', relationship_type: 'uses', source_ref: 'malware--s1', target_ref: 'attack-pattern--phish', description: 'BadThing phishes.' },
    { type: 'relationship', id: 'r4', relationship_type: 'uses', source_ref: 'intrusion-set--g1', target_ref: 'attack-pattern--old' },
    { type: 'relationship', id: 'r5', relationship_type: 'uses', source_ref: 'intrusion-set--gold', target_ref: 'attack-pattern--phish' },
    { type: 'relationship', id: 'r6', relationship_type: 'attributed-to', source_ref: 'campaign--c1', target_ref: 'intrusion-set--g1' },
    { type: 'relationship', id: 'r7', relationship_type: 'uses', source_ref: 'intrusion-set--g1', target_ref: 'attack-pattern--phish', x_mitre_deprecated: true },
    { type: 'relationship', id: 'r8', relationship_type: 'subtechnique-of', source_ref: 'attack-pattern--spear', target_ref: 'attack-pattern--phish' },
  ],
};

test('drops revoked and deprecated objects and their relationships', () => {
  const out = transformAttack(bundle, { url: 'u', sha256: 'h' });

  assert.deepEqual(out.techniques.map((t) => t.id), ['T1566', 'T1566.001']);
  assert.deepEqual(out.groups.map((g) => g.id), ['G0001']);
  assert.deepEqual(out.meta.filtered, { revoked: 2, deprecated: 2 });
  assert.deepEqual(out.relationships.map((r) => `${r.from} ${r.rel} ${r.to}`), ['C0001 attributed-to G0001', 'G0001 uses S0001', 'G0001 uses T1566.001', 'S0001 uses T1566']);
});

test('compact records: first paragraph without citations or links, aliases without the name', () => {
  const out = transformAttack(bundle);
  const t = out.techniques[0];

  assert.equal(t.description, 'Adversaries may send phishing messages.');
  assert.deepEqual(t.tactics, ['initial-access']);
  assert.equal(out.techniques[1].parent, 'T1566');
  assert.deepEqual(out.groups[0].aliases, ['G1 Alias']);
  assert.equal(out.groups[0].description, 'Group One is a group.');
  assert.deepEqual(out.software[0], { id: 'S0001', name: 'BadThing', type: 'malware', aliases: ['BT'], platforms: [], description: '', url: 'https://attack.mitre.org/software/S0001' });
  assert.equal(out.campaigns[0].first_seen, '2024-01-01');
  assert.deepEqual(out.tactics.map((x) => x.shortname), ['initial-access', 'execution']);
});

test('procedure text is trimmed and only kept for group/campaign -> technique', () => {
  const out = transformAttack(bundle);
  const proc = out.relationships.find((r) => r.from === 'G0001' && r.to === 'T1566.001').procedure;

  assert.ok(proc.startsWith('Group One sent very'));
  assert.ok(proc.length <= 280 && proc.endsWith('…'));
  assert.ok(!proc.includes('Citation'));
  assert.equal(out.relationships.find((r) => r.from === 'S0001').procedure, undefined);
});

test('meta carries version, attribution and counts', () => {
  const out = transformAttack(bundle, { url: 'u', sha256: 'h' });

  assert.equal(out.meta.version, '99.1');
  assert.match(out.meta.attribution, /MITRE Corporation/);
  assert.equal(out.meta.counts.group_technique, 1);
  assert.equal(out.meta.counts.campaign_group, 1);
});

test('version compare and checksum check', () => {
  assert.equal(newerVersion('20.10', '20.9'), true);
  assert.equal(newerVersion('20.1', '20.1'), false);
  assert.equal(newerVersion('19.2', '20.1'), false);
  assert.equal(newerVersion('21', '20.1'), true);
  const buf = Buffer.from('hello');

  assert.equal(verifySha256(buf, sha256(buf), 'x'), sha256(buf));
  assert.throws(() => verifySha256(buf, '0'.repeat(64), 'x'), /sha256 mismatch/);
  assert.throws(() => verifySha256(buf, '', 'x'), /no pinned sha256/);
});

test('helpers', () => {
  assert.equal(firstParagraph('A [b](https://x.y/z) c.(Citation: Q)\n\nD'), 'A b c.');
  assert.equal(trimText('one two three four', 10), 'one two…');
  assert.equal(redactEmails('from "x.y@live.cn" and a[@]b[.]com'), 'from "[e-mail removed]" and [e-mail removed]');
  assert.equal(stringifyLines([{ a: 1 }, { b: 2 }]), '[\n{"a":1},\n{"b":2}\n]\n');
  assert.deepEqual(JSON.parse(stringifyLines({ a: [1], b: 'x' })), { a: [1], b: 'x' });
});

// The publish gate (tools/data/publish_gate.py) over all of data/, plus the
// text clean-up the loaders do for it. The data/ run skips without Python or data.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { attribution, transformAttack } from '../tools/data/attack.mjs';
import { plainMarkup } from '../tools/data/lib.mjs';
import { transformActor } from '../tools/data/misp_galaxy.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const GATE = join(ROOT, 'tools', 'data', 'publish_gate.py');
const python = ['python3', 'python'].find((p) => spawnSync(p, ['--version']).status === 0);
const gate = (...args) => spawnSync(python, [GATE, ...args], { encoding: 'utf8' });

test('ATT&CK markup becomes plain text; placeholders survive', () => {
  assert.equal(plainMarkup('Runs <code>whoami /all</code> then <b>exits</b><br>.'), 'Runs `whoami /all` then exits .');
  assert.equal(plainMarkup('net use \\\\<DOMAIN>\\share'), 'net use \\\\<DOMAIN>\\share');
});

test('ATT&CK attribution carries the release year and the required wording', () => {
  assert.equal(attribution(2026), '© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.');
  const out = transformAttack({ objects: [{ type: 'x-mitre-collection', modified: '2025-10-28T00:00:00Z', x_mitre_version: '18.0' }] });

  assert.match(out.meta.attribution, /^© 2025 The MITRE Corporation\./);
});

test('MISP refs drop links to images', () => {
  const a = transformActor({ uuid: 'u', value: 'X', meta: { refs: ['https://example.org/report', 'https://example.org/files/timeline_final.png', 'https://example.org/pic.JPG?x=1'] } });

  assert.deepEqual(a.refs, ['https://example.org/report']);
});

test('gate profiles: image links, internal names and unmarked records fail; reference text passes', { skip: !python && 'no python' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'visi-gate-'));
  const put = (p, v) => {
    mkdirSync(join(dir, p, '..'), { recursive: true });
    writeFileSync(join(dir, p), JSON.stringify(v));
  };

  put('attack/groups.json', [{ id: 'G1', description: 'Long ATT&CK text is fine here. It has two sentences.' }]);
  put('kev/kev.json', { vulnerabilities: [{ cve: 'CVE-1', description: 'NETGEAR firmware through 10.0.0.50 allows it.' }] });
  put('misp/actors.json', [{ name: 'X', refs: ['https://example.org/a.png'] }]);
  put('opencti/actors.json', [{ id: 'a', name: 'A', marking: 'TLP:CLEAR', marking_source: 'unmarked' }]);
  put('opencti/meta.json', { publisher_account: 'someone' });
  put('intel/actors.json', [{ id: 'a', description: 'ATT&CK text.' }]);

  let r = gate(dir);

  assert.equal(r.status, 1);
  assert.match(r.stdout, /misp\/actors\.json\[0\]\.refs\[0\]: image link/);
  assert.match(r.stdout, /opencti\/meta\.json: names an internal account/);
  assert.doesNotMatch(r.stdout, /attack\/|kev\/|intel\//);
  assert.doesNotMatch(r.stdout, /marking_source/);
  r = gate('--no-unmarked', dir);
  assert.match(r.stdout, /marking_source is 'unmarked'/);
});

test('all of data/ passes the publish gate', { skip: (!python && 'no python') || (!existsSync(join(ROOT, 'data', 'opencti', 'meta.json')) && 'data/opencti not exported') }, () => {
  const r = gate(join(ROOT, 'data'));

  assert.equal(r.status, 0, r.stdout.split('\n').slice(0, 20).join('\n'));
});

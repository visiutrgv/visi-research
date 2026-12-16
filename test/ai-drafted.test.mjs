import assert from 'node:assert/strict';
import { copyFileSync, cpSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parse } from 'yaml';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { build } from '../build.mjs';
import { aiDrafted, loadSite, ownerNames } from '../src/load.mjs';

const FIX = fileURLToPath(new URL('./fixtures/', import.meta.url));
const SIGMA = join(FIX, 'ai-drafted', 'ai_drafted_rule.yml');
const tmp = mkdtempSync(join(tmpdir(), 'visi-research-ai-'));
const tree = join(tmp, 'tree');
const out = join(tmp, 'out');
const read = (path) => readFileSync(join(out, path), 'utf8');

before(() => {
  cpSync(join(FIX, 'detections'), tree, { recursive: true });
  copyFileSync(SIGMA, join(tree, 'sigma', 'ai_drafted_rule.yml'));
  build({ detections: tree, out });
});

describe('AI-drafted Sigma keys', () => {
  test('the fixture rule reads as drafted by its model and approved by its hub user', () => {
    const rule = parse(readFileSync(SIGMA, 'utf8'));

    assert.deepEqual(aiDrafted(rule, { damian: 'Damian Villarreal' }), { model: 'claude-opus-5-5', approver: { username: 'damian', name: 'Damian Villarreal' } });
    // Without a known display name the username stands in.
    assert.deepEqual(aiDrafted(rule).approver, { username: 'damian', name: 'damian' });
  });

  test('rules people wrote are not flagged, and unusable values are dropped', () => {
    assert.equal(aiDrafted({ title: 'x' }), null);
    assert.equal(aiDrafted({ x_visi_ai_drafted: false, x_visi_drafted_by: 'm' }), null);
    assert.deepEqual(aiDrafted({ x_visi_ai_drafted: 'true', x_visi_drafted_by: '<b>x</b>', x_visi_approved_by: 'not a user!' }), { model: null, approver: null });
  });

  test('loadSite takes the approver name from owners.json', () => {
    const site = loadSite({ detections: tree });
    const r = site.rules.find((x) => x.slug === 'ai_drafted_rule');

    assert.deepEqual(r.ai, { model: 'claude-opus-5-5', approver: { username: 'damian', name: 'Damian Villarreal' } });
    assert.equal(site.rules.find((x) => x.slug === 'test_rule_alpha').ai, null);
  });
});

describe('AI-drafted rules on the pages', () => {
  test('the detections list labels only the AI-drafted rule', () => {
    const list = read('detections/index.html');

    assert.match(list, /href="\/detections\/ai_drafted_rule\/">AI Drafted Cron Persistence<\/a> <span class="pill" data-tone="off">AI-drafted<\/span>/);
    assert.equal(list.match(/>AI-drafted</g).length, 1);
    assert.ok(!list.includes('·'));
  });

  test('the rule page discloses the model and the approver with a member card', () => {
    const page = read('detections/ai_drafted_rule/index.html');

    assert.match(
      page,
      /<dt>Drafted<\/dt><dd class="ai-drafted">Drafted by AI \(<code>claude-opus-5-5<\/code>\), tested on the VISI range and approved by <span class="person-name person" data-author="damian" data-hub="https:\/\/hub.visiutrgv.org" tabindex="0">Damian Villarreal<\/span><\/dd>/,
    );
    assert.match(page, /<span class="label" data-tone="off">AI-drafted<\/span>/);
    assert.ok(!read('detections/test_rule_alpha/index.html').includes('Drafted by AI'));
  });

  test('the detections page links the weekly detections pack', () => {
    assert.ok(read('detections/index.html').includes('href="https://github.com/visiutrgv/visi-detections/releases?q=pack-"><span class="btn-label">Weekly detections pack</span>'));
  });
});

after(() => rmSync(tmp, { recursive: true, force: true }));

test('an approver username that is an Object.prototype key is not read from the prototype', () => {
  const rule = { x_visi_ai_drafted: true, x_visi_approved_by: 'constructor' };

  assert.deepEqual(aiDrafted(rule, {}).approver, { username: 'constructor', name: 'constructor' });
  assert.deepEqual(aiDrafted(rule, ownerNames({})).approver, { username: 'constructor', name: 'constructor' });

  const names = ownerNames({ r: [{ username: 'constructor', name: 'Lab Analyst' }, { username: 'toString', name: 'Lab Lead' }] });
  assert.equal(names.constructor, 'Lab Analyst');
  assert.equal(names.toString, 'Lab Lead');
  assert.equal(aiDrafted(rule, names).approver.name, 'Lab Analyst');
});

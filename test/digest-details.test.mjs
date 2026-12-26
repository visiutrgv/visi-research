import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { build } from '../build.mjs';
import { digestDetails, loadTi } from '../src/ti.mjs';

const FIX = fileURLToPath(new URL('./fixtures/', import.meta.url));
const mail = JSON.parse(readFileSync(join(FIX, 'ti/jekyll/assets/threat-intel/ioc-digest-2026-12-15.email.json'), 'utf8'));

test('a digest email gives its trend, actions and indicators', () => {
  assert.deepEqual(digestDetails(mail), {
    trend: '1,503 more than the previous digest and 10% above the seven-day average',
    actions: [
      { what: 'Threat hunting', text: 'Search proxy logs for the 25 prioritized indicators. Start with <i>Mozi</i>.' },
      { what: 'Patching', text: 'Patch CVE-2026-0001 (Example & Co).' },
    ],
    indicators: [
      { value: 'hxxp://192[.]0[.]2[.]7:80/i?a=1&b=2', tag: 'Mozi', score: 80 },
      { value: 'bad[.]example[.]test', tag: 'R&D', score: 75 },
    ],
    prioritized: 25,
  });
});

test('tags and scores are dropped when the table does not match the text', () => {
  const d = digestDetails({ ...mail, html: mail.html.replace('bad[.]example', 'other[.]example') });

  assert.deepEqual(d.indicators.map((x) => [x.tag, x.score]), [[null, null], [null, null]]);
});

test('an email with nothing to show, or no text, gives null', () => {
  assert.equal(digestDetails({ text: 'IoC digest\n\nSUMMARY\n- A quiet day.\n' }), null);
  assert.equal(digestDetails({}), null);
  assert.equal(digestDetails(null), null);
});

test('digests without an email file still load', () => {
  const { digests } = loadTi(join(FIX, 'ti'));

  assert.equal(digests.find((d) => d.date === '2026-12-15').details.actions.length, 2);
  assert.equal(digests.find((d) => d.date === '2026-11-30').details, null);
});

describe('digest pages', () => {
  let out;
  const page = (d) => readFileSync(join(out, 'reports/digests', d, 'index.html'), 'utf8');

  before(() => {
    out = mkdtempSync(join(tmpdir(), 'visi-digest-'));
    build({ detections: join(FIX, 'detections'), ti: join(FIX, 'ti'), out });
  });
  after(() => rmSync(out, { recursive: true, force: true }));

  test('actions and indicators come before the downloads, escaped and unlinked', () => {
    const p = page('2026-12-15');
    const at = (s) => { const i = p.indexOf(s); assert.ok(i > 0, s); return i; };

    assert.ok(at('Recommended actions</h2>') < at('Summary</h2>'));
    assert.ok(at('Highlighted indicators</h2>') < at('Downloads</h2>'));
    assert.ok(p.includes('&lt;i&gt;Mozi&lt;/i&gt;'));
    assert.ok(p.includes('The count is 1,503 more than the previous digest'));
    assert.ok(p.includes('2 of the 25 indicators we prioritized'));
    assert.ok(p.includes('The other 23 are in the'));
    assert.ok(!/href="[^"]*(?:192\[|example\[|hxxp)/.test(p));
    assert.ok(!p.includes('%%'));
  });

  test('a digest without an email keeps its downloads beside the title', () => {
    const p = page('2026-11-30');

    assert.ok(!p.includes('Recommended actions'));
    assert.ok(!p.includes('Highlighted indicators'));
    assert.ok(p.indexOf('Downloads</h2>') < p.indexOf('Summary</h2>'));
  });
});

test('the site build checks out the email files', () => {
  const yml = readFileSync(new URL('../.github/workflows/site.yml', import.meta.url), 'utf8');

  assert.ok(yml.includes('/jekyll/assets/threat-intel/*.email.json'));
  assert.ok(yml.includes('sparse-checkout-cone-mode: false'));
});

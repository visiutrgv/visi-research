import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { countryShape } from '../src/geo.mjs';

const require = createRequire(import.meta.url);
let topo = null;

try {
  topo = JSON.parse(readFileSync(require.resolve('world-atlas/countries-110m.json'), 'utf8'));
} catch {
  // world-atlas missing: the tests below skip.
}

test('countryShape draws one framed outline per country', { skip: !topo }, () => {
  const ru = String(countryShape(topo, 'RU', { name: 'Russia' }));

  assert.match(ru, /^<svg class="country-shape" viewBox="0 0 1000 [\d.]+" role="img" aria-label="Outline of Russia"><path d="M/);
  const [, h] = ru.match(/viewBox="0 0 1000 ([\d.]+)"/);
  assert.ok(Math.abs(Number(h) - 562.5) < 1, 'frame is 16:9');
  // Every coordinate stays inside the frame (Chukotka is not split off across the antimeridian).
  const nums = ru.match(/d="([^"]+)"/)[1].split(/[MLZ ]+/).filter(Boolean).map(Number);
  assert.ok(nums.every((v) => v >= -1 && v <= 1001));
});

test('countryShape leaves far-off territories out of the frame', { skip: !topo }, () => {
  const us = String(countryShape(topo, 'US', { name: 'United States' }));
  const fr = String(countryShape(topo, 'FR', { name: 'France' }));

  for (const svg of [us, fr]) {
    const nums = svg.match(/d="([^"]+)"/)[1].split(/[MLZ ]+/).filter(Boolean).map(Number);
    assert.ok(nums.every((v) => v >= -1 && v <= 1001), 'all points inside the frame');
  }
});

test('countryShape escapes the name and returns empty for unknown or bad codes', { skip: !topo }, () => {
  assert.match(String(countryShape(topo, 'DE', { name: '<b>x</b>' })), /aria-label="Outline of &lt;b&gt;x&lt;\/b&gt;"/);
  assert.equal(String(countryShape(topo, 'ZZ')), '');
  assert.equal(String(countryShape(topo, 'r"')), '');
  assert.equal(countryShape(null, 'RU'), '');
});

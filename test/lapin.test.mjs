import assert from 'node:assert/strict';
import { test } from 'node:test';

import { dailyChart } from '../src/lapin-art.mjs';
import { dailyHours, lapinPage, NUMBERS } from '../src/lapin.mjs';

test('the Fuzzing lab page dates its totals and says when nothing is published', () => {
  const page = String(lapinPage());

  assert.match(page, /None yet/);
  assert.match(page, /Nov\.? 25, 2026 to Dec\.? 21, 2026/);
  assert.match(String(lapinPage({ ...NUMBERS, published: 2 })), />2</);
});

test('the Fuzzing lab page names no target and links to nothing inside the lab', () => {
  const page = String(lapinPage());

  // Hosts other than the main site and the hub, and private addresses.
  assert.doesNotMatch(page.replaceAll('hub.visiutrgv.org', ''), /[a-z0-9-]+\.visiutrgv\.org|\b10\.\d+\.\d+\.\d+/);
  assert.doesNotMatch(page, /aren't public|undisclosed/);
  assert.doesNotMatch(page, /crash #?\d+|CVE-\d/i);
  for (const m of page.matchAll(/href="([^"]+)"/g)) assert.match(m[1], /^(#|\/|https:\/\/visiutrgv\.org\/)/);
});

test('the charts cover the stated dates and agree with each other', () => {
  const days = dailyHours();
  const sum = (list) => list.reduce((a, b) => a + b, 0);

  assert.equal(days[0][0], NUMBERS.since);
  assert.equal(days.at(-1)[0], NUMBERS.asOf);
  assert.ok(Math.abs(sum(NUMBERS.daily) - sum(NUMBERS.languages.map((l) => l.hours))) < 1, 'daily hours and language hours match');
  assert.equal(sum(NUMBERS.languages.map((l) => l.projects)), NUMBERS.projects);
  assert.equal(sum(NUMBERS.languages.map((l) => l.targets)), NUMBERS.targets);

  for (const l of NUMBERS.languages) assert.ok(l.projects >= 4, `${l.name}: a row this small would describe one project`);

  const page = String(lapinPage());

  assert.equal(page.match(/class="chart-day"/g).length, days.length);
  assert.equal(page.match(/<svg class="step-art"/g).length, 6);
  assert.doesNotMatch(page, /undefined|NaN/);
});

test('the bar chart draws what its table says', () => {
  const page = String(dailyChart([['2026-12-01', 100], ['2026-12-02', 50], ['2026-12-03', 0]], { title: 'T', caption: 'C' }));

  assert.deepEqual([...page.matchAll(/class="chart-bar" style="height:([\d.]+)%"/g)].map((m) => m[1]), ['100.0', '50.0', '0.0']);
  assert.deepEqual([...page.matchAll(/class="chart-peak">([^<]+)</g)].map((m) => m[1]), ['100']);
  assert.deepEqual([...page.matchAll(/class="chart-tick">([^<]+)</g)].map((m) => m[1]), ['Dec. 3']);
  assert.match(page, /<tbody data-all-rows>/, 'the long-table script leaves the numbers whole');
  assert.deepEqual([...page.matchAll(/<td>([^<]+)<\/td>/g)].map((m) => m[1]), ['100', '50', '0']);
});

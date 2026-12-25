import assert from 'node:assert/strict';
import { test } from 'node:test';

import { dailyChart } from '../src/lapin-art.mjs';
import { dailyHours, lapinData, lapinPage, NUMBERS } from '../src/lapin.mjs';

const finding = { title: 'Overflow in the <x> parser', project: 'Example', severity: 'high', cwe: 'CWE-787', cve: 'CVE-2026-12345', advisory: 'https://example.org/advisory', fix: null, fixed_version: '1.2', published: '2026-11-26' };
const feed = (over = {}) => ({ generated: '2026-11-28T06:50:00Z', since: '2026-11-25', as_of: '2026-11-27', projects: 9, targets: 11, runs: 2_400_000_000, daily: [5, 0, 7.5], languages: [{ name: 'Python', projects: 4, targets: 5, hours: 12.5 }], findings: [], ...over });

test('the feed replaces the dated copy, and lists published findings', () => {
  const empty = String(lapinPage(lapinData(feed(), new Date('2026-11-28T12:00:00Z'))));

  assert.match(empty, /updated daily/);
  assert.doesNotMatch(String(lapinPage(lapinData(feed(), new Date('2026-12-20T12:00:00Z')))), /updated daily|by hand/);
  assert.doesNotMatch(empty, /id="findings"|#findings|None yet/, 'no empty section');
  const page = String(lapinPage(lapinData(feed({ findings: [finding, { ...finding, title: 'Unlinked', advisory: 'javascript:alert(1)' }] }))));

  assert.match(page, /href="https:\/\/example\.org\/advisory">Overflow in the &lt;x&gt; parser</);
  assert.match(page, /CVE-2026-12345/);
  assert.match(page, /href="#findings">Published findings/);
  assert.doesNotMatch(page, /Unlinked|javascript:|undefined|NaN/);
});

test('a feed that would describe one project loses its table; a broken one is refused', () => {
  assert.deepEqual(lapinData(feed({ languages: [{ name: 'Go', projects: 1, targets: 3, hours: 9 }] })).languages, []);
  assert.doesNotMatch(String(lapinPage(lapinData(feed({ languages: [] })))), /By language/);
  for (const bad of [null, [], feed({ daily: [1] }), feed({ since: 'x' }), feed({ projects: 0 })]) assert.equal(lapinData(bad), null);
});

test('an idle or level chart still draws', () => {
  const idle = String(dailyChart([['2026-12-01', 0], ['2026-12-02', 0]], { title: 'T', caption: 'C' }));

  assert.doesNotMatch(idle, /NaN|chart-peak/);
  assert.equal(String(dailyChart([['2026-12-01', 9], ['2026-12-02', 9]], { title: 'T', caption: 'C' })).match(/chart-peak/g).length, 1);
});

test('the chart keeps eight weeks', () => {
  const daily = Array.from({ length: 70 }, () => 3);
  const page = String(lapinPage(lapinData(feed({ as_of: '2027-02-02', daily }))));

  assert.equal(page.match(/class="chart-day"/g).length, 56);
  assert.match(page, /last eight weeks/);
});

test('upstream contributions are labelled as detection work, and left out when there are none', () => {
  const pr = (n, state) => ({ url: `https://github.com/SigmaHQ/sigma/pull/${n}`, title: `R${n}`, state, checked: null });
  const page = String(lapinPage(NUMBERS, { work: [{ target: 'SigmaHQ/sigma', prs: [pr(1, 'merged'), pr(2, 'open')] }] }));

  assert.match(page, /href="#upstream">Upstream contributions</);
  assert.match(page, /from our detection work, not from fuzzing\. <strong>1 accepted<\/strong>, 1 waiting for a decision/);
  assert.match(page, /pull\/1">R1</);
  assert.doesNotMatch(String(lapinPage()), /upstream/i);
  const both = String(lapinPage(NUMBERS, { fixes: [{ target: 'x/y', prs: [pr(3, 'merged')] }], work: [{ target: 'SigmaHQ/sigma', prs: [pr(1, 'merged')] }] }));

  assert.ok(both.indexOf('our fuzzing found') < both.indexOf('not from fuzzing'), 'fuzzing fixes come first');
  assert.equal(both.match(/id="upstream"/g).length, 1);
  assert.equal(both.match(/A security finding is listed/g).length, 1);
  assert.match(String(lapinPage(NUMBERS, { fixes: [{ target: 'x/y', prs: [pr(3, 'merged')] }] })), /href="#upstream">/);
});

test('the Fuzzing lab page dates its totals', () => {
  const page = String(lapinPage());

  assert.match(page, /Nov\.? 25, 2026 to Dec\.? 21, 2026/);
});

test('the Fuzzing lab page names no target and links to nothing inside the lab', () => {
  const page = String(lapinPage());

  // Hosts other than the main site and the hub, and private addresses.
  assert.doesNotMatch(page.replaceAll('hub.visiutrgv.org', ''), /[a-z0-9-]+\.visiutrgv\.org|\b10\.\d+\.\d+\.\d+/);
  assert.doesNotMatch(page, /aren't public|undisclosed/);
  assert.doesNotMatch(page, /crash #?\d+|CVE-\d/i);
  // The one hub page allowed is the sign-up in the site's own section links.
  for (const m of page.replaceAll('href="https://hub.visiutrgv.org/lookalikes"', '').matchAll(/href="([^"]+)"/g)) assert.match(m[1], /^(#|\/|https:\/\/visiutrgv\.org\/)/);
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
  assert.deepEqual([...page.matchAll(/class="chart-tick[^"]*">([^<]+)</g)].map((m) => m[1]), ['Dec. 3']);
  assert.match(page, /<tbody data-all-rows>/, 'the long-table script leaves the numbers whole');
  assert.deepEqual([...page.matchAll(/<td>([^<]+)<\/td>/g)].map((m) => m[1]), ['100', '50', '0']);
});

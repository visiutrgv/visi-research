// The Dec. 2026 review fixes: the versioned VISI score, method labels and
// correction notes, rule coverage and scenario counts, pinned replays.
import assert from 'node:assert/strict';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { rmSync } from 'node:fs';

import { build } from '../build.mjs';
import { scenarioIds, summarizeManifest } from '../src/load.mjs';
import { baselinePage, digestMethod, notCovered, topLevelOr } from '../src/pages.mjs';
import { checkScore, currentSelectionSince, currentVersion, digestNote, FALLBACK_SCORE, scoreExplanation, selectionChanges, versionFor, weeklyNote } from '../src/score.mjs';

const FIX = fileURLToPath(new URL('./fixtures/', import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'visi-review-'));
const read = (dir, path) => readFileSync(join(dir, path), 'utf8');
const score = FALLBACK_SCORE;

after(() => rmSync(tmp, { recursive: true, force: true }));

describe('VISI score config', () => {
  test('the checked-in copy is valid, and v2 is current from Dec. 16', () => {
    assert.ok(checkScore(score));
    assert.equal(currentVersion(score).version, '2');
    assert.equal(versionFor(score, '2026-12-11').version, '0');
    assert.equal(versionFor(score, '2026-12-12').version, '1');
    assert.equal(versionFor(score, '2026-12-15').version, '1');
    assert.equal(versionFor(score, '2026-12-16').version, '2');
    assert.equal(currentSelectionSince(score), '2026-12-12');
    assert.deepEqual(selectionChanges(score).map((c) => c.day), ['2026-12-12']);
    assert.equal(checkScore({ versions: [] }), null);
    assert.equal(checkScore({ current: '9', versions: score.versions }), null);
  });

  test('explanations match the worker (visi-dashboard visiscore.mjs) word for word', () => {
    // Golden strings printed by visi-dashboard's scoreExplanation() for the same config.
    assert.equal(
      scoreExplanation(currentVersion(score)),
      "It starts at 70 for Abuse.ch URLhaus (which checks each URL served malware), 50 to 70 for ThreatFox by its own confidence and 50 for other feeds; it adds 10 when a malware family is named and adds 15 when a feed run by another organization reports the same indicator (URLhaus and ThreatFox are both Abuse.ch, so they don't confirm each other). Where a URL is hosted doesn't change its score: the CSV and STIX files name services such as GitHub in a shared_host field, so block that exact URL, not the domain. A digest counts the indicators scoring 55 or more.",
    );
    assert.equal(
      scoreExplanation(versionFor(score, '2026-12-13')),
      'It starts at 70 for Abuse.ch URLhaus (which checks each URL served malware), 50 to 70 for ThreatFox by its own confidence and 50 for other feeds; it adds 10 when a malware family is named, adds 15 when another feed reports the same indicator and takes off 15 for a URL on a legitimate service such as GitHub. URLhaus and ThreatFox counted as two feeds, although both are run by Abuse.ch. A digest counts the indicators scoring 55 or more.',
    );
  });

  test('every published digest gets a method, and older files a correction note', () => {
    assert.deepEqual(digestMethod(score, { date: '2026-12-03' }).method, 'URLhaus URLs, feed score 70+');
    assert.match(digestMethod(score, { date: '2026-12-03' }).note, /made later, on Dec\. 11, under VISI score v1 from every feed/);
    assert.deepEqual(digestMethod(score, { date: '2026-12-13' }), { method: 'All feeds, VISI score 55+', version: 'VISI score v1', note: digestNote(score, '2026-12-13').note });
    // From Dec. 16 the worker stamps entries; no note.
    assert.deepEqual(digestMethod(score, { date: '2026-12-16', selection: 'visi55', scoreVersion: '2' }), { method: 'All feeds, VISI score 55+', version: 'VISI score v2', note: null });
    assert.match(weeklyNote(score, '2026-12-14').note, /Dec\. 8 to 11 were counted the old way/);
    assert.equal(weeklyNote(score, '2026-12-21'), null);
  });
});

describe('rule helpers', () => {
  test('top-level branches of a condition', () => {
    assert.deepEqual(topLevelOr('selection_flags\nor (selection_pool_url and selection_pool_user)\nor (a and not b)'), ['selection_flags', '(selection_pool_url and selection_pool_user)', '(a and not b)']);
    assert.deepEqual(topLevelOr('((k or all of a_*) and rival) or all of svc_*'), ['((k or all of a_*) and rival)', 'all of svc_*']);
    assert.deepEqual(topLevelOr('(a or b)'), ['a', 'b']);
    assert.deepEqual(topLevelOr('all of selection_* and not 1 of filter_*'), ['all of selection_* and not 1 of filter_*']);
    assert.deepEqual(topLevelOr('(a or (b and c) or d) and not f'), ['a and not f', '(b and c) and not f', 'd and not f']);
  });

  test('"Not covered" comes from x_not_covered or the description', () => {
    assert.equal(notCovered({ x_not_covered: 'Renamed  binaries.' }), 'Renamed binaries.');
    assert.equal(
      notCovered({ description: 'Detects X.\nNot covered by a single event: a renamed\nbinary run with -c only.\nTuning note: group by host.\n' }),
      'a renamed binary run with -c only.',
    );
    assert.equal(notCovered({ description: 'Detects X.' }), '');
  });

  test('scenario ids follow the recording, or are refused when it does not line up', () => {
    const ev = (id) => `<Event><System><EventRecordID>${id}</EventRecordID></System></Event>`;
    const rec = { tests: [{ kind: 'true_positive', n: 1, name: 'a', sysmon_events: 2 }, { kind: 'true_positive', n: 2, name: 'b', sysmon_events: 1 }, { kind: 'benign', n: 1, sysmon_events: 5 }] };
    const ids = scenarioIds(rec, [ev(7), ev(8), ev(9)].join('\n'), 'true_positive');

    assert.deepEqual(ids.map((x) => [x.n, [...x.ids]]), [[1, ['7', '8']], [2, ['9']]]);
    assert.equal(scenarioIds(rec, [ev(7), ev(8)].join('\n'), 'true_positive'), null);
    assert.equal(scenarioIds(rec, null, 'true_positive'), null);
  });
});

describe('pages', () => {
  const out = join(tmp, 'site');
  const ev = join(tmp, 'evidence');
  const ti = join(tmp, 'ti');
  const commit = 'a'.repeat(40);
  const image = `ghcr.io/visiutrgv/visi-replay@sha256:${'b'.repeat(64)}`;

  before(() => {
    cpSync(join(FIX, 'evidence'), ev, { recursive: true });
    const alpha = JSON.parse(readFileSync(join(ev, 'test_rule_alpha.json'), 'utf8'));

    alpha.source = { detections_commit: commit, dirty: false, zircolite: '0123456789abcdef0123456789abcdef01234567', replay_image: image };
    alpha.files[0].by_scenario = [{ n: 1, name: 'miner with <pool> flags', matches: 3 }];
    alpha.files[1].by_scenario = [{ n: 1, name: 'curl with -o and -u', matches: 0 }, { n: 2, name: 'real ssh client', matches: 0 }];
    writeFileSync(join(ev, 'test_rule_alpha.json'), JSON.stringify(alpha));
    const summary = JSON.parse(readFileSync(join(ev, 'summary.json'), 'utf8'));

    summary.source = alpha.source;
    writeFileSync(join(ev, 'summary.json'), JSON.stringify(summary));
    cpSync(join(FIX, 'ti'), ti, { recursive: true });
    build({ detections: join(FIX, 'detections'), evidence: ev, ti, out });
  });

  test('rule page: scope, scenario counts and an exact pinned replay', () => {
    const page = read(out, 'detections/test_rule_alpha/index.html');

    assert.ok(page.includes('Coverage and limitations'));
    assert.ok(page.includes('passes lab replay') || page.includes('fails lab replay'));
    assert.ok(page.includes('1 of 1 recorded lab emulation step caught (3 matches)'));
    assert.ok(page.includes('benign baseline (collection pending)') || page.includes('benign baseline:'));
    assert.ok(page.includes('By lab emulation step'));
    assert.ok(page.includes('>3 matches</span>'));
    assert.ok(page.includes('>no match</span>'));
    assert.ok(page.includes(`docker run --rm ${image} test test_rule_alpha`));
    assert.ok(page.includes('Exact replay of this result'));
    assert.ok(page.includes(`/commit/${commit}`));
    assert.ok(page.includes('By branch of the condition'));
    assert.ok(!page.includes('·'));
  });

  test('replay page pins the published result', () => {
    const page = read(out, 'replay/index.html');

    assert.ok(page.includes(`docker run --rm ${image} test`));
    assert.ok(page.includes(`git checkout ${commit}`));
    assert.ok(page.includes('benign baseline (once collected)'));
  });

  test('threat intelligence: score from the config, method lines, notes, labeled averages', () => {
    const page = read(out, 'reports/index.html');

    assert.ok(page.includes(scoreExplanation(currentVersion(score)).replaceAll("'", '&#39;').slice(0, 120)));
    assert.ok(page.includes('Earlier versions'));
    assert.ok(!page.includes('the same in the PDF and every download'));
    assert.ok(page.includes('URLhaus URLs, feed score 70+'), 'Nov. 30 digest is labeled with the old method');
    assert.ok(page.includes('All feeds, VISI score 55+'));
    assert.ok(page.includes('VISI score v1'));
    assert.ok(page.includes('Dec. 8 to 11 were counted the old way'));
    assert.ok(page.includes('The weekly total counts each indicator once'));
    assert.match(page, /digests since Dec\. 12/);
    assert.ok(page.includes("which issues we've sent you"));
    assert.ok(!page.includes('Your address is all we keep'));
    // Feeds and downloads (with the score) come before the archive.
    assert.ok(page.indexOf('id="score"') < page.indexOf('id="archive"'));
    assert.ok(read(out, 'visi-score.json').includes('"current": "2"'));
  });

  test('a visi_score.json on the main site wins over the checked-in copy', () => {
    const alt = structuredClone(score);
    const out2 = join(tmp, 'site2');

    alt.versions.at(-1).min_score = 60;
    mkdirSync(join(ti, 'jekyll', '_data'), { recursive: true });
    writeFileSync(join(ti, 'jekyll', '_data', 'visi_score.json'), JSON.stringify(alt));
    build({ detections: join(FIX, 'detections'), evidence: ev, ti, out: out2 });
    assert.ok(read(out2, 'reports/index.html').includes('A digest counts the indicators scoring 60 or more.'));
  });

  test('home: detections first, archive search named for what it searches', () => {
    const home = read(out, 'index.html');

    assert.ok(/<div class="btn-row"><a class="btn btn-white" href="\/detections\/"><span class="btn-label">Browse detections/.test(home));
    assert.ok(home.includes('<a class="btn btn-search" href="/reports/#archive">'));
    assert.ok(home.includes('Search the reports archive'));
    assert.ok(home.includes('recorded lab emulations they catch'));
    assert.ok(home.includes('the recorded lab emulations and benign activity we test them against'));
  });

  test('baseline leads with its status; license and methodology say what is true', () => {
    assert.ok(!read(out, 'baseline/index.html').includes('Collection pending'), 'the fixture has chunks');
    const pending = String(baselinePage({ manifest: summarizeManifest({ max_matches: 0, hosts: [], chunks: [] }) }));

    assert.ok(pending.indexOf('Collection pending') > 0 && pending.indexOf('Collection pending') < pending.indexOf('Hosts recorded'));
    assert.ok(pending.includes('Once it is collected'));
    assert.ok(read(out, 'license/index.html').includes('TLP covers disclosure only; copyright and the terms of the source feeds still apply.'));
    const m = read(out, 'methodology/index.html');

    assert.ok(m.includes('Recording lab emulations'));
    assert.ok(m.includes('CI also runs the Splunk versions in a throwaway Splunk'));
  });

  test('highlighted reports live on the Reports and feeds page, not in the navigation', () => {
    const ti2 = join(tmp, 'ti-noreports');
    const out3 = join(tmp, 'site3');

    cpSync(join(FIX, 'ti', 'jekyll', '_data'), join(ti2, 'jekyll', '_data'), { recursive: true });
    build({ detections: join(FIX, 'detections'), evidence: ev, ti: ti2, out: out3 });
    const page = read(out3, 'reports/index.html');

    assert.ok(!page.includes('<span class="strip-label">Highlighted reports</span>'));
    assert.ok(!page.includes('>Highlighted reports</a>'));
    assert.ok(page.includes('id="highlighted-reports"'), 'old links still land');
    // With one, it is listed in the Reports and feeds page's own contents, not the site strip.
    build({ detections: join(FIX, 'detections'), evidence: ev, ti, out: out3 });
    assert.ok(read(out3, 'reports/index.html').includes('<a href="#highlighted-reports">Highlighted reports</a>'));
    assert.ok(!read(out3, 'index.html').includes('<span class="strip-label">Highlighted reports</span>'));
  });
});

import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { build } from '../build.mjs';
import { baselineResult } from '../src/pages.mjs';
import { coveredHours } from '../src/load.mjs';
import { highlight, markText, matchValue, parseDetection } from '../src/sigma.mjs';

const FIX = fileURLToPath(new URL('./fixtures/', import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'visi-research-'));
const read = (dir, path) => readFileSync(join(dir, path), 'utf8');

describe('full build from fixtures', () => {
  const out = join(tmp, 'full');
  let result;

  before(() => {
    result = build({
      detections: join(FIX, 'detections'),
      evidence: join(FIX, 'evidence'),
      history: join(FIX, 'history.json'),
      upstreamState: join(FIX, 'upstream-state.json'),
      out,
    });
  });

  test('writes every page and the static files', () => {
    for (const page of [
      'index.html',
      'detections/index.html',
      'detections/test_rule_alpha/index.html',
      'detections/test_rule_beta/index.html',
      'baseline/index.html',
      'replay/index.html',
      'methodology/index.html',
      'license/index.html',
      '404.html',
      'site.css',
      'site.js',
      'theme.js',
      'CNAME',
      'favicon.ico',
      'fonts/inter-latin-wght-normal.woff2',
      'img/visi-mark.png',
      'evidence/summary.json',
      'evidence/test_rule_alpha.json',
    ]) {
      assert.ok(existsSync(join(out, page)), `${page} missing`);
    }

    assert.equal(read(out, 'CNAME').trim(), 'research.visiutrgv.org');
    assert.deepEqual(result.rules, ['test_rule_alpha', 'test_rule_beta']);
  });

  test('skips a rule whose file name cannot be a URL path', () => {
    assert.ok(!existsSync(join(out, 'detections', 'bad name')));
    assert.ok(!existsSync(join(out, 'evidence', 'test_rule_beta.json')));
    assert.ok(result.warnings.some((w) => w.includes('bad name.yml')));
  });

  test('escapes a hostile rule title, description and author everywhere', () => {
    for (const page of ['index.html', 'detections/index.html', 'detections/test_rule_alpha/index.html']) {
      const text = read(out, page);

      assert.ok(!text.includes('<script>alert'), `${page} has a raw <script>`);
      assert.ok(text.includes('&lt;script&gt;alert(&quot;title&quot;)&lt;/script&gt; Alpha Miner'), `${page} lost the escaped title`);
    }

    const rule = read(out, 'detections/test_rule_alpha/index.html');

    assert.ok(rule.includes('<title>&lt;script&gt;alert(&quot;title&quot;)&lt;/script&gt; Alpha Miner | VISI Research</title>'));
    assert.ok(rule.includes('&lt;b&gt;markup&lt;/b&gt;'));
    assert.ok(!rule.includes('<b>markup'));
    assert.ok(rule.includes('Fixture &lt;author@example.org&gt;'));
    assert.ok(rule.includes('A &lt;i&gt;researcher&lt;/i&gt;'));
    assert.ok(rule.includes('&lt;img src=x onerror=alert(1)&gt;'));
    assert.ok(!rule.includes('<img src=x'));
    // Source code blocks are escaped too.
    assert.ok(rule.includes('src.process.name != &quot;&lt;ssh&gt;&quot;'));
    assert.ok(rule.includes('where x &lt; 3'));
  });

  test('only https links become hrefs', () => {
    for (const page of ['detections/test_rule_alpha/index.html', 'baseline/index.html', 'index.html']) {
      assert.ok(!/href="javascript:/i.test(read(out, page)), `${page} links to javascript:`);
    }

    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('href="https://example.org/ref"'));
  });

  test('marks exactly the matched substrings', () => {
    const rule = read(out, 'detections/test_rule_alpha/index.html');

    // contains is case-insensitive in Sigma; the original case is kept.
    assert.ok(rule.includes('./procq <mark>--DONATE-LEVEL</mark>=1 -o <mark>stratum+tcp://</mark>pool.invalid:3333 &lt;img'));
    // The AND branch: pool URL (regex) and pool user both carried the match.
    assert.ok(rule.includes('./procq<mark> -o 192.0.2.10:3333 -u </mark>wallet -p x'));
    // endswith marks the suffix only; " -u " is not marked when its partner (the pool URL) did not match.
    assert.ok(rule.includes('/opt<mark>/xmrig</mark>'));
    assert.ok(rule.includes('xmrig -u not-a-pool-url'));
    // The fields the rule tests are the columns.
    assert.ok(/<th scope="col">CommandLine<\/th><th scope="col">Image<\/th>/.test(rule));
  });

  test('rule page shows results, baseline size, CI history, upstream, rerun command', () => {
    const rule = read(out, 'detections/test_rule_alpha/index.html');

    assert.ok(rule.includes('tp-sysmon_linux.log</code>: 3 matches in 120 events'));
    assert.ok(rule.includes('benign-sysmon_linux.log</code>: 0 matches in 61 events'));
    assert.ok(rule.includes('0 hits in 120,000 events over 48 hours from 2 hosts.'));
    assert.ok(rule.includes('href="https://attack.mitre.org/techniques/T1496/001/"'));
    assert.ok(rule.includes('Resource Hijacking: Compute Hijacking'));
    assert.ok(rule.includes('docker run --rm ghcr.io/visiutrgv/visi-replay test test_rule_alpha'));
    assert.equal((rule.match(/class="ci-cell"/g) ?? []).length, 3);
    // Oldest first: the failing run of Dec 14 comes before the passes.
    assert.ok(rule.indexOf('Dec 14, 2026: fail') < rule.indexOf('Dec 15, 2026: pass'));
    assert.ok(rule.includes('>merged</span>'));
    assert.ok(rule.includes('>not opened</span>'));
    assert.ok(rule.includes('miner with &lt;pool&gt; flags'));
    assert.ok(rule.includes('curl with -o and -u'));
    assert.ok(!rule.includes('·'));
  });

  test('missing evidence says "not run yet" honestly', () => {
    const beta = read(out, 'detections/test_rule_beta/index.html');

    assert.ok(beta.includes('Not run yet: the replay has not written evidence for this rule.'));
    assert.ok(beta.includes('Baseline not collected yet.'));
    assert.ok(beta.includes('No CI runs recorded yet.'));
    assert.ok(beta.includes('Not sent upstream yet.'));
    assert.ok(beta.includes('No Splunk version yet.'));
    assert.ok(!beta.includes('>passing<'));
  });

  test('baseline page states totals and skips unsafe download links', () => {
    const page = read(out, 'baseline/index.html');

    assert.ok(page.includes('120,000'));
    assert.ok(page.includes('Web &lt;server&gt;'));
    assert.ok(page.includes('href="https://github.com/visiutrgv/visi-detections/releases/download/baseline-linux/2026-12-16_base-web-01-sysmon_linux.log.gz"'));
    // Two chunks overlapping on the same day count once: 48 covered hours, not 72.
    assert.ok(/Hours covered<\/div><div class="tile-value">48</.test(page));
  });

  test('replay page uses the pinned Zircolite commit from the detections workflow', () => {
    assert.ok(read(out, 'replay/index.html').includes('checkout 0123456789abcdef0123456789abcdef01234567'));
  });

  test('nav marks the current section', () => {
    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('<a href="/detections/" aria-current="page">Detections</a>'));
    assert.ok(read(out, 'baseline/index.html').includes('<a href="/baseline/" aria-current="page">Baseline</a>'));
  });
});

describe('build with nothing but the detections tree', () => {
  const out = join(tmp, 'bare');
  let result;

  before(() => {
    result = build({ detections: join(FIX, 'detections'), evidence: join(FIX, 'no-such-evidence'), history: join(FIX, 'no-such.json'), out });
  });

  test('still builds and says nothing has run', () => {
    const home = read(out, 'index.html');

    assert.ok(home.includes('The replay has not run yet'));
    assert.ok(home.includes('not run yet'));
    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('Not run yet'));
    assert.ok(result.warnings.some((w) => w.includes('no-such-evidence')));
  });

  test('upstream entries without state show as unknown, not merged', () => {
    const rule = read(out, 'detections/test_rule_alpha/index.html');

    assert.ok(!rule.includes('>merged</span>'));
    assert.ok(rule.includes('>unknown</span>'));
  });
});

describe('output folder guard', () => {
  test('refuses to empty the repository itself', () => {
    assert.throws(() => build({ detections: join(FIX, 'detections'), out: fileURLToPath(new URL('..', import.meta.url)) }), /refusing/);
  });

  test('refuses to empty a folder holding an input', () => {
    const copy = join(tmp, 'inputs');

    mkdirSync(join(copy, 'evidence'), { recursive: true });
    assert.throws(() => build({ detections: join(FIX, 'detections'), evidence: join(copy, 'evidence'), out: join(copy, 'evidence') }), /refusing/);
    assert.throws(() => build({ detections: join(FIX, 'detections'), evidence: join(copy, 'evidence'), out: copy }), /refusing/);
    assert.ok(existsSync(join(copy, 'evidence')));
  });

  test('refuses a non-empty folder it did not make, reuses one it did', () => {
    const other = join(tmp, 'other');

    mkdirSync(other, { recursive: true });
    writeFileSync(join(other, 'keep.txt'), 'x');
    assert.throws(() => build({ detections: join(FIX, 'detections'), out: other }), /did not make/);
    assert.ok(existsSync(join(other, 'keep.txt')));

    const mine = join(tmp, 'mine');

    build({ detections: join(FIX, 'detections'), out: mine });
    assert.ok(existsSync(join(mine, '.visi-research-build')));
    writeFileSync(join(mine, 'stale.txt'), 'x');
    build({ detections: join(FIX, 'detections'), out: mine });
    assert.ok(!existsSync(join(mine, 'stale.txt')));
  });
});

describe('baseline result text', () => {
  const manifest = { maxMatches: 0 };

  test('an opt-out without a reason is blamed on dataset.yml, not the replay', () => {
    const r = { evidence: { baseline: { status: 'fail', matches: null, max_matches: 3 } } };
    const res = baselineResult(r, manifest);

    assert.equal(res.status, 'fail');
    assert.equal(res.text, 'dataset.yml allows 3 baseline matches without a reason, so the rule fails.');
  });

  test('a replay error keeps the replay-failed text', () => {
    const r = { evidence: { baseline: { status: 'fail', matches: null, error: 'zircolite crashed' } } };

    assert.equal(baselineResult(r, manifest).text, 'The baseline replay failed: zircolite crashed');
  });
});

describe('sigma matching', () => {
  test('modifiers', () => {
    assert.deepEqual(matchValue(['contains'], 'AbC', 'xxabcxxABC'), [[2, 5], [7, 10]]);
    assert.deepEqual(matchValue(['endswith'], '/kill', '/usr/bin/pkill'), null);
    assert.deepEqual(matchValue(['endswith'], '/pkill', '/usr/bin/pkill'), [[8, 14]]);
    assert.deepEqual(matchValue(['startswith'], '/tmp/', '/tmp/x'), [[0, 5]]);
    assert.deepEqual(matchValue([], '/usr/bin/ssh', '/USR/BIN/SSH'), [[0, 12]]);
    assert.equal(matchValue([], '/usr/bin/ssh', '/usr/bin/sshd'), null);
    assert.deepEqual(matchValue(['contains'], 'a*c', 'xxabbcxx'), [[2, 6]]);
    // re is case-sensitive unless |i.
    assert.equal(matchValue(['re'], '\\s-h ssh(\\s|$)', 'docker -H ssh://x'), null);
    assert.deepEqual(matchValue(['re', 'i'], '\\s-h ssh(\\s|$)', 'docker -H ssh'), [[6, 13]]);
    assert.equal(matchValue(['base64'], 'x', 'eA=='), null);
    assert.equal(matchValue(['contains'], 'x', undefined), null);
  });

  test('a NOT-ed filter and a failed AND partner are not marked', () => {
    const parsed = parseDetection({
      sel_img: { 'Image|endswith': ['/sh', '/bash'] },
      sel_cmd: { 'CommandLine|contains': 'pkill ' },
      sel_rival: { 'CommandLine|contains': ['kinsing', 'xmrig'] },
      filter: { 'CommandLine|contains': 'safe' },
      condition: '(all of sel_*) and not 1 of filter*',
    });
    const hit = highlight(parsed, { Image: '/bin/bash', CommandLine: 'bash -c pkill -9 kinsing' });

    assert.equal(hit.matched, true);
    assert.deepEqual(hit.support.sort(), ['sel_cmd', 'sel_img', 'sel_rival']);
    assert.equal(markText('bash -c pkill -9 kinsing', hit.marks.get('commandline')), 'bash -c <mark>pkill </mark>-9 <mark>kinsing</mark>');

    const filtered = highlight(parsed, { Image: '/bin/bash', CommandLine: 'bash -c pkill -9 kinsing safe' });

    assert.equal(filtered.matched, false);
    assert.equal(filtered.marks.size, 0);
  });

  test('list of maps is OR, keywords search every field, |all needs every value', () => {
    const parsed = parseDetection({
      sel: [{ Image: '/a' }, { 'CommandLine|contains|all': ['one', 'two'] }],
      kw: ['needle'],
      condition: 'sel or kw',
    });

    assert.equal(highlight(parsed, { Image: '/b', CommandLine: 'one only' }).matched, false);
    assert.equal(highlight(parsed, { Image: '/b', CommandLine: 'one and two' }).matched, true);
    assert.equal(highlight(parsed, { Image: '/b', ParentImage: '/x/needle' }).matched, true);
    assert.deepEqual(parsed.fields, ['Image', 'CommandLine']);
  });

  test('markText escapes inside and outside marks and merges overlaps', () => {
    assert.equal(markText('<a>&<b>', [[0, 3], [2, 4]]), '<mark>&lt;a&gt;&amp;</mark>&lt;b&gt;');
  });

  test('covered hours count overlapping chunks once', () => {
    assert.equal(
      coveredHours([
        { start: '2026-12-16T00:00:00Z', end: '2026-12-17T00:00:00Z' },
        { start: '2026-12-16T00:00:00Z', end: '2026-12-17T00:00:00Z' },
        { start: '2026-12-18T00:00:00Z', end: '2026-12-18T06:00:00Z' },
      ]),
      30,
    );
  });
});

after(() => rmSync(tmp, { recursive: true, force: true }));

import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { gzipSync } from 'node:zlib';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { build, normalizeBase, withBase } from '../build.mjs';
import { isoDay, loadTi, mainUrl, renderMarkdown, sandboxData } from '../src/ti.mjs';
import { archiveSummary, baselineResult, recordedLog, rulePage, ruleStatus, tiPage, upstreamWork } from '../src/pages.mjs';
import { isSampleId, sampleFamilies, sampleHref, sandboxPage, sandboxPages, sandboxPointer } from '../src/sandbox.mjs';
import { coveredHours, loadSite, sandboxCheck } from '../src/load.mjs';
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
      ti: join(FIX, 'ti'),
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
      'lapin/index.html',
      'license/index.html',
      'reports/index.html',
      'reports/fixture-highlight/index.html',
      'sandbox/index.html',
      `sandbox/${'a'.repeat(64)}/index.html`,
      `sandbox/${'e'.repeat(64)}/index.html`,
      '404.html',
      'site.css',
      'site.js',
      'favicon.ico',
      'fonts/plus-jakarta-sans-latin-wght-normal.woff2',
      'fonts/OFL.txt',
      'img/visi-mark.png',
      'evidence/summary.json',
      'evidence/test_rule_alpha.json',
    ]) {
      assert.ok(existsSync(join(out, page)), `${page} missing`);
    }

    assert.ok(!existsSync(join(out, 'CNAME')), 'served from visiutrgv.org/research/ through a proxy, so no custom domain');
    // Stubs at the old addresses are written but counted apart from the pages.
    assert.ok(existsSync(join(out, 'sitemap.xml')));
    assert.deepEqual(result.redirects, ['threat-intelligence/index.html', 'threat-intelligence/digests/2026-12-15/index.html', 'threat-intelligence/digests/2026-11-30/index.html', 'threat-intelligence/weekly/2026-12-14/index.html', 'threat-intelligence/fixture-highlight/index.html']);
    assert.ok(!result.pages.some((p) => p.startsWith('threat-intelligence/') || p.startsWith('intel/')));
    assert.ok(!existsSync(join(out, 'theme.js')), 'dark only: no theme switch');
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
    // The rule name shows once in the hero (the breadcrumb), with jump links, and
    // the evidence comes before the queries and the background.
    const hero = rule.slice(rule.indexOf('class="article-hero"'), rule.indexOf('class="sheet'));

    assert.equal(hero.split('test_rule_alpha').length - 1, 1);
    for (const id of ['evidence', 'queries', 'downloads']) assert.ok(hero.includes(`href="#${id}"`) && rule.includes(`id="${id}"`), id);
    assert.ok(rule.indexOf('id="evidence"') < rule.indexOf('id="queries"'));
    assert.ok(rule.indexOf('id="queries"') < rule.indexOf('id="background"') || !rule.includes('id="background"'));
    for (const [id, copy] of [['sigma', 'Copy Sigma'], ['splunk', 'Copy Splunk'], ['sentinelone', 'Copy SentinelOne']]) {
      assert.ok(rule.includes(`id="${id}-title">`), id);
      if (id === 'sigma') assert.ok(rule.includes(`>${copy}</button>`), copy);
    }
    assert.ok(hero.includes('class="verdict"'));
  });

  test('a rule checked on real malware shows the events it matched', () => {
    const rule = read(out, 'detections/test_rule_alpha/index.html');
    const panel = rule.slice(rule.indexOf('id="real-malware"'), rule.indexOf('>Benign tests</h2>'));

    assert.ok(rule.indexOf('id="evidence"') < rule.indexOf('id="real-malware"'));
    assert.ok(panel.includes('VISI ran an AsyncTest sample in its isolated sandbox, with no internet. The rule matched 1 of the 40 events the sample caused'));
    assert.ok(panel.includes('./real <mark>--donate-level</mark>=1 &lt;b&gt;x&lt;/b&gt;'));
    // This build has no report for the sample, so the page doesn't link to one.
    assert.ok(panel.includes(`href="https://bazaar.abuse.ch/sample/${'cd'.repeat(32)}/"`) && !panel.includes('/sandbox/cd'));
    assert.ok(rule.includes('datasets/test_rule_alpha/sandbox-sysmon_linux.log"'));
    assert.ok(rule.includes('<dt>Real malware</dt>'));
    assert.ok(rule.includes("on a real AsyncTest sample in VISI&#39;s sandbox (1 of its 40 events matched)") || rule.includes("on a real AsyncTest sample in VISI's sandbox (1 of its 40 events matched)"));
    // It is not counted as a lab recording.
    assert.ok(rule.includes('tp-sysmon_linux.log</code>: 3 matches in 120 events'));
    assert.ok(!read(out, 'detections/test_rule_beta/index.html').includes('real-malware'));
  });

  test('missing evidence says "not run yet" honestly', () => {
    const beta = read(out, 'detections/test_rule_beta/index.html');

    assert.ok(beta.includes('Not run yet: the replay has not written evidence for this rule.'));
    assert.ok(beta.includes('Collection pending.'));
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

  test('the category strip and menu mark the current section', () => {
    assert.ok(read(out, 'detections/index.html').includes('<a class="strip-link" aria-current="page" href="/detections/"><span class="strip-label">Detections</span>'));
    // Baseline and Rerun it sit under How we test, with their own tabs.
    for (const [path, tab] of [['baseline/index.html', '/baseline/'], ['replay/index.html', '/replay/'], ['methodology/index.html', '/methodology/']]) {
      const page = read(out, path);

      assert.ok(page.includes('<a class="strip-link" aria-current="page" href="/methodology/"><span class="strip-label">How we test</span>'), path);
      assert.ok(page.includes(`<a class="subnav-link" aria-current="page" href="${tab}">`), path);
    }
    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('<a class="menu-link" aria-current="page" href="/detections/">Detections</a>'));
    // Rule pages carry a breadcrumb back to their section.
    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('<a href="/">Research home</a><span aria-hidden="true">/</span><a href="/detections/">Detections</a>'));
  });

  test('home: hero, strip, latest row, posts from every source, footer', () => {
    const home = read(out, 'index.html');

    assert.ok(home.includes('Threat research and detections from the Rio Grande Valley'));
    assert.ok(!/utrgv/i.test(home.replaceAll('visiutrgv', '')), 'VISI is not part of any university');
    assert.deepEqual([...home.matchAll(/<span class="strip-label">([^<]+)<\/span>/g)].map((m) => m[1]), ['Detections', 'Reports and feeds', 'Malware sandbox', 'Fuzzing lab', 'Lookalike alerts', 'How we test']);
    assert.ok(home.includes('<a class="strip-link" href="/lookalikes/">'));
    assert.ok(read(out, 'reports/index.html').includes('<a class="feed" href="/lookalikes/">'));
    // Browse detections is the primary action; the digest and Subscribe sit beside it.
    assert.ok(/<a class="btn btn-white" href="\/detections\/"><span class="btn-label">Browse detections<\/span>/.test(home));
    assert.ok(home.includes('href="/reports/digests/2026-12-15/"><span class="btn-label">Read the latest digest</span>'));
    assert.ok(home.includes('href="/reports/#subscribe"><span class="btn-label">Subscribe</span>'));
    for (const label of ['Threat Intelligence', 'Intel', 'Weekly reports', 'Highlighted reports', 'Methodology']) {
      assert.ok(!home.includes(`<span class="strip-label">${label}</span>`), `${label} is still in the strip`);
    }
    // Latest from VISI: one rule, one digest, one weekly report.
    const latest = home.slice(home.indexOf('class="latest-row"'), home.indexOf('</ul>', home.indexOf('class="latest-row"')));

    assert.deepEqual([...latest.matchAll(/class="latest-cell" data-kind="(\w+)"/g)].map((m) => m[1]), ['detection', 'digest', 'weekly']);
    assert.ok(!home.includes('icard'));
    // Upstream contributions: only what GitHub says is merged or open, titles escaped.
    const upstream = home.slice(home.indexOf('id="upstream"'), home.indexOf('class="all-posts"'));

    assert.ok(upstream.includes('<strong>1 accepted</strong>.'));
    assert.ok(upstream.includes('Status checked on GitHub Dec 16, 2026'));
    assert.ok(/data-tone="ok"><svg class="gh-icon"[^>]*><path d="[^"]+"\/><\/svg>Accepted<\/span><a class="text-link" href="https:\/\/github.com\/SigmaHQ\/sigma\/pull\/12345">Alpha &lt;miner&gt;<\/a>/.test(upstream));
    assert.ok(!upstream.includes('Sentinel-One/ai-siem'), 'a submission that is not opened stays off');
    assert.ok(home.includes('<span class="btn-label">Search the reports archive</span>'));
    assert.ok(home.includes('href="/reports/weekly/2026-12-14/"'));
    assert.ok(home.includes('href="/reports/fixture-highlight/"'));
    assert.ok(home.includes('href="/detections/test_rule_alpha/"'));
    assert.ok(home.includes('href="https://visiutrgv.org/threat-intelligence/feed.xml"'));
    assert.ok(home.includes('Recent Posts'));
    assert.ok(home.includes('Stay in the Loop'));
    assert.ok(!home.includes('·'));
  });

  test('the archive lists ten short rows at a time, and each page has what its row leaves out', () => {
    const css = read(out, 'site.css');

    assert.match(read(out, 'site.js'), /var APAGE = 10;/);
    assert.match(css, /\.archive \.hcard-desc \{[^}]*-webkit-line-clamp: 3/);
    // Phones hide a row's files, so the digest and weekly pages have to list them.
    assert.ok(css.includes('.archive .downloads-row { display: none; }'));
    assert.ok(read(out, 'reports/digests/2026-12-15/index.html').includes('/assets/threat-intel/ioc-digest-2026-12-15.csv" download'));
    assert.ok(read(out, 'reports/weekly/2026-12-14/index.html').includes('/assets/threat-intel/weekly-2026-12-14-iocs.zip" download'));
  });

  test('an archive row skips the opening count, which the row already shows', () => {
    const count = 'Sources reported 9,137 indicators with a VISI score of 55 or more in the 24 hours ending at 7:00 a.m. Central on Dec. 23.';
    const week = 'Sources reported 59,230 indicators with a VISI score of 55 or more in the seven days ending at 7:00 a.m. Central on Dec. 21, down 7% from the week before. Each counts once: 15 appeared on more than one day and keep their highest score.';

    assert.equal(archiveSummary(`${count} Mozi and mirai were the most common feed tags. More.`), 'Mozi and mirai were the most common feed tags. More.');
    assert.equal(archiveSummary(`${week} Mozi was the most common malware family.`), 'Mozi was the most common malware family.');
    // Nothing else to say, or worded another way: the text stays whole.
    assert.equal(archiveSummary(count), count);
    assert.equal(archiveSummary('618 indicators with a score of 70 or more. Mozi led.'), '618 indicators with a score of 70 or more. Mozi led.');
  });

  test('reports and feeds page carries the main site content and form', () => {
    const page = read(out, 'reports/index.html');

    assert.ok(page.includes('<h1>Reports and feeds</h1>'));
    assert.ok(page.includes('<title>Reports and feeds | VISI Research</title>'));
    assert.ok(!page.includes('Threat Intelligence'));
    assert.ok(page.includes('Indicators you can act on, every morning'));
    assert.ok(page.includes('<form class="nl-form nl-full" action="https://hub.visiutrgv.org/newsletter/subscribe" method="post" data-nl-form>'));
    assert.ok(page.includes('name="list" value="ioc" data-list="daily" checked'));
    assert.ok(page.includes('name="list" value="weekly" data-list="weekly" checked'));
    // Each choice says when it arrives, and the weekly section preselects weekly.
    assert.ok(page.includes('The daily IoC digest<small>Every morning, about 8:00 Central</small>'));
    assert.ok(page.includes('The weekly threat report<small>Monday mornings</small>'));
    assert.ok(page.includes('href="/reports/?list=weekly#subscribe"'));
    assert.ok(page.includes('data-ti-clear hidden>Clear filters</button>'));
    assert.ok(page.includes('name="email" type="email"'));
    assert.ok(page.includes('<input name="website" tabindex="-1" autocomplete="off">'));
    assert.ok(page.includes('data-sitekey="0x4AAAAAAGEpYMliJySXf9Ih" data-action="newsletter-ioc"'));
    assert.ok(page.includes('https://challenges.cloudflare.com/turnstile/v0/api.js'));
    // Files stay on the main site, as absolute links.
    assert.ok(page.includes('href="https://visiutrgv.org/assets/threat-intel/ioc-digest-2026-12-15.csv" download'));
    // Split SentinelOne files are one download, grouped on the digest's own page.
    assert.ok(page.includes('href="/reports/digests/2026-12-15/#sentinelone"'));
    const digest = read(out, 'reports/digests/2026-12-15/index.html');

    assert.ok(digest.includes('<h3>SentinelOne import files</h3>'));
    assert.ok(digest.includes('Part 2 of 2'));
    assert.ok(digest.includes('PDF report'));
    assert.ok(read(out, 'reports/weekly/2026-12-14/index.html').includes('href="/reports/?list=weekly#subscribe"'));
    assert.ok(page.includes('href="https://visiutrgv.org/assets/threat-intel/weekly-2026-12-14-iocs.zip" download'));
    assert.ok(!/href="javascript:/i.test(page));
    // Escaped data, archive filter attributes, months, stats.
    assert.ok(page.includes('&lt;b&gt;DEVPOPPER&lt;/b&gt;'));
    assert.ok(page.includes('data-archive-item data-kind="digest" data-date="2026-12-15" data-month="2026-12"'));
    assert.ok(page.includes('<option value="2026-11">November 2026</option>'));
    assert.ok(page.includes('6,432</dt>'));
    assert.ok(page.includes('href="https://hub.visiutrgv.org/feed"'));
    assert.ok(page.includes('id="score"'));
    assert.equal((page.match(/data-archive-item/g) ?? []).length, 4, 'two digests, one weekly report, one highlighted report');
    // The hero buttons are the main site's.
    assert.ok(/href="#archive"><span class="btn-label">Search the archive<\/span>/.test(page));
    // Sizes as on the main site: KB, and MB only for the weekly ZIP.
    assert.ok(page.includes('10.9 MB'));
    assert.ok(!/\d,\d{3} KB/.test(page));
  });

  test('highlighted report: markdown rendered here, raw HTML and bad links neutralized', () => {
    const page = read(out, 'reports/fixture-highlight/index.html');

    assert.ok(page.includes('<title>Fixture &lt;Highlight&gt; Report | VISI Research</title>'));
    assert.ok(page.includes('<h2 id="s-what-we-saw">What we saw</h2>'));
    assert.ok(page.includes('<strong>curl</strong>'));
    assert.ok(page.includes('<a class="text-link" href="https://visiutrgv.org/threat-intelligence/">main site</a>'));
    assert.ok(!/href="javascript:/i.test(page));
    assert.ok(!page.includes('<script>alert'));
    assert.ok(!page.includes('<img src=x'));
    assert.ok(page.includes('&lt;script&gt;alert(&quot;body&quot;)&lt;/script&gt;'));
    assert.ok(page.includes('src="https://visiutrgv.org/assets/img/chart.png"'));
    assert.ok(page.includes('href="https://visiutrgv.org/assets/threat-intel/fixture-report.pdf"'));
    assert.ok(page.includes('href="https://visiutrgv.org/blog/2026/fixture-highlight/"'));
    // The title heading is not repeated in the body.
    assert.ok(!page.includes('<h2 id="s-fixture-highlight-report">'));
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

    assert.ok(read(out, 'detections/index.html').includes('The replay has not run yet'));
    assert.ok(home.includes('not run yet'));
    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('Not run yet'));
    assert.ok(result.warnings.some((w) => w.includes('no-such-evidence')));
  });

  test('upstream entries without state show as unknown, not merged', () => {
    const rule = read(out, 'detections/test_rule_alpha/index.html');

    assert.ok(!rule.includes('>merged</span>'));
    assert.ok(rule.includes('>unknown</span>'));
    assert.ok(!read(out, 'index.html').includes('id="upstream"'), 'nothing confirmed, no section');
  });
});

test('upstream contributions: a fuzzing fix shows only once merged', () => {
  const fix = (n, state, title = 'fix(core): overflow in X') => ({ url: `https://github.com/x/y/pull/${n}`, state, title, checked: null });
  const site = { rules: [], fuzzingFixes: [fix(1, 'open'), fix(2, 'draft'), fix(3, 'closed'), fix(4, null), fix(5, 'merged'), { ...fix(6, 'merged'), url: 'https://example.org/x/y/pull/6' }] };

  assert.deepEqual(upstreamWork(site).map((w) => [w.target, w.prs.map((p) => [p.url, p.title])]), [['x/y', [['https://github.com/x/y/pull/5', 'Overflow in X']]]]);
  assert.deepEqual(upstreamWork(site, ['detections']), []);
});

test('upstream contributions: merged first, drafts, closed and repeats left out', () => {
  const u = (n, state, title = `New rule: R${n}`, target = 'SigmaHQ/sigma') => ({ target, url: `https://github.com/${target}/pull/${n}`, state, title });
  const work = upstreamWork({
    rules: [
      { slug: 'a', rule: { title: 'A' }, upstream: [u(1, 'open'), u(2, 'draft'), u(3, 'closed'), u(4, 'merged', '', 'x/y'), { target: 'x/y', url: null, state: 'not opened' }] },
      { slug: 'b', rule: { title: 'B' }, upstream: [u(1, 'open'), u(5, 'merged'), u(6, null), { ...u(7, 'open'), url: 'javascript:alert(1)' }] },
    ],
  });

  assert.deepEqual(work.map((w) => [w.target, w.prs.map((p) => `${p.state} ${p.title}`)]), [['SigmaHQ/sigma', ['merged R5', 'open R1']], ['x/y', ['merged A']]]);
});

describe('threat intelligence missing', () => {
  test('builds without --ti and says the data was not loaded', () => {
    const out = join(tmp, 'no-ti');
    const result = build({ detections: join(FIX, 'detections'), out });
    const page = read(out, 'reports/index.html');

    assert.equal(result.ti.loaded, false);
    assert.ok(page.includes('The threat intelligence data was not loaded into this build.'));
    assert.ok(page.includes('action="https://hub.visiutrgv.org/newsletter/subscribe"'));
    assert.ok(read(out, 'index.html').includes('Threat intelligence was not loaded into this build'));
    assert.equal(result.ti.sandbox, false);
    assert.ok(!existsSync(join(out, 'sandbox')));
    assert.ok(!read(out, 'index.html').includes('href="/sandbox/"'), 'no sandbox data, no section in the strip');
  });

  test('a --ti folder without data warns and still builds', () => {
    const out = join(tmp, 'bad-ti');
    const result = build({ detections: join(FIX, 'detections'), ti: join(FIX, 'detections'), out });

    assert.equal(result.ti.loaded, false);
    assert.ok(result.warnings.some((w) => w.includes('--ti')));
  });

  test('on the command line a missing --ti folder fails the build', () => {
    const r = spawnSync(process.execPath, [fileURLToPath(new URL('../build.mjs', import.meta.url)), '--detections', join(FIX, 'detections'), '--ti', join(tmp, 'no-such-folder'), '--out', join(tmp, 'cli-missing-ti')], { encoding: 'utf8' });

    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes('--ti'));
  });

  test('every strip link has its section, even with no weekly or highlighted reports', () => {
    const dir = join(tmp, 'ti-empty');

    mkdirSync(join(dir, 'jekyll', '_data'), { recursive: true });
    writeFileSync(join(dir, 'jekyll', '_data', 'ioc_digests.json'), JSON.stringify([{ date: '2026-12-15', title: 'Digest', pdf: '/assets/a.pdf', indicators: 3 }]));
    writeFileSync(join(dir, 'jekyll', '_data', 'weekly_reports.json'), '[]');
    const out = join(tmp, 'ti-empty-out');

    build({ detections: join(FIX, 'detections'), ti: dir, out });
    const page = read(out, 'reports/index.html');

    assert.ok(page.includes('id="weekly-reports"'));
    assert.ok(page.includes('id="highlighted-reports"'));
  });
});

describe('served under /research/', () => {
  const out = join(tmp, 'based');

  before(() => {
    build({
      detections: join(FIX, 'detections'),
      evidence: join(FIX, 'evidence'),
      ti: join(FIX, 'ti'),
      intel: join(FIX, 'intel-data'),
      geo: join(FIX, 'geo-mini.json'),
      out,
      base: '/research/',
    });
  });

  const htmlFiles = (dir) =>
    readdirSync(dir).flatMap((name) => {
      const p = join(dir, name);

      return statSync(p).isDirectory() ? htmlFiles(p) : name.endsWith('.html') ? [p] : [];
    });

  test('no root-absolute link escapes the base', () => {
    const files = htmlFiles(out);

    assert.ok(files.length >= 10);
    for (const file of files) {
      const text = readFileSync(file, 'utf8');
      const bad = text.match(/\b(?:href|src|action|content)="\/(?!research\/)[^"]*"/g);

      assert.equal(bad, null, `${file}: ${bad?.slice(0, 3).join(', ')}`);
      assert.ok(!/url\(["']?\/(?!research\/)/.test(text), `${file} has a CSS url outside the base`);
    }
    assert.ok(read(out, 'index.html').includes('href="/research/detections/"'));
    assert.ok(read(out, 'index.html').includes('href="/research/site.css?v='));
    assert.ok(read(out, 'index.html').includes('src="/research/site.js?v='));
    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('href="/research/evidence/test_rule_alpha.json"'));
    // The intel pages are part of the walk, map links included.
    assert.ok(files.some((f) => f.replaceAll('\\', '/').endsWith('library/countries/index.html')));
    assert.ok(read(out, 'library/countries/index.html').includes('<a href="/research/library/countries/us/" aria-label="United States'));
    assert.ok(read(out, 'library/index.html').includes('href="/research/library/data/actors.json"'));
    assert.ok(read(out, 'library/index.html').includes('data-intel-root href="/research/library/"'));
  });

  test('client scripts never hard-code the library path', () => {
    const scripts = readdirSync(join(out)).filter((f) => f.endsWith('.js'));

    assert.ok(scripts.includes('intel.js') && scripts.includes('intel-query.js'));
    for (const name of scripts) {
      assert.ok(!/['"`]\/(?:intel|library)\//.test(read(out, name)), `${name} hard-codes a section path`);
    }
    assert.ok(/<script src="\/research\/intel-query\.js\?v=[0-9a-f]{10}" defer><\/script>\n<script src="\/research\/intel\.js\?v=[0-9a-f]{10}" defer>/.test(read(out, 'library/attack/index.html')));
    assert.ok(read(out, 'library/query/index.html').includes('href="/research/library/data/kev.json"'));
  });

  test('old addresses: a redirect stub for every moved page, keeping the query and hash', () => {
    const stub = read(out, 'intel/actors/school-spider/index.html');

    assert.ok(stub.includes('<meta name="robots" content="noindex">'));
    assert.ok(stub.includes('<link rel="canonical" href="https://visiutrgv.org/research/library/actors/school-spider/">'));
    assert.ok(stub.includes('<meta http-equiv="refresh" content="0; url=/research/library/actors/school-spider/">'));
    assert.ok(stub.includes('<script>location.replace("/research/library/actors/school-spider/" + location.search + location.hash);</script>'));
    assert.ok(stub.includes('This page moved to <a class="text-link" href="/research/library/actors/school-spider/">Threat library</a>.'));
    assert.ok(read(out, 'intel/index.html').includes('url=/research/library/"'));
    assert.ok(read(out, 'intel/attack/T1059.006/index.html').includes('url=/research/library/attack/T1059.006/"'));

    const report = read(out, 'threat-intelligence/fixture-highlight/index.html');

    assert.ok(report.includes('<meta http-equiv="refresh" content="0; url=/research/reports/fixture-highlight/">'));
    assert.ok(report.includes('This page moved to <a class="text-link" href="/research/reports/fixture-highlight/">Reports and feeds</a>.'));
    assert.ok(read(out, 'threat-intelligence/index.html').includes('location.replace("/research/reports/" + location.search + location.hash)'));
    // The data files need no stub.
    assert.ok(!existsSync(join(out, 'intel', 'data')));
    // Every page under the new trees has its stub, and nothing else does.
    for (const [now, old] of [['library', 'intel'], ['reports', 'threat-intelligence']]) {
      const rel = (dir) => htmlFiles(join(out, dir)).map((f) => f.slice(join(out, dir).length)).sort();

      assert.deepEqual(rel(old), rel(now), `${old}/ stubs match ${now}/ pages`);
    }

    // Run the stub's script: ?actor= and #anchors survive the move.
    const script = /<script>([^<]*)<\/script>/.exec(stub)[1];
    const go = (search, hash) => {
      let to = null;

      new Function('location', script)({ search, hash, replace: (u) => (to = u) });

      return to;
    };

    assert.equal(go('?actor=school-spider', '#attack-matrix'), '/research/library/actors/school-spider/?actor=school-spider#attack-matrix');
    assert.equal(go('', ''), '/research/library/actors/school-spider/');
    const sub = /<script>([^<]*)<\/script>/.exec(read(out, 'threat-intelligence/index.html'))[1];
    let to = null;

    new Function('location', sub)({ search: '?list=weekly', hash: '#subscribe', replace: (u) => (to = u) });
    assert.equal(to, '/research/reports/?list=weekly#subscribe');
  });

  test('the Malware sandbox is its own section, in the strip next to the Threat library', () => {
    const page = read(out, 'sandbox/index.html');
    const home = read(out, 'index.html');

    assert.ok(page.includes('<a class="strip-link" aria-current="page" href="/research/sandbox/"><span class="strip-label">Malware sandbox</span>'));
    assert.ok(/strip-label">Threat library<\/span>.*?strip-label">Malware sandbox<\/span>/s.test(home), 'after the Threat library');
    assert.ok(read(out, 'reports/index.html').includes('href="/research/sandbox/">See the malware sandbox</a>'));
    // The weekly file's stray samples list reaches no page or file: samples come from sandbox_samples.json only.
    for (const file of htmlFiles(out)) {
      const text = read(file, '');

      assert.ok(!text.includes('5a'.repeat(32)) && !text.includes('fixture-c2') && !text.includes('198.51.100.77'), file);
    }
    assert.ok(!existsSync(join(out, 'threat-intelligence', 'sandbox')), 'a new section: no stub under the old address');
  });

  test('sitemap: the new addresses only, no stubs', () => {
    const map = read(out, 'sitemap.xml');
    const urls = [...map.matchAll(/<loc>([^<]*)<\/loc>/g)].map((m) => m[1]);

    assert.ok(map.startsWith('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'));
    assert.ok(urls.includes('https://visiutrgv.org/research/'));
    assert.ok(urls.includes('https://visiutrgv.org/research/reports/'));
    assert.ok(urls.includes('https://visiutrgv.org/research/reports/fixture-highlight/'));
    assert.ok(urls.includes('https://visiutrgv.org/research/library/'));
    assert.ok(urls.includes('https://visiutrgv.org/research/library/actors/school-spider/'));
    assert.ok(urls.includes('https://visiutrgv.org/research/sandbox/'));
    assert.ok(urls.includes(`https://visiutrgv.org/research/sandbox/${'a'.repeat(64)}/`), 'a page per sample');
    assert.ok(!urls.some((u) => /\/research\/(?:intel|threat-intelligence)\//.test(u)), 'no old address');
    assert.ok(!urls.some((u) => u.endsWith('404.html')));
    assert.equal(new Set(urls).size, urls.length);
  });

  test('no page links to an old address', () => {
    for (const file of htmlFiles(out)) {
      const rel = file.slice(out.length + 1).replaceAll('\\', '/');

      if (rel.startsWith('intel/') || rel.startsWith('threat-intelligence/')) continue;
      const text = read(file, '');

      assert.ok(!/\/research\/(?:intel|threat-intelligence)\//.test(text), `${rel} links to an old address`);
      assert.ok(!text.includes('Threat Intelligence</'), `${rel} uses the old label`);
      assert.ok(!text.includes('>Intel<'), `${rel} uses the old label`);
    }
  });

  test('stylesheet fonts follow the base', () => {
    const css = read(out, 'site.css');

    assert.ok(css.includes('url("/research/fonts/plus-jakarta-sans-latin-wght-normal.woff2")'));
    assert.ok(!/url\("\/(?!research\/)/.test(css));
  });

  test('canonical and Open Graph URLs are the public visiutrgv.org/research/ addresses', () => {
    assert.ok(read(out, 'index.html').includes('<link rel="canonical" href="https://visiutrgv.org/research/">'));
    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('<meta property="og:url" content="https://visiutrgv.org/research/detections/test_rule_alpha/">'));
    assert.ok(read(out, 'reports/fixture-highlight/index.html').includes('<link rel="canonical" href="https://visiutrgv.org/research/reports/fixture-highlight/">'));
    assert.ok(read(out, 'index.html').includes('content="https://visiutrgv.org/research/img/visi-mark.png"'));
  });

  test('main-site files and external links are left alone', () => {
    const ti = read(out, 'reports/index.html');

    assert.ok(ti.includes('href="https://visiutrgv.org/assets/threat-intel/ioc-digest-2026-12-15.pdf"'));
    assert.ok(ti.includes('href="https://visiutrgv.org/support/"'));
  });

  test('base helpers', () => {
    assert.equal(normalizeBase('research'), '/research/');
    assert.equal(normalizeBase('/research'), '/research/');
    assert.equal(normalizeBase(''), '/');
    assert.throws(() => normalizeBase('/../x/'), /plain path/);
    assert.equal(withBase('<a href="/x/">', '/research/'), '<a href="/research/x/">');
    assert.equal(withBase('<a href="//cdn.example/x">', '/research/'), '<a href="//cdn.example/x">');
    assert.equal(withBase('<a href="https://visiutrgv.org/x">', '/research/'), '<a href="https://visiutrgv.org/x">');
  });
});

describe('threat intelligence loading', () => {
  test('reads digests, weekly reports and only highlighted-report posts', () => {
    const ti = loadTi(join(FIX, 'ti'));

    assert.equal(ti.loaded, true);
    assert.deepEqual(ti.digests.map((d) => d.date), ['2026-12-15', '2026-11-30']);
    assert.equal(ti.digests[1].pdf, null, 'a javascript: URL is dropped');
    assert.equal(ti.digests[0].s1.length, 2);
    assert.equal(ti.weeks.length, 1);
    assert.deepEqual(ti.reports.map((r) => r.slug), ['fixture-highlight']);
  });

  test('reads the sandbox weeks, newest first, and drops what does not fit', () => {
    const sb = loadTi(join(FIX, 'ti')).sandbox;

    assert.deepEqual(sb.weeks.map((w) => w.week), ['2026-12-28', '2026-12-21']);
    assert.equal(sb.runs, 5);
    assert.ok(!('contained' in sb) && !('contained' in sb.weeks[0]), 'containment is for VISI only');
    assert.deepEqual(sb.weeks[1].families.map((f) => f.name), ['VShell', 'scriptVidar']);
    assert.deepEqual(sb.weeks[1].techniques.map((t) => t.id), ['T1055']);
    assert.equal(sandboxData({ weeks: [] }), null);
    assert.equal(sandboxData(null), null);

    assert.deepEqual(sb.familyTotals, [{ name: 'AgentTesla', count: 2, weeks: 1 }, { name: 'VShell', count: 2, weeks: 1 }, { name: 'scriptVidar', count: 1, weeks: 1 }]);
    assert.deepEqual(sb.techniqueTotals, [{ id: 'T1055', count: 3, weeks: 2 }]);
    assert.equal(sb.families, 3);
  });

  test('Reports and feeds keeps a short pointer at #sandbox, not the whole section', () => {
    const page = String(tiPage(loadTi(join(FIX, 'ti'))));

    assert.match(page, /<li><a href="#sandbox">Sandbox<\/a><\/li>/);
    assert.match(page, /<section class="ti-section" id="sandbox"/);
    assert.match(page, /From the VISI sandbox/);
    assert.match(page, /2 samples from 2 families, in 5 runs since Dec\. 15/);
    assert.match(page, /href="\/sandbox\/">See the malware sandbox<\/a>/);
    assert.doesNotMatch(page, /Week by week/);
    assert.doesNotMatch(page, /attack\.mitre\.org/);
  });

  test('the sandbox page: overview, latest week, week by week, families and techniques', () => {
    const page = String(sandboxPage(loadTi(join(FIX, 'ti')).sandbox));

    for (const id of ['overview', 'latest', 'weeks', 'families', 'techniques']) {
      assert.match(page, new RegExp(`<section class="ti-section" id="${id}"`), id);
      assert.match(page, new RegExp(`<li><a href="#${id}">`), `${id} in the table of contents`);
    }
    assert.doesNotMatch(page, /contained/i);
    assert.match(page, /The week to Dec\. 28/);
    assert.match(page, /AgentTesla \(2\)/);
    assert.match(page, /<tr><td>AgentTesla<\/td><td>2<\/td><td>1<\/td><\/tr>/);
    assert.match(page, /<dt>5<\/dt><dd>Runs since Dec\. 15<\/dd>/, 'the weekly file counts runs, not samples');
    assert.doesNotMatch(page, /Samples detonated|samples? \(\d/);
    assert.match(page, /<tr><td><a class="text-link" href="https:\/\/attack\.mitre\.org\/techniques\/T1055\/">T1055<\/a><\/td><td>3<\/td><td>2<\/td><\/tr>/);
    assert.match(page, /aria-current="page" href="\/sandbox\/"/);
    assert.doesNotMatch(page, /<script>Vidar/);
    assert.doesNotMatch(page, /·/);
  });

  test('the sandbox page tells runs from samples, and counts every family that has a report', () => {
    const ti = loadTi(join(FIX, 'ti'));
    // One family ran in a week whose list was already full, so only its sample report names it.
    const [first] = ti.samples.samples;
    const samples = { ...ti.samples, samples: [first, { ...first, sha256: 'c'.repeat(64), family: 'PureRAT', runs: 1 }, { ...first, sha256: 'd'.repeat(64), runs: 3 }, { ...first, sha256: 'b'.repeat(64), family: '', runs: 1 }] };
    const page = String(sandboxPage(ti.sandbox, samples));

    assert.deepEqual(sampleFamilies(samples), [{ name: first.family, samples: 2, runs: first.runs + 3 }, { name: 'PureRAT', samples: 1, runs: 1 }]);
    assert.deepEqual(sampleFamilies(null), []);
    for (const tile of ['<dt>4</dt><dd>Samples, each with a report</dd>', '<dt>2</dt><dd>Malware families</dd>', '<dt>5</dt><dd>Runs since Dec. 15</dd>', '<dt>2</dt><dd>Runs in the week to Dec. 28</dd>']) assert.ok(page.includes(tile), tile);
    assert.match(page, /4 samples, newest first/, 'the tile matches the list');
    assert.match(page, /A run is one detonation\. Some samples run more than once/);
    assert.match(page, />PureRAT<\/a><\/td><td>1<\/td><td>1<\/td>/);
    assert.match(String(sandboxPointer(ti.sandbox, samples)), /4 samples from 2 families, in 5 runs since/);
    assert.match(String(sandboxPointer(ti.sandbox)), /5 runs from 3 families since/);
  });

  test('per-sample reports publish the allowed fields, and never configs, screenshots or lab values', () => {
    const ti = loadTi(join(FIX, 'ti'));
    const sha = 'a'.repeat(64);
    const pages = sandboxPages(ti.sandbox, ti.samples);
    const page = String(pages.find((p) => p.path === `sandbox/${sha}/index.html`).body);
    const files = pages.map((p) => String(p.body ?? p.content)).join('\n');

    assert.equal(ti.sandbox.samples, undefined, 'the weekly file carries no samples into the build');
    for (const want of [`<code id="v-sha256">${sha}</code>`, 'VShell', 'malicious', 'T1547/001', 'c2[.]example[.]net', 'MalwareBazaar by abuse.ch', 'VISI does not host the sample', 'Processes', 'x.sh']) {
      assert.ok(page.includes(want), want);
    }
    const other = String(pages.find((p) => p.path === `sandbox/${'e'.repeat(64)}/index.html`).body);

    assert.ok(other.includes('Mutexes') && other.includes('Registry keys written'));
    for (const never of ['must-never-show', 'screenshot', '"config"', '10.88.0.', 'ct-123', 'sandbox.visi.internal', '5a'.repeat(32)]) {
      assert.ok(!files.includes(never), never);
    }
    assert.equal(sampleHref('5a'.repeat(32)), `/sandbox/${'5a'.repeat(32)}/`);
    assert.equal(sampleHref('5A'.repeat(32)), null);
    assert.equal(sampleHref('../x'), null);
    assert.equal(sampleHref('ab'), null);
    assert.equal(isSampleId(null), false);
    assert.deepEqual(sandboxPages(null), []);
  });

  test('post dates are Chicago days, as Jekyll shows them', () => {
    assert.equal(isoDay('2026-12-10 20:00:00 -0600'), '2026-12-10');
    assert.equal(isoDay('2026-12-31 23:30:00 -06:00'), '2026-12-31');
    assert.equal(isoDay('2027-01-01T03:00:00Z'), '2026-12-31');
    assert.equal(isoDay('2026-12-10'), '2026-12-10');
    assert.equal(isoDay('2026-12-10 09:00'), '2026-12-10');
    assert.equal(isoDay(new Date('2026-12-11T02:00:00Z')), '2026-12-10');
    assert.equal(isoDay(new Date('2026-12-10T00:00:00Z')), '2026-12-10');
    assert.equal(isoDay('nope'), null);
  });

  test('main-site URLs', () => {
    assert.equal(mainUrl('/assets/x.pdf'), 'https://visiutrgv.org/assets/x.pdf');
    assert.equal(mainUrl('https://example.org/x'), 'https://example.org/x');
    assert.equal(mainUrl('//evil.example/x'), null);
    assert.equal(mainUrl('javascript:alert(1)'), null);
    assert.equal(mainUrl('/a" onmouseover="x'), null);
  });

  test('markdown keeps raw HTML as text', () => {
    const { html, toc } = renderMarkdown('## A & B\n\n<iframe src="https://x"></iframe>\n\n[x](data:text/html,1)');

    assert.ok(html.includes('&lt;iframe'));
    assert.ok(!html.includes('<iframe'));
    assert.ok(!html.includes('data:text'));
    assert.deepEqual(toc, [{ id: 's-a-b', text: 'A &amp; B' }]);
  });

  test('post heading ids never take the page ids', () => {
    const { html } = renderMarkdown('## Main\n\n## Stay in the loop\n\n[up](#main)');

    assert.ok(html.includes('id="s-main"'));
    assert.ok(html.includes('id="s-stay-in-the-loop"'));
    assert.ok(!/id="main"/.test(html));
    assert.ok(html.includes('href="#s-main"'));
  });

  test('relative links in a post resolve against its page on visiutrgv.org', () => {
    const base = 'https://visiutrgv.org/blog/2026/post/';
    const { html } = renderMarkdown('[a](assets/a.pdf) [b](../other/) ![c](img/c.png) [d](//evil.example/x) [e](javascript:x)', { base });

    assert.ok(html.includes('href="https://visiutrgv.org/blog/2026/post/assets/a.pdf"'));
    assert.ok(html.includes('href="https://visiutrgv.org/blog/2026/other/"'));
    assert.ok(html.includes('src="https://visiutrgv.org/blog/2026/post/img/c.png"'));
    assert.ok(!html.includes('evil.example'));
    assert.ok(!html.includes('javascript:'));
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
    // \A and \Z are the start and end of the text, but not after an escaped backslash.
    assert.deepEqual(matchValue(['re'], '\\\\AppData\\\\Zoom\\\\[^\\\\]+\\.exe$', 'C:\\Users\\a\\AppData\\Zoom\\b.exe'), [[10, 29]]);
    assert.deepEqual(matchValue(['re'], '\\Aab+\\Z', 'abb'), [[0, 3]]);
    assert.equal(matchValue(['re'], '\\Aab+\\Z', 'xabb'), null);
    assert.equal(matchValue(['re'], '\\Aab+\\Z', 'abbx'), null);
    // windash: any dash or slash at the start of a word stands for the others.
    for (const have of ['-create', '/CREATE', '–create', '—create', '―create']) {
      for (const want of ['/create', '-create']) assert.deepEqual(matchValue(['contains', 'windash'], want, `x ${have} /f`), [[2, 9]], `${want} in ${have}`);
    }
    assert.deepEqual(matchValue(['contains', 'windash'], ' -a /b-c', 'x /a -b-c'), [[1, 9]]);
    assert.equal(matchValue(['contains', 'windash'], '-a-b', '-a/b'), null);
    assert.equal(matchValue(['contains', 'windash'], '/create', 'recreate'), null);
    assert.equal(matchValue(['contains'], '/create', '-create'), null);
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

/* ----------------------------------------------------------------- intel */

const walk = (dir) =>
  readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);

    return statSync(p).isDirectory() ? walk(p) : [p];
  });
const ATTACK_META = JSON.parse(readFileSync(join(FIX, 'intel-data', 'attack', 'meta.json'), 'utf8'));

// Host names and IPv4 addresses a reader could copy from a page's text (not its links):
// third-party text must show them defanged. The site's own and reference hosts are fine.
const OK_HOSTS = /(^|\.)(visiutrgv\.org|mitre\.org|nist\.gov|cisa\.gov|github\.com|example\.(com|org|net))$/;
function liveIndicators(page) {
  const text = page
    .replace(/<(script|style)\b[\s\S]*?<\/\1>/g, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
  const hosts = [...text.matchAll(/\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|net|org|info|biz|xyz|top|site|online|ru|cn|io|su|cc|pw|tk)\b(?![\w-])/g)].map((m) => m[0]);
  const ips = [...text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)].map((m) => m[0]);

  return [...hosts.filter((h) => !OK_HOSTS.test(h)), ...ips];
}

describe('intel pages from the fixture', () => {
  const out = join(tmp, 'intel');
  let result;

  before(() => {
    result = build({ detections: join(FIX, 'detections'), intel: join(FIX, 'intel-data'), geo: join(FIX, 'geo-mini.json'), out, now: new Date('2026-12-16T12:00:00Z') });
  });

  const intelHtml = () => walk(join(out, 'library')).filter((f) => f.endsWith('.html'));

  test('writes every Part 1 page and data file', () => {
    for (const page of [
      'library/index.html',
      'library/actors/index.html',
      'library/actors/fixture-group-g0001/index.html',
      'library/actors/school-spider/index.html',
      'library/actors/hostile-panda/index.html',
      'library/actors/old-bear/index.html',
      'library/countries/index.html',
      'library/countries/us/index.html',
      'library/countries/fr/index.html',
      'library/countries/ru/index.html',
      'library/sectors/index.html',
      'library/sectors/education/index.html',
      'library/data/meta.json',
      'library/data/actors.json',
      'library/data/targets.json',
    ]) {
      assert.ok(existsSync(join(out, page)), `${page} missing`);
    }
    assert.deepEqual(result.intel, { loaded: true, actors: 4, countries: 4, sectors: 1, techniquePages: 3 });
    assert.ok(!existsSync(join(out, 'library', 'actors', 'Bad Name')));
    assert.ok(!existsSync(join(out, 'library', 'countries', 'zz')));
    assert.ok(result.warnings.some((w) => w.includes('Bad Name')));
  });

  test('escapes hostile names and ATT&CK placeholders', () => {
    for (const file of walk(join(out, 'library'))) assert.ok(!read(file, '').includes('<script>alert'), `${file} has a raw <script>`);
    for (const page of ['library/actors/index.html', 'library/actors/hostile-panda/index.html']) {
      const text = read(out, page);

      assert.ok(text.includes('&lt;script&gt;alert(1)&lt;/script&gt; Panda'), `${page} lost the escaped name`);
      assert.ok(!text.includes('<img src=x'), `${page} has a raw alias`);
    }
    assert.ok(read(out, 'library/actors/fixture-group-g0001/index.html').includes('&lt;DOMAIN&gt;'));
    assert.ok(!read(out, 'library/actors/fixture-group-g0001/index.html').includes('<DOMAIN>'));
  });

  test('no abuse.ch data and no indicators anywhere in the site', () => {
    for (const file of walk(out).filter((f) => /\.(html|json)$/.test(f))) {
      const text = readFileSync(file, 'utf8');

      assert.ok(!text.includes('AbuseOnlyMalwareX'), `${file} names abuse.ch malware`);
      assert.ok(!text.includes('AbuseHostedReportTitle'), `${file} shows an abuse.ch report`);
      assert.ok(!text.includes('evilfixture'), `${file} has an indicator`);
      assert.ok(!/href="[^"]*\[\.\]/.test(text), `${file} links a defanged value`);
      assert.ok(!/href="hxxp/i.test(text), `${file} links hxxp`);
      assert.ok(!/href="javascript:/i.test(text), `${file} links javascript:`);
    }
  });

  test('every intel link is internal or https', () => {
    for (const file of intelHtml()) {
      for (const [, href] of readFileSync(file, 'utf8').matchAll(/\bhref="([^"]*)"/g)) {
        assert.ok(/^\/(?!\/)/.test(href) || href.startsWith('https://') || /^#[a-z][a-z0-9-]*$/.test(href), `${file}: ${href}`);
      }
    }
  });

  test('ATT&CK attribution and terms on every intel page; MISP license and origin wording', () => {
    for (const file of intelHtml()) {
      const text = readFileSync(file, 'utf8');

      assert.ok(text.includes(ATTACK_META.attribution), `${file} lacks the ATT&CK attribution`);
      assert.ok(text.includes(`href="${ATTACK_META.terms}"`), `${file} lacks the ATT&CK terms link`);
      assert.ok(text.includes('abuse.ch feeds (URLhaus, ThreatFox, MalwareBazaar) are not published'), `${file} lacks the abuse.ch line`);
    }
    for (const id of ['fixture-group-g0001', 'hostile-panda', 'old-bear']) {
      const text = read(out, `library/actors/${id}/index.html`);

      assert.ok(/attributed origin/i.test(text));
      assert.ok(text.includes('CC0-1.0 OR BSD-2-Clause'));
    }
    assert.ok(read(out, 'library/countries/index.html').includes('Natural Earth (public domain) via world-atlas'));
    assert.ok(read(out, 'library/countries/index.html').includes('<a class="text-link" href="/license/#third-party">Notices</a>'));
    // The map's ISC notice and the data terms are on the License page.
    const license = read(out, 'license/index.html');

    assert.ok(license.includes('id="third-party"'));
    assert.ok(license.includes('Copyright 2013-2019 Michael Bostock'));
    assert.ok(license.includes('provided that the above copyright notice and this permission notice appear in all copies'));
    assert.ok(license.includes(ATTACK_META.attribution) && license.includes('CC0-1.0 or BSD-2-Clause') && license.includes('public domain in the U.S.'));
  });

  test('actor page: retired techniques, malware without blocked names, detections, similar actors', () => {
    const spider = read(out, 'library/actors/school-spider/index.html');

    assert.ok(spider.includes('href="/detections/test_rule_beta/"'));
    assert.ok(spider.includes('<td>exact</td>'));
    assert.ok(spider.includes('href="/library/actors/fixture-group-g0001/"'), 'similar actor');
    assert.ok(spider.includes('<th scope="row">FixtureLoader</th>'));
    assert.ok(spider.includes('via Google News'));
    assert.ok(spider.includes('<th scope="row">A report with a script link</th>'), 'a javascript: report is plain text');
    assert.equal((spider.match(/School Spider goes back to school/g) ?? []).length, 1, 'duplicate report shown once');
    assert.ok(read(out, 'library/actors/old-bear/index.html').includes('Retired in ATT&amp;CK 20.1: T1562.001'));
    assert.ok(read(out, 'library/actors/fixture-group-g0001/index.html').includes('No VISI evidence names a target for this actor yet.'));
    assert.ok(read(out, 'library/actors/fixture-group-g0001/index.html').includes('Reference data from MISP Galaxy, not VISI evidence.'));
  });

  test('navigation: Threat library in the strip, current on library pages, sub-nav marks the page', () => {
    const home = read(out, 'library/index.html');

    assert.ok(home.includes('<a class="strip-link" aria-current="page" href="/library/"><span class="strip-label">Threat library</span>'));
    assert.ok(home.includes('<title>Threat library | VISI Research</title>'));
    assert.ok(home.includes('<h1>Threat library</h1>'));
    assert.ok(home.includes('<a class="filter-pill" href="/library/" aria-current="page">Overview</a>'));
    assert.ok(read(out, 'library/actors/school-spider/index.html').includes('<a class="menu-link" aria-current="page" href="/library/">Threat library</a>'));
    assert.ok(read(out, 'library/actors/school-spider/index.html').includes('<a href="/">Research home</a><span aria-hidden="true">/</span><a href="/library/">Threat library</a>'));
    assert.ok(read(out, 'library/countries/index.html').includes('<a class="filter-pill" href="/library/countries/" aria-current="page">Countries</a>'));
    assert.ok(read(out, 'index.html').includes('<span class="strip-label">Threat library</span>'));
    for (const file of walk(join(out, 'library')).filter((f) => f.endsWith('.html'))) {
      assert.ok(!read(file, '').includes('>Intel<'), `${file} still says Intel`);
    }
  });

  test('the Sections nav: order and labels', () => {
    const labels = (page) => [...page.matchAll(/<span class="strip-label">([^<]*)<\/span>/g)].map((m) => m[1]);
    const menu = (page) => [...page.slice(page.indexOf('<div class="menu-panel">')).matchAll(/<a class="menu-link"[^>]*>([^<]*)<\/a>/g)].map((m) => m[1]).slice(0, 6);
    const order = ['Detections', 'Reports and feeds', 'Threat library', 'Fuzzing lab', 'Lookalike alerts', 'How we test'];

    assert.deepEqual(labels(read(out, 'index.html')), order);
    assert.deepEqual(menu(read(out, 'library/kev/index.html')), order);
  });

  test('the top bar: the main site\'s links, Research marked, Login and Contact buttons', () => {
    const page = read(out, 'library/kev/index.html');
    const bar = page.slice(page.indexOf('<nav class="toplinks"'), page.indexOf('<details class="menu">'));

    assert.deepEqual([...bar.matchAll(/^<(?:a|div)[^>]*>(?:<button[^>]*>)?([^<]+)/gm)].map((m) => m[1]).slice(0, 5), ['About', 'Events', 'Resources', 'Research', 'Partners']);
    assert.ok(bar.includes('<a aria-current="true" href="/">Research</a>'));
    assert.ok(read(out, 'index.html').includes('<a aria-current="page" href="/">Research</a>'));
    assert.deepEqual([...bar.matchAll(/<strong>([^<]*)<\/strong>/g)].map((m) => m[1]), ['Blog', 'Reports and feeds', 'VISI Daily', 'VISI Wiki']);
    assert.ok(bar.includes('href="https://hub.visiutrgv.org/auth/login"><span class="btn-label">Login</span>'));
    assert.ok(bar.includes('href="https://visiutrgv.org/support/"><span class="btn-label">Contact</span>'));
    // The phone menu has them too, under this site's own sections.
    const phone = page.slice(page.indexOf('<nav class="menu-ext"'), page.indexOf('<div class="menu-social">'));

    for (const label of ['VISI home', 'About', 'Events', 'Resources', 'Blog', 'VISI Daily', 'VISI Wiki', 'Partners', 'Join VISI', 'Contact', 'Login', 'VISI Hub']) assert.ok(phone.includes(`>${label}</a>`), label);
  });

  test('no middle dots and no university name', () => {
    for (const file of intelHtml()) {
      const text = readFileSync(file, 'utf8');

      assert.ok(!text.includes('·'), `${file} has a middle dot`);
      assert.ok(!/utrgv/i.test(text.replaceAll('visiutrgv', '')), `${file} names a university`);
    }
  });

  test('a "⋯" menu of script-only items starts hidden; one with links does not', () => {
    assert.ok(read(out, 'library/countries/us/index.html').includes('<details class="more-menu" hidden>'));
    assert.ok(read(out, 'library/sectors/education/index.html').includes('<details class="more-menu" hidden>'));
    assert.ok(read(out, 'library/attack/index.html').includes('<details class="more-menu"><summary'));
  });

  test('map: a group described by the country table, its links out of the tab order', () => {
    const page = read(out, 'library/countries/index.html');

    assert.ok(page.includes('role="group" aria-labelledby="map-title"'));
    assert.ok(!page.includes('role="img"'));
    assert.ok(page.includes('aria-describedby="country-table"'));
    assert.ok(page.includes('id="country-table"'));
    assert.ok(page.includes('href="#country-table">country table</a>'));
    assert.ok(page.includes('<a href="/library/countries/us/" aria-label="United States: 5 reports, 1 actor" tabindex="-1"><path d="M'));
    assert.ok(![...page.matchAll(/<a href="\/library\/countries\/[a-z]{2}\/" aria-label="[^"]*"(?! tabindex="-1")>/g)].length, 'every map link is out of the tab order');
    assert.ok(/<path d="M[^"]+" aria-hidden="true"\/>/.test(page), 'Kosovo has no data: a bare path');
    assert.ok(read(out, 'library/index.html').includes('class="world-map heatmap"'));
  });

  test('writes every Part 2 page, data file and script', () => {
    for (const page of [
      'library/attack/index.html',
      'library/attack/T1059/index.html',
      'library/attack/T1059.006/index.html',
      'library/attack/T1566/index.html',
      'library/kev/index.html',
      'library/query/index.html',
      'library/data/techniques.json',
      'library/data/kev.json',
      'intel.js',
      'intel-query.js',
      'matrix.js',
    ]) {
      assert.ok(existsSync(join(out, page)), `${page} missing`);
    }
    assert.ok(!existsSync(join(out, 'library', 'attack', 'T1027')), 'no group and no rule: no page');
    // The page scripts load only where they are used.
    assert.ok(read(out, 'library/kev/index.html').includes('/intel.js?v='));
    assert.ok(!read(out, 'library/actors/index.html').includes('/intel.js?v='));
    assert.ok(!read(out, 'index.html').includes('intel-query.js'));
    assert.ok(read(out, 'library/attack/index.html').includes('/matrix.js?v='));
    assert.ok(!read(out, 'library/kev/index.html').includes('/matrix.js?v='));
  });

  test('ATT&CK matrix: tactic columns in order, heat, sub-techniques, the detection marker', () => {
    const page = read(out, 'library/attack/index.html');

    assert.deepEqual([...page.matchAll(/<div class="mx-col" data-tactic="([a-z-]+)"><h3>/g)].map((m) => m[1]), ['initial-access', 'execution', 'stealth']);
    assert.ok(!page.includes('<section class="mx-col"'), 'columns are not landmarks');
    // --heat inherits: every cell resets it, so a level-0 sub-technique never shows its parent's shade.
    const css = read(out, 'site.css');

    assert.match(css, /\n\.mx-cell \{ --heat: initial;/);
    assert.match(page, /<li class="mx-cell" data-t="T1059" data-hg="[1-5]"[^]*?<li class="mx-cell" data-t="T1059\.006"/, 'a sub-technique cell sits inside its parent');
    assert.match(css, /\.matrix \.mx-cell \.mx-cell \{[^}]*border: 0;[^}]*background: none;/, 'sub-techniques are flat rows, not boxes in boxes');
    assert.ok(!/\.mx-cell[^{]*\{[^}]*opacity: 0\.[0-9]+;[^}]*\}/.test(css.replace(/\.matrix\[data-overlay\][^\n]*/g, '')), 'cell text keeps full contrast');
    assert.ok(/\.mx-cell a:hover \{[^}]*text-decoration-color: currentColor/.test(css) && !/\.mx-cell a:hover \{[^}]*[^-]color: /.test(css), 'a pointed-at name keeps a color that reads on its cell');
    assert.ok(page.includes('<div class="matrix heatmap" id="attack-matrix" data-metric="groups">'));
    assert.ok(/<li class="mx-cell" data-t="T1059" data-hg="\d" data-hd="\d"><a href="\/library\/attack\/T1059\/">Command and Scripting Interpreter<\/a><span class="m-sub">1 group<\/span>/.test(page));
    assert.ok(/<details><summary>1 sub-technique<\/summary><ul><li class="mx-cell" data-t="T1059\.006"/.test(page));
    assert.ok(/data-t="T1059\.006"[^]*?<span class="sr-only">VISI detection<\/span>/.test(page), 'the rule-covered cell has the marker');
    assert.ok(page.includes('<a href="https://attack.mitre.org/techniques/T1027">Obfuscated Files or Information</a>'), 'a technique without a page links out');
    assert.ok(page.includes('aria-controls="attack-matrix" aria-pressed="true">Groups</button>'));
    assert.match(page, /<button type="button" class="[^"]*mx-expand" data-mx-expand hidden>/, 'Expand needs the script, so it starts hidden');
    assert.match(page, /<div class="mx-view" data-mx-view>[^]*data-mx-scroll[^]*id="attack-matrix"/, 'the expanded view holds the controls and the matrix');
    assert.ok(page.includes('<option value="school-spider">School Spider</option>'));
    assert.ok(page.includes('<option value="hostile-panda">&lt;script&gt;alert(1)&lt;/script&gt; Panda</option>'));
    assert.ok(page.includes('data-intel-src="actors" href="/library/data/actors.json"'));
    assert.ok(page.includes("Actor pages list each actor's techniques by tactic."));
  });

  test('ATT&CK text is defanged: hosts and IPs, never live, on every intel page', () => {
    const sub = read(out, 'library/attack/T1059.006/index.html');
    const actor = read(out, 'library/actors/fixture-group-g0001/index.html');

    assert.ok(sub.includes('staged files on update-fixture[.]site and 192.0.2[.]10, and on cdn[.]fixture-defanged[.]com.'), 'the group procedure');
    assert.ok(actor.includes('Seen with mailer-fixture[.]com and ASP.NET.'), 'the actor description, citation gone, ASP.NET kept');
    for (const file of walk(join(out, 'library')).filter((f) => f.endsWith('.html'))) {
      assert.deepEqual(liveIndicators(readFileSync(file, 'utf8')), [], file);
    }
  });

  test('technique page: escaped ATT&CK text, groups with how, rules, parent link', () => {
    const parent = read(out, 'library/attack/T1059/index.html');
    const sub = read(out, 'library/attack/T1059.006/index.html');

    assert.ok(parent.includes('&lt;DOMAIN&gt;'));
    assert.ok(!parent.includes('<DOMAIN>'));
    assert.ok(parent.includes('Through T1059.006'), 'a group that uses only the sub-technique');
    assert.ok(parent.includes('href="/detections/test_rule_beta/"') && parent.includes('<td>parent</td>'));
    assert.ok(sub.includes('Fixture Group ran Python from &lt;DOMAIN&gt;.'));
    assert.ok(sub.includes('href="/library/actors/fixture-group-g0001/"'));
    assert.ok(sub.includes('<td>exact</td>'));
    assert.ok(sub.includes('Sub-technique of <a class="text-link" href="/library/attack/T1059/">T1059</a>'));
    assert.ok(read(out, 'library/attack/T1566/index.html').includes('No VISI detection covers this technique yet.'));
    assert.ok(sub.includes('href="https://attack.mitre.org/software/S0001/"'));
  });

  test('KEV page: stats, the VISI join, escaped names, NVD links only for real CVE ids', () => {
    const page = read(out, 'library/kev/index.html');

    assert.ok(page.includes('public domain in the U.S.'));
    assert.ok(page.includes('<dt>4</dt><dd>Entries</dd>'));
    assert.ok(page.includes('<dt>1</dt><dd>Added in the last 30 days</dd>'), 'counted from the build clock');
    assert.ok(page.includes('<dt>1</dt><dd>Seen in VISI evidence</dd>'));
    assert.ok(page.includes('<a class="text-link" href="https://nvd.nist.gov/vuln/detail/CVE-2026-0001">CVE-2026-0001</a>'));
    assert.ok(page.includes('<th scope="row" class="nowrap">CVE-bad</th>'), 'a bad id is text');
    assert.ok(page.includes('&lt;script&gt;alert(3)&lt;/script&gt;'));
    assert.ok(page.includes('href="/library/actors/school-spider/"'));
    assert.ok(page.includes('Malware: FixtureLoader'));
    assert.ok(page.includes('<span class="pill" data-tone="bad">Known</span>'));
    assert.ok(page.includes('style="width:100%"'));
    assert.ok(page.includes('href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"'));
    assert.ok(page.includes('data-kev-filters hidden'));
    const kev = JSON.parse(read(out, 'library/data/kev.json'));

    assert.deepEqual(kev.fields, ['c', 'v', 'p', 'n', 'a', 'd', 'r', 'w', 'x', 'm']);
    // Vendor, product, name and CWEs are indexes into lookups.
    const row = kev.rows[0];
    const L = kev.lookups;

    assert.deepEqual(Object.keys(L), ['v', 'p', 'n', 'w']);
    assert.deepEqual([row[0], L.v[row[1]], L.p[row[2]], L.n[row[3]], row[4], row[5], row[6], row[7].map((i) => L.w[i]), ...row.slice(8)], ['CVE-2026-0001', 'Microsoft', 'Windows', 'Fixture Vulnerability', '2026-12-15', '2026-12-31', 1, ['CWE-20'], ['school-spider'], 1]);
    assert.ok(page.includes('Showing 4 of 4 entries, newest first'));
    assert.ok(page.includes('<th scope="col">Of busiest year</th>'));
    assert.ok(page.includes('<span class="visually-hidden">100%</span>'));
    assert.ok(!read(out, 'library/data/kev.json').includes('description'));
  });

  test('query page: the console, its examples and the data files; content without JS', () => {
    const page = read(out, 'library/query/index.html');

    assert.ok(page.includes('The query console needs JavaScript. The data files are below.'));
    assert.ok(page.includes('<input type="search" name="q" maxlength="500"'));
    assert.ok(page.includes('href="/library/query/?q=actors%20where%20origin%3DCN%20sort%20techniques%20desc%20take%2020"'));
    assert.ok(page.includes('data-action="query-csv"'));
    assert.ok(page.includes('<div class="filters query-examples" role="group" aria-label="Example queries">'));
    for (const name of ['actors', 'targets', 'techniques', 'kev']) assert.ok(page.includes(`data-intel-src="${name}"`), name);
    const tech = JSON.parse(read(out, 'library/data/techniques.json'));

    assert.deepEqual(tech.fields, ['i', 'n', 'k', 'p', 'g', 'd', 'p1']);
    assert.deepEqual(tech.rows.find((r) => r[0] === 'T1059.006'), ['T1059.006', 'Python', ['execution'], 'T1059', 1, 1, 1]);
  });

  test('intel home: links into each section and the top lists', () => {
    const page = read(out, 'library/index.html');

    for (const href of ['/library/actors/', '/library/countries/', '/library/attack/', '/library/kev/', '/library/query/']) assert.ok(page.includes(`<a class="btn`) && page.includes(`href="${href}"`), href);
    assert.ok(page.includes('<a class="btn btn-white" href="/library/actors/">'));
    for (const head of ['Most targeted countries', 'Most targeted sectors', 'Most used techniques', 'Newest KEV entries', 'How to read this']) assert.ok(page.includes(head), head);
    assert.ok(page.includes('<a class="filter-pill" href="/library/" aria-current="page">Overview</a>'));
    assert.ok(page.includes('<a class="filter-pill" href="/library/query/">Query</a>'));
  });

  test('cross-links: rule pages to technique pages and groups; actor pages to the matrix', () => {
    const rule = read(out, 'detections/test_rule_beta/index.html');

    assert.ok(rule.includes('<a class="text-link" href="/library/attack/T1059.006/">T1059.006</a>'));
    assert.ok(rule.includes('<li><a class="text-link" href="/library/attack/T1059.006/">T1059.006</a>'));
    assert.ok(rule.includes('<a class="m-sub" href="https://attack.mitre.org/techniques/T1059/006/" aria-label="T1059.006 on ATT&amp;CK">On ATT&amp;CK</a></li>'));
    assert.ok(!/<\/a>, <a class="text-link" href="\/library\/attack\//.test(rule), 'no comma joins after a block link');
    assert.ok(rule.includes('Groups known to use these techniques'));
    assert.ok(rule.includes('href="/library/actors/fixture-group-g0001/"'));
    assert.ok(rule.includes(ATTACK_META.attribution));
    const spider = read(out, 'library/actors/school-spider/index.html');

    assert.ok(spider.includes('href="/library/attack/?actor=school-spider">Show on matrix</a>'));
    assert.ok(spider.includes('<a class="text-link" href="/library/attack/T1566/">Phishing</a>'));
    assert.ok(spider.includes('<a class="text-link" href="https://attack.mitre.org/techniques/T1027">Obfuscated Files or Information</a>'), 'no page: ATT&CK link');
  });

  test('JSON is compact and free of report text', () => {
    const actors = read(out, 'library/data/actors.json');

    assert.ok(!actors.includes('\n'));
    assert.ok(!actors.includes('sends mail from'), 'no ATT&CK descriptions');
    const meta = JSON.parse(read(out, 'library/data/meta.json'));

    assert.equal(meta.data_as_of, '2026-12-16T00:00:00.000Z', 'from the inputs, not the build clock');
    assert.ok(!('generated' in meta));
  });
});

describe('intel options', () => {
  test('without --intel: no Intel item, and every strip link resolves', () => {
    const out = join(tmp, 'no-intel');
    const result = build({ detections: join(FIX, 'detections'), ti: join(FIX, 'ti'), out });
    const home = read(out, 'index.html');

    assert.equal(result.intel.loaded, false);
    assert.ok(result.warnings.some((w) => w.includes('--intel')));
    assert.ok(!existsSync(join(out, 'library')));
    assert.ok(!existsSync(join(out, 'intel')));
    assert.ok(!home.includes('href="/library/"'));
    for (const [, href] of home.matchAll(/<a class="strip-link"[^>]* href="([^"#]*)/g)) {
      if (href === '/lookalikes/') continue; // the hub's page, through proxy/worker.js
      assert.ok(existsSync(join(out, href, 'index.html')), `strip link ${href} has no page`);
    }
  });

  test('a missing --geo leaves the map out but keeps the tables', () => {
    const out = join(tmp, 'no-geo');
    const result = build({ detections: join(FIX, 'detections'), intel: join(FIX, 'intel-data'), geo: join(tmp, 'no-such-map.json'), out });
    const page = read(out, 'library/countries/index.html');

    assert.ok(result.warnings.some((w) => w.includes('--geo')));
    assert.ok(!page.includes('<svg viewBox="0 0 960 470"'));
    assert.ok(page.includes('id="country-table"'));
    assert.ok(page.includes('href="/library/countries/us/"'));
  });

  test('refuses the fixture data in either form', () => {
    for (const variant of ['fixture-true', 'opencti-fixture']) {
      assert.throws(() => build({ detections: join(FIX, 'detections'), intel: join(FIX, 'intel-fixture-flag', variant), out: join(tmp, `refuse-${variant}`) }), /fixture/);
    }
  });

  test('on the command line a missing --intel folder fails the build', () => {
    const r = spawnSync(process.execPath, [fileURLToPath(new URL('../build.mjs', import.meta.url)), '--detections', join(FIX, 'detections'), '--intel', join(tmp, 'no-such-data'), '--out', join(tmp, 'cli-missing-intel')], { encoding: 'utf8' });

    assert.equal(r.status, 1);
    assert.ok(r.stderr.includes('--intel'));
  });
});

// The performance budget (spec section 10) on the real data/, when this checkout has it.
const DATA = fileURLToPath(new URL('../data/', import.meta.url));

describe('intel on the real data', { skip: !existsSync(join(DATA, 'intel', 'actors.json')) && 'data/intel is not in this checkout' }, () => {
  const out = join(tmp, 'real');
  let result;

  before(() => {
    result = build({ detections: join(FIX, 'detections'), intel: DATA, out, base: '/research/' });
  });

  const KB = 1024;
  const size = (p) => statSync(join(out, p)).size;
  const maxUnder = (dir) => Math.max(...readdirSync(join(out, dir), { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => size(join(dir, d.name, 'index.html'))));

  // Nothing here pins an ATT&CK release: a refresh of data/attack must not stop the deploys.
  test('the matrix has every tactic in data/attack in order; KEV has every entry', () => {
    const page = read(out, 'library/attack/index.html');
    const cols = [...page.matchAll(/<div class="mx-col" data-tactic="([a-z-]+)">/g)].map((m) => m[1]);
    const tactics = JSON.parse(readFileSync(join(DATA, 'attack', 'tactics.json'), 'utf8')).sort((a, b) => a.order - b.order).map((t) => t.shortname);

    assert.ok(cols.length > 0);
    assert.deepEqual(cols, tactics);
    const kev = JSON.parse(readFileSync(join(DATA, 'kev', 'kev.json'), 'utf8'));

    assert.equal(JSON.parse(read(out, 'library/data/kev.json')).rows.length, kev.vulnerabilities.length);
    assert.equal((read(out, 'library/kev/index.html').match(/<tr><th scope="row" class="nowrap">/g) ?? []).length, 100);
    assert.ok(result.intel.techniquePages >= 300, `${result.intel.techniquePages} technique pages`);
  });

  test('builds every actor, country and sector', () => {
    const actors = JSON.parse(readFileSync(join(DATA, 'intel', 'actors.json'), 'utf8'));

    assert.equal(result.intel.actors, actors.length);
    assert.ok(result.intel.countries >= 90, `${result.intel.countries} countries`);
    assert.ok(result.intel.sectors >= 20, `${result.intel.sectors} sectors`);
  });

  // Budgets on code-driven sizes fail the test. Sizes that grow with the data (KEV adds
  // entries every week, ATT&CK and the actor list change on refresh) only warn: npm test
  // gates the hourly deploy, and new upstream data must not stop it. CI shows the warning
  // as a ::warning:: annotation.
  const over = [];
  const soft = (ok, message) => {
    if (ok) return;
    over.push(message);
    console.log(`::warning title=intel size budget::${message}`);
  };

  test('stays within the size budget', (t) => {
    const svg = /<svg viewBox="0 0 960 470"[\s\S]*?<\/svg>/.exec(read(out, 'library/index.html'))?.[0] ?? '';

    assert.ok(svg.length > 0 && svg.length <= 120 * KB, `map ${svg.length}`);
    for (const [path, max] of [
      ['library/data/meta.json', 8],
      ['library/kev/index.html', 200],
      ['library/query/index.html', 40],
    ]) {
      assert.ok(size(path) <= max * KB, `${path} is ${Math.round(size(path) / KB)} KB, over ${max} KB`);
    }
    assert.ok(size('intel.js') + size('intel-query.js') <= 30 * KB, 'intel.js and intel-query.js are over 30 KB');
    assert.ok(size('matrix.js') <= 10 * KB, 'matrix.js is over 10 KB');
    // KEV's cost per entry is code-driven; its total is not.
    const kevRows = JSON.parse(read(out, 'library/data/kev.json')).rows.length;

    assert.ok(size('library/data/kev.json') / kevRows <= 120, `kev.json costs ${Math.round(size('library/data/kev.json') / kevRows)} bytes an entry, over 120`);

    for (const [path, max] of [
      ['library/index.html', 250],
      ['library/countries/index.html', 250],
      ['library/actors/index.html', 300],
      ['library/data/actors.json', 130],
      ['library/data/targets.json', 70],
      ['library/data/techniques.json', 60],
      ['library/data/kev.json', 260],
      ['library/attack/index.html', 350],
    ]) {
      soft(size(path) <= max * KB, `${path} is ${Math.round(size(path) / KB)} KB, over ${max} KB`);
    }
    soft(maxUnder('library/actors') <= 120 * KB, 'an actor page is over 120 KB');
    soft(maxUnder('library/countries') <= 120 * KB, 'a country page is over 120 KB');
    soft(maxUnder('library/sectors') <= 120 * KB, 'a sector page is over 120 KB');
    soft(maxUnder('library/attack') <= 80 * KB, 'a technique page is over 80 KB');
    const gz = ['actors', 'targets', 'techniques', 'kev'].reduce((a, f) => a + gzipSync(readFileSync(join(out, 'library', 'data', `${f}.json`))).length, 0);

    soft(gz <= 110 * KB, `the query data is ${Math.round(gz / KB)} KB gzipped, over 110 KB`);
    const total = walk(join(out, 'library')).reduce((a, f) => a + statSync(f).size, 0);

    soft(total <= 45 * 1024 * KB, `dist/intel is ${Math.round(total / KB / KB)} MB, over 45 MB`);
    for (const m of over) t.diagnostic(`over budget (warning only): ${m}`);
  });

  test('no live host or IP in the text of any intel page', () => {
    const found = walk(join(out, 'library'))
      .filter((f) => f.endsWith('.html'))
      .flatMap((f) => liveIndicators(readFileSync(f, 'utf8')).map((x) => `${f.slice(out.length)}: ${x}`));

    assert.deepEqual(found, []);
  });

  test('no abuse.ch-created malware name in the data files', () => {
    const blocked = JSON.parse(readFileSync(join(DATA, 'opencti', 'malware.json'), 'utf8')).filter((m) => /abuse\.ch/i.test(String(m.created_by ?? ''))).map((m) => m.name);
    const data = ['actors.json', 'targets.json', 'meta.json', 'techniques.json', 'kev.json'].map((f) => JSON.parse(read(out, `library/data/${f}`)));
    const names = new Set();
    const collect = (v) => (typeof v === 'string' ? names.add(v) : v && typeof v === 'object' ? Object.values(v).forEach(collect) : null);

    collect(data);

    for (const name of blocked) assert.ok(!names.has(name), `${name} is published`);
  });
});

after(() => rmSync(tmp, { recursive: true, force: true }));

describe('a rule checked on real malware', () => {
  const check = { family: 'AsyncTest', malwarebazaar_sha256: 'cd'.repeat(32), matches: 2, events: 40, path: 'sandbox-sysmon_windows.log' };
  const rule = (over = {}, evidence = null, dataset = {}) => ({ rule: { logsource: { product: 'windows' } }, dataset: { ...dataset, sandbox_check: { ...check, ...over } }, evidence });

  // A whole rule as the build loads it, with this check instead of its own.
  let full;
  let site;

  before(() => {
    site = loadSite({ detections: join(FIX, 'detections'), evidence: join(FIX, 'evidence') });
    full = { ...site.rules.find((r) => r.slug === 'test_rule_alpha'), summary: null };
    full.dataset = rule().dataset;
  });

  test('odd values are left out, not shown', () => {
    assert.equal(sandboxCheck({ dataset: {} }), null);
    assert.equal(sandboxCheck(rule({ matches: 0 })), null);
    assert.equal(sandboxCheck(rule({ events: 1 })), null);
    const odd = sandboxCheck(rule({ family: '<b>', malwarebazaar_sha256: 'x', path: '../secret.log' }));

    assert.deepEqual([odd.family, odd.sha256, odd.file, odd.result], ['', null, null, null]);
  });

  test('a failed replay fails the rule', () => {
    const ok = { files: [{ case: 'true positive', path: 'tp.log', passed: true, matches: 1 }] };

    assert.equal(ruleStatus({ ...rule({}, { ...ok, sandbox: { passed: true, matches: 2 } }) }, { chunks: [] }), 'pass');
    assert.equal(ruleStatus({ ...rule({}, { ...ok, sandbox: { passed: false, matches: 1 } }) }, { chunks: [] }), 'fail');
    assert.equal(sandboxCheck(rule({}, { sandbox: { passed: true, error: 'gone' } })).result, 'fail');
  });

  test('the verdict only says pass when this site replayed the events', () => {
    const page = (evidence) => rulePage({ ...site, summary: null }, { ...full, evidence }).toString();
    const row = (evidence) => page(evidence).match(/<dt>Real malware<\/dt><dd>.*?<\/dd>/s)[0];
    const files = [{ case: 'true positive', path: 'tp-sysmon_windows.log', passed: true, matches: 1 }];

    assert.ok(row({ files }).includes('checked before publishing') && !row({ files }).includes('data-tone="ok"'));
    assert.ok(page({ files }).includes('this site has not replayed them yet'));
    assert.ok(row({ files, sandbox: { passed: true, matches: 2, events_total: 2, sample: [] } }).includes('2 matches in 40 events'));

    const bad = page({ files, sandbox: { passed: false, matches: 2, events_total: 3 } });

    assert.ok(bad.includes('the rule matched 2 of the 3 events in it, and should match all 2'));
    assert.ok(row({ files, sandbox: { passed: false, matches: 0 } }).includes('the matched events no longer pass'));
  });

  test('only a rule on Sysmon logs gets the scan command', () => {
    const page = (path) => rulePage({ ...site, summary: null }, { ...full, dataset: { true_positive: [{ path }] } }).toString();

    assert.ok(page('tp-sysmon_windows.log').includes('your own Sysmon for Windows log') && page('tp-sysmon_windows.log').includes('scan /logs/sysmon.log'));
    assert.ok(!page('tp-dns.log').includes('scan /logs/sysmon.log'));
  });

  test('the log a rule was tested on is named from its data', () => {
    const on = (path, product = 'linux') => recordedLog({ rule: { logsource: { product } }, dataset: path ? { true_positive: [{ path }] } : null });

    assert.equal(on('tp-sysmon_windows.log'), 'Sysmon for Windows');
    assert.equal(on('tp-sysmon_linux.log'), 'Sysmon for Linux');
    assert.equal(on('tp-dns.log', null), 'DNS query log');
    assert.equal(on(null, 'windows'), 'Sysmon for Windows');
    assert.equal(on(null), 'Sysmon for Linux');
  });
});

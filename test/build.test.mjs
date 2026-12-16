import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { build, normalizeBase, withBase } from '../build.mjs';
import { isoDay, loadTi, mainUrl, renderMarkdown } from '../src/ti.mjs';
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
      'license/index.html',
      'threat-intelligence/index.html',
      'threat-intelligence/fixture-highlight/index.html',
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

  test('the category strip and menu mark the current section', () => {
    assert.ok(read(out, 'detections/index.html').includes('<a class="strip-link" aria-current="page" href="/detections/"><span class="strip-label">Detections</span>'));
    assert.ok(read(out, 'baseline/index.html').includes('<a class="strip-link" aria-current="page" href="/baseline/"><span class="strip-label">Benign baseline</span>'));
    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('<a class="menu-link" aria-current="page" href="/detections/">Detections</a>'));
    // Rule pages carry a breadcrumb back to their section.
    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('<a href="/">Research home</a><span aria-hidden="true">/</span><a href="/detections/">Detections</a>'));
  });

  test('home: hero, strip, latest row, posts from every source, footer', () => {
    const home = read(out, 'index.html');

    assert.ok(home.includes('Threat research and detections from the Rio Grande Valley'));
    assert.ok(!/utrgv/i.test(home.replaceAll('visiutrgv', '')), 'VISI is not part of any university');
    for (const label of ['Detections', 'Threat Intelligence', 'Weekly reports', 'Highlighted reports', 'Benign baseline', 'Rerun it', 'Methodology']) {
      assert.ok(home.includes(`<span class="strip-label">${label}</span>`), `${label} missing from the strip`);
    }
    // Browse detections is the primary action; the digest and Subscribe sit beside it.
    assert.ok(/<a class="btn btn-white" href="\/detections\/"><span class="btn-label">Browse detections<\/span>/.test(home));
    assert.ok(home.includes('<span class="btn-label">Read the latest digest (PDF)</span>'));
    assert.ok(home.includes('href="/threat-intelligence/#subscribe"><span class="btn-label">Subscribe</span>'));
    // Latest from VISI: one rule, one digest, one weekly report.
    const latest = home.slice(home.indexOf('class="latest-row"'), home.indexOf('</ul>', home.indexOf('class="latest-row"')));

    assert.deepEqual([...latest.matchAll(/class="latest-cell" data-kind="(\w+)"/g)].map((m) => m[1]), ['detection', 'digest', 'weekly']);
    assert.ok(!home.includes('icard'));
    assert.ok(home.includes('<span class="btn-label">Search threat intelligence</span>'));
    assert.ok(home.includes('href="https://visiutrgv.org/assets/threat-intel/weekly-2026-12-14.pdf"'));
    assert.ok(home.includes('href="/threat-intelligence/fixture-highlight/"'));
    assert.ok(home.includes('href="/detections/test_rule_alpha/"'));
    assert.ok(home.includes('href="https://visiutrgv.org/threat-intelligence/feed.xml"'));
    assert.ok(home.includes('Recent Posts'));
    assert.ok(home.includes('Stay in the Loop'));
    assert.ok(!home.includes('·'));
  });

  test('threat intelligence page carries the main site content and form', () => {
    const page = read(out, 'threat-intelligence/index.html');

    assert.ok(page.includes('VISI Threat Intelligence'));
    assert.ok(page.includes('Indicators you can act on, every morning'));
    assert.ok(page.includes('<form class="nl-form nl-full" action="https://hub.visiutrgv.org/newsletter/subscribe" method="post" data-nl-form>'));
    assert.ok(page.includes('name="list" value="ioc" data-list="daily" checked'));
    assert.ok(page.includes('name="list" value="weekly" data-list="weekly" checked'));
    // Each choice says when it arrives, and the weekly section preselects weekly.
    assert.ok(page.includes('The daily IoC digest<small>Every morning, about 8:00 Central</small>'));
    assert.ok(page.includes('The weekly threat report<small>Monday mornings</small>'));
    assert.ok(page.includes('href="/threat-intelligence/?list=weekly#subscribe"'));
    assert.ok(page.includes('data-ti-clear hidden>Clear filters</button>'));
    assert.ok(page.includes('name="email" type="email"'));
    assert.ok(page.includes('<input name="website" tabindex="-1" autocomplete="off">'));
    assert.ok(page.includes('data-sitekey="0x4AAAAAAGEpYMliJySXf9Ih" data-action="newsletter-ioc"'));
    assert.ok(page.includes('https://challenges.cloudflare.com/turnstile/v0/api.js'));
    // Files stay on the main site, as absolute links.
    assert.ok(page.includes('href="https://visiutrgv.org/assets/threat-intel/ioc-digest-2026-12-15.csv" download'));
    assert.ok(page.includes('SentinelOne 2/2'));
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
    const page = read(out, 'threat-intelligence/fixture-highlight/index.html');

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
  });
});

describe('threat intelligence missing', () => {
  test('builds without --ti and says the data was not loaded', () => {
    const out = join(tmp, 'no-ti');
    const result = build({ detections: join(FIX, 'detections'), out });
    const page = read(out, 'threat-intelligence/index.html');

    assert.equal(result.ti.loaded, false);
    assert.ok(page.includes('The threat intelligence data was not loaded into this build.'));
    assert.ok(page.includes('action="https://hub.visiutrgv.org/newsletter/subscribe"'));
    assert.ok(read(out, 'index.html').includes('Threat intelligence was not loaded into this build'));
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
    const page = read(out, 'threat-intelligence/index.html');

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
  });

  test('stylesheet fonts follow the base', () => {
    const css = read(out, 'site.css');

    assert.ok(css.includes('url("/research/fonts/plus-jakarta-sans-latin-wght-normal.woff2")'));
    assert.ok(!/url\("\/(?!research\/)/.test(css));
  });

  test('canonical and Open Graph URLs are the public visiutrgv.org/research/ addresses', () => {
    assert.ok(read(out, 'index.html').includes('<link rel="canonical" href="https://visiutrgv.org/research/">'));
    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('<meta property="og:url" content="https://visiutrgv.org/research/detections/test_rule_alpha/">'));
    assert.ok(read(out, 'threat-intelligence/fixture-highlight/index.html').includes('<link rel="canonical" href="https://visiutrgv.org/research/threat-intelligence/fixture-highlight/">'));
    assert.ok(read(out, 'index.html').includes('content="https://visiutrgv.org/research/img/visi-mark.png"'));
  });

  test('main-site files and external links are left alone', () => {
    const ti = read(out, 'threat-intelligence/index.html');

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

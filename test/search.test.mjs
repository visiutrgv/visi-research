// The site search: the index the build writes (src/search.mjs) and the matching in public/search.js.
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import { build } from '../build.mjs';
import { flush, page } from './helpers/dom.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, 'fixtures');

// Without a document.currentScript the file only sets window.VisiSearch.
function matcher() {
  const window = {};

  vm.runInNewContext(readFileSync(join(HERE, '..', 'public', 'search.js'), 'utf8'), { window, URL, document: { currentScript: null } });

  return window.VisiSearch;
}

describe('search index', () => {
  let out;
  let index;
  const read = (p) => readFileSync(join(out, p), 'utf8');

  before(async () => {
    out = mkdtempSync(join(tmpdir(), 'visi-search-'));
    await build({ detections: join(FIX, 'detections'), evidence: join(FIX, 'evidence'), history: join(FIX, 'history.json'), ti: join(FIX, 'ti'), intel: join(FIX, 'intel-data'), geo: join(FIX, 'geo-mini.json'), base: '/research/', out });
    index = JSON.parse(read('search.json'));
  });
  after(() => rmSync(out, { recursive: true, force: true }));

  test('every result leads to a page, and to a place on it', () => {
    assert.ok(index.rows.length > 20);
    for (const [kind, path, title] of index.rows) {
      assert.ok(index.kinds[kind], title);
      assert.ok(title, path);
      if (path === 'lookalikes/') continue; // the hub serves it
      const url = new URL(path, 'http://x/');
      const file = join(out, url.pathname.slice(1), 'index.html');

      assert.ok(existsSync(file), `${title}: no page at ${path}`);
      if (url.hash) assert.ok(readFileSync(file, 'utf8').includes(`id="${url.hash.slice(1)}"`), `${title}: no ${url.hash} on ${url.pathname}`);
    }
  });

  test('has a row of every kind the fixtures hold, and only what can be shown', () => {
    const kinds = new Set(index.rows.map((r) => index.kinds[r[0]][0]));

    for (const k of ['page', 'detection', 'digest', 'weekly', 'report', 'family', 'sample', 'actor', 'technique', 'country', 'sector']) assert.ok(kinds.has(k), `no ${k}`);
    assert.ok(index.cves.length && index.cves.every(([cve]) => /^CVE-\d{4}-\d+$/.test(cve)));
    assert.ok(index.start.length && index.start.every((i) => index.rows[i]));
    assert.equal(new Set(index.rows.map((r) => r[1])).size, index.rows.length, 'a page is listed twice');
    // Indicators stay defanged, and nothing in the file is markup.
    assert.doesNotMatch(read('search.json'), /\bhttps?:\/\/|[<>&]/);
  });

  test('every page loads the search with addresses that change with the files', () => {
    for (const page of ['index.html', 'library/actors/index.html', '404.html']) {
      assert.match(read(page), /<script src="\/research\/search\.js\?v=[0-9a-f]{10}" data-index="search\.json\?v=[0-9a-f]{10} \/search\.json" data-gsap="vendor\/gsap\.min\.js\?v=[0-9a-f]{10}" data-results="search\/" defer>/);
    }
    assert.match(read('index.html'), /<link rel="stylesheet" href="\/research\/search\.css\?v=[0-9a-f]{10}">/);
    assert.match(read('vendor/gsap.min.js').slice(0, 400), /@license/);
  });

  test('the results page is left out of search engines and the sitemap', () => {
    const page = read('search/index.html');

    assert.match(page, /<meta name="robots" content="noindex">/);
    assert.doesNotMatch(page, /rel="canonical"/);
    assert.doesNotMatch(read('index.html'), /name="robots"/);
    assert.doesNotMatch(read('sitemap.xml'), /\/search\//);
  });
});

describe('matching', () => {
  const V = matcher();
  const kinds = [['page', 'Page', 'Pages'], ['digest', 'Daily digest', 'Reports'], ['family', 'Malware family', 'Sandbox'], ['actor', 'Threat actor', 'Threat actors'], ['technique', 'ATT&CK technique', 'Techniques'], ['cve', 'Exploited CVE', 'Vulnerabilities']];
  const ready = V.prepare({
    kinds,
    start: [0],
    rows: [
      [0, 'reports/#feeds', 'Feeds', 'RSS, STIX and CSV', 'taxii'],
      [1, 'reports/digests/2026-12-26/', 'IoC digest Dec. 26, 2026', '15,919 indicators', '2026-12-26|Dec 26, 2026|December 26, 2026|12/26/2026', 'hxxp://115[.]49[.]15[.]225:42563/bin.sh|Mozi'],
      [2, 'sandbox/?family=AsyncRAT#samples', 'AsyncRAT', '1 sample', ''],
      [3, 'library/actors/apt28/', 'APT28', 'Also called Sofacy', 'Sofacy|Fancy Bear|G0007'],
      [3, 'library/actors/tilde/', 'Pérez Crew', '', ''],
      [4, 'library/attack/T1566/', 'Phishing', 'T1566', 'initial access'],
      [4, 'library/attack/T1566.001/', 'Spearphishing Attachment', 'T1566.001', 'initial access|Phishing'],
      [4, 'library/attack/T9999/', 'Service Operation Trust', 'T9999', ''],
    ],
    cves: [['CVE-2024-3400', 'Palo Alto Networks PAN-OS Command Injection'], ['CVE-2024-1', 'Ransomware Shield Bypass']],
  });
  const titles = (q) => Array.from(V.find(ready, q).hits, (h) => h.title);

  test('finds a page by title, other name, ID or word', () => {
    assert.equal(titles('apt28')[0], 'APT28');
    assert.equal(titles('apt 28')[0], 'APT28');
    assert.equal(titles('fancy bear')[0], 'APT28');
    assert.equal(titles('g0007')[0], 'APT28');
    assert.deepEqual(titles('T1566'), ['Phishing', 'Spearphishing Attachment']);
    assert.equal(titles('phishing')[0], 'Phishing');
    assert.equal(titles('perez')[0], 'Pérez Crew');
    assert.equal(titles('taxii')[0], 'Feeds');
    assert.equal(V.find(ready, 'cve-2024-3400').hits[0].path, 'library/kev/?q=CVE-2024-3400');
  });

  test('finds an indicator however it is written, and says which', () => {
    for (const q of ['115.49.15.225', '115[.]49[.]15[.]225', 'hxxp://115[.]49[.]15', 'http://115.49.15.225:42563/bin.sh']) assert.deepEqual(titles(q), ['IoC digest Dec. 26, 2026'], q);
    assert.equal(V.find(ready, 'mozi').hits[0].note, '15,919 indicators, including Mozi');
    assert.equal(V.find(ready, '2026-12-26').hits[0].note, '15,919 indicators');
    assert.equal(V.find(ready, 'fancy bear').hits[0].note, 'Also called Fancy Bear');
  });

  test('says what matched without repeating prose or miscalling an ID', () => {
    const V2 = V.prepare({
      kinds: [['weekly', 'Weekly report', 'Reports'], ['actor', 'Threat actor', 'Threat actors'], ['country', 'Country', 'Countries'], ['technique', 'Technique', 'Techniques'], ['sample', 'Sample', 'Sandbox'], ['detection', 'Detection', 'Detections']],
      rows: [
        [0, 'w/', 'Threat report, Dec. 15 to 21, 2026', '59,230 indicators', `2026-12-21|December 21, 2026|Sources reported Fortinet ${'and more '.repeat(60)}`],
        [1, 'a/', 'APT28', '', 'Sofacy|G0007'],
        [2, 'c/', 'United States', '9 reports', 'US|USA|America', 'LockBit 3.0'],
        [3, 't/', 'Modify Registry', 'T1112', 'T1112|defense evasion'],
        [4, 's/', 'DarkComet 0a1b', 'PE32', 'T1112'],
        [5, 'd/', 'Registry change', '', 'T1112 attack'],
      ],
    });
    const top = (q) => V.find(V2, q).hits[0];

    assert.equal(top('fortinet').note, '59,230 indicators');
    assert.equal(top('g0007').note, 'ATT&CK G0007');
    assert.equal(top('sofacy').note, 'Also called Sofacy');
    assert.equal(top('lockbit').note, 'Malware seen: LockBit 3.0');
    assert.deepEqual([top('usa').title, top('usa').note], ['United States', '9 reports']);
    assert.equal(top('T1112').title, 'Modify Registry');
    assert.equal(top('december 21').title, 'Threat report, Dec. 15 to 21, 2026');
  });

  test('a question or one word too many still finds the page, and says so', () => {
    const asked = V.find(ready, 'what is asyncrat');

    assert.deepEqual([asked.hits[0].title, asked.instead], ['AsyncRAT', 'asyncrat']);
    assert.equal(V.find(ready, 'asyncrat stealer').hits[0].title, 'AsyncRAT');
    const either = V.find(ready, 'asyncrat feeds');

    assert.deepEqual([Array.from(either.hits, (h) => h.title).sort(), either.instead], [['AsyncRAT', 'Feeds'], 'asyncrat or feeds']);
    for (const q of ['December 26', '12/26/2026', 'december 2026']) assert.equal(titles(q)[0], 'IoC digest Dec. 26, 2026', q);
    assert.equal(V.find(ready, 'how do i').hits.length, 0);
  });

  test('an indicator is looked up exactly, and the message says what the search holds', () => {
    for (const q of ['203.0.113.5', 'nowhere.example', 'a'.repeat(64)]) {
      assert.equal(V.find(ready, q).hits.length, 0, q);
      assert.match(V.nothing(q), /CSV has its full list/, q);
    }
    assert.match(V.nothing('zzz'), /Try fewer words/);
  });

  test('short words match only where a word starts or ends', () => {
    assert.deepEqual(titles('rat'), ['AsyncRAT']);
  });

  test('corrects a typo only when nothing else matches', () => {
    const typo = V.find(ready, 'ransomeware');

    assert.equal(typo.instead, 'ransomware');
    assert.equal(typo.hits[0].title, 'CVE-2024-1');
    assert.equal(V.find(ready, 'phishing').instead, null);
    assert.equal(V.find(ready, 'CVE-2024-9999').hits.length, 0, 'numbers are never corrected');
  });

  test('takes anything typed', () => {
    for (const q of ['', '   ', '.', '<script>', '(((', '\\', '*', '[.]', null, undefined, 'a'.repeat(5000)]) assert.equal(V.find(ready, q).hits.length, 0, String(q));
  });

  test('several indexes make one, each with its own addresses', () => {
    const both = V.prepare([
      { base: 'https://visi.test/', kinds: [['event', 'Event', 'Events'], ['page', 'Page', 'Pages']], start: [1], rows: [[0, '/events/#a', 'Phishing night', 'Dec 1', 'event'], [1, '/privacy/', 'Privacy', 'What we collect', ''], [1, 'https://wiki.visi.test/', 'Wiki', '', '']] },
      { base: 'https://visi.test/research/', kinds, start: [0], rows: [[0, 'reports/#feeds', 'Feeds', '', 'taxii'], [0, '../privacy/', 'Privacy again', '', 'cookies'], [0, 'javascript:alert(1)', 'Trap', '', '']], cves: [['CVE-2024-3400', 'PAN-OS']] },
    ]);
    const top = (q) => {
      const h = V.find(both, q).hits[0];

      return h && [h.path, both.kinds[h.kind][1]];
    };

    assert.deepEqual(top('privacy'), ['https://visi.test/privacy/', 'Page']);
    assert.deepEqual(top('phishing'), ['https://visi.test/events/#a', 'Event']);
    assert.deepEqual(top('feeds'), ['https://visi.test/research/reports/#feeds', 'Page']);
    assert.deepEqual(top('wiki'), ['https://wiki.visi.test/', 'Page']);
    assert.deepEqual(top('cve-2024-3400'), ['https://visi.test/research/library/kev/?q=CVE-2024-3400', 'Exploited CVE']);
    assert.equal(top('trap'), undefined, 'only web pages');
    assert.deepEqual(top('cookies'), top('privacy'), 'one row for one address, found by the words of both');
    assert.equal(both.rows.filter((r) => r.path === 'https://visi.test/privacy/').length, 1);
    assert.equal(both.kinds.filter((k) => k[0] === 'page').length, 1);
    assert.deepEqual(Array.from(both.start, (r) => r.title), ['Privacy'], "the first index's own suggestions");
  });

  test('suggestions mix the kinds', () => {
    const hits = [1, 1, 1, 1, 1, 2].map((kind, i) => ({ kind, i }));

    assert.deepEqual(Array.from(V.suggest(hits, 4), (h) => h.i), [0, 1, 2, 5]);
    assert.deepEqual(Array.from(V.suggest(hits, 6), (h) => h.i), [0, 1, 2, 5, 3, 4]);
  });
});

describe('the results page', () => {
  const html = '<!doctype html><html><head></head><body><form data-search-form hidden><input name="q" type="search"></form><p data-search-status></p><div data-search-kinds></div><ul data-search-list></ul><p data-search-more hidden><button type="button">More</button></p></body></html>';
  const index = { kinds: [['page', 'Page', 'Pages']], start: [0], rows: [[0, 'reports/#feeds', 'Feeds', 'RSS, STIX and CSV', 'taxii']], cves: [] };
  const load = async (reply) => {
    const calls = [];
    const p = page(html, { url: 'https://example.test/research/search/#q=taxii', fetch: async (url) => { calls.push(String(url)); return typeof reply === 'function' ? reply(String(url)) : reply; } });

    p.document.currentScript = { src: 'https://example.test/research/search.js?v=1', dataset: { index: 'search.json?v=2 /search.json', gsap: 'vendor/gsap.min.js?v=3' } };
    p.window.matchMedia = () => ({ matches: false });
    p.run(join(HERE, '..', 'public', 'search.js'));
    await flush();

    return { p, calls };
  };

  test('reads the search from after the #, and sends none of it', async () => {
    const { p, calls } = await load({ ok: true, json: async () => ({ ...index }) });

    assert.equal(p.$$('[data-search-list] li').length, 2);
    assert.equal(p.$('[data-search-status]').textContent, '2 results');
    assert.deepEqual(calls, ['https://example.test/research/search.json?v=2', 'https://example.test/search.json']);
    assert.equal(p.location.search, '');
  });

  test('one index that does not load leaves the other', async () => {
    const { p } = await load((url) => (url === 'https://example.test/search.json' ? { ok: false, status: 404 } : { ok: true, json: async () => ({ ...index }) }));

    assert.equal(p.$('[data-search-status]').textContent, '1 result');
    assert.equal(p.$('[data-search-list] a').href, 'https://example.test/research/reports/#feeds');
  });

  test('says so when the index does not load', async () => {
    const { p } = await load({ ok: false, status: 503 });

    assert.match(p.$('[data-search-status]').textContent, /didn’t load/);
  });
});

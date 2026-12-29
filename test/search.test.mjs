// The site search: the index the build writes (src/search.mjs) and the matching in public/search.js.
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

import { build } from '../build.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = join(HERE, 'fixtures');

// Without a document.currentScript the file only sets window.VisiSearch.
function matcher() {
  const window = {};

  vm.runInNewContext(readFileSync(join(HERE, '..', 'public', 'search.js'), 'utf8'), { window, document: { currentScript: null } });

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
      assert.match(read(page), /<script src="\/research\/search\.js\?v=[0-9a-f]{10}" data-index="search\.json\?v=[0-9a-f]{10}" data-gsap="vendor\/gsap\.min\.js\?v=[0-9a-f]{10}" defer>/);
    }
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
      [1, 'reports/digests/2026-12-26/', 'IoC digest Dec. 26, 2026', '15,919 indicators', '2026-12-26|Dec 26, 2026|hxxp://115[.]49[.]15[.]225:42563/bin.sh|Mozi'],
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

  test('suggestions mix the kinds', () => {
    const hits = [1, 1, 1, 1, 1, 2].map((kind, i) => ({ kind, i }));

    assert.deepEqual(Array.from(V.suggest(hits, 4), (h) => h.i), [0, 1, 2, 5]);
    assert.deepEqual(Array.from(V.suggest(hits, 6), (h) => h.i), [0, 1, 2, 5, 3, 4]);
  });
});

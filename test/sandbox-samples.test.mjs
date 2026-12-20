import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { build } from '../build.mjs';
import { csvCell, defang, indicatorCsv, loadTi, publicHost, sampleIndicators, sandboxSamples } from '../src/ti.mjs';
import { tiPage } from '../src/pages.mjs';
import { samplePage, sandboxPage, sandboxPages } from '../src/sandbox.mjs';

const FIX = fileURLToPath(new URL('./fixtures/', import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'visi-research-sbx-'));
const read = (dir, path) => readFileSync(join(dir, path), 'utf8');
const A = 'a'.repeat(64);
const E = 'e'.repeat(64);

describe('sandbox sample reports', () => {
  const ti = loadTi(join(FIX, 'ti'));
  const [a, e] = ti.samples.samples;

  test('loads valid samples newest first, one per sha256, and drops the rest', () => {
    assert.deepEqual(ti.samples.samples.map((x) => x.sha256), [A, E]);
    assert.equal(a.family, 'VShell');
    assert.equal(e.family, 'scriptVidar');
    assert.equal(e.verdict, 'unknown');
    assert.deepEqual([a.verdictBy, a.sandboxVerdict, e.verdictBy, e.sandboxVerdict], ['sandbox', null, 'MalwareBazaar', 'clean']);
    assert.equal(a.malscore, 7.5);
    assert.equal(e.malscore, null);
    assert.deepEqual(a.attack, ['T1055', 'T1547.001']);
    assert.equal(a.bazaarUrl, `https://bazaar.abuse.ch/sample/${A}/`);
    assert.ok(!('config' in a), 'the malware config is never kept');
    assert.deepEqual(a.processes, ['<sample> --daemon'], 'control characters out');
    assert.equal(sandboxSamples(null), null);
    assert.equal(sandboxSamples({ samples: [] }), null);
    assert.equal(sandboxSamples({ samples: [{ sha256: 'x' }] }), null);
  });

  test('lab addresses and names never survive, even if the exporter missed them', () => {
    assert.deepEqual(a.network.ips, ['8.8.4.4']);
    assert.deepEqual(a.network.domains, ['c2.example.net']);
    assert.deepEqual(a.network.contacted, ['8.8.4.4:8084']);
    assert.deepEqual(a.network.dns.map((d) => d.request), ['c2.example.net']);
    assert.deepEqual(e.network.urls, [], 'not a URL');
  });

  test('publicHost: IPv6 is parsed whole and URLs by their real hostname', () => {
    for (const v of ['::1', '::', '::ffff:10.0.0.1', '::ffff:a00:1', '2001:db8::1', 'fe80::1', 'fd00::1', 'ff02::1', '[::1]:80', '64:ff9b::a00:1',
      'http://user@10.88.0.2/x', 'http://10.88.0.2./', 'http://0x0a580002/', 'http://173539330/', 'http://[::1]/', 'http://host.visi/', 'http://[zz/', '10.0.0.1:80']) {
      assert.equal(publicHost(v), false, v);
    }
    for (const v of ['2606:4700::1', '[2606:4700::1]:443', 'http://[2606:4700::1]:8080/x', 'http://202.79.169.158:8084/?a=1', '8.8.4.4:8084', 'c2.example.net', 'c2.example.net:8080']) {
      assert.equal(publicHost(v), true, v);
    }
  });

  test('contacted needs ip:port with a public host', () => {
    const base = { sha256: A, date: '2026-12-19' };
    const got = sandboxSamples({ samples: [{ ...base, network: { contacted: ['2606:4700::1', '[2606:4700::1]:443', '8.8.4.4:80', '8.8.4.4', '[fd00::1]:80', '10.0.0.1:80', 'c2.example.net:80'] } }] });
    assert.deepEqual(got.samples[0].network.contacted, ['[2606:4700::1]:443', '8.8.4.4:80']);
  });

  test('defangs URLs, domains and addresses', () => {
    assert.equal(defang('http://c2.example.net:8084/a.php?x=1'), 'hxxp://c2[.]example[.]net:8084/a.php?x=1');
    assert.equal(defang('https://1.2.3.4/'), 'hxxps://1[.]2[.]3[.]4/');
    assert.equal(defang('c2.example.net'), 'c2[.]example[.]net');
    assert.equal(defang('8.8.4.4:8084'), '8[.]8[.]4[.]4:8084');
  });

  test('CSV: raw values, formula cells neutralized, quoting', () => {
    assert.equal(csvCell('=1+1'), "'=1+1");
    assert.equal(csvCell('+x'), "'+x");
    assert.equal(csvCell('-x'), "'-x");
    assert.equal(csvCell('@x'), "'@x");
    assert.equal(csvCell('a,"b"'), '"a,""b"""');
    const csv = indicatorCsv(sampleIndicators(a));
    const lines = csv.trim().split('\r\n');

    assert.equal(lines[0], 'type,value,sha256,family,date');
    assert.ok(lines.includes(`sha256,${A},${A},VShell,2026-12-18`));
    assert.ok(lines.includes(`ip,8.8.4.4,${A},VShell,2026-12-18`));
    assert.ok(lines.includes(`url,"http://c2.example.net:8084/?a=l64&b=""><script>alert(1)</script>",${A},VShell,2026-12-18`));
    assert.ok(lines.includes(`dropped-sha256,${'d'.repeat(64)},${A},VShell,2026-12-18`));
    assert.ok(!csv.includes('hxxp'));
  });

  test('pages escape hostile strings and show indicators defanged', () => {
    const page = String(samplePage(ti.samples, a));

    assert.ok(!page.includes('<script>'));
    assert.ok(page.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(page.includes('hxxp://c2[.]example[.]net:8084/'));
    assert.ok(!page.includes('http://c2.example.net'));
    assert.ok(page.includes('Beacons to &lt;b&gt;a&lt;/b&gt; C2 &quot;server&quot;'));
    assert.ok(page.includes('href="https://attack.mitre.org/techniques/T1547/001/"'));
    assert.ok(page.includes(`<code>${A}</code>`));
    assert.ok(page.includes('MalwareBazaar by abuse.ch'));
    assert.ok(page.includes('TLP:CLEAR'));
    assert.ok(page.includes('VISI does not host the sample'));
    assert.ok(page.includes(`href="/sandbox/${A}/indicators.csv"`));
    assert.ok(!page.includes('must-never-show'));
    const other = String(samplePage(ti.samples, e));

    assert.ok(!other.includes('<script>Vidar'));
    assert.ok(other.includes('C:\\Users\\&lt;user&gt;\\AppData'));
    const index = String(sandboxPage(ti.sandbox, ti.samples));

    assert.match(index, /<section class="ti-section" id="samples"/);
    assert.match(index, /<li><a href="#samples">Samples<\/a><\/li>/);
    assert.match(index, /<section class="ti-section" id="weeks"/, 'the weekly overview stays');
    assert.ok(index.includes(`href="/sandbox/${A}/"`));
    assert.ok(index.includes('data-sb-filters'));
    assert.ok(index.includes('<option value="Windows 11">'));
    assert.ok(index.includes('href="/sandbox/indicators.csv"') && index.includes('href="/sandbox/indicators.json"'));
    assert.ok(index.includes('MalwareBazaar by abuse.ch') && index.includes('VISI does not host the samples'));
    assert.doesNotMatch(index, /·/);
    const tip = String(tiPage(ti));

    assert.ok(tip.includes('href="/sandbox/">See the malware sandbox</a>'));
  });

  test('the section works with only one of the two files', () => {
    const only = String(sandboxPage(null, ti.samples));

    assert.match(only, /id="samples"/);
    assert.doesNotMatch(only, /id="latest"|id="weeks"/);
    assert.deepEqual(sandboxPages(null, ti.samples).filter((p) => p.body).map((p) => p.path), ['sandbox/index.html', `sandbox/${A}/index.html`, `sandbox/${E}/index.html`]);
    assert.deepEqual(sandboxPages(ti.sandbox, null).map((p) => p.path), ['sandbox/index.html']);
    assert.doesNotMatch(String(sandboxPage(ti.sandbox, null)), /id="samples"/);
  });

  describe('build', () => {
    const out = join(tmp, 'full');
    let result;

    before(() => {
      result = build({ detections: join(FIX, 'detections'), ti: join(FIX, 'ti'), out, base: '/research/' });
    });

    test('writes the index, a page per sample and the downloads', () => {
      assert.equal(result.ti.samples, 2);
      for (const p of ['sandbox/index.html', 'sandbox/indicators.csv', 'sandbox/indicators.json', `sandbox/${A}/index.html`, `sandbox/${A}/indicators.csv`, `sandbox/${A}/indicators.json`, `sandbox/${E}/index.html`]) {
        assert.ok(existsSync(join(out, p)), `${p} missing`);
      }
      const all = read(out, 'sandbox/indicators.csv');

      assert.ok(all.includes(`url,'=HYPERLINK`) === false, 'not a URL, dropped');
      assert.ok(all.includes(`sha256,${E},${E},scriptVidar,2026-12-16`));
      const json = JSON.parse(read(out, `sandbox/${A}/indicators.json`));

      assert.ok(json.indicators.some((r) => r.type === 'domain' && r.value === 'c2.example.net'));
      assert.ok(read(out, 'sitemap.xml').includes(`https://visiutrgv.org/research/sandbox/${A}/`));
      assert.ok(read(out, 'sandbox/index.html').includes(`href="/research/sandbox/${A}/"`));
      assert.ok(read(out, 'reports/index.html').includes('href="/research/sandbox/"'));
      assert.ok(read(out, `sandbox/${A}/index.html`).includes('aria-current="page" href="/research/sandbox/"'), 'in the sandbox section');
      assert.ok(!read(out, 'sitemap.xml').includes('indicators.csv'), 'downloads are not pages');
      const ePage = read(out, `sandbox/${E}/index.html`);
      assert.match(ePage, /<span class="muted">per MalwareBazaar<\/span>/);
      assert.match(ePage, /because MalwareBazaar lists it as malware\. The sandbox alone: clean\./);
      assert.doesNotMatch(read(out, `sandbox/${A}/index.html`), /per MalwareBazaar/, 'the sandbox\'s own verdict has no note');
    });

    test('without the samples file: the weekly overview only', () => {
      const dir = join(tmp, 'ti-nosamples');

      mkdirSync(join(dir, 'jekyll', '_data'), { recursive: true });
      writeFileSync(join(dir, 'jekyll', '_data', 'ioc_digests.json'), '[]');
      writeFileSync(join(dir, 'jekyll', '_data', 'sandbox_weekly.json'), read(join(FIX, 'ti', 'jekyll', '_data'), 'sandbox_weekly.json'));
      const o = join(tmp, 'nosamples-out');
      const r = build({ detections: join(FIX, 'detections'), ti: dir, out: o });

      assert.equal(r.ti.samples, 0);
      assert.ok(existsSync(join(o, 'sandbox', 'index.html')), 'the weekly overview');
      assert.ok(!existsSync(join(o, 'sandbox', 'indicators.csv')));
      assert.ok(!existsSync(join(o, 'sandbox', A)));
      assert.doesNotMatch(read(o, 'sandbox/index.html'), /id="samples"/);
      assert.match(read(o, 'reports/index.html'), /From the VISI sandbox/);
    });

    test('only the samples file: the section is built from it', () => {
      const dir = join(tmp, 'ti-onlysamples');

      mkdirSync(join(dir, 'jekyll', '_data'), { recursive: true });
      writeFileSync(join(dir, 'jekyll', '_data', 'ioc_digests.json'), '[]');
      writeFileSync(join(dir, 'jekyll', '_data', 'sandbox_samples.json'), read(join(FIX, 'ti', 'jekyll', '_data'), 'sandbox_samples.json'));
      const o = join(tmp, 'onlysamples-out');
      const r = build({ detections: join(FIX, 'detections'), ti: dir, out: o });

      assert.equal(r.ti.samples, 2);
      assert.ok(existsSync(join(o, 'sandbox', A, 'index.html')));
      assert.match(read(o, 'sandbox/index.html'), /id="samples"/);
      assert.ok(read(o, 'index.html').includes('strip-label">Malware sandbox<'));
      assert.match(read(o, 'reports/index.html'), /2 sample reports so far/);
    });

    test('a broken file warns and builds without the pages', () => {
      const dir = join(tmp, 'ti-badsamples');

      mkdirSync(join(dir, 'jekyll', '_data'), { recursive: true });
      writeFileSync(join(dir, 'jekyll', '_data', 'sandbox_samples.json'), '{ nope');
      const o = join(tmp, 'badsamples-out');
      const r = build({ detections: join(FIX, 'detections'), ti: dir, out: o });

      assert.ok(r.warnings.some((w) => w.includes('sandbox_samples.json')));
      assert.ok(!existsSync(join(o, 'sandbox')));
    });
  });
});

test('URLs lose any user:password and only web or FTP schemes are kept', async () => {
  const { noUserinfo, sandboxSamples } = await import('../src/ti.mjs');
  assert.equal(noUserinfo('http://user:pw@evil.com/x'), 'http://evil.com/x');
  assert.equal(noUserinfo('http://evil.com/x'), 'http://evil.com/x');
  const fixture = JSON.parse(readFileSync(new URL('./fixtures/ti/jekyll/_data/sandbox_samples.json', import.meta.url), 'utf8'));
  const base = { ...fixture.samples[0], network: { ...fixture.samples[0].network, urls: ['http://user:pw@evil.com/', 'javascript://evil.com/%0aalert(1)', 'https://c2.example.net/a'] } };
  const out = sandboxSamples({ samples: [base] });
  const urls = (out.samples ?? out)[0].network.urls;
  assert.deepEqual(urls, ['http://evil.com/', 'https://c2.example.net/a']);
});

test('an address in a URL query string is defanged too', async () => {
  const { defang } = await import('../src/ti.mjs');
  assert.equal(defang('http://202.79.169.158:8084/?a=l64&h=202.79.169.158&p=8084'), 'hxxp://202[.]79[.]169[.]158:8084/?a=l64&h=202[.]79[.]169[.]158&p=8084');
  assert.equal(defang('http://evil.com/x.php?v=1.2'), 'hxxp://evil[.]com/x.php?v=1.2');
});

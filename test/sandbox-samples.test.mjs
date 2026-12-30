import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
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
// A page without the column names a phone shows over each cell.
const cells = (page) => String(page).replace(/ data-label="[^"]*"/g, '').replaceAll('<td class="wrap">', '<td>');

describe('sandbox sample reports', () => {
  const ti = loadTi(join(FIX, 'ti'));
  const [a, e] = ti.samples.samples;

  test('loads valid samples newest first, one per sha256, and drops the rest', () => {
    assert.deepEqual(ti.samples.samples.map((x) => x.sha256), [A, E]);
    assert.equal(a.family, 'VShell');
    assert.equal(e.family, 'scriptVidar');
    assert.equal(e.verdict, 'unknown');
    assert.deepEqual([a.verdictBy, a.sandboxVerdict, e.verdictBy, e.sandboxVerdict], ['sandbox', null, 'MalwareBazaar', null], 'a run never shows that a file is clean');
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

    assert.equal(lines[0], 'type,value,sha256,family,date,sources,confidence');
    assert.ok(lines.includes(`sha256,${A},${A},VShell,2026-12-18,,`));
    assert.ok(lines.includes(`ip,8.8.4.4,${A},VShell,2026-12-18,,`));
    assert.ok(lines.includes(`url,"http://c2.example.net:8084/?a=l64&b=""><script>alert(1)</script>",${A},VShell,2026-12-18,,`));
    assert.ok(lines.includes(`dropped-sha256,${'d'.repeat(64)},${A},VShell,2026-12-18,,`));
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
    assert.ok(page.includes(`<code id="sample-sha256">${A}</code>`));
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
      assert.match(ePage, /<dt>Our verdict<\/dt><dd><span class="pill" data-tone="off">unknown<\/span><\/dd>\s*<dt>MalwareBazaar<\/dt><dd>lists it as malware<\/dd>/);
      assert.match(ePage, /<td>MalwareBazaar<\/td><td><span class="pill" data-tone="bad">malicious<\/span><\/td><td class="wrap">Lists it/);
      assert.match(read(out, 'sandbox/index.html'), /data-verdict="malicious"[\s\S]*data-verdict="unknown"/, 'the list shows and filters our own verdict');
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
      assert.match(read(o, 'reports/index.html'), /<h2 id="sandbox-title">Sandbox<\/h2>/);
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

describe('indicator sources, confidence and related samples', () => {
  const B = 'b'.repeat(64);
  const C = 'c'.repeat(64);
  const ind = (type, value, sources = ['network'], confidence = 'medium', shared_service = false) => ({ type, value, sources, confidence, shared_service });
  const rec = (sha256, network = {}, more = {}) => ({ sha256, date: '2026-12-20', family: 'Vidar', file_type: 'exe', guest: 'Windows 11', network, ...more });
  const page = (doc, sha = A) => {
    const got = sandboxSamples(doc);

    return cells(samplePage(got, got.samples.find((x) => x.sha256 === sha)));
  };
  const network = {
    ips: ['8.8.4.4'], domains: ['c2.example.net', 'steamcommunity.com', 'config-only.example.net', 'pool.example.net'], urls: ['https://t.me/abc'], contacted: ['8.8.4.4:8084'],
    indicators: [
      ind('ip', '8.8.4.4'),
      ind('domain', 'c2.example.net', ['configuration', 'network'], 'high'),
      ind('url', 'https://t.me/abc'),
      ind('domain', 'only.example.net', ['network'], 'low'),
      ind('domain', 'steamcommunity.com', ['network'], 'low', true),
      ind('domain', 'config-only.example.net', ['configuration'], 'high'),
      ind('domain', 'pool.example.net', ['configuration'], 'low', true),
      ind('ip', '10.88.0.2'), ind('domain', 'sandbox.visi.internal'), ind('mutex', 'x'), null, 'text',
    ],
  };

  test('each indicator shows its source and confidence, defanged', () => {
    const p = page({ samples: [rec(A, network)] });

    assert.ok(p.includes('<th scope="col">Source</th><th scope="col">Confidence</th>'));
    assert.ok(p.includes('<code>8[.]8[.]4[.]4</code></td><td>8084</td><td><span class="muted">Not known</span></td><td></td><td>Seen on the network</td><td>Medium</td>'), 'an address is listed once, with the ports it was tried on');
    assert.ok(p.includes('<code>c2[.]example[.]net</code></td><td><span class="muted">Not available</span></td><td>Seen on the network and read from its configuration</td><td>High</td>'));
    assert.ok(p.includes('<code>hxxps://t[.]me/abc</code></td><td>Seen on the network</td><td>Medium</td>'));
    assert.ok(p.includes('<code>only[.]example[.]net</code></td><td><span class="muted">Not available</span></td><td>Seen on the network</td><td>Low</td>'));
    assert.doesNotMatch(p, /10\[\.\]88|visi\[\.\]internal|only\.example\.net|·/);
  });

  test('a service everyone uses is marked, and left out of the downloads and the count', () => {
    const [x] = sandboxSamples({ samples: [rec(A, network)] }).samples;

    assert.match(page({ samples: [rec(A, network)] }), /steamcommunity\[\.\]com<\/code><\/td><td><span class="muted">Not available<\/span><\/td><td>Seen on the network<\/td><td><span class="pill" data-tone="off">Not an indicator<\/span> <span class="muted">a service everyone uses<\/span>/);
    assert.ok(!indicatorCsv(sampleIndicators(x)).includes('steamcommunity'));
    const alone = page({ samples: [rec(A, { indicators: [ind('domain', 'www.ipdeny.com', ['network'], 'low', true)] })] });

    assert.ok(alone.includes('www[.]ipdeny[.]com') && alone.includes('Not an indicator'), 'shown when it is all there is');
    assert.match(page({ samples: [rec(A, { indicators: [ind('domain', 'gangsite.onion', ['network'], 'low', true)] })] }), /a Tor site, listed for reference/);
  });

  test('a control server only read from a configuration says so; a mining pool or ransom site there is never shown', () => {
    const got = sandboxSamples({ samples: [rec(A, network)] });
    const p = page({ samples: [rec(A, network)] });

    assert.ok(p.includes('<code>config-only[.]example[.]net</code></td><td><span class="muted">Not available</span></td><td>Read from its configuration, not seen on the network</td><td>High</td>'));
    assert.ok(p.includes('servers its configuration names that it did not try during the run'));
    assert.ok(!page({ samples: [rec(A, { ips: ['8.8.4.4'], indicators: [ind('ip', '8.8.4.4')] })] }).includes('its configuration names that'));
    assert.ok(indicatorCsv(sampleIndicators(got.samples[0])).includes(`domain,config-only.example.net,${A},Vidar,2026-12-20,configuration,high`));
    for (const f of sandboxPages(null, got)) assert.doesNotMatch(String(f.body ?? f.content), /pool(\[\.\]|\.)example/, f.path);
  });

  test('downloads carry sources and confidence', () => {
    const [x] = sandboxSamples({ samples: [rec(A, network)] }).samples;
    const lines = indicatorCsv(sampleIndicators(x)).trim().split('\r\n');

    assert.ok(lines.includes(`domain,c2.example.net,${A},Vidar,2026-12-20,network;configuration,high`));
    assert.ok(lines.includes(`ip:port,8.8.4.4:8084,${A},Vidar,2026-12-20,network,medium`));
    assert.ok(lines.includes(`sha256,${A},${A},Vidar,2026-12-20,,`));
    const json = JSON.parse(sandboxPages(null, sandboxSamples({ samples: [rec(A, network)] })).find((p) => p.path === 'sandbox/indicators.json').content);

    assert.deepEqual(json.indicators.find((r) => r.value === 'only.example.net'), { type: 'domain', value: 'only.example.net', sha256: A, family: 'Vidar', date: '2026-12-20', sources: ['network'], confidence: 'low' });
  });

  test('pages build when a field is missing', () => {
    const old = page({ samples: [rec(A, { ips: ['8.8.4.4'] })] });

    assert.ok(old.includes('<td>Not recorded</td><td>Not rated</td>'));
    assert.doesNotMatch(old, /id="related"|High: its configuration/);
    const part = page({ samples: [rec(A, { ips: ['8.8.4.4'], indicators: [{ type: 'ip', value: '8.8.4.4', sources: ['network'] }, { type: 'domain', value: 'c2.example.net' }, {}] })], groups: [null, {}, { basis: 'operator' }, { basis: 'code', samples: [A] }] });

    assert.ok(part.includes('<td>Seen on the network</td><td>Not rated</td>'));
    assert.ok(!part.includes('c2[.]example'), 'without a source there is no telling it was seen');
    assert.match(part, /No other sample here shares a control server/);
    assert.match(page({ samples: [{ sha256: A, date: '2026-12-20' }], groups: 'x' }), /<h2 class="section-head" id="hashes-title">Hashes[\s\S]*The run recorded nothing here\./);
  });

  test('related samples: likely the same operator, kept apart from same code only', () => {
    const doc = {
      samples: [rec(A), rec(B), rec(C)],
      groups: [
        { basis: 'operator', samples: [A, B, 'f'.repeat(64)], families: ['Vidar'], shared: ['the same control server', 'the same encryption key', 'c2.example.net', '8.8.4.4', '9'.repeat(32)] },
        { basis: 'code', samples: [A, B, C], families: ['Vidar'], shared: ['identical program code'] },
      ],
    };
    const p = page(doc);
    const [op, code] = p.split('Shared code</h3>');

    assert.ok(op.includes('Operator links</h3><p>Likely the same operator: ') && op.includes(`href="/sandbox/${B}/"`));
    assert.ok(op.includes('Links across the group: the same control server and the same encryption key. The code matches too: identical program code.'));
    assert.ok(!op.split('id="related"')[1].includes(C), 'code alone never reads as the same operator');
    const codeTable = code.split('</table>')[0];

    assert.ok(codeTable.includes(`href="/sandbox/${C}/"`) && !codeTable.includes(`href="/sandbox/${B}/"`), 'each sample is listed once');
    assert.doesNotMatch(p, /ffffffffffff|c2\.example\.net|8\.8\.4\.4|99999999|·/, 'no unpublished sample, no shared value');
    assert.doesNotMatch(page(doc, C), /Operator links|Likely the same operator/);
  });
});

describe('a report with file details, background activity and network owners', () => {
  const run = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Evil';
  const full = {
    sha256: A, date: '2026-12-24', family: 'AsyncRAT', file_type: 'exe', os: 'windows', guest: 'Windows 11', engine: 'CAPEv2', size: 48640, md5: 'b'.repeat(32), malscore: 10, verdict: 'malicious',
    attack: ['T1053.005'],
    signatures: [{ name: 'low_one', description: 'Low one', severity: 1 }, { name: 'high_one', description: 'High one', severity: 3 }],
    network: { ips: ['8.8.4.4'], domains: ['c2.evil.today', 'x.duckdns.org'], contacted: ['8.8.4.4:80', '8.8.4.4:443'], indicators: [] },
    registry_written: [run], processes: ['a.exe'], mutexes: [], files: { written: [], deleted: [], dropped: [] },
    totals: { registry_written: 146, processes: 1, written: 0, deleted: 0, mutexes: 0 }, cut: ['registry_written', 'nope'],
    background: { registry_written: { count: 43, list: ['HKLM\\Perflib<b>'] }, dropped: { count: 1, list: ['WmiApRpl.ini'] }, evil: { count: 1, list: [] }, mutexes: { count: -1 } },
    rules: [{ name: 'win_known_rule', title: 'Known <i>rule</i>', matches: 2 }, { name: 'win_gone', title: 'Gone', matches: 1 }, { name: '../x', title: 'x', matches: 1 }, { name: 'win_none', title: 'n', matches: 0 }],
    details: {
      ssdeep: '3:abc+/:def', tlsh: 'bad', type: 'PE32 <script>', arch: 'x86', compiler: ['.NET v4.0.30319'], signed: true, compiled: '2026-01-02T03:04:05Z', sections_total: 41, imports_total: 2, evil: 'must-never-show',
      sections: [{ name: '.text', size: 10, virtual_size: 20, entropy: 7.9, flags: 'rx' }], imports: [{ library: 'mscoree.dll', count: 2, names: ['_CorExeMain'] }],
      version_info: { ProductName: 'Acme', Evil: 'must-never-show' },
    },
  };
  const doc = {
    samples: [full],
    hosts: {
      '8.8.4.4': { asn: 15169, owner: 'Google <LLC>', country: 'US' }, 'c2.evil.today': { domain: 'evil.today', registered: '2026-03-04', registrar: 'PDR Ltd.', registrant: 'must-never-show' },
      '10.0.0.1': { owner: 'lab' }, 'x.visi.internal': { domain: 'visi.internal' },
    },
  };
  const got = sandboxSamples(doc);
  const rule = (slug, tag) => ({ slug, rule: { title: `Title of ${slug}`, tags: [tag] } });
  const ctx = { rules: [rule('win_known_rule', 'attack.t1059'), rule('win_same_technique', 'attack.t1053.005'), rule('win_other', 'attack.t1003')], techName: (id) => (id === 'T1053.005' ? 'Scheduled Task' : '') };
  const page = cells(samplePage(got, got.samples[0], ctx));
  const tab = (id) => page.split(`<section class="tab-panel" id="${id}"`)[1].split('<section class="tab-panel"')[0];

  test('four tabs that are plain links to sections, and a count for each kind', () => {
    for (const id of ['detection', 'details', 'relations', 'behavior']) assert.ok(page.includes(`<a class="subnav-link" href="#${id}">`) && tab(id), id);
    assert.ok(page.includes('<a href="#registry"><strong>146+</strong> Registry keys</a>'));
    assert.ok(page.includes('<span><strong>0</strong> Mutexes</span>'), 'nothing to link to');
    const ids = [...page.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);

    assert.equal(new Set(ids).size, ids.length, 'every id once');
    for (const [, id] of page.matchAll(/(?:href="#|data-copy="|aria-labelledby=")([^"]+)"/g)) assert.ok(ids.includes(id), `#${id} exists`);
    assert.doesNotMatch(page, /must-never-show|·|<script>|Google <LLC>|<b>|<i>rule/);
  });

  test('our rules: only those we publish, matches apart from rules for the same technique', () => {
    const d = tab('detection');

    assert.ok(d.includes('href="/detections/win_known_rule/">Known &lt;i&gt;rule&lt;/i&gt;</a></td><td>2 events</td>'));
    assert.ok(!d.includes('win_gone') && !d.includes('win_other'));
    assert.ok(d.split('Related rules</h3>')[1].includes('win_same_technique'));
    assert.ok(d.includes('They have not been shown to fire on it.'));
    assert.ok(d.indexOf('High one') < d.indexOf('Low one'), 'the worst signature first');
  });

  test('file details, with a copy button for each hash', () => {
    const d = tab('details');

    for (const want of ['<code id="v-md5">', 'data-copy="v-ssdeep"', 'PE32 &lt;script&gt;', '.NET v4.0.30319', '47.5 KB (48,640 bytes)', 'Carries one, which this report does not check', 'Jan 2, 2026', 'may be packed, encrypted or compressed', '_CorExeMain', 'Acme']) assert.ok(d.includes(want), want);
    assert.ok(!d.includes('TLSH'), 'a value of the wrong shape is left out');
  });

  test('relations: owner, country and registration, or a plain word that there is none', () => {
    const d = tab('relations');

    assert.ok(d.includes('<code>8[.]8[.]4[.]4</code></td><td>80, 443</td><td>Google &lt;LLC&gt; <span class="muted">AS15169</span></td><td>United States</td>'));
    assert.ok(d.includes('<a class="text-link" href="https://db-ip.com">IP Geolocation by DB-IP</a>'), 'DB-IP asks for the link');
    assert.ok(d.includes('Mar 4, 2026 <span class="muted">PDR Ltd.</span><span class="m-sub">for evil[.]today</span>'));
    assert.ok(d.includes('<code>x[.]duckdns[.]org</code></td><td><span class="muted">Not available</span>'));
    assert.equal(got.hosts.size, 2, 'no lab address or name');
    assert.match(d.split('id="dropped"')[1], /None by the sample[\s\S]*1 more by Windows itself[\s\S]*WmiApRpl\.ini/);
  });

  test('behavior: what Windows did by itself is counted and folded away', () => {
    const d = tab('behavior');

    assert.ok(d.includes('<span class="muted">Scheduled Task</span>'));
    assert.match(d, /<summary>43 more by Windows itself <span class="muted">background activity, not the sample’s<\/span><\/summary>/);
    assert.ok(d.indexOf('Run\\Evil') < d.indexOf('Perflib&lt;b&gt;'));
    assert.ok(d.includes('There were more') && d.includes('The first 1 are shown.'));
    assert.ok(!d.includes('id="mutexes"'), 'nothing to show, no heading');
  });
});

test('samples of one family can be listed; each hash stays its own sample', () => {
  const samples = sandboxSamples({ samples: ['Mirai', 'CobaltStrike', 'Mirai', 'CobaltStrikeBeacon'].map((family, i) => ({ sha256: String(i).repeat(64), date: '2026-12-24', os: 'linux', family })) });
  const list = String(sandboxPage(null, samples));

  assert.deepEqual([...list.matchAll(/<option value="([^"]+)">\1 \((\d)\)/g)].map((m) => [m[1], m[2]]), [['Mirai', '2'], ['CobaltStrike', '1'], ['CobaltStrikeBeacon', '1']]);
  assert.equal(list.match(/data-sb-row data-family="Mirai"/g).length, 2);
  assert.match(String(samplePage(samples, samples.samples[0])), /href="\/sandbox\/\?family=[A-Za-z]+#samples"/);
});

test('pictures of the screen: only a sample’s own PNG files, copied beside its report', () => {
  const dir = mkdtempSync(join(tmp, 'screens-'));
  const data = join(dir, 'jekyll', '_data');
  const png = Buffer.concat([Buffer.from('\x89PNG\r\n\x1a\n', 'latin1'), Buffer.from([0, 0, 0, 13]), Buffer.from('IHDR'), Buffer.from([0, 0, 5, 0, 0, 0, 3, 32]), Buffer.alloc(20)]);
  const list = [`${A}-1.png`, `${A}-2.png`, `${E}-1.png`, `../${A}-1.png`, `${A}-3.png`].map((file) => ({ file }));

  mkdirSync(join(data, 'sandbox_screens'), { recursive: true });
  writeFileSync(join(data, 'sandbox_screens', `${A}-1.png`), png);
  writeFileSync(join(data, 'sandbox_screens', `${A}-2.png`), '<svg onload=alert(1)>');
  writeFileSync(join(data, 'sandbox_screens', `${E}-1.png`), png);
  writeFileSync(join(data, 'sandbox_samples.json'), JSON.stringify({ samples: [
    { sha256: A, date: '2026-12-26', os: 'windows', guest: 'Windows 11', screens: { changed: true, list } },
    { sha256: E, date: '2026-12-25', os: 'windows', guest: 'Windows 11', screens: { changed: false, list: [{ file: `${E}-1.png` }] } },
    { sha256: 'c'.repeat(64), date: '2026-12-24', os: 'linux' }] }));
  const { samples } = loadTi(dir);
  const [a, e, c] = samples.samples.map((x) => String(samplePage(samples, x)));

  assert.equal(a.match(/<img src="\/sandbox\/a{64}\/screen-\d\.png" width="1280" height="800"/g).length, 1);
  assert.match(a, /<a href="#screens"><strong>1<\/strong> Screenshots<\/a>/);
  assert.match(e, /Nothing new showed in the pictures taken while it ran/);
  assert.doesNotMatch(c, /Screenshots/);
  const files = sandboxPages(null, samples).filter((p) => p.path.endsWith('.png'));

  assert.deepEqual(files.map((p) => p.path), [`sandbox/${A}/screen-1.png`, `sandbox/${E}/screen-1.png`]);
  assert.ok(files[0].content.equals(png));
});

describe('a report says no more than the run showed', () => {
  const bare = (over) => {
    const got = sandboxSamples({ samples: [{ sha256: A, date: '2026-12-24', contained: true, family: 'X', os: 'windows', engine: 'CAPEv2', ...over }] });

    return cells(samplePage(got, got.samples[0], { rules: [] }));
  };

  test('no containment result, the family and a missing score', () => {
    const p = bare({ network: { ips: ['8.8.4.4'], domains: [], contacted: ['8.8.4.4:80', '1.1.1.1:53'], indicators: [] } });

    assert.doesNotMatch(p, /contained|containment|left the lab|answered inside/i, 'whether a run stayed contained is for VISI only');
    assert.ok(p.includes('Lists it as malware.') && !p.includes('Lists it as X'), 'the family may be our own reading');
    assert.ok(p.includes('The run recorded no score'));
    assert.ok(!p.includes('1[.]1[.]1[.]1'), 'asking a resolver is not contacting a host');
  });

  test('our own verdict and its reasons stand apart from MalwareBazaar\'s listing', () => {
    const p = bare({ verdict: 'malicious', verdict_by: 'MalwareBazaar', sandbox_verdict: 'unknown', malscore: 2.5, assessment: { result: 'did_not_run', ran: false, why: 'Linux could not <start> the file.', reasons: ['The file is packed', 3, ''] } });

    assert.match(p, /<dt>Our verdict<\/dt><dd><span class="pill" data-tone="off">did not run<\/span> <a [^>]*href="#verdicts">Why<\/a><\/dd>\s*<dt>MalwareBazaar<\/dt><dd>lists it as malware<\/dd>/);
    assert.ok(p.includes('Linux could not &lt;start&gt; the file.<ul><li>The file is packed</li><li>3</li></ul>'));
    assert.ok(p.includes('MalwareBazaar’s listing is not part of it. CAPE’s own score was 2.5 of 10.'));
    assert.match(bare({ sandbox_verdict: 'malicious', assessment: { result: 'malicious', why: 'x' } }), /data-tone="bad">malicious<\/span> <a/);
    for (const assessment of [null, 'x', { result: 'clean' }, { result: 'constructor' }, { result: ['malicious'] }]) {
      const old = bare({ verdict: 'malicious', verdict_by: 'MalwareBazaar', sandbox_verdict: 'suspicious', assessment });

      assert.match(old, /<dt>Our verdict<\/dt><dd><span class="pill" data-tone="wait">suspicious<\/span><\/dd>/, 'a run from before it gave reasons');
    }
  });

  test('a rule this site does not publish is not counted, and a count without a list still has its section', () => {
    const p = bare({ rules: [{ name: 'win_gone', title: 'Gone', matches: 1 }], totals: { processes: 5 }, processes: [] });

    assert.ok(p.includes('<strong>0</strong> Our rules'));
    assert.ok(p.includes('href="#processes"') === p.includes('id="processes"'));
    assert.ok(!p.includes('The first 0'));
  });

  test('without a script every section names itself', () => {
    for (const t of ['Detection', 'Details', 'Relations', 'Behavior']) assert.ok(bare({}).includes(`<p class="label tab-title">${t}</p>`), t);
  });
});

describe('feedback on a rule', () => {
  test('both links open a filled-in public issue that warns about private data', async () => {
    const { falsePositiveUrl, workedUrl } = await import('../src/feedback.mjs');

    for (const [url, title] of [[falsePositiveUrl('win_x'), 'False positive: win_x'], [workedUrl('win_x'), 'Worked for me: win_x']]) {
      const u = new URL(url);

      assert.equal(`${u.origin}${u.pathname}`, 'https://github.com/visiutrgv/visi-detections/issues/new');
      assert.equal(u.searchParams.get('title'), title);
      assert.ok(u.searchParams.get('body').includes('https://visiutrgv.org/research/detections/win_x/'));
      assert.match(u.searchParams.get('body'), /^This issue is public\. Leave out hostnames/);
      assert.deepEqual([...u.searchParams.keys()], ['title', 'body'], 'a label would be a 404 for visitors');
    }
  });

  test('every rule page has them', () => {
    const p = read(join(tmp, 'full'), 'index.html') && readdirSync(join(tmp, 'full', 'detections'), { withFileTypes: true }).filter((e) => e.isDirectory());

    assert.ok(p.length);
    for (const e of p) assert.match(read(join(tmp, 'full'), `detections/${e.name}/index.html`), new RegExp(`issues/new\\?title=False\\+positive%3A\\+${e.name}&amp;body=`), e.name);
  });
});

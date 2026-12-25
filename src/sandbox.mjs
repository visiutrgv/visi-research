// The Malware sandbox section (/sandbox/): VISI's detonation lab, from the weekly numbers the
// Control Center worker publishes as _data/sandbox_weekly.json (read by sandboxData in ti.mjs).
//
// and the per-sample reports it publishes as _data/sandbox_samples.json (sandboxSamples in ti.mjs).
// Either file can be missing; the section is built from whichever is there.
//
//   /sandbox/                      the overview: what the lab is, the latest week, week by week,
//                                  families and ATT&CK techniques, and every sample (sandboxPage)
//   /sandbox/indicators.csv|json   every sample's indicators, raw
//   /sandbox/<sha256>/             one detonated sample's report (samplePage, at sampleHref)
//   /sandbox/<sha256>/indicators.csv|json
//
// What is public (VISI's decision of 2026-12-19): hashes, verdicts, ATT&CK techniques, signatures,
// network indicators (defanged on pages, raw only in the downloads), files, registry keys, mutexes
// and processes. Each network indicator says where it came from and how sure that is, and samples that
// share a server, a key or code link to each other. Control servers only read from a sample's
// configuration are public too (2026-12-24), and say so. Never the sample itself, screenshots, the rest of a malware config or credentials. Samples
// come from MalwareBazaar by abuse.ch, which is credited; VISI does not host them.

import { apDay } from './score.mjs';
import { day, html, num, plural, raw } from './html.mjs';
import { articleHero, codeBlock, icon, pageHero, REPORTS, SANDBOX, SANDBOX_LABEL, sheet } from './layout.mjs';
import { fileGroup, statStrip } from './pages.mjs';
import { defang, indicatorCount, indicatorCsv, sampleIndicators, sharedServices } from './ti.mjs';

/** A sample's id in its URL: the SHA-256 of the file, lowercase hex. */
export const isSampleId = (id) => typeof id === 'string' && /^[0-9a-f]{64}$/.test(id);

/** Where one detonated sample's page lives, or null for an id that is not a SHA-256. */
export const sampleHref = (id) => (isSampleId(id) ? `${SANDBOX}${id}/` : null);

const attackUrl = (id) => {
  const [base, sub] = id.split('.');

  return `https://attack.mitre.org/techniques/${base}/${sub ? `${sub}/` : ''}`;
};

const weekOf = (w) => (w.from ? `${apDay(w.from)} to ${apDay(w.week)}` : `Week to ${apDay(w.week)}`);
const fams = (w, n) => (w.families.length ? w.families.slice(0, n).map((f) => `${f.name} (${num(f.count)})`).join(', ') : 'Not named');
const ttp = (t) => html`<a class="text-link" href="${attackUrl(t.id)}">${t.id}</a> (${num(t.count)})`;

/** The first day the shown weeks cover. */
export const sandboxSince = (sb) => sb.weeks.at(-1).from ?? sb.weeks.at(-1).week;

/** The short note Reports and feeds keeps where the sandbox section used to be (#sandbox). */
export function sandboxPointer(sb, samples = null) {
  const what = sb
    ? `${num(sb.runs)} ${sb.runs === 1 ? 'sample' : 'samples'} from ${num(sb.families)} ${sb.families === 1 ? 'family' : 'families'} since ${apDay(sandboxSince(sb))}. The weekly numbers, families and ATT&amp;CK techniques now have their own section`
    : `${plural(samples.samples.length, 'sample report')} so far, each with its indicators. They have their own section`;

  return html`<section class="ti-section" id="sandbox" aria-labelledby="sandbox-title">
<div class="ti-head"><h2 id="sandbox-title">From the VISI sandbox</h2><span class="label">TLP:CLEAR</span></div>
<p>Every week VISI detonates public malware samples in a sealed lab with no internet. ${raw(what)}. <a class="text-link" href="${SANDBOX}">See the ${SANDBOX_LABEL.toLowerCase()}</a>.</p>
</section>`;
}

/** The sandbox overview: what the lab is, the latest week, week by week, families and techniques. */
export function sandboxPage(sb, samples = null) {
  const latest = sb?.weeks[0];
  const toc = [
    ['overview', 'Overview'],
    sb ? ['latest', 'The latest week'] : null,
    sb?.weeks.length > 1 ? ['weeks', 'Week by week'] : null,
    samples ? ['samples', 'Samples'] : null,
    sb?.familyTotals.length ? ['families', 'Families'] : null,
    sb?.techniqueTotals.length ? ['techniques', 'ATT&CK techniques'] : null,
  ].filter(Boolean);

  const main = html`<section class="ti-section" id="overview" aria-labelledby="overview-title">
<div class="ti-head"><h2 id="overview-title">Overview</h2><span class="label">TLP:CLEAR</span></div>
<p>Every week VISI detonates public samples from MalwareBazaar's most reported families in a sealed lab with no internet: a Windows 11 guest under CAPEv2, and a Debian guest that records Sysmon for Linux and auditd. Whatever a sample tries to reach is answered inside the lab, so nothing it does leaves it. Each run is approved by an analyst, or started by the daily pick under the owner's standing policy (at most 10 a day).${sb ? html` Weeks run Tuesday to Monday, like the <a class="text-link" href="${REPORTS}#weekly-reports">weekly report</a>.` : ''}</p>
${sb ? statStrip([
  [num(sb.runs), `Samples detonated since ${apDay(sandboxSince(sb))}`],
  [num(sb.families), 'Malware families'],
  [`${num(sb.contained)} of ${num(sb.runs)}`, 'Runs that stayed contained'],
  [num(latest.detonations), `Samples in the week to ${apDay(latest.week)}`],
]) : ''}
<p class="note">Samples from <a class="text-link" href="https://bazaar.abuse.ch/">MalwareBazaar by abuse.ch</a>. VISI does not host the samples: this section never offers a sample to download, only what it did and its indicators.</p>
</section>
${sb ? html`<section class="ti-section" id="latest" aria-labelledby="latest-title">
<div class="ti-head"><h2 id="latest-title">The week to ${apDay(latest.week)}</h2></div>
<p>${num(latest.detonations)} ${latest.detonations === 1 ? 'sample' : 'samples'}${latest.windows || latest.linux ? ` (${[latest.windows ? `${num(latest.windows)} on Windows` : '', latest.linux ? `${num(latest.linux)} on Linux` : ''].filter(Boolean).join(', ')})` : ''}. Families: ${fams(latest, 15)}.${latest.fileTypes.length ? ` File types: ${latest.fileTypes.map((f) => `${f.type} (${num(f.count)})`).join(', ')}.` : ''}</p>
${latest.techniques.length ? html`<p>ATT&amp;CK techniques seen: ${latest.techniques.map((t, i) => html`${i ? ', ' : ''}${ttp(t)}`)}.</p>` : ''}
</section>` : ''}
${sb?.weeks.length > 1 ? html`<section class="ti-section" id="weeks" aria-labelledby="weeks-title">
<div class="ti-head"><h2 id="weeks-title">Week by week</h2></div>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Week</th><th scope="col">Samples</th><th scope="col">Windows</th><th scope="col">Linux</th><th scope="col">Contained</th><th scope="col">Families</th></tr></thead><tbody>${sb.weeks.map(
  (w) => html`<tr><td class="nowrap">${weekOf(w)}</td><td>${num(w.detonations)}</td><td>${num(w.windows)}</td><td>${num(w.linux)}</td><td>${num(w.contained)}</td><td class="wrap">${fams(w, 5)}</td></tr>`,
)}</tbody></table></div>
</section>` : ''}
${samples ? samplesSection(samples) : ''}
${sb?.familyTotals.length ? html`<section class="ti-section" id="families" aria-labelledby="families-title">
<div class="ti-head"><h2 id="families-title">Families</h2></div>
<p>The malware families detonated since ${apDay(sandboxSince(sb))}, by number of samples, as MalwareBazaar tags them.</p>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Family</th><th scope="col">Samples</th><th scope="col">Weeks seen</th></tr></thead><tbody>${sb.familyTotals.map(
  (f) => html`<tr><td>${f.name}</td><td>${num(f.count)}</td><td>${num(f.weeks)}</td></tr>`,
)}</tbody></table></div>
</section>` : ''}
${sb?.techniqueTotals.length ? html`<section class="ti-section" id="techniques" aria-labelledby="techniques-title">
<div class="ti-head"><h2 id="techniques-title">ATT&amp;CK techniques</h2></div>
<p>The ATT&amp;CK techniques the sandbox saw samples use, by number of runs.</p>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Technique</th><th scope="col">Runs</th><th scope="col">Weeks seen</th></tr></thead><tbody>${sb.techniqueTotals.map(
  (t) => html`<tr><td><a class="text-link" href="${attackUrl(t.id)}">${t.id}</a></td><td>${num(t.count)}</td><td>${num(t.weeks)}</td></tr>`,
)}</tbody></table></div>
</section>` : ''}`;

  return html`${pageHero({
    title: SANDBOX_LABEL,
    blurb: 'Public malware samples detonated every week in a sealed lab with no internet: how many, which families, the ATT&CK techniques they used and what each sample did. TLP:CLEAR, free to share.',
    actions: [
      samples ? { href: '#samples', label: 'Browse samples' } : sb.weeks.length > 1 ? { href: '#weeks', label: 'Week by week' } : { href: '#latest', label: 'The latest week' },
      samples ? { href: `${SANDBOX}indicators.csv`, label: 'All indicators (CSV)', icon: 'download', kind: 'ghost' } : { href: `${REPORTS}#weekly-reports`, label: 'Weekly reports', kind: 'ghost' },
    ],
    current: SANDBOX,
  })}
${sheet(html`<div class="article-layout ti-layout"><aside class="toc"><h2>On this page</h2><ul>${toc.map(([id, label]) => html`<li><a href="#${id}">${label}</a></li>`)}</ul></aside><div class="article-main">${main}</div></div>`)}`;
}

/* ------------------------------------------------------------ samples */

const sampleName = (x) => `${x.family || 'Unnamed family'} ${x.fileType ? `${x.fileType} ` : ''}${x.sha256.slice(0, 12)}`;
const VERDICT_TONE = { malicious: 'bad', suspicious: 'wait', clean: 'ok', unknown: 'off' };
const byBazaar = (x) => x.verdictBy === 'MalwareBazaar';
// A verdict from MalwareBazaar's listing carries no score of ours: the score is the sandbox's, shown in the facts.
const verdictPill = (x) => html`<span class="pill" data-tone="${VERDICT_TONE[x.verdict]}">${x.verdict}${x.malscore !== null && !byBazaar(x) ? ` ${x.malscore}/10` : ''}</span>`;
const verdictSource = (x) => (byBazaar(x) ? html` <span class="muted">per MalwareBazaar</span>` : '');
const containedPill = (x) => html`<span class="pill" data-tone="${x.contained ? 'ok' : 'bad'}">${x.contained ? 'Contained' : 'Not shown contained'}</span>`;
const dlLink = (href, text) => html`<a class="dl" href="${href}" download>${icon('download', 13)}${text}</a>`;
const codeList = (lines) => (lines.length ? codeBlock(lines.join('\n')) : '');

/** The overview's Samples section: every sample report, searchable, with all the indicators to download. */
export function samplesSection(samples) {
  const list = samples.samples;
  const guests = [...new Set(list.map((x) => x.guest).filter(Boolean))].sort();

  return html`<section class="ti-section" id="samples" aria-labelledby="samples-title">
<div class="ti-head"><h2 id="samples-title">Samples</h2><span class="label">TLP:CLEAR</span></div>
<p>Each report shows what one sample did in the lab: the ATT&amp;CK techniques and signatures it matched, where it tried to connect, the files and registry keys it wrote and the processes it started. Indicators on these pages are defanged (hxxp://, [.]); the downloads have the raw values, with each one’s source and confidence. No samples can be downloaded here.</p>
<p class="downloads-row">${dlLink(`${SANDBOX}indicators.csv`, 'All indicators (CSV)')}${dlLink(`${SANDBOX}indicators.json`, 'All indicators (JSON)')}</p>
<form class="ti-filters" role="search" data-sb-filters hidden>
<label class="ti-search"><span class="visually-hidden">Search samples</span>${icon('search', 16)}<input type="search" name="q" placeholder="Search, e.g. a family, a hash or a date" autocomplete="off"></label>
<label><span class="visually-hidden">Guest</span><select name="guest"><option value="">All guests</option>${guests.map((g) => html`<option value="${g}">${g}</option>`)}</select></label>
<label><span class="visually-hidden">Verdict</span><select name="verdict"><option value="">All verdicts</option>${['malicious', 'suspicious', 'clean', 'unknown'].filter((v) => list.some((x) => x.verdict === v)).map((v) => html`<option value="${v}">${v}</option>`)}</select></label>
</form>
<div class="count-row"><p class="meta-count" data-sb-count aria-live="polite">${plural(list.length, 'sample')}, newest first</p><button type="button" class="btn btn-small" data-sb-clear hidden>Clear filters</button></div>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Date</th><th scope="col">Sample</th><th scope="col">File type</th><th scope="col">Guest</th><th scope="col">Verdict</th><th scope="col">Indicators</th><th scope="col">Contained</th></tr></thead><tbody>${list.map(
  (x) => html`<tr data-sb-row data-guest="${x.guest}" data-verdict="${x.verdict}" data-search="${`${x.family} ${x.sha256} ${x.sha1} ${x.md5} ${x.fileType} ${x.guest} ${x.verdict} ${x.date} ${day(x.date)} ${x.attack.join(' ')}`.toLowerCase()}"><td class="nowrap">${day(x.date)}</td><td class="wrap"><a class="text-link" href="${sampleHref(x.sha256)}">${x.family || 'Unnamed family'}</a> <code>${x.sha256.slice(0, 12)}</code></td><td>${x.fileType}</td><td>${x.guest}</td><td>${verdictPill(x)}${verdictSource(x)}</td><td>${num(indicatorCount(x))}</td><td>${x.contained ? 'Yes' : 'No'}</td></tr>`,
)}</tbody></table></div>
<p class="empty" data-sb-empty hidden>Nothing matches that search. Try a malware family, a hash or a date.</p>
</section>`;
}

const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const listed = (xs) => (xs.length > 1 ? `${xs.slice(0, -1).join(', ')} and ${xs.at(-1)}` : xs.join(''));

const configOnly = (r) => r.sources.includes('configuration') && !r.sources.includes('network');

/** Where an indicator came from, in words. */
const sourceText = (r) => (r.type === 'dropped-sha256' ? 'A file the sample dropped'
  : r.sources.length > 1 ? 'Seen on the network and read from its configuration'
  : r.sources.includes('configuration') ? 'Read from its configuration, not seen on the network'
  : r.sources.includes('network') ? 'Seen on the network' : 'Not recorded');

// An onion site is flagged with the shared services, but it is somebody's own: only the reason differs.
const notIndicator = (r) => html`<span class="pill" data-tone="off">Not an indicator</span> <span class="muted">${/\.onion$/i.test(r.value) ? 'a Tor site, listed for reference' : 'a service everyone uses'}</span>`;

/** The Network section's table: every indicator with its source and confidence, then the shared services. */
function indicatorTable(rows, services) {
  if (!rows.length && !services.length) return '';
  const row = (r, confidence) => html`<tr><td>${r.type}</td><td class="wrap"><code>${r.type === 'dropped-sha256' ? r.value : defang(r.value)}</code></td><td${r.sources.includes('configuration') ? '' : raw(' class="nowrap"')}>${sourceText(r)}</td><td>${confidence}</td></tr>`;

  return html`<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Type</th><th scope="col">Indicator</th><th scope="col">Source</th><th scope="col">Confidence</th></tr></thead><tbody>${rows.map((r) => row(r, r.confidence ? cap(r.confidence) : 'Not rated'))}${services.map((r) => row(r, notIndicator(r)))}</tbody></table></div>
${rows.some((r) => r.confidence) ? html`<p class="note">High: its configuration names it as a server, or two sources agree. Medium: the sample tried to reach it during the run, or its configuration mentions it. Low: little more than a name it looked up.</p>` : ''}`;
}

/** Samples related to this one: likely the same operator, kept apart from those that only share code. */
function relatedSamples(samples, x) {
  if (!samples.groups) return '';
  const group = (basis) => {
    const mine = samples.groups.filter((g) => g.basis === basis && g.samples.includes(x.sha256));
    const ids = new Set(mine.flatMap((g) => g.samples));

    return { others: samples.samples.filter((s) => s !== x && ids.has(s.sha256)), shared: [...new Set(mine.flatMap((g) => g.shared))] };
  };
  const operator = group('operator');
  const code = group('code');
  const both = code.others.filter((s) => operator.others.includes(s));
  const codeOnly = code.others.filter((s) => !both.includes(s));
  const links = (shared) => (shared.length ? ` Links across the group: ${listed(shared)}.` : '');
  const table = (list) => html`<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Date</th><th scope="col">Sample</th><th scope="col">File type</th><th scope="col">Guest</th></tr></thead><tbody>${list.map(
    (s) => html`<tr><td class="nowrap">${day(s.date)}</td><td class="wrap"><a class="text-link" href="${sampleHref(s.sha256)}">${s.family || 'Unnamed family'}</a> <code>${s.sha256.slice(0, 12)}</code></td><td>${s.fileType}</td><td>${s.guest}</td></tr>`,
  )}</tbody></table></div>`;

  if (!operator.others.length && !codeOnly.length) return html`<p>No other sample here shares a control server, a key, a campaign or code with this one.</p>`;

  return html`${operator.others.length ? html`<h3 class="sub-head">Likely the same operator</h3><p>These share something one operator usually keeps to itself.${links(operator.shared)}${both.length ? ` ${both.length === operator.others.length ? 'The code matches too' : 'For some, the code matches too'}${code.shared.length ? `: ${listed(code.shared)}` : ''}.` : ''}</p>${table(operator.others)}` : ''}
${codeOnly.length ? html`<h3 class="sub-head">Same code only</h3><p>The same program or builder, which different people may use, so this does not point to one operator.${links(code.shared)}</p>${table(codeOnly)}` : ''}`;
}

/** /sandbox/<sha256>/: one sample's report. */
export function samplePage(samples, x) {
  const all = samples.samples;
  const i = all.indexOf(x);
  const newer = i > 0 ? all[i - 1] : null;
  const older = i >= 0 && i < all.length - 1 ? all[i + 1] : null;
  const net = x.network;
  const href = sampleHref(x.sha256);
  const rows = sampleIndicators(x).filter((r) => !['sha256', 'sha1', 'md5'].includes(r.type));
  const services = sharedServices(x);
  const ttpLink = (id) => html`<a class="text-link" href="${attackUrl(id)}">${id}</a>`;
  const section = (id, title, body) => (body ? html`<section class="panel" id="${id}"><h2 class="section-head">${title}</h2>${body}</section>` : '');

  return html`${articleHero({
    trail: [[SANDBOX, SANDBOX_LABEL], [null, x.sha256.slice(0, 12)]],
    meta: [{ label: 'Sandbox report' }, { label: 'TLP:CLEAR', tone: 'off' }, { icon: 'shield', text: x.guest || x.os }, { icon: 'calendar', text: day(x.date) }],
    title: sampleName(x),
    lede: `${x.family ? `A ${x.family} sample` : 'A sample'} from MalwareBazaar, detonated ${x.runs === 1 ? 'once' : `${num(x.runs)} times`} in VISI’s sealed lab${x.engine ? ` (${x.engine})` : ''}. Nothing it did left the lab.`,
    after: html`<div class="btn-row"><a class="btn btn-white" href="${x.bazaarUrl}"><span class="btn-label">The sample on MalwareBazaar</span>${icon('arrow', 14)}</a><a class="btn btn-ghost" href="${SANDBOX}#samples"><span class="btn-label">All samples</span>${icon('search', 14)}</a></div>`,
    media: html`<div class="verdict files-box"><p class="kicker">Verdict</p><p>${verdictPill(x)}${verdictSource(x)} ${containedPill(x)}</p>${fileGroup(null, 'Indicators', 'Raw values, not defanged: handle with care.', [
      { href: `${href}indicators.csv`, label: 'CSV' },
      { href: `${href}indicators.json`, label: 'JSON' },
    ])}</div>`,
  })}
${sheet(html`<div class="ti-item">
<section class="panel"><h2 class="section-head">The sample</h2><dl class="facts">
<dt>SHA-256</dt><dd><code>${x.sha256}</code></dd>
${x.sha1 ? html`<dt>SHA-1</dt><dd><code>${x.sha1}</code></dd>` : ''}
${x.md5 ? html`<dt>MD5</dt><dd><code>${x.md5}</code></dd>` : ''}
<dt>Family</dt><dd>${x.family || 'Not named'}</dd>
${x.fileType ? html`<dt>File type</dt><dd>${x.fileType}</dd>` : ''}
${x.size !== null ? html`<dt>Size</dt><dd>${plural(x.size, 'byte')}</dd>` : ''}
<dt>Guest</dt><dd>${[x.guest, x.engine].filter(Boolean).join(' under ') || x.os}</dd>
<dt>Latest run</dt><dd>${day(x.date)}</dd>
<dt>Runs</dt><dd>${num(x.runs)}</dd>
<dt>Verdict</dt><dd>${byBazaar(x)
  ? `${x.verdict}, because MalwareBazaar lists it as malware. The sandbox alone: ${x.sandboxVerdict ?? 'unknown'}${x.malscore !== null ? `, score ${x.malscore} of 10` : ''}.`
  : `${x.verdict}${x.malscore !== null ? `, score ${x.malscore} of 10` : ''}`}</dd>
<dt>Contained</dt><dd>${x.contained ? 'Yes: every packet stayed inside the lab' : 'Not shown: the run did not record both containment checks'}</dd>
</dl>
<p class="note">Sample from <a class="text-link" href="${x.bazaarUrl}">MalwareBazaar by abuse.ch</a>. VISI does not host the sample or anything it stole. TLP:CLEAR, free to share.</p></section>
${section('attack', 'ATT&CK techniques', x.attack.length ? html`<p>${x.attack.map((t, n) => html`${n ? ', ' : ''}${ttpLink(t)}`)}</p>` : '')}
${section('signatures', 'Signatures', x.signatures.length ? html`<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Signature</th><th scope="col">Description</th><th scope="col">Severity</th></tr></thead><tbody>${x.signatures.map((g) => html`<tr><td>${g.name}</td><td class="wrap">${g.description}</td><td>${g.severity ?? ''}</td></tr>`)}</tbody></table></div>` : '')}
${section('network', 'Network', rows.length || services.length || net.http.length || net.dns.length ? html`<p>Where the sample tried to connect${rows.some(configOnly) ? ', and servers its configuration names that it did not try during the run' : ''}. Every connection was answered inside the lab. Shown defanged; the downloads above have the raw values${services.length ? ', without the services marked as not an indicator' : ''}.</p>
${indicatorTable(rows, services)}
${net.http.length ? html`<h3 class="sub-head">HTTP requests</h3>${codeList(net.http.map((h) => `${h.method || 'GET'} ${defang(`http://${h.host}${h.uri}`).slice(7)}`))}` : ''}
${net.dns.length ? html`<h3 class="sub-head">DNS lookups</h3>${codeList(net.dns.map((d) => `${d.type || 'A'} ${defang(d.request)}`))}` : ''}
${net.contacted.length ? html`<h3 class="sub-head">Contacted</h3>${codeList(net.contacted.map(defang))}` : ''}` : '')}
${section('related', 'Related samples', relatedSamples(samples, x))}
${section('files', 'Files', x.files.dropped.length || x.files.written.length || x.files.deleted.length ? html`${x.files.dropped.length ? html`<h3 class="sub-head">Dropped</h3><div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Name</th><th scope="col">Type</th><th scope="col">Size</th><th scope="col">SHA-256</th></tr></thead><tbody>${x.files.dropped.map((f) => html`<tr><td class="wrap">${f.name}</td><td class="wrap">${f.type}</td><td>${f.size !== null ? num(f.size) : ''}</td><td><code>${f.sha256}</code></td></tr>`)}</tbody></table></div>` : ''}
${x.files.written.length ? html`<h3 class="sub-head">Written</h3>${codeList(x.files.written)}` : ''}
${x.files.deleted.length ? html`<h3 class="sub-head">Deleted</h3>${codeList(x.files.deleted)}` : ''}` : '')}
${section('registry', 'Registry keys written', codeList(x.registry))}
${section('mutexes', 'Mutexes', codeList(x.mutexes))}
${section('processes', 'Processes', codeList(x.processes))}
<nav class="item-nav" aria-label="Other samples">${newer ? html`<a class="btn btn-ghost" href="${sampleHref(newer.sha256)}"><span class="btn-label">Newer: ${sampleName(newer)}</span></a>` : ''}${older ? html`<a class="btn btn-ghost" href="${sampleHref(older.sha256)}"><span class="btn-label">Older: ${sampleName(older)}</span></a>` : ''}<a class="btn btn-ghost" href="${SANDBOX}#samples">${icon('search', 14)}<span class="btn-label">All samples</span></a></nav>
</div>`)}`;
}

const indicatorJson = (samples, rows) => `${JSON.stringify({ generated: samples.generated, source: "Public MalwareBazaar samples detonated in VISI's sealed sandbox. VISI does not host the samples. TLP:CLEAR.", indicators: rows }, null, 1)}\n`;

/**
 * Every page of the section, for the build to write: [{ path, title, body, description }] for pages
 * (in the sitemap) and [{ path, content }] for the indicator downloads. Either input can be null.
 */
export function sandboxPages(sb, samples = null) {
  if (!sb && !samples) return [];

  const pages = [
    {
      path: 'sandbox/index.html',
      title: SANDBOX_LABEL,
      body: sandboxPage(sb, samples),
      description: 'Public malware samples VISI detonates every week in a sealed lab: counts, families, ATT&CK techniques and a report per sample. TLP:CLEAR.',
    },
  ];

  if (samples) {
    const everything = samples.samples.flatMap(sampleIndicators);

    pages.push({ path: 'sandbox/indicators.csv', content: indicatorCsv(everything) }, { path: 'sandbox/indicators.json', content: indicatorJson(samples, everything) });
    for (const x of samples.samples) {
      const rows = sampleIndicators(x);
      const dir = sampleHref(x.sha256).slice(1);

      pages.push(
        {
          path: `${dir}index.html`,
          title: `${x.family || 'Sample'} ${x.sha256.slice(0, 12)}`,
          body: samplePage(samples, x),
          description: `What ${x.family ? `a ${x.family} sample` : 'a MalwareBazaar sample'} did in VISI's sealed sandbox: techniques, network indicators, files and processes.`,
        },
        { path: `${dir}indicators.csv`, content: indicatorCsv(rows) },
        { path: `${dir}indicators.json`, content: indicatorJson(samples, rows) },
      );
    }
  }

  return pages;
}

// One detonated sample's report, /sandbox/<sha256>/: a summary, a row of counts, then four tabs.
//
//   Detection   our rules that fired on this sample's telemetry, verdicts, the sandbox's signatures
//   Details     what the file is: hashes, type, compiler, sections, imports
//   Relations   addresses (network owner, country), domains (registration), URLs, dropped files, related samples
//   Behavior    pictures of the screen, ATT&CK techniques, requests, processes, files, registry keys and mutexes
//
// The tabs are plain links to sections until site.js turns them into tabs, so the page reads whole without it.
// What Windows does by itself while a sample runs is counted and folded away under what the sample did.

import { day, html, num, plural, raw } from './html.mjs';
import { FEEDBACK_NOTE, feedbackLinks } from './feedback.mjs';
import { articleHero, codeBlock, icon, SANDBOX, SANDBOX_LABEL, sheet } from './layout.mjs';
import { fileGroup, techniques } from './pages.mjs';
import { addressOf, defang, sampleIndicators, sharedServices } from './ti.mjs';

/** A sample's id in its URL: the SHA-256 of the file, lowercase hex. */
export const isSampleId = (id) => typeof id === 'string' && /^[0-9a-f]{64}$/.test(id);

/** Where one detonated sample's page lives, or null for an id that is not a SHA-256. */
export const sampleHref = (id) => (isSampleId(id) ? `${SANDBOX}${id}/` : null);

export const attackUrl = (id) => {
  const [base, sub] = id.split('.');

  return `https://attack.mitre.org/techniques/${base}/${sub ? `${sub}/` : ''}`;
};

export const sampleName = (x) => `${x.family || 'Unnamed family'} ${x.fileType ? `${x.fileType} ` : ''}${x.sha256.slice(0, 12)}`;
const VERDICT_TONE = { malicious: 'bad', suspicious: 'wait', clean: 'ok', unknown: 'off' };
const byBazaar = (x) => x.verdictBy === 'MalwareBazaar';
// A verdict from MalwareBazaar's listing carries no score of ours: the score is the sandbox's, shown beside it.
export const verdictPill = (x) => html`<span class="pill" data-tone="${VERDICT_TONE[x.verdict]}">${x.verdict}${x.malscore !== null && !byBazaar(x) ? ` ${x.malscore}/10` : ''}</span>`;
export const verdictSource = (x) => (byBazaar(x) ? html` <span class="muted">per MalwareBazaar</span>` : '');

const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const listed = (xs) => (xs.length > 1 ? `${xs.slice(0, -1).join(', ')} and ${xs.at(-1)}` : xs.join(''));
const codeList = (lines, label = 'Copy') => (lines.length ? codeBlock(lines.join('\n'), { label, tall: lines.length > 20 }) : '');
const copyButton = (id, what, label = 'Copy') => html`<button type="button" class="btn btn-small copy-inline" data-copy="${id}" hidden>${label}<span class="visually-hidden"> ${what}</span></button>`;
/** A value with its own copy button. */
const copyable = (id, value, what) => html`<span class="copy-row"><code id="${id}">${value}</code>${copyButton(id, what)}</span>`;
const wrap = (value) => ({ value, wrap: true });
/** A table; each row is a list of cells. `cards`: on a phone each row becomes a card, its values under their column's name. */
const table = (head, rows, { cards = false } = {}) => html`<div class="table-wrap"><table class="machines${cards ? ' cards' : ''}"><thead><tr>${head.map((h) => html`<th scope="col">${h}</th>`)}</tr></thead><tbody>${rows.map(
  (cells) => html`<tr>${cells.map((c, i) => html`<td${c?.wrap ? raw(' class="wrap"') : ''}${cards ? html` data-label="${head[i]}"` : ''}>${c?.wrap ? c.value : c}</td>`)}</tr>`,
)}</tbody></table></div>`;

/** A titled block in a tab, with its count; nothing when it has no body. */
const block = (id, title, body, count = null) => (body ? html`<section class="panel" id="${id}" aria-labelledby="${id}-title"><h2 class="section-head" id="${id}-title">${title}${count === null ? '' : html`<span class="count">${count}</span>`}</h2>${body}</section>` : '');

/** Label and value rows, without the empty ones. */
const facts = (rows) => {
  const some = rows.filter(([, v]) => v !== null && v !== undefined && v !== '');

  return some.length ? html`<dl class="facts">${some.map(([k, v]) => html`<dt>${k}</dt><dd>${v}</dd>`)}</dl>` : '';
};

const bytes = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(2)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : null);
const size = (n) => (n === null ? null : bytes(n) ? `${bytes(n)} (${plural(n, 'byte')})` : plural(n, 'byte'));

/* ------------------------------------------------------------ detection */

const severity = (n) => (n === null ? '' : html`<span class="pill" data-tone="${n >= 3 ? 'bad' : n === 2 ? 'wait' : 'off'}">${n >= 3 ? 'High' : n === 2 ? 'Medium' : 'Low'}</span>`);

/** The rules that fired on it and that this site publishes. */
const firedRules = (x, ctx) => x.rules.filter((f) => (ctx.rules ?? []).some((r) => r.slug === f.name));

function ourRules(x, ctx) {
  const fired = firedRules(x, ctx);
  const names = new Set(fired.map((r) => r.name));
  const related = (ctx.rules ?? [])
    .filter((r) => !names.has(r.slug))
    .map((r) => ({ r, ids: techniques(r.rule).map((t) => t.id).filter((id) => x.attack.includes(id)) }))
    .filter((y) => y.ids.length);
  const link = (slug, title) => html`<a class="text-link" href="/detections/${slug}/">${title || slug}</a>`;

  if (!fired.length && !related.length) return html`<p class="muted">None of our published rules is recorded as firing on this sample. A rule is only listed here once it has been run over this sample’s own telemetry.</p>`;

  return html`${fired.length ? html`${table(['Rule', 'Matches', 'Your feedback'], fired.map((r) => [wrap(link(r.name, r.title)), plural(r.matches, 'event'), feedbackLinks(r.name, { compact: true })]), { cards: true })}
<p class="note">Run over this sample’s own telemetry. ${FEEDBACK_NOTE}</p>` : html`<p class="muted">None of our published rules is recorded as firing on this sample.</p>`}
${related.length ? html`<h3 class="sub-head">Rules for the same techniques</h3><p>These cover a technique this sample used. They have not been shown to fire on it.</p><ul class="chip-list">${related.map(({ r, ids }) => html`<li>${link(r.slug, r.rule.title)} <span class="muted">${ids.join(', ')}</span></li>`)}</ul>` : ''}`;
}

function detectionTab(x, ctx) {
  const ours = byBazaar(x) ? x.sandboxVerdict ?? 'unknown' : x.verdict;
  const signatures = [...x.signatures].sort((a, b) => (b.severity ?? 0) - (a.severity ?? 0));

  return html`${block('rules', 'Our rules on this sample', ourRules(x, ctx))}
${block('verdicts', 'Verdicts', table(['Source', 'Verdict', 'Why'], [
    ['MalwareBazaar', html`<span class="pill" data-tone="bad">malicious</span>`, wrap(html`Lists it as malware. <a class="text-link" href="${x.bazaarUrl}">See the listing</a>`)],
    [x.engine || 'VISI sandbox', html`<span class="pill" data-tone="${VERDICT_TONE[ours]}">${ours}</span>`, wrap(x.malscore !== null ? `Score ${x.malscore} of 10 from what it did in the lab` : x.os === 'linux' ? 'No score: this sandbox records what a sample does and does not rate it' : 'The run recorded no score')],
  ]))}
${block('signatures', 'Signatures', signatures.length ? table(['Severity', 'What the sandbox saw', 'Signature'], signatures.map((g) => [severity(g.severity), wrap(g.description || g.name), wrap(html`<code>${g.name}</code>`)]), { cards: true }) : '', signatures.length)}`;
}

/* -------------------------------------------------------------- details */

const VERSION_LABELS = { CompanyName: 'Company', ProductName: 'Product', FileDescription: 'Description', FileVersion: 'File version', OriginalFilename: 'Original name', InternalName: 'Internal name', LegalCopyright: 'Copyright' };

function detailsTab(x) {
  const d = x.details;
  const hash = (id, value, label) => (value ? copyable(`v-${id}`, value, label) : null);
  const words = (v) => (v.length ? v.join(', ') : null);
  const compiled = d.compiled ? html`${day(d.compiled)} <span class="muted">as the file states, which can be faked</span>` : null;

  return html`<div class="split-2">${block('hashes', 'Hashes', facts([
    ['MD5', hash('md5', x.md5, 'MD5')],
    ['SHA-1', hash('sha1', x.sha1, 'SHA-1')],
    ['SHA-256', hash('sha256', x.sha256, 'SHA-256')],
    ['ssdeep', hash('ssdeep', d.ssdeep, 'ssdeep')],
    ['TLSH', hash('tlsh', d.tlsh, 'TLSH')],
    ['telfhash', hash('telfhash', d.telfhash, 'telfhash')],
    ['imphash', hash('imphash', d.imphash, 'imphash')],
  ]))}
${block('file', 'The file', facts([
    ['File type', x.fileType],
    ['Magic', d.type],
    ['Size', size(x.size)],
    ['Architecture', d.arch],
    ['Compiler', words(d.compiler)],
    ['Packer', words(d.packer)],
    ['Linking', d.linking ? `${cap(d.linking)}${d.stripped === true ? ', symbols stripped' : d.stripped === false ? ', symbols kept' : ''}` : null],
    ['Interpreter', d.interpreter],
    ['Subsystem', d.subsystem],
    ['Linker', d.linker],
    ['Entry point', d.entry ? html`<code>${d.entry}</code>` : null],
    ['Exports', d.exports ? num(d.exports) : null],
    ['Extra data', d.overlay ? `${size(d.overlay)} after the program’s own end` : null],
    ['Signature', d.signed ? 'Carries one, which this report does not check' : null],
    ['Cut short', d.expectedSize ? `Its headers ask for ${plural(d.expectedSize, 'byte')}, so it cannot start` : null],
  ]))}</div>
<div class="split-2">${block('history', 'History', facts([
    ['Compiled', compiled],
    ['Latest run', day(x.date)],
    ['Runs', num(x.runs)],
    ['Guest', [x.guest, x.engine].filter(Boolean).join(' under ') || x.os],
  ]))}
${block('version', 'Version details', facts(Object.entries(VERSION_LABELS).map(([k, label]) => [label, d.version[k] ?? null])))}</div>
${block('sections', 'Sections', d.sections.length ? html`${table(['Name', 'Size', 'In memory', 'Entropy', 'Access'], d.sections.map((s) => [wrap(html`<code>${s.name}</code>`), num(s.size), num(s.virtualSize), html`${s.entropy === null ? '' : s.entropy.toFixed(2)}${s.entropy >= 7.2 ? html` <span class="muted">may be packed, encrypted or compressed</span>` : ''}`, html`<code>${s.flags}</code>`]))}${d.sectionsTotal > d.sections.length ? html`<p class="note">The first ${num(d.sections.length)} are shown.</p>` : ''}` : '', d.sectionsTotal)}
${block('imports', 'Imports', d.imports.length ? html`${d.imports.map((i) => html`<details class="fold"><summary><code>${i.library || 'No library named'}</code> <span class="muted">${plural(i.count ?? i.names.length, 'function')}</span></summary>${i.names.length ? html`<p class="wrap mono">${i.names.join(', ')}</p>` : ''}${(i.count ?? 0) > i.names.length ? html`<p class="note">${i.names.length ? `The first ${num(i.names.length)} are shown.` : 'The names are not kept: the file imports a lot.'}</p>` : ''}</details>`)}` : '', d.importsTotal)}
${block('libraries', 'Libraries it needs', d.libraries.length ? codeList(d.libraries) : '', d.libraries.length)}`;
}

/* ------------------------------------------------------------ relations */

/** Where an indicator came from, in words. */
const sourceText = (r) => (r.sources.length > 1 ? 'Seen on the network and read from its configuration'
  : r.sources.includes('configuration') ? 'Read from its configuration, not seen on the network'
  : r.sources.includes('network') ? 'Seen on the network' : 'Not recorded');
const configOnly = (r) => r.sources.includes('configuration') && !r.sources.includes('network');
// An onion site is flagged with the shared services, but it is somebody's own: only the reason differs.
const notIndicator = (r) => html`<span class="pill" data-tone="off">Not an indicator</span> <span class="muted">${/\.onion$/i.test(r.value) ? 'a Tor site, listed for reference' : 'a service everyone uses'}</span>`;
const sure = (r) => (r.shared ? notIndicator(r) : r.confidence ? cap(r.confidence) : 'Not rated');

const regions = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'code' });

/** The IP addresses of a sample, each once, with the ports it tried. */
export function addresses(x) {
  const rows = new Map();

  for (const r of [...sampleIndicators(x), ...sharedServices(x)]) {
    if (r.type !== 'ip' && r.type !== 'ip:port') continue;
    const value = r.type === 'ip' ? r.value : addressOf(r.value);
    const row = rows.get(value) ?? { value, ports: [], sources: [], confidence: null, shared: false };

    if (r.type === 'ip:port') row.ports.push(r.value.slice(r.value.lastIndexOf(':') + 1));
    row.sources = [...new Set([...row.sources, ...r.sources])];
    row.confidence ??= r.confidence;
    row.shared ||= r.shared === true;
    rows.set(value, row);
  }

  return [...rows.values()];
}

const copyList = (id, values, what) => html`<p class="copy-all"><span id="${id}" hidden>${values.map(defang).join('\n')}</span>${copyButton(id, what, 'Copy defanged')}</p>`;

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
  const rows = (list) => table(['Date', 'Sample', 'File type', 'Guest'], list.map(
    (s) => [day(s.date), wrap(html`<a class="text-link" href="${sampleHref(s.sha256)}">${s.family || 'Unnamed family'}</a> <code>${s.sha256.slice(0, 12)}</code>`), s.fileType, s.guest],
  ));

  if (!operator.others.length && !codeOnly.length) return html`<p>No other sample here shares a control server, a key, a campaign or code with this one.</p>`;

  return html`${operator.others.length ? html`<h3 class="sub-head">Likely the same operator</h3><p>These share something one operator usually keeps to itself.${links(operator.shared)}${both.length ? ` ${both.length === operator.others.length ? 'The code matches too' : 'For some, the code matches too'}${code.shared.length ? `: ${listed(code.shared)}` : ''}.` : ''}</p>${rows(operator.others)}` : ''}
${codeOnly.length ? html`<h3 class="sub-head">Same code only</h3><p>The same program or builder, which different people may use, so this does not point to one operator.${links(code.shared)}</p>${rows(codeOnly)}` : ''}`;
}

function relationsTab(samples, x) {
  const hosts = samples.hosts;
  const listedRows = [...sampleIndicators(x), ...sharedServices(x)];
  const ips = addresses(x);
  const domains = listedRows.filter((r) => r.type === 'domain');
  const urls = listedRows.filter((r) => r.type === 'url');
  const owners = ips.some((r) => hosts.get(r.value)?.owner || hosts.get(r.value)?.country);
  const registered = domains.some((r) => hosts.get(r.value)?.registered);
  const all = [...ips, ...domains, ...urls];
  const owner = (h) => (h?.owner || h?.asn ? html`${h.owner}${h.asn ? html` <span class="muted">AS${h.asn}</span>` : ''}` : html`<span class="muted">Not known</span>`);
  const registration = (r) => {
    const h = hosts.get(r.value);

    if (!h?.registered && !h?.registrar) return html`<span class="muted">Not available</span>`;
    return html`${h.registered ? day(h.registered) : 'Date not given'}${h.registrar ? html` <span class="muted">${h.registrar}</span>` : ''}${h.domain && h.domain !== r.value ? html`<span class="m-sub">for ${defang(h.domain)}</span>` : ''}`;
  };

  return html`${all.length ? html`<p class="tab-intro">Where the sample tried to connect${all.some(configOnly) ? ', and servers its configuration names that it did not try during the run' : ''}. Shown defanged; the downloads above have the raw values${all.some((r) => r.shared) ? ', without the services marked as not an indicator' : ''}.</p>` : ''}
${all.some((r) => r.confidence && !r.shared) ? html`<p class="note tab-note">High: its configuration names it as a server, or two sources agree. Medium: the sample tried to reach it during the run, or its configuration mentions it. Low: little more than a name it looked up.</p>` : ''}
${block('addresses', 'IP addresses', ips.length ? html`${copyList('all-ips', ips.map((r) => r.value), 'all IP addresses')}${table(['Address', 'Ports', 'Network owner', 'Country', 'Source', 'Confidence'], ips.map((r) => [wrap(html`<code>${defang(r.value)}</code>`), r.ports.join(', '), wrap(owner(hosts.get(r.value))), hosts.get(r.value)?.country ? regions.of(hosts.get(r.value).country) : '', sourceText(r), sure(r)]), { cards: true })}${owners ? html`<p class="note">Network owner and country: <a class="text-link" href="https://db-ip.com">IP Geolocation by DB-IP</a>. An address changes hands, and its owner is rarely the attacker.</p>` : ''}` : '', ips.length)}
${block('domains', 'Domains', domains.length ? html`${copyList('all-domains', domains.map((r) => r.value), 'all domains')}${table(['Domain', 'Registered', 'Source', 'Confidence'], domains.map((r) => [wrap(html`<code>${defang(r.value)}</code>`), registration(r), sourceText(r), sure(r)]), { cards: true })}<p class="note">${registered ? 'Registration date and registrar come from the domain’s registry. ' : ''}Not available: the registry’s terms do not let us publish the answer, or the name belongs to a service that gives names away.</p>` : '', domains.length)}
${block('urls', 'URLs', urls.length ? html`${copyList('all-urls', urls.map((r) => r.value), 'all URLs')}${table(['URL', 'Source', 'Confidence'], urls.map((r) => [wrap(html`<code>${defang(r.value)}</code>`), sourceText(r), sure(r)]), { cards: true })}` : '', urls.length)}
${all.length ? '' : block('addresses', 'Network', html`<p class="muted">${x.network.dns.length || x.network.http.length ? 'No address or domain worth listing. What it asked for is under Behavior.' : x.network.contacted.length ? 'It only asked public name servers.' : 'The sample tried to reach nothing public during the run.'}</p>`)}
${block('dropped', 'Dropped files', x.files.dropped.length || x.background.dropped ? html`${x.files.dropped.length ? table(['Name', 'Type', 'Size', 'SHA-256'], x.files.dropped.map((f) => [wrap(f.name), wrap(f.type), f.size !== null ? num(f.size) : '', wrap(html`<code>${f.sha256}</code>`)]), { cards: true }) : html`<p class="muted">None by the sample.</p>`}${folded(x, 'dropped')}` : '', x.files.dropped.length)}
${block('related', 'Related samples', relatedSamples(samples, x))}`;
}

/* ------------------------------------------------------------- behavior */

/** How many the sample made, "150+" when the run's own report stopped counting there. */
const total = (x, kind) => `${num(x.totals[kind])}${x.cut.includes(kind) ? '+' : ''}`;

/** What the guest did by itself while the sample ran: counted, and folded away. */
function folded(x, kind) {
  const back = x.background[kind];

  return back ? html`<details class="fold"><summary>${num(back.count)} more by ${x.os === 'windows' ? 'Windows itself' : 'the lab’s own machine'} <span class="muted">background activity, not the sample’s</span></summary>${codeList(back.list)}${back.count > back.list.length ? html`<p class="note">The first ${num(back.list.length)} are shown.</p>` : ''}</details>` : '';
}

/** One list: what the sample did, then what the guest did by itself. */
function activity(x, kind, id, title, own) {
  if (!own.length && !x.totals[kind] && !x.background[kind]) return '';
  return block(id, title, html`${own.length ? codeList(own) : html`<p class="muted">${x.totals[kind] ? 'Counted, but not listed.' : 'None by the sample.'}</p>`}
${own.length && x.totals[kind] > own.length ? html`<p class="note">The first ${num(own.length)} are shown.</p>` : ''}
${x.cut.includes(kind) ? html`<p class="note">There were more: the run’s record stops at a set number.</p>` : ''}
${folded(x, kind)}`, total(x, kind));
}

/** The path of picture `i` in a sample's folder. */
export const screenFile = (i) => `screen-${i + 1}.png`;

/** Pictures of the guest's screen while it ran. Linux samples run without a desktop, so they have none. */
function screenshots(x) {
  const { list, changed } = x.screens;
  const alt = (i) => (changed ? `The ${x.guest || 'guest'} screen while the sample ran, picture ${i + 1} of ${list.length}` : `The ${x.guest || 'guest'} desktop while the sample ran, with no new window`);

  return list.length ? html`${changed ? '' : html`<p class="muted">Nothing new showed on the screen while it ran.</p>`}
<ul class="screens">${list.map((p, i) => html`<li><a href="${sampleHref(x.sha256)}${screenFile(i)}"><img src="${sampleHref(x.sha256)}${screenFile(i)}" width="${p.width}" height="${p.height}" alt="${alt(i)}" loading="lazy" decoding="async"></a></li>`)}</ul>` : '';
}

function behaviorTab(x, ctx) {
  const net = x.network;
  const name = ctx.techName ?? (() => '');

  const body = html`${block('screens', 'Screenshots', screenshots(x), x.screens.changed ? x.screens.list.length : null)}
${block('attack', 'ATT&CK techniques', x.attack.length ? html`<ul class="chip-list">${x.attack.map((id) => html`<li><a class="text-link" href="${attackUrl(id)}">${id}</a>${name(id) ? html` <span class="muted">${name(id)}</span>` : ''}</li>`)}</ul>` : '', x.attack.length)}
${block('http', 'HTTP requests', codeList(net.http.map((h) => `${h.method || 'GET'} ${defang(`http://${h.host}${h.uri}`).slice(7)}`), 'Copy defanged'), net.http.length)}
${block('dns', 'DNS lookups', codeList(net.dns.map((d) => `${d.type || 'A'} ${defang(d.request)}`), 'Copy defanged'), net.dns.length)}
${activity(x, 'processes', 'processes', 'Processes', x.processes)}
${activity(x, 'written', 'files', 'Files written', x.files.written)}
${activity(x, 'deleted', 'deleted', 'Files deleted', x.files.deleted)}
${activity(x, 'registry', 'registry', 'Registry keys written', x.registry)}
${activity(x, 'mutexes', 'mutexes', 'Mutexes', x.mutexes)}`;

  return String(body).trim() ? body : html`<section class="panel"><p class="muted">The run recorded nothing here.</p></section>`;
}

/** The row of counts: each links to its section, a zero does not. */
function counts(x, ctx) {
  const net = new Set([...addresses(x), ...[...sampleIndicators(x), ...sharedServices(x)].filter((r) => ['domain', 'url'].includes(r.type))].map((r) => r.value)).size;
  const kinds = [
    ['Our rules', num(firedRules(x, ctx).length), 'rules'],
    ['Signatures', num(x.signatures.length), 'signatures'],
    ['Techniques', num(x.attack.length), 'attack'],
    ['Hosts and URLs', num(net), 'relations'],
    ...(x.screens.list.length ? [['Screenshots', num(x.screens.changed ? x.screens.list.length : 1), 'screens']] : []),
    ['Dropped files', num(x.files.dropped.length), 'dropped'],
    ['Processes', total(x, 'processes'), 'processes'],
    ['Files written', total(x, 'written'), 'files'],
    ...(x.os === 'windows' ? [['Registry keys', total(x, 'registry'), 'registry'], ['Mutexes', total(x, 'mutexes'), 'mutexes']] : []),
  ];

  return html`<ul class="counts" aria-label="What the run recorded">${kinds.map(([label, n, id]) => html`<li>${n === '0' ? html`<span><strong>0</strong> ${label}</span>` : html`<a href="#${id}"><strong>${n}</strong> ${label}</a>`}</li>`)}</ul>`;
}

/* ----------------------------------------------------------------- page */

/** /sandbox/<sha256>/: one sample's report. `ctx`: the site's rules and techName(id), when it has them. */
export function samplePage(samples, x, ctx = {}) {
  const list = samples.samples;
  const i = list.indexOf(x);
  const newer = i > 0 ? list[i - 1] : null;
  const older = i >= 0 && i < list.length - 1 ? list[i + 1] : null;
  const href = sampleHref(x.sha256);
  const d = x.details;
  const tags = [x.fileType, d.arch.split(',')[0], ...d.compiler.slice(0, 2), ...d.packer.slice(0, 2), d.stripped ? 'stripped' : '', d.signed ? 'signed' : ''].filter(Boolean);
  const tabs = [
    ['detection', 'Detection', detectionTab(x, ctx)],
    ['details', 'Details', detailsTab(x)],
    ['relations', 'Relations', relationsTab(samples, x)],
    ['behavior', 'Behavior', behaviorTab(x, ctx)],
  ];

  return html`${articleHero({
    trail: [[SANDBOX, SANDBOX_LABEL], [null, x.sha256.slice(0, 12)]],
    meta: [{ label: 'Sandbox report' }, { label: 'TLP:CLEAR', tone: 'off' }, { icon: 'shield', text: x.guest || x.os }, { icon: 'calendar', text: day(x.date) }],
    title: x.family || 'Unnamed family',
    after: html`<p class="sample-hash">${copyable('sample-sha256', x.sha256, 'SHA-256')}</p>
${tags.length ? html`<ul class="tags" aria-label="About the file">${tags.map((t) => html`<li class="label" data-tone="off">${t}</li>`)}</ul>` : ''}
<p class="lede">Detonated ${x.runs === 1 ? 'once' : `${num(x.runs)} times`} in VISI’s sealed lab${x.engine ? ` (${x.engine})` : ''}.</p>
<div class="btn-row"><a class="btn btn-white" href="${x.bazaarUrl}"><span class="btn-label">The sample on MalwareBazaar</span>${icon('arrow', 14)}</a><a class="btn btn-ghost" href="${SANDBOX}#samples"><span class="btn-label">All samples</span>${icon('search', 14)}</a></div>`,
    media: html`<div class="verdict files-box"><dl class="verdict-list">
<dt>Verdict</dt><dd>${verdictPill(x)}${verdictSource(x)}</dd>
<dt>Sandbox alone</dt><dd>${byBazaar(x) ? x.sandboxVerdict ?? 'unknown' : x.verdict}${x.malscore !== null ? `, score ${x.malscore} of 10` : ''}</dd>
${x.size !== null ? html`<dt>Size</dt><dd>${bytes(x.size) ?? plural(x.size, 'byte')}</dd>` : ''}
<dt>Latest run</dt><dd>${day(x.date)}</dd>
</dl>${fileGroup(null, 'Indicators', 'Raw values, not defanged: handle with care.', [
      { href: `${href}indicators.csv`, label: 'CSV' },
      { href: `${href}indicators.json`, label: 'JSON' },
    ])}</div>`,
  })}
${sheet(html`<div class="sample">${counts(x, ctx)}
<nav class="subnav" aria-label="Report sections" data-tabs>${tabs.map(([id, label]) => html`<a class="subnav-link" href="#${id}">${label}</a>`)}</nav>
${tabs.map(([id, label, body]) => html`<section class="tab-panel" id="${id}" aria-label="${label}"><p class="label tab-title">${label}</p>${body}</section>`)}
<p class="note">Sample from <a class="text-link" href="${x.bazaarUrl}">MalwareBazaar by abuse.ch</a>. VISI does not host the sample or anything it stole. TLP:CLEAR, free to share.</p>
<nav class="item-nav" aria-label="Other samples">${newer ? html`<a class="btn btn-ghost" href="${sampleHref(newer.sha256)}"><span class="btn-label">Newer: ${sampleName(newer)}</span></a>` : ''}${older ? html`<a class="btn btn-ghost" href="${sampleHref(older.sha256)}"><span class="btn-label">Older: ${sampleName(older)}</span></a>` : ''}<a class="btn btn-ghost" href="${SANDBOX}#samples">${icon('search', 14)}<span class="btn-label">All samples</span></a></nav>
</div>`)}`;
}

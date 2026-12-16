// The pages. Every value from the detections checkout, the evidence or the
// GitHub API goes through html`` (escaped) or markText (escaped, then marked).

import { day, html, num, plural, raw, safeUrl, when } from './html.mjs';
import { codeBlock, IMAGE, ISSUES, pageHead, panel, pill, REPO, tile } from './layout.mjs';
import { evidenceFiles } from './load.mjs';
import { getField, highlight, markText, parseDetection } from './sigma.mjs';

const blob = (path) => `${REPO}/blob/main/${path.split('/').map(encodeURIComponent).join('/')}`;
const rawFile = (path) => `${REPO}/raw/main/${path.split('/').map(encodeURIComponent).join('/')}`;

/* ------------------------------------------------------------ rule facts */

export function techniques(rule) {
  return (Array.isArray(rule.tags) ? rule.tags : [])
    .map((t) => /^attack\.(t\d{4})(?:\.(\d{3}))?$/i.exec(String(t)))
    .filter(Boolean)
    .map((m) => ({ id: m[2] ? `${m[1].toUpperCase()}.${m[2]}` : m[1].toUpperCase(), url: `https://attack.mitre.org/techniques/${m[1].toUpperCase()}/${m[2] ? `${m[2]}/` : ''}` }));
}

export function tactics(rule) {
  return (Array.isArray(rule.tags) ? rule.tags : [])
    .map((t) => /^attack\.([a-z][a-z_-]+)$/i.exec(String(t))?.[1])
    .filter((t) => t && !/^(g|s)\d{4}$/i.test(t))
    .map((t) => {
      const words = t.replace(/[_-]/g, ' ');

      return words[0].toUpperCase() + words.slice(1);
    });
}

const techLinks = (rule, names) =>
  techniques(rule).map(
    (t, i) => html`${i ? ', ' : ''}<a class="text-link" href="${t.url}">${t.id}</a>${names?.[t.id] ? html` <span class="muted">${names[t.id]}</span>` : ''}`,
  );

/** Paragraphs from a YAML block scalar: blank lines split, single newlines join. */
function paragraphs(text) {
  return String(text ?? '')
    .split(/\n\s*\n/)
    .map((p) => p.replace(/\s*\n\s*/g, ' ').trim())
    .filter(Boolean)
    .map((p) => html`<p>${p}</p>`);
}

const str = (v) => (v === null || v === undefined ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v));

/* --------------------------------------------------------- rule results */

export function baselineResult(r, manifest) {
  const b = r.evidence?.baseline && typeof r.evidence.baseline === 'object' ? r.evidence.baseline : null;
  const optOut = r.dataset?.baseline && typeof r.dataset.baseline === 'object' ? r.dataset.baseline : null;
  const allowed = Number(b?.max_matches ?? optOut?.max_matches ?? manifest?.maxMatches ?? 0);
  const reason = str(b?.reason ?? optOut?.reason);
  const opt = allowed > Number(manifest?.maxMatches ?? 0) ? { allowed, reason } : null;

  const noCount = b?.matches === null || b?.matches === undefined;
  const bAllowed = Number(b?.max_matches ?? optOut?.max_matches);

  // sigma_test.py fails a rule without replaying it when dataset.yml raises max_matches but gives no reason.
  if (b?.status === 'fail' && noCount && !b.error && bAllowed > Number(manifest?.maxMatches ?? 0) && !reason) {
    return {
      status: 'fail',
      text: `dataset.yml allows ${plural(bAllowed, 'baseline match', 'baseline matches')} without a reason, so the rule fails.`,
      short: 'opt-out has no reason',
      optOut: opt,
    };
  }

  if (b?.status === 'fail' && (b.error || noCount)) {
    return { status: 'fail', text: `The baseline replay failed: ${str(b.error) || 'no reason recorded'}`, short: 'replay failed', optOut: opt };
  }

  if (!b || b.status === 'skip' || !Number(b.chunks) || b.matches === null || b.matches === undefined) {
    return { status: null, text: 'Baseline not collected yet.', short: 'not collected yet', optOut: opt };
  }

  const matches = Number(b.matches) || 0;
  const hours = Number(b.hours) || 0;
  const hoursText = Number.isInteger(hours) ? num(hours) : hours.toFixed(1);
  const text = `${plural(matches, 'hit')} in ${plural(b.events, 'event')} over ${hoursText} ${hours === 1 ? 'hour' : 'hours'} from ${plural(b.hosts, 'host')}.`;
  const status = b.status === 'pass' || b.status === 'fail' ? b.status : matches <= allowed ? 'pass' : 'fail';

  return { status, text, short: `${plural(matches, 'hit')} in ${num(b.events)}`, optOut: opt };
}

/** The rule's overall result in the latest replay, or null when there is none. */
export function ruleStatus(r, manifest) {
  if (r.summary && typeof r.summary.passed === 'boolean') return r.summary.passed ? 'pass' : 'fail';
  if (!r.evidence) return null;

  const files = [...evidenceFiles(r, 'true positive'), ...evidenceFiles(r, 'benign')];
  const base = baselineResult(r, manifest).status;

  if (!files.length) return null;

  return files.every((f) => f.ok) && base !== 'fail' ? 'pass' : 'fail';
}

const tpTotal = (r) => evidenceFiles(r, 'true positive').reduce((a, f) => a + (f.matches ?? 0), 0);

function benignCell(r) {
  const files = evidenceFiles(r, 'benign');

  if (!files.length) return html`<span class="muted">not run yet</span>`;

  const total = files.reduce((a, f) => a + (f.matches ?? 0), 0);

  return html`${pill(files.every((f) => f.ok) ? 'pass' : 'fail')} <span class="num">${plural(total, 'match', 'matches')}</span>`;
}

function lastCi(r) {
  const latest = [...r.ci].reverse().find((c) => c.status);

  return latest ?? null;
}

function upstreamCell(r) {
  if (!r.upstream.length) return html`<span class="muted">none yet</span>`;

  return r.upstream.map((u, i) => html`${i ? raw('<br>') : ''}<span class="nowrap">${u.target ?? 'upstream'}</span> ${pill(u.state ?? 'unknown')}`);
}

/* ----------------------------------------------------- detections table */

function rulesTable(site) {
  if (!site.rules.length) return html`<p class="empty">No rules found in sigma/.</p>`;

  const rows = site.rules.map((r) => {
    const ci = lastCi(r);
    const tp = evidenceFiles(r, 'true positive');
    const base = baselineResult(r, site.manifest);

    return html`<tr>
<td class="rule-cell"><a class="m-name text-link" href="/detections/${r.slug}/">${str(r.rule.title) || r.slug}</a><span class="m-sub">${r.slug}</span></td>
<td>${techniques(r.rule).map((t, i) => html`${i ? raw('<br>') : ''}<a class="text-link" href="${t.url}">${t.id}</a>`)}<span class="m-sub">${tactics(r.rule).join(', ')}</span></td>
<td>${str(r.rule.level)}</td>
<td>${tp.length ? html`${pill(tp.every((f) => f.ok) ? 'pass' : 'fail')} <span class="num">${plural(tpTotal(r), 'match', 'matches')}</span>` : html`<span class="muted">not run yet</span>`}</td>
<td>${benignCell(r)}</td>
<td>${base.status ? html`${pill(base.status)} <span class="num">${base.short}</span>` : html`<span class="muted">${base.short}</span>`}</td>
<td>${ci ? html`${pill(ci.status)} <a class="m-sub" href="${safeUrl(ci.run.url) ?? '#'}">${day(ci.run.date)}</a>` : html`<span class="muted">no runs yet</span>`}</td>
<td class="rule-cell">${upstreamCell(r)}</td>
</tr>`;
  });

  return html`<div class="table-wrap"><table class="machines rules">
<thead><tr><th scope="col">Rule</th><th scope="col">ATT&amp;CK</th><th scope="col">Level</th><th scope="col">Attack data</th><th scope="col">Benign tests</th><th scope="col">Baseline</th><th scope="col">Last CI</th><th scope="col">Upstream</th></tr></thead>
<tbody>${rows}</tbody></table></div>`;
}

function replayLine(site) {
  const s = site.summary;

  if (!s) return 'The replay has not run yet, so no results are shown.';

  return `Results from the replay of ${when(s.generated) || 'an unknown date'}${s.zircolite && s.zircolite !== 'unknown' ? `, Zircolite ${s.zircolite}` : ''}.`;
}

export function detectionsPage(site) {
  return html`${pageHead('Detections', `Every rule in visi-detections, with what it was tested against. ${replayLine(site)}`)}
${panel('Rules', rulesTable(site), { aside: plural(site.rules.length, 'rule') })}
<p class="note">Attack data: matches in the recorded attack emulation (the rule must reach its minimum). Benign tests: matches in recorded look-alike activity made for this rule (normally none allowed). Baseline: matches in the shared benign baseline. Last CI: the newest run of the detections workflow on main.</p>`;
}

/* ------------------------------------------------------------- home page */

export function homePage(site) {
  const withEv = site.rules.filter((r) => r.evidence || r.summary);
  const passing = site.rules.filter((r) => ruleStatus(r, site.manifest) === 'pass').length;
  const techs = new Set(site.rules.flatMap((r) => techniques(r.rule).map((t) => t.id)));
  const tactic = new Set(site.rules.flatMap((r) => tactics(r.rule)));
  const tpEvents = site.rules.flatMap((r) => evidenceFiles(r, 'true positive')).reduce((a, f) => a + (Number(f.events_total) || 0), 0);
  const benignEvents = site.rules.flatMap((r) => evidenceFiles(r, 'benign')).reduce((a, f) => a + (Number(f.events_total) || 0), 0);
  const tests = site.rules.reduce((a, r) => a + (Array.isArray(r.recording?.tests) ? r.recording.tests.length : 0), 0);
  const base = site.manifest?.totals;

  const tiles = html`<div class="tiles">
${tile('Rules', num(site.rules.length), plural(tests, 'recorded test'))}
${tile('Passing', withEv.length ? `${num(passing)} of ${num(site.rules.length)}` : 'not run yet', site.summary ? `replay of ${day(site.summary.generated)}` : 'no replay results yet')}
${tile('ATT&CK techniques', num(techs.size), plural(tactic.size, 'tactic'))}
${tile('Attack recording events', withEv.length ? num(tpEvents) : 'not run yet', 'Sysmon for Linux')}
${tile('Benign test events', withEv.length ? num(benignEvents) : 'not run yet', 'look-alike activity per rule')}
${tile('Baseline events', base?.chunks ? num(base.events) : 'not collected yet', base?.chunks ? `${plural(base.hosts, 'host')}, ${plural(Math.round(base.hours), 'hour')}` : 'shared benign baseline')}
</div>`;

  return html`${pageHead('Detections with receipts', 'Linux detection rules from VISI, each shown with the recorded attack it should catch, the benign activity it was tested against, and one command to check it yourself.')}
<div class="dash-main">${tiles}</div>
${panel('Latest results', rulesTable(site), { aside: replayLine(site) })}
<section class="panel prose">
<h2 class="section-head">What a receipt holds</h2>
<ul class="tight">
<li>The Sigma rule, and its Splunk and SentinelOne versions.</li>
<li>The recorded attack events it matched, with the matching text marked.</li>
<li>The benign tests made for that rule, and the shared <a class="text-link" href="/baseline/">benign baseline</a> with its size stated.</li>
<li>Its CI history, ATT&amp;CK technique, author, and where it was sent upstream.</li>
<li>One command that <a class="text-link" href="/replay/">reruns the tests</a> on your machine, or runs the rules over your own logs.</li>
</ul>
<p>The site rebuilds every six hours by running the same replay anyone can run, so what it shows is what you get. How the data is made, and what the results do and do not prove, is on the <a class="text-link" href="/methodology/">methodology</a> page.</p>
</section>`;
}

/* ------------------------------------------------------------- rule page */

function eventsTable(r, file, parsed) {
  const sample = Array.isArray(file.sample) ? file.sample.filter((e) => e && typeof e === 'object') : [];

  if (!sample.length) return html`<p class="muted">No matched events were saved for this file.</p>`;

  const fields = parsed.fields.length ? parsed.fields : ['CommandLine'];
  const timeField = ['UtcTime', 'TimeCreated', 'SystemTime', 'timestamp'].find((f) => sample.some((e) => getField(e, f) !== undefined));
  let unmarked = 0;

  const rows = sample.map((e) => {
    const h = highlight(parsed, e);

    if (!h.matched) unmarked++;

    return html`<tr>${timeField ? html`<td class="num">${getField(e, timeField) ?? ''}</td>` : ''}${fields.map((f) => {
      const v = getField(e, f);

      return html`<td class="ev">${v === undefined ? html`<span class="muted">not set</span>` : raw(markText(v, h.marks.get(f.toLowerCase()) ?? []))}</td>`;
    })}</tr>`;
  });

  return html`<div class="table-wrap"><table class="machines events">
<thead><tr>${timeField ? html`<th scope="col">${timeField}</th>` : ''}${fields.map((f) => html`<th scope="col">${f}</th>`)}</tr></thead>
<tbody>${rows}</tbody></table></div>
<p class="note">Showing ${num(sample.length)} of ${plural(file.matches ?? sample.length, 'matched event')}. Columns are the fields the rule's detection block tests. <mark>Marked</mark> text is what the selections that carried the match found${unmarked ? html`; ${plural(unmarked, 'event')} could not be re-checked here, so nothing is marked in them` : ''}.</p>`;
}

function fileLine(f, kind) {
  const want = kind === 'true positive' ? `at least ${num(f.lo)}` : `at most ${num(f.hi)}`;
  const counts = f.error
    ? html`could not be replayed: ${String(f.error).slice(0, 300)}`
    : html`${plural(f.matches ?? 0, 'match', 'matches')}${Number.isFinite(Number(f.events_total)) && f.events_total !== null ? html` in ${plural(f.events_total, 'event')}` : ''} <span class="muted">(want ${want})</span>`;

  return html`<p class="result-line">${pill(f.ok ? 'pass' : 'fail')} <span><code>${f.name}</code>: ${counts}</span></p>`;
}

/** Baseline events the rule matched (only when it matched some, allowed or not). */
function baselineSample(r, parsed) {
  const b = r.evidence?.baseline;
  const sample = Array.isArray(b?.sample) ? b.sample : [];

  if (!sample.length) return '';

  return panel('Baseline matches', eventsTable(r, { sample, matches: b.matches }, parsed), { aside: plural(b.matches ?? sample.length, 'match', 'matches') });
}

function testList(r, kind) {
  const tests = (Array.isArray(r.recording?.tests) ? r.recording.tests : []).filter((t) => t && t.kind === kind);

  if (!tests.length) return '';

  return html`<ol class="tests">${tests.map((t) => html`<li>${str(t.name)}${Number.isFinite(Number(t.sysmon_events)) ? html` <span class="muted">${plural(t.sysmon_events, 'Sysmon event')}</span>` : ''}</li>`)}</ol>`;
}

function ciStrip(r) {
  const runs = r.ci.filter((c) => c.status).slice(-30);

  if (!runs.length) return html`<p class="muted">No CI runs recorded yet.</p>`;

  const last = runs.at(-1);

  return html`<div class="ci-strip" role="list">${runs.map(
    (c) => html`<a role="listitem" class="ci-cell" data-tone="${c.status === 'pass' ? 'ok' : c.status === 'fail' ? 'bad' : 'off'}" href="${safeUrl(c.run.url) ?? '#'}" title="${day(c.run.date)}: ${c.status}" aria-label="${day(c.run.date)}: ${c.status}"></a>`,
  )}</div>
<p class="note">${plural(runs.length, 'run')} of the detections workflow on main, oldest first. Latest: ${pill(last.status)} ${when(last.run.date)}${last.run.sha ? html`, commit <code>${String(last.run.sha).slice(0, 7)}</code>` : ''}.</p>`;
}

function upstreamList(r, checked) {
  if (!r.upstream.length) return html`<p class="muted">Not sent upstream yet.</p>`;

  return html`<ul class="plain">${r.upstream.map((u) => {
    const url = safeUrl(u.url);

    return html`<li><span class="nowrap">${str(u.target)}</span> ${pill(u.state ?? 'unknown')}${url ? html` <a class="text-link" href="${url}">pull request</a>` : ''}${u.note ? html`<span class="m-sub wrap">${str(u.note)}</span>` : ''}</li>`;
  })}</ul>${checked ? html`<p class="note">State checked ${when(checked)}.</p>` : ''}`;
}

function downloads(r) {
  const items = [[r.file, 'Sigma rule']];

  if (r.dataset) {
    items.push([`datasets/${r.slug}/dataset.yml`, 'dataset.yml']);
    for (const d of [...(r.dataset.true_positive ?? []), ...(r.dataset.benign ?? [])]) {
      if (d?.path && !String(d.path).includes('..')) items.push([`datasets/${r.slug}/${d.path}`, String(d.path)]);
    }

    for (const p of Array.isArray(r.dataset.also_recorded) ? r.dataset.also_recorded : []) {
      if (!String(p).includes('..')) items.push([`datasets/${r.slug}/${p}`, String(p)]);
    }
  }

  if (r.recording) items.push([`datasets/${r.slug}/recording.json`, 'recording.json']);
  if (r.emulation) items.push([r.emulation, 'Emulation steps']);
  if (r.splunk) items.push([r.splunk.path, 'Splunk detection']);
  if (r.s1) items.push([r.s1.path, 'SentinelOne query']);

  return html`<ul class="plain downloads">${items.map(([path, label]) => html`<li><a class="text-link" href="${rawFile(path)}">${label}</a> <a class="m-sub" href="${blob(path)}">view on GitHub</a></li>`)}${
    r.evidence ? html`<li><a class="text-link" href="/evidence/${r.slug}.json">Replay evidence</a> <span class="m-sub">JSON this page was built from</span></li>` : ''
  }</ul>`;
}

export function rulePage(site, r) {
  const rule = r.rule;
  const parsed = parseDetection(rule.detection);
  const status = ruleStatus(r, site.manifest);
  const tpFiles = evidenceFiles(r, 'true positive');
  const benignFiles = evidenceFiles(r, 'benign');
  const base = baselineResult(r, site.manifest);
  const refs = (Array.isArray(rule.references) ? rule.references : []).map((u) => safeUrl(u)).filter(Boolean);
  const fps = Array.isArray(rule.falsepositives) ? rule.falsepositives : [];
  const logsource = rule.logsource && typeof rule.logsource === 'object' ? Object.entries(rule.logsource).map(([k, v]) => `${k}: ${str(v)}`).join(', ') : '';

  const facts = html`<dl class="facts">
<dt>ATT&amp;CK</dt><dd>${techniques(rule).length ? techLinks(rule, site.attackNames) : html`<span class="muted">none tagged</span>`}</dd>
<dt>Tactic</dt><dd>${tactics(rule).join(', ') || '-'}</dd>
<dt>Level</dt><dd>${str(rule.level) || '-'}</dd>
<dt>Status</dt><dd>${str(rule.status) || '-'}</dd>
<dt>Author</dt><dd>${str(rule.author) || '-'}</dd>
<dt>Date</dt><dd>${day(rule.date) || str(rule.date) || '-'}${rule.modified ? html` <span class="muted">modified ${day(rule.modified) || str(rule.modified)}</span>` : ''}</dd>
<dt>Log source</dt><dd>${logsource || '-'}</dd>
<dt>Sigma id</dt><dd><code class="wrap">${str(rule.id) || '-'}</code></dd>
</dl>`;

  const catches = r.evidence
    ? tpFiles.length
      ? tpFiles.map((f) => html`${fileLine(f, 'true positive')}${eventsTable(r, f, parsed)}`)
      : html`<p class="muted">The replay saved no attack-data results for this rule.</p>`
    : html`<p class="muted">Not run yet: the replay has not written evidence for this rule.</p>`;

  const benign = html`${r.evidence ? (benignFiles.length ? benignFiles.map((f) => fileLine(f, 'benign')) : html`<p class="muted">No benign results saved.</p>`) : html`<p class="muted">Not run yet.</p>`}
${testList(r, 'benign') ? html`<p class="note">Recorded into the benign file, one after another:</p>${testList(r, 'benign')}` : ''}`;

  const rerun = codeBlock(
    `docker run --rm ${IMAGE} test ${r.slug}\n\n# Run this rule over your own Sysmon for Linux log (one XML event per line). Nothing is uploaded.\ndocker run --rm -v "$PWD:/logs:ro" ${IMAGE} scan /logs/sysmon.log --rule ${r.slug}`,
    { lang: 'sh' },
  );

  const main = html`<div class="rule-main">
<section class="panel prose"><h2 class="section-head">About</h2>${paragraphs(rule.description)}
${fps.length ? html`<h3>Known false positives</h3><ul class="tight">${fps.map((f) => html`<li>${str(f)}</li>`)}</ul>` : ''}
${refs.length ? html`<h3>References</h3><ul class="tight refs">${refs.map((u) => html`<li><a class="text-link" href="${u}">${u}</a></li>`)}</ul>` : ''}
</section>
${panel('What it catches', html`${catches}${testList(r, 'true_positive') ? html`<p class="note">The attack emulation recorded these steps:</p>${testList(r, 'true_positive')}` : ''}`)}
${panel('Benign tests', benign)}
${baselineSample(r, parsed)}
${panel('Rerun it', html`${rerun}<p class="note">The <a class="text-link" href="/replay/">replay page</a> has the way to run it without Docker.</p>`)}
${panel('Sigma rule', codeBlock(r.source ?? '', { lang: 'yaml' }), { aside: html`<a class="text-link" href="${blob(r.file)}">${r.file}</a>` })}
${panel('Splunk', r.splunk ? codeBlock(r.splunk.text ?? '', { lang: 'yaml' }) : html`<p class="muted">No Splunk version yet.</p>`, { aside: r.splunk ? html`<a class="text-link" href="${blob(r.splunk.path)}">${r.splunk.path}</a>` : null })}
${panel(
  'SentinelOne',
  r.s1 ? html`${codeBlock(r.s1.text ?? '')}<p class="note">Converted from the Sigma rule. Its logic is tested through the Sigma rule; the query has not yet been tested on a SentinelOne tenant.</p>` : html`<p class="muted">No SentinelOne version yet.</p>`,
  { aside: r.s1 ? html`<a class="text-link" href="${blob(r.s1.path)}">${r.s1.path}</a>` : null },
)}
</div>`;

  const rail = html`<aside class="rule-rail">
${panel('Facts', facts)}
${panel('Benign baseline', html`<p class="result-line">${base.status ? pill(base.status) : ''} ${base.text}</p>${base.optOut ? html`<p class="note">This rule may match up to ${num(base.optOut.allowed)} baseline events: ${base.optOut.reason || 'no reason given'}.</p>` : ''}<p class="note"><a class="text-link" href="/baseline/">What the baseline is</a></p>`)}
${panel('CI history', ciStrip(r))}
${panel('Upstream', upstreamList(r, site.upstreamChecked))}
${panel('Downloads', downloads(r))}
</aside>`;

  return html`<nav class="crumbs" aria-label="Breadcrumb"><a href="/detections/">Detections</a><span aria-hidden="true">/</span><span aria-current="page">${r.slug}</span></nav>
${pageHead(str(rule.title) || r.slug, r.slug, html`<div class="head-status">${pill(status, status ? (status === 'pass' ? 'passing' : 'failing') : 'not run yet')}</div>`)}
<div class="rule-grid">${main}${rail}</div>`;
}

/* --------------------------------------------------------- baseline page */

/** "51,234 sysmon_linux, 9,100 auditd". */
function byFormat(chunks) {
  const totals = new Map();

  for (const c of chunks) totals.set(str(c.format) || 'unknown', (totals.get(str(c.format) || 'unknown') ?? 0) + (c.events ?? 0));

  return [...totals].map(([f, n]) => `${num(n)} ${f}`).join(', ') || null;
}

export function baselinePage(site) {
  const m = site.manifest;
  const t = m?.totals;
  const head = pageHead('Benign baseline', 'One shared body of ordinary activity that every rule is replayed against. A rule passes only if it stays at or under the allowed number of matches on all of it.');

  if (!m) {
    return html`${head}${panel('Not collected yet', html`<p>The baseline manifest (<code>baseline/manifest.yml</code> in visi-detections) does not exist yet, so no rule has been replayed against a baseline. Rule pages say "baseline not collected yet" until it does.</p>`)}`;
  }

  const hosts = m.hosts.length
    ? html`<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Host</th><th scope="col">Role</th><th scope="col">OS</th></tr></thead><tbody>${m.hosts.map((h) => html`<tr><td class="m-name">${str(h.name)}</td><td class="wrap">${str(h.role)}</td><td>${str(h.os)}</td></tr>`)}</tbody></table></div>`
    : html`<p class="muted">No hosts listed.</p>`;

  const chunks = m.chunks.length
    ? html`<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Start</th><th scope="col">End</th><th scope="col">Host</th><th scope="col">Format</th><th scope="col">Events</th><th scope="col">Hours</th><th scope="col">SHA-256</th><th scope="col">File</th></tr></thead><tbody>${m.chunks.map((c) => {
        const url = safeUrl(c.url);

        return html`<tr><td class="num">${when(c.start) || str(c.start)}</td><td class="num">${when(c.end) || str(c.end)}</td><td>${str(c.host)}</td><td>${str(c.format)}</td><td class="num">${c.events === null ? '-' : num(c.events)}</td><td class="num">${c.hours === null ? '-' : Number.isInteger(c.hours) ? num(c.hours) : c.hours.toFixed(1)}</td><td class="num" title="${str(c.sha256)}">${str(c.sha256).slice(0, 12)}</td><td>${url ? html`<a class="text-link" href="${url}">download</a>` : html`<span class="muted">${str(c.path)}</span>`}</td></tr>`;
      })}</tbody></table></div>`
    : html`<p class="muted">No chunks collected yet. Rules are not replayed against a baseline until the first chunk is published.</p>`;

  const first = m.chunks.find((c) => safeUrl(c.url));
  const how = codeBlock(
    first
      ? `curl -LO ${first.url}\necho "${str(first.sha256)}  ${String(first.url).split('/').pop()}" | sha256sum -c\ngunzip ${String(first.url).split('/').pop()}`
      : 'curl -LO <url from the table>\necho "<sha256>  <file>" | sha256sum -c\ngunzip <file>',
    { lang: 'sh' },
  );

  return html`${head}
${m.about ? html`<section class="panel prose"><h2 class="section-head">What it is</h2>${paragraphs(m.about)}</section>` : ''}
<div class="dash-main"><div class="tiles">
${tile('Events', t.chunks ? num(t.events) : 'none yet', byFormat(m.chunks))}
${tile('Hours covered', t.chunks ? (Number.isInteger(t.hours) ? num(t.hours) : t.hours.toFixed(1)) : 'none yet')}
${tile('Hosts recorded', num(t.hosts), plural(m.hosts.length, 'host') + ' listed')}
${tile('Chunks', num(t.chunks))}
${tile('First day', t.first ? day(t.first) : '-')}
${tile('Matches allowed', num(m.maxMatches), 'per rule, unless it opts out')}
</div></div>
${panel('Hosts', hosts, { aside: plural(m.hosts.length, 'host') })}
${panel('Chunks', chunks, { aside: plural(m.chunks.length, 'chunk') })}
${m.chunks.length ? panel('Download it', html`${how}<p class="note">Each chunk is a gzip file with one event per line: Sysmon for Linux XML or auditd records, as its format says. Check it against its SHA-256 before use. Rules are replayed against the Sysmon for Linux chunks; the replay container downloads and checks them for you: <code>docker run --rm ${IMAGE} test</code>.</p>`) : ''}
<section class="panel prose"><h2 class="section-head">Limits</h2>
<p>The baseline is lab hosts running scripted, ordinary workloads on an isolated network. It is not production traffic from real users. A rule with 0 hits here can still fire on activity the baseline does not contain. Each rule page states the size of what it was replayed against rather than calling it free of false positives.</p>
<p>A rule may be allowed some baseline matches only with a written reason in its <code>dataset.yml</code>; that reason is shown on the rule's page.</p>
</section>`;
}

/* ------------------------------------------------------------ static pages */

export function replayPage(site) {
  const sha = site.zircoliteSha;

  return html`${pageHead('Rerun it', 'Check our results on your own machine, or run our rules over your own logs.')}
${panel('Replay our tests', html`${codeBlock(`docker run --rm ${IMAGE} test`, { lang: 'sh' })}<p class="note">Replays every rule over its recorded attack data, its benign tests and the benign baseline, then prints a table of results. Add rule names after <code>test</code> to run only those. The image is built from <a class="text-link" href="${REPO}">visi-detections</a> on every push to main.</p>`)}
${panel('Scan your own logs', html`${codeBlock(`docker run --rm -v "$PWD:/logs:ro" ${IMAGE} scan /logs/sysmon.log\n\n# One rule only\ndocker run --rm -v "$PWD:/logs:ro" ${IMAGE} scan /logs/sysmon.log --rule linux_xmrig_style_miner_execution`, { lang: 'sh' })}<p class="note">Takes Sysmon for Linux logs with one XML event per line, plain or gzip. Prints which rules fired and the key fields of the matching events. It reads the files read-only and never uploads anything.</p>`)}
${panel('Without Docker', html`${codeBlock(`git clone https://github.com/visiutrgv/visi-detections.git
cd visi-detections
git clone https://github.com/wagga40/Zircolite.git /tmp/zircolite
git -C /tmp/zircolite checkout ${sha}
python3 -m venv /tmp/zv
/tmp/zv/bin/pip install /tmp/zircolite pyyaml

/tmp/zv/bin/python tools/visi_replay.py test --zircolite /tmp/zircolite/zircolite.py
/tmp/zv/bin/python tools/visi_replay.py scan /path/to/sysmon.log --zircolite /tmp/zircolite/zircolite.py
/tmp/zv/bin/python tools/visi_replay.py list`, { lang: 'sh' })}<p class="note">Needs Python 3.12 or later and git. Zircolite is pinned to the same commit CI and the container use. Set <code>VISI_ZIRCOLITE</code> to the path of <code>zircolite.py</code> to leave out <code>--zircolite</code>.</p>`)}
<section class="panel prose"><h2 class="section-head">If your result differs</h2>
<p>Open an issue at <a class="text-link" href="${ISSUES}">visi-detections</a> with the command you ran, the output, and the image tag or commit. Please do not attach logs that contain your own hostnames, users or addresses.</p>
</section>`;
}

export function methodologyPage() {
  return html`${pageHead('Methodology', 'How the test data is made, and what the results do and do not show.')}
<div class="prose-grid">
<section class="panel prose"><h2 class="section-head">Recording attacks</h2>
<p>Each rule has an emulation: a list of steps, in the style of Atomic Red Team tests, that reproduces what the endpoint sees during the attack. That means process names, command lines, file paths and process trees.</p>
<p>The emulations never run real malware. A miner is <code>/bin/sleep</code> copied under a miner's name; a backdoor is a harmless script saved where the real one would be. The emulation file is published next to the rule, so anyone can record it again.</p>
<p>Steps run on a disposable Debian 13 virtual machine with Sysmon for Linux and auditd, on a network with no internet access. The machine goes back to a clean snapshot before each recording.</p>
</section>
<section class="panel prose"><h2 class="section-head">Scrubbing</h2>
<p>Recorded logs are scrubbed before they are published. Lab host names, user names and addresses are replaced with placeholders such as <code>lab-linux-01</code>, <code>victim</code> and documentation addresses like <code>192.0.2.10</code>. Nothing on this site comes from a real person's machine.</p>
</section>
<section class="panel prose"><h2 class="section-head">Benign tests</h2>
<p>Each rule also has benign tests: ordinary admin and developer commands chosen to look like the attack. For a miner rule that means curl with <code>-o</code> and a mining port, or ssh with a jump host on port 4444. They are recorded the same way, and the rule must stay quiet on them (normally zero matches).</p>
<p>Benign tests check the edges we thought of. They do not prove the rule is quiet on everything else.</p>
</section>
<section class="panel prose"><h2 class="section-head">The benign baseline</h2>
<p>The <a class="text-link" href="/baseline/">baseline</a> is a larger, shared body of ordinary activity from lab hosts running scripted workloads. Every rule is replayed against all of it. Its size is stated as events, hours and hosts, so "0 hits" always comes with "out of how much".</p>
<p>Lab workloads are not production. A rule with no baseline hits can still be noisy somewhere else, and we say "0 hits in N events", never "no false positives".</p>
</section>
<section class="panel prose"><h2 class="section-head">How results are produced</h2>
<p><a class="text-link" href="https://github.com/wagga40/Zircolite">Zircolite</a>, at a pinned commit, runs each Sigma rule over the recorded files. CI does this on every change to visi-detections, and this site does it again every six hours before it rebuilds. The pages show that replay's output, not a hand-written summary.</p>
<p>The Splunk versions are tested separately in CI with Splunk's own contentctl. The SentinelOne versions are converted from the Sigma rules and have not yet been tested on a SentinelOne tenant.</p>
<p>The marked text in "What it catches" is worked out by this site from the rule and the matched event, to show which part of the rule matched. Zircolite decides whether an event matches; the marking does not.</p>
</section>
</div>`;
}

export function licensePage() {
  return html`${pageHead('License')}
<section class="panel prose">
<p>The rules, tools and recorded data in <a class="text-link" href="${REPO}">visi-detections</a> are licensed under the <a class="text-link" href="https://www.apache.org/licenses/LICENSE-2.0">Apache License 2.0</a>. See its <a class="text-link" href="${REPO}/blob/main/LICENSE">LICENSE</a> file.</p>
<p>Data copied or derived from <a class="text-link" href="https://github.com/splunk/attack_data">splunk/attack_data</a> keeps that project's Apache-2.0 license and is marked where it is used.</p>
<p>The pages on this site are built from that repository, so the rules, queries and events shown here are under the same license. You may use them, change them and share them, including commercially, as long as you keep the license and notices.</p>
<p>The Inter typeface is used under the SIL Open Font License (<a class="text-link" href="/fonts/OFL.txt">OFL.txt</a>).</p>
</section>`;
}

export function notFoundPage() {
  return html`${pageHead('Page not found', 'There is no page at this address.')}
<section class="panel prose"><p>Try the <a class="text-link" href="/detections/">list of detections</a> or the <a class="text-link" href="/">home page</a>. If a link on this site brought you here, please <a class="text-link" href="${ISSUES}">report it</a>.</p></section>`;
}

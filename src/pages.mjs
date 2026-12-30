// The pages. Every value from the detections checkout, the evidence or the
// GitHub API goes through html`` (escaped) or markText (escaped, then marked).

import { day, esc, html, num, plural, raw, safeUrl, when } from './html.mjs';
import { art } from './art.mjs';
import { FEEDBACK_NOTE, feedbackLinks } from './feedback.mjs';
import { arrowBox, articleHero, HOW_WE_TEST, subNav, codeBlock, FEED, HUB, icon, IMAGE, ISSUES, LIBRARY, LOOKALIKES, MAIN, metaLine, pageHero, panel, people, person, pill, prPill, REPO, REPORTS, REPORTS_LABEL, sheet, subscribeForm, subscribeHref, tile } from './layout.mjs';
import { renderMarkdown } from './ti.mjs';
import { sandboxPointer } from './sandbox.mjs';
import { evidenceFiles, sandboxCheck, sigmaAuthors } from './load.mjs';
import { evaluate, getField, highlight, markText, parseDetection } from './sigma.mjs';
import { apDay, currentSelectionSince, currentVersion, digestNote, scoreExplanation, span, versionFor, weeklyNote } from './score.mjs';

/** The weekly detections pack releases (tagged pack-*) of visi-detections. */
export const PACKS = `${REPO}/releases?q=pack-`;

const blob = (path) => `${REPO}/blob/main/${path.split('/').map(encodeURIComponent).join('/')}`;
const rawFile = (path) => `${REPO}/raw/main/${path.split('/').map(encodeURIComponent).join('/')}`;

/** A visi-detections commit, linked; plain text for anything that isn't one. */
const commitLink = (sha) =>
  /^[0-9a-f]{7,40}$/.test(String(sha ?? '')) ? html`<a class="text-link" href="${REPO}/commit/${sha}"><code>${String(sha).slice(0, 7)}</code></a>` : html`<code>${sha ? String(sha).slice(0, 7) : 'unknown'}</code>`;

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

// One technique per item. With the intel section built, a technique links to its page there
// and ATT&CK's page is the second link, named for the technique.
const techLinks = (rule, names, intel = null) =>
  html`<ul class="chip-list">${techniques(rule).map((t) => {
    const name = names?.[t.id] ?? intel?.techById?.get(t.id)?.name ?? null;

    return intel?.techPages?.has(t.id)
      ? html`<li><a class="text-link" href="${LIBRARY}attack/${t.id}/">${t.id}</a>${name ? html` <span class="muted">${name}</span>` : ''}<a class="m-sub" href="${t.url}" aria-label="${t.id} on ATT&amp;CK">On ATT&amp;CK</a></li>`
      : html`<li><a class="text-link" href="${t.url}">${t.id}</a>${names?.[t.id] ? html` <span class="muted">${names[t.id]}</span>` : ''}</li>`;
  })}</ul>`;

/**
 * The intel actors whose technique lists hold the rule's techniques: the top 10 by how
 * many they hold, then by name. [{ actor, ids }].
 */
export function groupsForRule(rule, intel, { top = 10 } = {}) {
  if (!intel?.actors) return [];

  const ids = [...new Set(techniques(rule).map((t) => t.id))];

  return intel.actors
    .map((actor) => ({ actor, ids: ids.filter((id) => actor.techSet?.has(id)) }))
    .filter((x) => x.ids.length)
    .sort((a, b) => b.ids.length - a.ids.length || String(a.actor.name).localeCompare(String(b.actor.name)))
    .slice(0, top);
}

function groupsPanel(rule, intel) {
  const rows = groupsForRule(rule, intel);

  if (!rows.length) return '';

  const terms = safeUrl(intel.meta?.attack?.terms);

  return panel(
    'Groups known to use these techniques',
    html`<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Actor</th><th scope="col">Techniques matched</th></tr></thead><tbody>${rows.map(
      ({ actor, ids }) => html`<tr><th scope="row"><a class="m-name text-link" href="${LIBRARY}actors/${actor.id}/">${actor.name}</a>${actor.ids?.attack ? html`<span class="m-sub">${actor.ids.attack}</span>` : ''}</th><td>${ids.join(', ')}</td></tr>`,
    )}</tbody></table></div><p class="note">From each actor's ATT&amp;CK and VISI evidence technique lists. Using a technique is not the same as being seen by this rule. ${intel.meta?.attack?.attribution ?? ''}${terms ? html` <a class="text-link" href="${terms}">Terms of use</a>` : ''}</p>`,
    { aside: html`<a class="text-link" href="${LIBRARY}actors/">All actors</a>` },
  );
}

/** Paragraphs from a YAML block scalar: blank lines split, single newlines join. */
function paragraphs(text) {
  return String(text ?? '')
    .split(/\n\s*\n/)
    .map((p) => p.replace(/\s*\n\s*/g, ' ').trim())
    .filter(Boolean)
    .map((p) => html`<p>${p}</p>`);
}

const VISI_OWNER = { username: null, name: 'VISI' };

/** The small label on AI-drafted rules (Sigma key x_visi_ai_drafted). */
const aiLabel = (r) => (r.ai ? html` ${pill('ai', 'AI-drafted')}` : '');

/** The rule page's disclosure: which model drafted it and who approved it. */
const aiLine = (ai) =>
  html`Drafted by AI${ai.model ? html` (<code>${ai.model}</code>)` : ''}, tested on the VISI range ${ai.approver ? html`and approved by ${person(ai.approver)}` : html`<span class="muted">(approver not recorded)</span>`}`;
/** True when the rule's people come from owners.json (Ocelot), not the Sigma author fallback. */
const hasOwners = (r) => r.ownersFrom === 'owners' && r.owners?.length > 0;
/** The people listed for a rule: its owners, else its Sigma authors, else VISI. */
const ownersOf = (r) => (r.owners?.length ? r.owners : [VISI_OWNER]);
const ownerNames = (r) => ownersOf(r).map((o) => o.name).join(' ');
/**
 * "Owner"/"Owners" for owners from Ocelot; "Author"/"Authors" when the names are the Sigma
 * author fallback, so the page never claims ownership Ocelot did not record.
 */
const ownersLabel = (r) => {
  const n = ownersOf(r).length === 1 ? '' : 's';
  return hasOwners(r) || !r.owners?.length ? `Owner${n}` : `Author${n}`;
};
/** The rule page's Owner row: Ocelot's owners, else VISI (the Sigma author has its own row). */
const ruleOwners = (r) => (hasOwners(r) ? r.owners : [VISI_OWNER]);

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

  // sigma_test.py skips the (Linux-only) baseline for another platform's rule, and says why
  if (b?.status === 'skip' && b.skip_reason) {
    return { status: null, na: true, text: `Not applicable: ${str(b.skip_reason)}.`, short: 'not applicable', optOut: opt };
  }

  if (!b || b.status === 'skip' || !Number(b.chunks) || b.matches === null || b.matches === undefined) {
    return { status: null, text: 'Collection pending.', short: 'collection pending', optOut: opt };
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

  return files.every((f) => f.ok) && base !== 'fail' && sandboxCheck(r)?.result !== 'fail' ? 'pass' : 'fail';
}

const tpTotal = (r) => evidenceFiles(r, 'true positive').reduce((a, f) => a + (f.matches ?? 0), 0);

function benignCell(r) {
  const files = evidenceFiles(r, 'benign');

  if (!files.length) return html`<span class="muted">not run yet</span>`;

  const total = files.reduce((a, f) => a + (f.matches ?? 0), 0);

  return html`${pill(files.every((f) => f.ok) ? 'pass' : 'fail')} <span class="num">${plural(total, 'match', 'matches')}</span>`;
}

/**
 * The newest CI result of one rule from another engine (e.g. 'splunk'): {status, date, url,
 * newer} or null. newer is the date of a later CI run that published no result for it (the
 * engine's job failed or was skipped there), so an old pass is never shown as current.
 */
function engineCi(r, engine) {
  const runs = [...r.ci].reverse();

  for (const [i, { run }] of runs.entries()) {
    const mine = (run?.results ?? []).filter((x) => x && x.rule === r.slug && x.engine === engine);
    if (!mine.length) continue;
    const status = mine.some((x) => x.result === 'fail') ? 'fail' : mine.some((x) => x.result === 'pass') ? 'pass' : 'skip';

    return { status, date: run.date ?? null, url: run.url ?? null, newer: i > 0 ? (runs[0].run?.date ?? null) : null };
  }

  return null;
}

/** The SentinelOne tenant test recorded in dataset.yml, whatever its result. */
function s1Tenant(r) {
  const t = r.dataset?.s1_tenant_test;

  return t && typeof t === 'object' && t.result ? t : null;
}

function lastCi(r) {
  const latest = [...r.ci].reverse().find((c) => c.status);

  return latest ?? null;
}

function upstreamCell(r) {
  if (!r.upstream.length) return html`<span class="muted">none yet</span>`;

  return r.upstream.map((u, i) => html`${i ? raw('<br>') : ''}${safeUrl(u.url) ? html`<a class="text-link nowrap" href="${safeUrl(u.url)}">${u.target ?? 'upstream'}</a>` : html`<span class="nowrap">${u.target ?? 'upstream'}</span>`} ${prPill(u.state)}`);
}

/* ----------------------------------------------------- detections table */

function rulesTable(site) {
  if (!site.rules.length) return html`<p class="empty">No rules found in sigma/.</p>`;

  const rows = site.rules.map((r) => {
    const ci = lastCi(r);
    const tp = evidenceFiles(r, 'true positive');
    const base = baselineResult(r, site.manifest);

    return html`<tr data-rule-row data-search="${ruleSearchText(r, site)}">
<td class="rule-cell"><a class="m-name text-link" href="/detections/${r.slug}/">${str(r.rule.title) || r.slug}</a>${aiLabel(r)}<span class="m-sub">${r.slug}</span><span class="m-sub owners">${ownersLabel(r)}: ${people(ownersOf(r))}</span></td>
<td data-label="ATT&amp;CK">${techniques(r.rule).map((t, i) => html`${i ? raw('<br>') : ''}<a class="text-link" href="${t.url}">${t.id}</a>`)}<span class="m-sub">${tactics(r.rule).join(', ')}</span></td>
<td data-label="Severity">${str(r.rule.level)}</td>
<td data-label="Lab emulation">${tp.length ? html`${pill(tp.every((f) => f.ok) ? 'pass' : 'fail')} <span class="num">${plural(tpTotal(r), 'match', 'matches')}</span>` : html`<span class="muted">not run yet</span>`}</td>
<td data-label="Benign tests">${benignCell(r)}</td>
<td data-label="Baseline">${base.status ? html`${pill(base.status)} <span class="num">${base.short}</span>` : html`<span class="muted">${base.short}</span>`}</td>
<td data-label="Last CI">${ci ? html`${pill(ci.status)} <a class="m-sub" href="${safeUrl(ci.run.url) ?? '#'}">${day(ci.run.date)}</a>` : html`<span class="muted">no runs yet</span>`}</td>
<td class="rule-cell" data-label="Upstream">${upstreamCell(r)}</td>
</tr>`;
  });

  return html`<div class="table-wrap"><table class="machines rules">
<thead><tr><th scope="col">Rule</th><th scope="col">ATT&amp;CK</th><th scope="col">Severity</th><th scope="col">Lab emulation</th><th scope="col">Benign tests</th><th scope="col">Baseline</th><th scope="col">Last CI</th><th scope="col">Upstream</th></tr></thead>
<tbody>${rows}</tbody></table></div>`;
}

/** What the detection search matches: title, rule name, platform (log source) and ATT&CK. */
export function ruleSearchText(r, site) {
  const ls = r.rule.logsource && typeof r.rule.logsource === 'object' ? Object.values(r.rule.logsource).map(str) : [];
  const tech = techniques(r.rule).flatMap((t) => [t.id, site.attackNames?.[t.id] ?? '']);

  return [str(r.rule.title), r.slug, ...ls, ...tech, ...tactics(r.rule), str(r.rule.level)].join(' ').toLowerCase().replace(/\s+/g, ' ').trim();
}

function replayLine(site) {
  const s = site.summary;

  if (!s) return 'The replay has not run yet, so no results are shown.';

  return `Results from the replay of ${when(s.generated) || 'an unknown date'}${s.zircolite && s.zircolite !== 'unknown' ? `, Zircolite ${String(s.zircolite).slice(0, 12)}` : ''}.`;
}

export function detectionsPage(site) {
  const withEv = site.rules.filter((r) => r.evidence || r.summary);
  const passing = site.rules.filter((r) => ruleStatus(r, site.manifest) === 'pass').length;

  return html`${pageHero({
    title: 'Detections',
    blurb: `Every rule in visi-detections, with what it was tested against. ${replayLine(site)}`,
    actions: [
      { href: '/replay/', label: 'Rerun it yourself' },
      { href: REPO, label: 'Rules on GitHub', kind: 'ghost' },
      { href: PACKS, label: 'Weekly detections pack', kind: 'ghost' },
    ],
    current: '/detections/',
  })}
${sheet(html`${panel('Rules', html`<form class="ti-filters rule-filters" role="search" data-rule-filters hidden>
<label class="ti-search"><span class="visually-hidden">Search detections</span>${icon('search', 16)}<input type="search" name="q" placeholder="Search detections by title, platform or ATT&amp;CK technique, e.g. T1496" autocomplete="off"></label>
</form>
<div class="count-row" data-rule-count-row hidden><p class="meta-count" data-rule-count aria-live="polite"></p><button type="button" class="btn btn-small" data-rule-clear hidden>Clear search</button></div>
${rulesTable(site)}<p class="empty" data-rule-empty hidden>No detection matches that search. Try a technique such as T1496, a platform such as linux, or part of a title.</p>`, { aside: plural(site.rules.length, 'rule') })}
<p class="note">Lab emulation: matches in the recorded lab emulation of the attack (the rule must reach its minimum). Benign tests: matches in recorded look-alike activity made for this rule (normally none allowed). Baseline: matches in the shared benign baseline. Last CI: the newest run of the detections workflow on main.</p>
${statStrip([
    [num(site.rules.length), 'Rules in visi-detections'],
    [withEv.length ? `${num(passing)} of ${num(site.rules.length)}` : 'not run yet', site.summary ? `Passing the lab replay of ${day(site.summary.generated)} (recorded emulations and benign tests${site.manifest?.totals?.chunks ? ', benign baseline' : '; baseline pending'})` : 'Passing: no replay results yet'],
    [num(new Set(site.rules.flatMap((r) => techniques(r.rule).map((t) => t.id))).size), 'ATT&CK techniques covered'],
    [site.manifest?.totals?.chunks ? num(site.manifest.totals.events) : 'not collected yet', 'Benign baseline events every rule is replayed against'],
  ])}`)}`;
}

/** A row of big numbers in bordered cells, like the category strip. */
export function statStrip(stats) {
  return html`<dl class="stats">${stats.map(([value, label]) => html`<div><dt${/\d/.test(String(value)) ? '' : raw(' class="is-text"')}>${value}</dt><dd>${label}</dd></div>`)}</dl>`;
}

/* ------------------------------------------------------------- posts */

const KIND = {
  detection: { label: 'Detection', hue: 'cyan', filter: 'Detections' },
  digest: { label: 'Daily digest', hue: 'blue', filter: 'Daily digests' },
  weekly: { label: 'Weekly report', hue: 'lime', filter: 'Weekly reports' },
  report: { label: 'Highlighted report', hue: 'pink', filter: 'Highlighted reports' },
};

// As on the main site: plain KB, and only the weekly ZIP switches to MB from 1024 KB.
const kb = (n, { mb = false } = {}) => (n === null || n === undefined ? '' : mb && n >= 1024 ? `${(n / 1024).toFixed(1)} MB` : `${n} KB`);

/** Everything publishable as one list of posts, newest first. */
export function posts(site, ti) {
  const out = [];

  for (const r of site.rules) {
    const status = ruleStatus(r, site.manifest);
    const date = String(r.rule.modified ?? r.rule.date ?? '').replaceAll('/', '-').slice(0, 10);

    out.push({
      kind: 'detection',
      seed: r.slug,
      href: `/detections/${r.slug}/`,
      title: str(r.rule.title) || r.slug,
      desc: String(r.rule.description ?? '').replace(/\s+/g, ' ').trim(),
      date,
      meta: [{ icon: 'person', text: html`<span class="owners">${people(ownersOf(r))}</span>` }, { icon: status === 'pass' || status === 'fail' ? status : 'clock', text: status ? (status === 'pass' ? 'lab replay passing' : 'lab replay failing') : 'not run yet' }],
      search: `${r.slug} ${str(r.rule.title)} ${ownerNames(r)} ${techniques(r.rule).map((t) => t.id).join(' ')} detection rule`,
    });
  }
  for (const w of ti?.weeks ?? []) {
    out.push({
      kind: 'weekly',
      seed: w.date,
      href: weeklyHref(w),
      title: w.title,
      desc: w.summary,
      date: w.date,
      meta: [w.indicators !== null ? { icon: 'fingerprint', text: `${num(w.indicators)} indicators` } : null, w.author ? { icon: 'person', text: html`Prepared by ${person(w.author)}` } : null],
      downloads: weeklyDownloads(w),
      search: `${w.title} ${w.summary} weekly threat report`,
    });
  }
  for (const p of ti?.reports ?? []) {
    out.push({
      kind: 'report',
      seed: p.slug,
      href: `${REPORTS}${p.slug}/`,
      title: p.title,
      desc: p.description,
      date: p.date,
      image: p.image,
      meta: [p.author ? { icon: 'person', text: person(p.author) } : null, { icon: 'clock', text: `${p.minutes} min read` }],
      search: `${p.title} ${p.description} ${p.author} ${p.tags.join(' ')} highlighted report`,
    });
  }
  for (const d of ti?.digests ?? []) {
    out.push({
      kind: 'digest',
      seed: d.date,
      href: digestHref(d),
      title: d.title,
      desc: d.summary,
      date: d.date,
      meta: [d.indicators !== null ? { icon: 'fingerprint', text: `${num(d.indicators)} indicators` } : null, d.author ? { icon: 'person', text: html`Prepared by ${person(d.author)}` } : null],
      downloads: digestDownloads(d),
      search: `${d.title} ${d.summary} daily ioc digest`,
    });
  }

  return out.sort((a, b) => String(b.date).localeCompare(String(a.date)));
}

const postMeta = (p, { label = true } = {}) => metaLine([label ? { label: KIND[p.kind].label, hue: KIND[p.kind].hue } : null, ...p.meta, p.date ? { icon: 'calendar', text: day(p.date) || p.date } : null]);

/** The footer's recent posts. */
export const recentPosts = (list) => list.slice(0, 3).map((p) => ({ href: p.href, title: p.title, meta: [{ text: KIND[p.kind].label }, p.date ? { icon: 'calendar', text: day(p.date) } : null] }));

/** A horizontal card: art left, label and meta, title, description, accent arrow right. */
export function hcard(p, { size = 'sm', extra = null, attrs = '' } = {}) {
  const media = p.image ? html`<img src="${p.image}" alt="" loading="lazy">` : art(p.kind, p.seed);

  return html`<article class="hcard hcard-${size}" data-kind="${p.kind}"${raw(attrs)}>
<div class="hcard-img">${media}</div>
<div class="hcard-body">${postMeta(p)}<h3 class="hcard-title"><a class="stretched" href="${p.href}">${p.title}</a></h3>${size === 'lg' && p.desc ? html`<p class="hcard-desc">${clip(p.desc, 160)}</p>` : ''}${extra ?? ''}</div>
${arrowBox('arrow-acc')}
</article>`;
}

const clip = (s, n) => (String(s).length > n ? `${String(s).slice(0, n - 1).replace(/\s+\S*$/, '')}…` : String(s));

/* ------------------------------------------------------------- home page */

/** "Latest from VISI": the newest rule, daily digest and weekly report, one compact cell each. */
function latestRow(list) {
  const picks = ['detection', 'digest', 'weekly'].map((k) => list.find((p) => p.kind === k)).filter(Boolean);

  if (!picks.length) return '';

  return html`<section class="latest" aria-labelledby="latest-title"><div class="container">
<h2 class="latest-title" id="latest-title">Latest from VISI</h2>
<ul class="latest-row">${picks.map(
    (p) => html`<li class="latest-cell" data-kind="${p.kind}">${metaLine([{ label: KIND[p.kind].label, hue: KIND[p.kind].hue }, p.date ? { icon: 'calendar', text: day(p.date) || p.date } : null])}
<h3 class="latest-name"><a class="stretched" href="${p.href}">${p.title}</a></h3>
${p.desc ? html`<p class="latest-desc">${clip(p.desc, 150)}</p>` : ''}
<div class="latest-foot">${metaLine(p.meta)}${arrowBox('arrow-acc')}</div></li>`,
  )}</ul></div></section>`;
}

const UPSTREAM_ABOUT = {
  'SigmaHQ/sigma': 'The main open collection of Sigma detection rules.',
  'Sentinel-One/ai-siem': 'Community detections for SentinelOne.',
  'splunk/attack_data': 'Recorded attack data for testing Splunk detections.',
  'splunk/security_content': "Splunk's open collection of detections.",
};
const UPSTREAM_SHOWN = 5;

/**
 * Pull requests GitHub reports as merged or open, by project: [{ target, prs: [{ url, title, state, checked }] }].
 * Anything else (draft, closed, not opened, state unknown) stays off the home page; rule pages show it.
 * `from` is 'detections', 'fuzzing' or both. A fuzzing fix counts only once it is merged: an open one
 * would name a project that may still have findings we haven't published.
 */
export function upstreamWork(site, from = ['detections', 'fuzzing']) {
  const byTarget = new Map();
  const seen = new Set();
  const add = (u, target, title, states) => {
    const url = safeUrl(u.url);

    if (!url || seen.has(url) || !states.includes(u.state)) return;
    seen.add(url);
    if (!byTarget.has(target)) byTarget.set(target, []);
    byTarget.get(target).push({ url, state: u.state, checked: u.checked ?? null, title });
  };

  if (from.includes('detections')) {
    for (const r of site.rules) {
      // "New rule: X" and "Add dataset: X" say what the project's description already says.
      for (const u of r.upstream) add(u, str(u.target) || 'Other projects', (u.title || str(r.rule.title) || r.slug).replace(/^(add community detection|new rule|new detection|add dataset):\s*/i, ''), ['merged', 'open']);
    }
  }
  if (from.includes('fuzzing')) {
    for (const u of site.fuzzingFixes ?? []) {
      const target = /^https:\/\/github\.com\/([\w.-]+\/[\w.-]+)\/pull\/\d+/.exec(u.url)?.[1];
      const title = u.title.replace(/^fix(\([^)]*\))?:\s*/i, '');

      if (target && title) add(u, target, title[0].toUpperCase() + title.slice(1), ['merged']);
    }
  }

  const merged = (prs) => prs.filter((p) => p.state === 'merged').length;

  return [...byTarget]
    .map(([target, prs]) => ({ target, prs: prs.sort((a, b) => (b.state === 'merged') - (a.state === 'merged') || a.title.localeCompare(b.title)) }))
    .sort((a, b) => merged(b.prs) - merged(a.prs) || b.prs.length - a.prs.length || a.target.localeCompare(b.target));
}

/** The counts, the pull requests by project and when they were checked; '' when there are none. */
export function upstreamBody(work, intro, { after = '' } = {}) {
  if (!work.length) return '';

  const all = work.flatMap((w) => w.prs);
  const accepted = all.filter((p) => p.state === 'merged').length;
  // A state kept from an earlier run is older than this build, so show the oldest check.
  const checked = all.map((p) => p.checked).filter(Boolean).sort()[0];
  const item = (p) => html`<li>${prPill(p.state, p.state === 'merged' ? 'Accepted' : 'Open')}<a class="text-link" href="${p.url}">${p.title}</a></li>`;

  return html`<p class="upstream-lead">${intro} ${accepted ? html`<strong>${num(accepted)} accepted</strong>${all.length > accepted ? `, ${num(all.length - accepted)} waiting for a decision` : ''}` : `${num(all.length)} waiting for a decision`}. Each links to its pull request.${after ? ` ${after}` : ''}</p>
<ul class="latest-row">${work.map(
    ({ target, prs }) => html`<li class="latest-cell"><h3 class="latest-name">${target}</h3>${UPSTREAM_ABOUT[target] ? html`<p class="latest-desc">${UPSTREAM_ABOUT[target]}</p>` : ''}
<ul class="plain">${prs.slice(0, UPSTREAM_SHOWN).map(item)}</ul>${prs.length > UPSTREAM_SHOWN ? html`<details><summary>${num(prs.length - UPSTREAM_SHOWN)} more</summary><ul class="plain">${prs.slice(UPSTREAM_SHOWN).map(item)}</ul></details>` : ''}</li>`,
  )}</ul>${checked ? html`<p class="note">Status checked on GitHub ${when(checked)}.</p>` : ''}`;
}

function upstreamSection(site) {
  const what = upstreamWork(site, ['fuzzing']).length ? 'Detections, test data and bug fixes' : 'Detections and test data';
  const body = upstreamBody(upstreamWork(site), `${what} we've offered to other open projects.`);

  return body && html`<section class="latest upstream" id="upstream" aria-labelledby="upstream-title"><div class="container">
<h2 class="latest-title" id="upstream-title">Upstream contributions</h2>
${body}</div></section>`;
}

/** A VISI video. The files are on the main site: this site's proxy doesn't answer the partial downloads iPhones ask for. Raise v when a cover changes: Cloudflare can keep the old picture for a week. */
const video = (name, labelledby) =>
  html`<video class="intro-video" controls playsinline preload="none" width="1920" height="1080" poster="${MAIN}/assets/video/${name}.png?v=2" src="${MAIN}/assets/video/${name}.mp4" aria-labelledby="${labelledby}"></video>`;

export function homePage(site, ti, list) {
  const latestDigest = list.find((p) => p.kind === 'digest');
  const kinds = [...new Set(list.map((p) => p.kind))];
  const filters = html`<div class="filters" data-post-filters hidden><button type="button" class="filter-pill" aria-pressed="true" data-kind="">All posts</button>${['detection', 'digest', 'weekly', 'report']
    .filter((k) => kinds.includes(k))
    .map((k) => html`<button type="button" class="filter-pill" aria-pressed="false" data-kind="${k}">${KIND[k].filter}</button>`)}</div>`;

  const grid = list.length
    ? html`<ul class="post-grid" data-post-grid>${list.map((p, i) => html`<li class="post-cell" data-kind="${p.kind}"${i >= 14 ? raw(' data-later') : ''}>${hcard(p, { size: 'sm' })}</li>`)}</ul>
<p class="empty" data-post-empty hidden>Nothing of that kind yet.</p>
<div class="more-row"><button class="btn btn-ghost" type="button" data-post-more hidden><span class="btn-label">Show more</span></button></div>`
    : html`<p class="empty">Nothing published yet.</p>`;

  return html`${pageHero({
    title: 'Threat research and detections from the Rio Grande Valley',
    blurb: 'Detection rules with the recorded lab emulations they catch, and the daily and weekly threat intelligence VISI publishes. Free, with the data to check every result.',
    actions: [
      { href: '/detections/', label: 'Browse detections' },
      latestDigest ? { href: latestDigest.href, label: 'Read the latest digest', kind: 'ghost', icon: 'file' } : null,
      { href: subscribeHref(), label: 'Subscribe', kind: 'ghost', icon: 'mail' },
      { href: FEED, label: 'RSS feed', kind: 'rss' },
    ].filter(Boolean),
    compact: true,
  })}
<section class="watch" aria-labelledby="watch-title"><div class="container split-video">
<div><h2 class="statement" id="watch-title">What is VISI Research?</h2>
<p>What we publish, how we test it, and how to work on it with us, in two minutes.</p></div>
${video('visi-research', 'watch-title')}
</div></section>
${latestRow(list)}
${upstreamSection(site)}
<section class="all-posts"><div class="container">
<div class="all-head"><h2>All VISI Research posts</h2></div>
<div class="filter-bar">${filters}<a class="btn btn-search" href="${REPORTS}#archive">${icon('search', 14)}<span class="btn-label">Search the reports archive</span></a></div>
${grid}
${ti?.loaded ? '' : html`<p class="note">Threat intelligence was not loaded into this build, so only detections are listed.</p>`}
</div></section>`;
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

/**
 * Matches per recorded test (scenario) of one case: { rows: [{ n, name, matches }], complete }, or null.
 * The replay's own by_scenario wins; otherwise the saved events are placed by their EventRecordID in the
 * recorded file (load.mjs scenarioIds), which is complete only when every match was saved.
 */
export function scenarioCounts(r, kind) {
  const prefix = kind === 'true positive' ? 'tp' : 'benign';
  const file = evidenceFiles(r, kind).find((f) => f.name === `${prefix}-sysmon_linux.log`);

  if (!file) return null;
  if (Array.isArray(file.by_scenario) && file.by_scenario.length) {
    return { rows: file.by_scenario.map((x) => ({ n: x?.n, name: str(x?.name), matches: Number(x?.matches) || 0 })), complete: true };
  }

  const map = r.scenarios?.[kind];

  if (!map) return null;

  const sample = Array.isArray(file.sample) ? file.sample : [];
  const rows = map.map((x) => ({ n: x.n, name: x.name, matches: sample.filter((e) => e && x.ids.has(String(getField(e, 'EventRecordID') ?? ''))).length }));

  return { rows, complete: sample.length >= (file.matches ?? 0) };
}

function testList(r, kind) {
  const tests = (Array.isArray(r.recording?.tests) ? r.recording.tests : []).filter((t) => t && t.kind === kind);

  if (!tests.length) return '';

  const counts = scenarioCounts(r, kind === 'true_positive' ? 'true positive' : 'benign');
  const byN = new Map((counts?.rows ?? []).map((x) => [x.n, x.matches]));
  const tp = kind === 'true_positive';
  const cell = (t) => {
    if (!counts || !byN.has(t.n)) return '';
    const m = byN.get(t.n);

    if (tp && !m && counts.complete) return html` ${pill('fail', 'not caught')}`;
    if (tp) return html` ${pill('pass', `${counts.complete ? '' : 'at least '}${plural(m, 'match', 'matches')}`)}`;

    return m ? html` ${pill('fail', plural(m, 'match', 'matches'))}` : html` ${pill('pass', 'no match')}`;
  };

  return html`<ol class="tests">${tests.map((t) => html`<li>${str(t.name)}${cell(t)}${Number.isFinite(Number(t.sysmon_events)) ? html` <span class="muted">${plural(t.sysmon_events, 'Sysmon event')}</span>` : ''}</li>`)}</ol>${
    counts && !counts.complete ? html`<p class="note">Only ${tp ? 'the saved matched events' : 'saved events'} could be placed in a step, so counts are a lower bound.</p>` : ''
  }`;
}

/** The condition's top-level OR terms ("a or (b and c)" -> ["a", "(b and c)"]), outer brackets removed. */
export function topLevelOr(condition) {
  let tokens = (String(condition ?? '').split('|')[0].match(/\(|\)|[^\s()]+/g) ?? []);
  const wrapped = (t) => {
    if (t[0] !== '(' || t.at(-1) !== ')') return false;
    let depth = 0;

    for (let i = 0; i < t.length; i++) {
      if (t[i] === '(') depth++;
      if (t[i] === ')') depth--;
      if (depth === 0 && i < t.length - 1) return false;
    }

    return true;
  };

  while (tokens.length > 2 && wrapped(tokens)) tokens = tokens.slice(1, -1);

  const terms = [[]];
  let depth = 0;

  for (const t of tokens) {
    if (t === '(') depth++;
    if (t === ')') depth--;
    if (depth === 0 && t.toLowerCase() === 'or') terms.push([]);
    else terms.at(-1).push(t);
  }

  const text = (t) => t.join(' ').replace(/\( /g, '(').replace(/ \)/g, ')');
  const out = terms.filter((t) => t.length);

  // "(a or b) and not f": the branches are "(a) and not f" and "(b) and not f".
  if (out.length === 1 && out[0][0] === '(') {
    let depth = 0;
    let end = -1;

    for (let i = 0; i < out[0].length && end < 0; i++) {
      if (out[0][i] === '(') depth++;
      if (out[0][i] === ')' && --depth === 0) end = i;
    }

    const rest = out[0].slice(end + 1);

    if (end > 0 && rest[0]?.toLowerCase() === 'and') {
      const inner = topLevelOr(text(out[0].slice(0, end + 1)));

      if (inner.length > 1) return inner.map((t) => `${/\s/.test(t) && !wrappedText(t) ? `(${t})` : t} ${text(rest)}`);
    }
  }

  return out.map(text);
}

const wrappedText = (t) => t.startsWith('(') && topLevelOr(t).length === 1 && t.endsWith(')');

/** Saved matched events per top-level branch of the condition; '' for a one-branch rule. */
function branchTable(parsed, files) {
  const terms = topLevelOr(parsed.condition);
  const events = files.flatMap((f) => (Array.isArray(f.sample) ? f.sample.filter((e) => e && typeof e === 'object') : []));

  if (terms.length < 2 || !events.length) return '';

  const total = files.reduce((a, f) => a + (f.matches ?? 0), 0);
  const rows = terms.map((term, i) => ({ i: i + 1, term, n: events.filter((e) => evaluate({ ...parsed, condition: term }, e).value).length }));

  return html`<h3 class="sub-head">By branch of the condition</h3><div class="table-wrap"><table class="machines branches"><thead><tr><th scope="col">Branch</th><th scope="col">Selections</th><th scope="col">Matched events</th></tr></thead><tbody>${rows.map(
    (x) => html`<tr><td class="num">${x.i}</td><td class="ev"><code class="wrap">${x.term}</code></td><td class="num">${x.n ? num(x.n) : html`<span class="muted">0</span>`}</td></tr>`,
  )}</tbody></table></div><p class="note">Worked out by this site from the ${events.length < total ? `${num(events.length)} saved of ${plural(total, 'matched event')}` : plural(events.length, 'matched event')}; an event can satisfy more than one branch.</p>`;
}

/** The "Not covered" part of a rule: an x_not_covered field, else the description's "Not covered ..." sentences. */
export function notCovered(rule) {
  if (rule?.x_not_covered) return str(rule.x_not_covered).replace(/\s+/g, ' ').trim();

  const m = /\bNot covered\b[^:]*:\s*([\s\S]*?)(?=\n\s*(?:Tuning note|[A-Z][a-z]+ note)\b|$)/.exec(String(rule?.description ?? ''));

  return m ? m[1].replace(/\s+/g, ' ').trim() : '';
}

/** Where the evidence came from: { commit, dirty, image, zircolite } or null. */
export function evidenceSource(site, r) {
  const src = r.evidence?.source ?? site.summary?.source ?? null;

  if (!src || typeof src !== 'object') return null;

  const commit = /^[0-9a-f]{40}$/.test(String(src.detections_commit ?? '')) ? String(src.detections_commit) : null;
  const image = /^ghcr\.io\/visiutrgv\/visi-replay@sha256:[0-9a-f]{64}$/.test(String(src.replay_image ?? '')) ? String(src.replay_image) : null;

  return { commit, dirty: Boolean(src.dirty), image, zircolite: str(src.zircolite) };
}

/** The log the rule's recordings are in, in words: read from its dataset, else from the system the rule is for. */
export function recordedLog(r) {
  const files = (Array.isArray(r.dataset?.true_positive) ? r.dataset.true_positive : []).map((d) => String(d?.path ?? '')).join(' ');

  if (/\bdns\.log\b/.test(files)) return 'DNS query log';
  if (/sysmon_windows/.test(files)) return 'Sysmon for Windows';
  if (/sysmon_linux/.test(files)) return 'Sysmon for Linux';

  return r.rule.logsource?.product === 'windows' ? 'Sysmon for Windows' : 'Sysmon for Linux';
}

/** What the rule matched when a real sample ran in VISI's sandbox; '' for a rule without that check. */
function realMalware(r, parsed, samples) {
  const c = sandboxCheck(r);

  if (!c) return '';

  const name = c.family ? `${/^[aeiou]/i.test(c.family) ? 'an' : 'a'} ${c.family} sample` : 'a malware sample';
  const report = c.sha256 && samples.has(c.sha256)
    ? html` <a class="text-link" href="/sandbox/${c.sha256}/">See the sample's report</a>.`
    : c.sha256 ? html` <a class="text-link" href="https://bazaar.abuse.ch/sample/${c.sha256}/">See the sample on MalwareBazaar</a>.` : '';
  const events = c.result === 'fail'
    ? html`<p class="result-line">${pill('fail')} <span><code>${c.file}</code>: ${c.error ? `could not be replayed: ${c.error.slice(0, 300)}` : `the rule matched ${num(c.replayed ?? 0)} of the ${plural(c.replayedEvents ?? 0, 'event')} in it, and should match all ${num(c.matches)}`}</span></p>`
    : c.result === 'pass' && c.sample.length
      ? html`${eventsTable(r, { sample: c.sample, matches: c.replayed }, parsed)}<p class="note">These are the real events, with the sandbox's host, user and file names and its identifiers replaced. The rest of that run's log is not published.</p>`
      : html`<p class="note">${c.file ? 'The matched events are published with the rule, and this site has not replayed them yet.' : "That run's log is not published."}</p>`;

  return panel('On real malware', html`<p>VISI ran ${name} in its isolated sandbox, with no internet. The rule matched ${num(c.matches)} of the ${plural(c.events, 'event')} the sample caused, and nothing else in that run.${report}</p>${events}`, { id: 'real-malware' });
}

/** The scope box under a rule's title: what was and wasn't tested, and what the rule doesn't cover. */
function coveragePanel(r, { tpFiles, benignFiles, base }) {
  const tp = scenarioCounts(r, 'true positive');
  const bn = scenarioCounts(r, 'benign');
  const ls = r.rule.logsource && typeof r.rule.logsource === 'object' ? r.rule.logsource : {};
  const source = [str(ls.product), str(ls.category).replaceAll('_', ' ')].filter(Boolean).join(' ').replace(/^linux\b/, 'Linux').replace(/^windows\b/, 'Windows');
  const tpTotalMatches = tpFiles.reduce((a, f) => a + (f.matches ?? 0), 0);
  const bnTotal = benignFiles.reduce((a, f) => a + (f.matches ?? 0), 0);
  const tpSteps = tp ? tp.rows.length : (r.recording?.tests ?? []).filter((t) => t?.kind === 'true_positive').length;
  const bnSteps = bn ? bn.rows.length : (r.recording?.tests ?? []).filter((t) => t?.kind === 'benign').length;
  const caught = tp ? tp.rows.filter((x) => x.matches > 0).length : null;
  const nc = notCovered(r.rule);
  const tested = [];
  const untested = [];

  if (tpFiles.length) {
    tested.push(
      tp && tp.complete
        ? `${caught} of ${plural(tpSteps, 'recorded lab emulation step')} caught (${plural(tpTotalMatches, 'match', 'matches')})`
        : `${tpSteps ? `${plural(tpSteps, 'recorded lab emulation step')}, ` : 'recorded lab emulation, '}${plural(tpTotalMatches, 'match', 'matches')}`,
    );
  }
  if (benignFiles.length) tested.push(`${bnSteps ? plural(bnSteps, 'benign test') : 'benign tests'}, ${plural(bnTotal, 'match', 'matches')}`);
  if (base.status) tested.push(`benign baseline: ${base.text.replace(/\.$/, '')}`);
  else if (!base.na) untested.push('benign baseline (collection pending)');
  const also = [];
  const failed = [];
  const sp = r.splunk ? engineCi(r, 'splunk') : null;
  const spWhen = sp?.date ? ` (${day(sp.date)}${sp.newer ? `; the CI run of ${day(sp.newer)} gave no Splunk result` : ''})` : '';
  if (r.splunk && sp?.status === 'pass') also.push(`the Splunk version, in a test Splunk on the same recorded data${spWhen}`);
  else if (r.splunk && sp?.status === 'fail') failed.push(`the Splunk version, in a test Splunk${spWhen}`);
  else if (r.splunk) untested.push('the Splunk version (not yet run in Splunk)');
  const real = sandboxCheck(r);
  if (real?.result === 'fail') failed.push('the events of a real malware sample');
  else if (real) also.push(`on ${real.family ? `a real ${real.family} sample` : 'a real malware sample'} in VISI's sandbox (${num(real.matches)} of its ${plural(real.events, 'event')} matched)`);
  const s1t = r.s1 ? s1Tenant(r) : null;
  const s1When = s1t?.date ? ` (${day(s1t.date)})` : '';
  if (s1t?.result === 'pass') also.push(`the SentinelOne query, checked on a SentinelOne lab tenant${s1When}; what the check covered, and what changed since, is under Queries`);
  else if (s1t) failed.push(`the SentinelOne query, on a SentinelOne lab tenant${s1When}: ${str(s1t.result)}`);
  else if (r.s1) untested.push('the SentinelOne query (not yet run in a SentinelOne tenant)');

  return html`<section class="panel coverage" aria-labelledby="coverage-title"><h2 class="section-head" id="coverage-title">Coverage and limitations</h2><ul class="tight">
${source ? html`<li><strong>Data:</strong> ${source} events; tested on ${recordedLog(r)} recordings.</li>` : ''}
<li><strong>Tested (Sigma rule, lab replay):</strong> ${tested.length ? tested.join('; ') : 'not run yet'}.</li>
${base.na ? html`<li><strong>Benign baseline:</strong> ${base.text}</li>` : ''}
${also.length ? html`<li><strong>Also tested:</strong> ${also.join('; ')}.</li>` : ''}
${failed.length ? html`<li><strong>Failed:</strong> ${failed.join('; ')}.</li>` : ''}
${untested.length ? html`<li><strong>Not yet tested:</strong> ${untested.join('; ')}.</li>` : ''}
${nc ? html`<li><strong>Not covered:</strong> ${nc}</li>` : ''}
</ul></section>`;
}

function ciStrip(r) {
  const runs = r.ci.filter((c) => c.status).slice(-30);

  if (!runs.length) return html`<p class="muted">No CI runs recorded yet.</p>`;

  const last = runs.at(-1);

  return html`<div class="ci-strip" role="list">${runs.map(
    (c) => html`<a role="listitem" class="ci-cell" data-tone="${c.status === 'pass' ? 'ok' : c.status === 'fail' ? 'bad' : 'off'}" href="${safeUrl(c.run.url) ?? '#'}" title="${day(c.run.date)}: ${c.status}" aria-label="${day(c.run.date)}: ${c.status}"></a>`,
  )}</div>
<p class="note">${plural(runs.length, 'run')} of the detections workflow on main, oldest first. Latest: ${pill(last.status)} ${when(last.run.date)}${last.run.sha ? html`, commit ${commitLink(last.run.sha)}` : ''}.</p>`;
}

function upstreamList(r, checked) {
  if (!r.upstream.length) return html`<p class="muted">Not sent upstream yet.</p>`;

  return html`<ul class="plain">${r.upstream.map((u) => {
    const url = safeUrl(u.url);

    return html`<li><span class="nowrap">${str(u.target)}</span> ${prPill(u.state)}${url ? html` <a class="text-link" href="${url}">pull request</a>` : ''}${u.note ? html`<span class="m-sub wrap">${str(u.note)}</span>` : ''}</li>`;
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

  const real = sandboxCheck(r);
  if (real?.file) items.push([`datasets/${r.slug}/${real.file}`, real.file]);
  if (r.recording) items.push([`datasets/${r.slug}/recording.json`, 'recording.json']);
  if (r.emulation) items.push([r.emulation, 'Emulation steps']);
  if (r.splunk) items.push([r.splunk.path, 'Splunk detection']);
  if (r.s1) items.push([r.s1.path, 'SentinelOne query']);

  return html`<ul class="plain downloads">${items.map(([path, label]) => html`<li><a class="text-link" href="${rawFile(path)}">${label}</a> <a class="m-sub" href="${blob(path)}">view on GitHub</a></li>`)}${
    r.evidence ? html`<li><a class="text-link" href="/evidence/${r.slug}.json">Replay evidence</a> <span class="m-sub">JSON this page was built from</span></li>` : ''
  }</ul>`;
}

/** The description's first sentence, and the rest of it (for "Background"). */
export function splitSummary(description) {
  const text = String(description ?? '').replace(/\s+/g, ' ').trim();
  const m = /^(.{20,400}?[.!?])(?=\s+[A-Z(`"']|$)/.exec(text);
  const summary = m ? m[1] : clip(text, 240);
  const paras = String(description ?? '')
    .split(/\n\s*\n/)
    .map((p) => p.replace(/\s*\n\s*/g, ' ').trim())
    .filter(Boolean);

  if (paras[0]?.startsWith(summary)) paras[0] = paras[0].slice(summary.length).trim();

  return { summary, rest: paras.filter(Boolean) };
}

/** The compact result box in a rule's hero: overall, then each kind of test. */
function verdictBox(site, r, status, base) {
  const tp = evidenceFiles(r, 'true positive');
  const benign = evidenceFiles(r, 'benign');
  const ci = lastCi(r);
  const events = tp.reduce((a, f) => a + (Number(f.events_total) || 0), 0);
  const real = sandboxCheck(r);
  const overall = status ? (status === 'pass' ? 'Passing' : 'Failing') : 'Not run yet';

  return html`<div class="verdict">
<div class="verdict-head">${pill(status, overall)}<span class="muted">${site.summary ? `Replay of ${day(site.summary.generated)}` : 'No replay results yet'}</span></div>
<dl class="verdict-list">
<dt>Lab emulation</dt><dd>${tp.length ? html`${pill(tp.every((f) => f.ok) ? 'pass' : 'fail')} <span class="num">${plural(tpTotal(r), 'match', 'matches')}${events ? html` in ${plural(events, 'event')}` : ''}</span>` : html`<span class="muted">not run yet</span>`}</dd>
${real ? html`<dt>Real malware</dt><dd>${real.result ? pill(real.result) : pill('off', 'checked before publishing')} <span class="num">${real.result === 'fail' ? 'the matched events no longer pass' : `${plural(real.matches, 'match', 'matches')} in ${plural(real.events, 'event')}`}</span> <a class="m-sub verdict-link" href="#real-malware">${real.family || 'The sample'}</a></dd>` : ''}
<dt>Benign tests</dt><dd>${benign.length ? benignCell(r) : html`<span class="muted">not run yet</span>`}</dd>
<dt>Baseline</dt><dd>${base.status ? html`${pill(base.status)} <span class="num">${base.text}</span>` : html`<span class="muted">${base.text}</span>`} <a class="m-sub verdict-link" href="/baseline/">What the baseline is</a>${base.optOut ? html`<span class="m-sub wrap">May match up to ${num(base.optOut.allowed)}: ${base.optOut.reason || 'no reason given'}</span>` : ''}</dd>
<dt>Last CI</dt><dd>${ci ? html`${pill(ci.status)} <a class="m-sub" href="${safeUrl(ci.run.url) ?? '#'}">${day(ci.run.date)}</a>` : html`<span class="muted">no runs yet</span>`}</dd>
</dl></div>`;
}

/** One query section: heading, what checked it, links, then the code with a copy button. */
function querySection({ id, name, path, text, lang = '', status, copy }) {
  return html`<section class="query" id="${id}" aria-labelledby="${id}-title">
<div class="query-head"><h3 id="${id}-title">${name}</h3>${path ? html`<span class="query-links"><a class="text-link" href="${rawFile(path)}">Download</a><a class="m-sub" href="${blob(path)}">${path}</a></span>` : ''}</div>
<p class="query-status">${status}</p>
${text === null ? '' : codeBlock(text, { lang, label: copy, tall: true })}
</section>`;
}

/** samples: the sha256 of every sandbox report this site has, so the page only links to one that exists. */
export function rulePage(site, r, intel = null, samples = new Set()) {
  const rule = r.rule;
  const parsed = parseDetection(rule.detection);
  const status = ruleStatus(r, site.manifest);
  const tpFiles = evidenceFiles(r, 'true positive');
  const benignFiles = evidenceFiles(r, 'benign');
  const base = baselineResult(r, site.manifest);
  const refs = (Array.isArray(rule.references) ? rule.references : []).map((u) => safeUrl(u)).filter(Boolean);
  const fps = Array.isArray(rule.falsepositives) ? rule.falsepositives : [];
  const logsource = rule.logsource && typeof rule.logsource === 'object' ? Object.entries(rule.logsource).map(([k, v]) => `${k}: ${str(v)}`).join(', ') : '';
  const { summary, rest } = splitSummary(rule.description);

  const src = evidenceSource(site, r);
  const facts = html`<dl class="facts">
<dt>ATT&amp;CK</dt><dd>${techniques(rule).length ? techLinks(rule, site.attackNames, intel) : html`<span class="muted">none tagged</span>`}</dd>
<dt>Tactic</dt><dd>${tactics(rule).join(', ') || '-'}</dd>
<dt>Severity</dt><dd>${str(rule.level) || '-'}</dd>
<dt>Status</dt><dd>${str(rule.status) || '-'}</dd>
<dt>${ruleOwners(r).length === 1 ? 'Owner' : 'Owners'}</dt><dd class="owners">${people(ruleOwners(r))}</dd>
<dt>Author</dt><dd>${sigmaAuthors(rule.author).length ? people(sigmaAuthors(rule.author)) : '-'}</dd>
${r.ai ? html`<dt>Drafted</dt><dd class="ai-drafted">${aiLine(r.ai)}</dd>` : ''}
<dt>Date</dt><dd>${day(rule.date) || str(rule.date) || '-'}${rule.modified ? html` <span class="muted">modified ${day(rule.modified) || str(rule.modified)}</span>` : ''}</dd>
<dt>Log source</dt><dd>${logsource || '-'}</dd>
<dt>Sigma id</dt><dd><code class="wrap">${str(rule.id) || '-'}</code></dd>
<dt>Tested at</dt><dd>${src?.commit ? html`rules and data ${commitLink(src.commit)}${src.dirty ? html` <span class="muted">with local changes</span>` : ''}` : html`<span class="muted">commit not recorded</span>`}<span class="m-sub wrap">${src?.image ? html`image <code title="${src.image.split('@')[1]}">${src.image.split('@')[1].slice(0, 19)}</code>` : 'replayed natively, not in the image'}</span></dd>
</dl>`;

  const catches = r.evidence
    ? tpFiles.length
      ? html`${tpFiles.map((f) => html`${fileLine(f, 'true positive')}${eventsTable(r, f, parsed)}`)}${branchTable(parsed, tpFiles)}`
      : html`<p class="muted">The replay saved no attack-data results for this rule.</p>`
    : html`<p class="muted">Not run yet: the replay has not written evidence for this rule.</p>`;

  const benign = html`${r.evidence ? (benignFiles.length ? benignFiles.map((f) => fileLine(f, 'benign')) : html`<p class="muted">No benign results saved.</p>`) : html`<p class="muted">Not run yet.</p>`}
${testList(r, 'benign') ? html`<h3 class="sub-head">By benign test</h3>${testList(r, 'benign')}` : ''}`;

  const exact = src?.image
    ? html`<h3 class="sub-head">Exact replay of this result</h3>${codeBlock(`docker run --rm ${src.image} test ${r.slug}`, { lang: 'sh' })}<p class="note">The image built from rules and data commit ${commitLink(src.commit)}, pinned by digest, so it reruns exactly what produced this page.</p><h3 class="sub-head">With the latest rules</h3>`
    : src?.commit
      ? html`<p class="note">This result was replayed natively, not in the image. To rerun exactly what produced it, check out rules and data commit ${commitLink(src.commit)} and follow the <a class="text-link" href="/replay/">steps without Docker</a>:</p>${codeBlock(`git clone https://github.com/visiutrgv/visi-detections.git\ngit -C visi-detections checkout ${src.commit}`, { lang: 'sh' })}<h3 class="sub-head">With the latest rules</h3>`
      : '';
  // visi_replay's scan reads Sysmon logs only, so a DNS rule gets no scan command.
  const log = recordedLog(r);
  const rerun = html`${exact}${codeBlock(
    !log.startsWith('Sysmon') ? `docker run --rm ${IMAGE} test ${r.slug}` : `docker run --rm ${IMAGE} test ${r.slug}\n\n# Run this rule over your own ${log} log (one XML event per line). Nothing is uploaded.\ndocker run --rm -v "$PWD:/logs:ro" ${IMAGE} scan /logs/sysmon.log --rule ${r.slug}`,
    { lang: 'sh' },
  )}`;

  const ci = lastCi(r);
  const sigmaStatus = status
    ? html`${pill(status)} Replayed in the lab by this site${site.summary ? html` on ${day(site.summary.generated)}` : ''}: ${plural(tpTotal(r), 'lab emulation match', 'lab emulation matches')}, ${plural(benignFiles.reduce((a, f) => a + (f.matches ?? 0), 0), 'benign match', 'benign matches')}.`
    : html`${pill(null)} Not replayed yet.`;
  const splunkCi = r.splunk ? engineCi(r, 'splunk') : null;
  const s1Test = r.s1 ? s1Tenant(r) : null;
  const queries = html`<section class="panel" id="queries" aria-labelledby="queries-title"><h2 class="section-head" id="queries-title">Queries</h2>
${querySection({ id: 'sigma', name: 'Sigma', path: r.file, text: r.source ?? '', lang: 'yaml', status: sigmaStatus, copy: 'Copy Sigma' })}
${querySection({
  id: 'splunk',
  name: 'Splunk',
  path: r.splunk?.path ?? null,
  text: r.splunk ? (r.splunk.text ?? '') : null,
  lang: 'yaml',
  status: !r.splunk
    ? html`<span class="muted">No Splunk version yet.</span>`
    : splunkCi?.status === 'pass'
      ? html`${pill('pass')} Run in a test Splunk by CI with Splunk's contentctl, against the same recorded data${splunkCi.date ? html` on ${day(splunkCi.date)}` : ''}.${splunkCi.newer ? html` The CI run of ${day(splunkCi.newer)} gave no Splunk result.` : ''}`
      : splunkCi?.status === 'fail'
        ? html`${pill('fail')} The last CI run in a test Splunk failed${splunkCi.date ? html` (${day(splunkCi.date)})` : ''}.`
        : html`${pill('open', 'not yet run in Splunk')} Built with Splunk's contentctl in the detections workflow; not yet run in Splunk.`,
  copy: 'Copy Splunk',
})}
${querySection({
  id: 'sentinelone',
  name: 'SentinelOne',
  path: r.s1?.path ?? null,
  text: r.s1 ? (r.s1.text ?? '') : null,
  status: !r.s1
    ? html`<span class="muted">No SentinelOne version yet.</span>`
    : s1Test && s1Test.result !== 'pass'
      ? html`${pill('fail', `tenant check: ${str(s1Test.result)}`)} Converted from the Sigma rule. Checked on a SentinelOne lab tenant${s1Test.date ? html` on ${day(s1Test.date)}` : ''}, and it did not pass.${s1Test.notes ? html`<span class="note"> ${str(s1Test.notes).trim()}</span>` : ''}`
      : s1Test
      // grey, not green: a tenant check is not the recorded replay, and what it covered
      // (fired live or not, the query since changed) is in its notes
      ? html`${pill('skip', 'checked on a tenant')} Converted from the Sigma rule. Checked on a SentinelOne lab tenant${s1Test.date ? html` on ${day(s1Test.date)}` : ''}${s1Test.by ? html`, by ${str(s1Test.by)}` : ''}. CI checks the conversion is up to date.${s1Test.notes ? html`<span class="note"> ${str(s1Test.notes).trim()}</span>` : ''}`
      : html`${pill('open', 'not tested on a tenant')} Converted from the Sigma rule, so its logic is tested through the Sigma rule. CI checks the conversion is up to date.`,
  copy: 'Copy SentinelOne',
})}
</section>`;

  const main = html`<div class="rule-main">
${panel('What it catches', html`${catches}${testList(r, 'true_positive') ? html`<h3 class="sub-head">By lab emulation step</h3>${testList(r, 'true_positive')}` : ''}`, { id: 'evidence' })}
${realMalware(r, parsed, samples)}
${panel('Benign tests', benign)}
${baselineSample(r, parsed)}
${queries}
${panel('Rerun it', html`${rerun}<p class="note">The <a class="text-link" href="/replay/">replay page</a> has the way to run it without Docker.</p>`, { id: 'rerun' })}
${groupsPanel(rule, intel)}
${rest.length || fps.length || refs.length ? html`<section class="panel prose" id="background"><h2 class="section-head">Background</h2>${rest.map((p) => html`<p>${p}</p>`)}
${fps.length ? html`<h3>Known false positives</h3><ul class="tight">${fps.map((f) => html`<li>${str(f)}</li>`)}</ul>` : ''}
${refs.length ? html`<h3>References</h3><ul class="tight refs">${refs.map((u) => html`<li><a class="text-link" href="${u}">${u}</a></li>`)}</ul>` : ''}
</section>` : ''}
</div>`;

  const rail = html`<aside class="rule-rail">
${panel('Facts', facts)}
${panel('CI history', ciStrip(r))}
${panel('Upstream', upstreamList(r, site.upstreamChecked))}
${panel('Downloads', downloads(r), { id: 'downloads' })}
${panel('Your feedback', html`${feedbackLinks(r.slug)}<p class="note">${FEEDBACK_NOTE}</p>`, { id: 'feedback' })}
</aside>`;

  const label = status ? (status === 'pass' ? 'passes lab replay' : 'fails lab replay') : 'not run yet';
  const jump = html`<nav class="jump" aria-label="On this page"><a class="btn btn-ghost btn-jump" href="#evidence">Evidence</a><a class="btn btn-ghost btn-jump" href="#queries">Queries</a><a class="btn btn-ghost btn-jump" href="#downloads">Downloads</a><a class="btn btn-ghost btn-jump" href="#feedback">Feedback</a></nav>`;

  return html`${articleHero({
    trail: [['/detections/', 'Detections'], [null, r.slug]],
    meta: [{ label: KIND.detection.label, hue: KIND.detection.hue }, { label, tone: status === 'pass' ? 'ok' : status === 'fail' ? 'bad' : 'off' }, r.ai ? { label: 'AI-drafted', tone: 'off' } : null, rule.level ? { icon: 'alert', text: `${str(rule.level).replace(/^./, (c) => c.toUpperCase())} severity` } : null, { icon: 'person', text: html`<span class="owners">${people(ownersOf(r))}</span>` }, rule.date ? { icon: 'calendar', text: day(String(rule.date).replaceAll('/', '-')) || str(rule.date) } : null],
    title: str(rule.title) || r.slug,
    lede: summary || null,
    after: jump,
    media: verdictBox(site, r, status, base),
  })}
${sheet(html`${coveragePanel(r, { tpFiles, benignFiles, base })}<div class="rule-grid">${main}${rail}</div>`)}`;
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
  const pending = !t?.chunks;
  const head = pageHero({
    title: 'Benign baseline',
    blurb: pending
      ? 'One shared body of ordinary activity that every rule will be replayed against. Once it is collected, a rule passes only if it stays at or under the allowed number of matches on all of it.'
      : 'One shared body of ordinary activity that every rule is replayed against. A rule passes only if it stays at or under the allowed number of matches on all of it.',
    current: '/methodology/',
  });
  const tabs = subNav(HOW_WE_TEST, '/baseline/', 'How we test');
  const status = pending
    ? html`<section class="panel status-panel" aria-labelledby="baseline-status"><h2 class="section-head" id="baseline-status">Status ${pill('skip', 'Collection pending')}</h2><p>No baseline chunks are published yet. Until the first one is, rules are tested only against their own recorded lab emulations and benign tests, and rule pages say "collection pending".</p></section>`
    : '';

  if (!m) {
    return html`${head}${sheet(html`${tabs}${panel(html`Status ${pill('skip', 'Collection pending')}`, html`<p>The baseline manifest (<code>baseline/manifest.yml</code> in visi-detections) does not exist yet, so no rule has been replayed against a baseline. Rule pages say "collection pending" until it does.</p>`)}`)}`;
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

  return html`${head}${sheet(html`
${tabs}
${status}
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
</section>`)}`;
}

/* ------------------------------------------------------------ static pages */

/** The pinned command for the results on this site, from the replay's evidence. */
function exactReplay(site) {
  const pin = site.pin;

  if (pin?.image) {
    return html`${codeBlock(`docker run --rm ${pin.image} test`, { lang: 'sh' })}<p class="note">The results on these pages came from this image, pinned by digest: rules and data commit ${commitLink(pin.commit)}, Zircolite <code>${(pin.zircolite || site.zircoliteSha).slice(0, 12)}</code>. Each rule page has its own command. The plain image name above runs the latest rules instead.</p>`;
  }
  if (pin?.commit) {
    return html`<p>The results on these pages were replayed natively from rules and data commit ${commitLink(pin.commit)} with Zircolite <code>${(pin.zircolite || site.zircoliteSha).slice(0, 12)}</code>, not in the image. To rerun exactly that, use the steps without Docker below with <code>git checkout ${pin.commit.slice(0, 12)}</code>.</p>`;
  }

  return html`<p class="muted">The replay behind these pages did not record its rules commit or image, so only the latest rules can be rerun.</p>`;
}

export function replayPage(site) {
  const sha = site.zircoliteSha;

  return html`${pageHero({ title: 'Rerun it', blurb: 'Check our results on your own machine, or run our rules over your own logs. Both run locally and upload nothing.', current: '/methodology/' })}${sheet(html`
${subNav(HOW_WE_TEST, '/replay/', 'How we test')}
<div class="split-2 start-points">
<section class="start-point" aria-labelledby="replay-tests"><h2 class="section-head" id="replay-tests">Replay VISI's tests</h2>${codeBlock(`docker run --rm ${IMAGE} test`, { lang: 'sh' })}<p class="note">Replays every rule over its recorded lab emulation, its benign tests and the benign baseline (once collected), then prints a table of results. Add rule names after <code>test</code> to run only those. The image is built from <a class="text-link" href="${REPO}">visi-detections</a> on every push to main, tagged <code>latest</code> and by commit: <code>sha-</code> followed by the short or the full commit hash.</p></section>
<section class="start-point" aria-labelledby="scan-logs"><h2 class="section-head" id="scan-logs">Scan your logs</h2>${codeBlock(`docker run --rm -v "$PWD:/logs:ro" ${IMAGE} scan /logs/sysmon.log\n\n# One rule only\ndocker run --rm -v "$PWD:/logs:ro" ${IMAGE} scan /logs/sysmon.log --rule linux_xmrig_style_miner_execution`, { lang: 'sh' })}<p class="note">Takes Sysmon logs from Linux or Windows with one XML event per line, plain or gzip. Prints which rules fired and the key fields of the matching events. It reads the files read-only and never uploads anything.</p></section>
</div>
<details class="more-panel" id="exact"><summary><span class="section-head">Rerun a published result exactly</span></summary>${exactReplay(site)}</details>
<details class="more-panel" id="without-docker"><summary><span class="section-head">Without Docker</span></summary>${codeBlock(`git clone https://github.com/visiutrgv/visi-detections.git
cd visi-detections
${site.pin?.commit ? `# The rules and data these pages were built from (leave out for the latest)\ngit checkout ${site.pin.commit}\n` : ''}git clone https://github.com/wagga40/Zircolite.git /tmp/zircolite
git -C /tmp/zircolite checkout ${sha}
python3 -m venv /tmp/zv
/tmp/zv/bin/pip install /tmp/zircolite pyyaml

/tmp/zv/bin/python tools/visi_replay.py test --zircolite /tmp/zircolite/zircolite.py
/tmp/zv/bin/python tools/visi_replay.py scan /path/to/sysmon.log --zircolite /tmp/zircolite/zircolite.py
/tmp/zv/bin/python tools/visi_replay.py list`, { lang: 'sh' })}<p class="note">Needs Python 3.12 or later and git. Zircolite is pinned to the same commit CI and the container use. Set <code>VISI_ZIRCOLITE</code> to the path of <code>zircolite.py</code> to leave out <code>--zircolite</code>.</p></details>
<section class="panel prose"><h2 class="section-head">If your result differs</h2>
<p>Open an issue at <a class="text-link" href="${ISSUES}">visi-detections</a> with the command you ran, the output, and the image tag or commit. Please do not attach logs that contain your own hostnames, users or addresses.</p>
</section>`)}`;
}

export function methodologyPage() {
  return html`${pageHero({ title: 'How we test', blurb: 'How the test data is made, what every rule is replayed against, and what the results do and do not show.', current: '/methodology/' })}${sheet(html`
${subNav(HOW_WE_TEST, '/methodology/', 'How we test')}
<div class="prose-grid">
<section class="panel prose"><h2 class="section-head">Recording lab emulations</h2>
<p>Each rule has an emulation: a list of steps, in the style of Atomic Red Team tests, that reproduces what the endpoint sees during the attack. That means process names, command lines, file paths and process trees.</p>
<p>The emulations never run real malware. A miner is <code>/bin/sleep</code> copied under a miner's name; a backdoor is a harmless script saved where the real one would be. The emulation file is published next to the rule, so anyone can record it again.</p>
<p>Steps run on a disposable Debian 13 virtual machine with Sysmon for Linux and auditd, on a network with no internet access. The machine goes back to a clean snapshot before each recording. Rules for Windows are recorded the same way, on a Windows Server 2025 virtual machine with Sysmon.</p>
</section>
<section class="panel prose"><h2 class="section-head">Checking on real malware</h2>
<p>Some rules start from a public malware sample that ran in VISI's <a class="text-link" href="/sandbox/">sandbox</a>, which has no internet. Before such a rule is published it is run over the log of that run. It must match something the sample did, and nothing else in the log.</p>
<p>The rule's page shows the events it matched, once they are published. The sandbox's host, user and file names and its identifiers are replaced first. The rest of the log stays private, because it can hold data the malware collected and it shows how the sandbox works.</p>
</section>
<section class="panel prose"><h2 class="section-head">Scrubbing</h2>
<p>Recorded logs are scrubbed before they are published. Lab host names, user names and addresses are replaced with placeholders such as <code>lab-linux-01</code>, <code>victim</code> and documentation addresses like <code>192.0.2.10</code>. Nothing on this site comes from a real person's machine.</p>
</section>
<section class="panel prose"><h2 class="section-head">Benign tests</h2>
<p>Each rule also has benign tests: ordinary admin and developer commands chosen to look like the attack. For a miner rule that means curl with <code>-o</code> and a mining port, or ssh with a jump host on port 4444. They are recorded the same way, and the rule must stay quiet on them (normally zero matches).</p>
<p>Benign tests check the edges we thought of. They do not prove the rule is quiet on everything else.</p>
</section>
<section class="panel prose"><h2 class="section-head">The benign baseline</h2>
<p>The <a class="text-link" href="/baseline/">baseline</a> is a larger, shared body of ordinary activity from lab hosts running scripted workloads. Once it is collected, every rule will be replayed against all of it. Its size is stated as events, hours and hosts, so "0 hits" always comes with "out of how much".</p>
<p>Lab workloads are not production. A rule with no baseline hits can still be noisy somewhere else, and we say "0 hits in N events", never "no false positives".</p>
</section>
<section class="panel prose"><h2 class="section-head">How results are produced</h2>
<p><a class="text-link" href="https://github.com/wagga40/Zircolite">Zircolite</a>, at a pinned commit, runs each Sigma rule over the recorded files. CI does this on every change to visi-detections, and this site does it again for each new visi-detections commit before it rebuilds (the site itself rebuilds every hour for fresh threat intelligence). The pages show that replay's output, not a hand-written summary.</p>
<p>CI also runs the Splunk versions in a throwaway Splunk with Splunk's contentctl, over the same recorded files, true positives and benign tests both. The SentinelOne versions are converted from the Sigma rules; a rule's page says when its query was checked on a SentinelOne tenant, by whom, and what the check covered.</p>
<p>The marked text in "What it catches" is worked out by this site from the rule and the matched event, to show which part of the rule matched. Zircolite decides whether an event matches; the marking does not.</p>
</section>
</div>`)}`;
}

const ISC_NOTICE = `Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.`;

/** The terms of the data the intel pages show, and the map's notices. */
function thirdPartyData(intel) {
  const m = intel.meta;
  const attackTerms = safeUrl(m.attack?.terms);
  const mispLicense = safeUrl(m.misp?.license_url);

  return html`<section class="panel prose" id="third-party"><h2 class="section-head">Third-party data</h2>
<ul class="tight">
<li>MITRE ATT&amp;CK${m.attack?.version ? ` ${m.attack.version}` : ''}: ${m.attack?.attribution ?? 'The MITRE Corporation.'}${attackTerms ? html` <a class="text-link" href="${attackTerms}">Terms of use</a>` : ''}</li>
<li>MISP Galaxy threat-actor data: dual-licensed CC0-1.0 or BSD-2-Clause.${mispLicense ? html` <a class="text-link" href="${mispLicense}">License</a>` : ''}</li>
<li>CISA Known Exploited Vulnerabilities catalog: a U.S. Government work, public domain in the U.S.</li>
<li>Map shapes: Natural Earth, public domain, through the world-atlas package${intel.geoVersion ? ` ${intel.geoVersion}` : ''}, under the ISC license below.</li>
</ul>
<h3 class="sub-head">world-atlas</h3>
<p>Copyright 2013-2019 Michael Bostock</p>
${ISC_NOTICE.split('\n\n').map((p) => html`<p>${p}</p>`)}
</section>`;
}

export function licensePage(site = null, intel = null) {
  return html`${pageHero({ title: 'License', strip: false })}${sheet(html`<section class="panel prose">
<p>The rules, tools and recorded data in <a class="text-link" href="${REPO}">visi-detections</a> are licensed under the <a class="text-link" href="https://www.apache.org/licenses/LICENSE-2.0">Apache License 2.0</a>. See its <a class="text-link" href="${REPO}/blob/main/LICENSE">LICENSE</a> file.</p>
<p>Data copied or derived from <a class="text-link" href="https://github.com/splunk/attack_data">splunk/attack_data</a> keeps that project's Apache-2.0 license and is marked where it is used.</p>
<p>The pages on this site are built from that repository, so the rules, queries and events shown here are under the same license. You may use them, change them and share them, including commercially, as long as you keep the license and notices.</p>
<p>Threat intelligence digests and reports are marked TLP:CLEAR: they may be shared publicly. TLP covers disclosure only; copyright and the terms of the source feeds still apply.</p>
<p>The Plus Jakarta Sans typeface is used under the SIL Open Font License (<a class="text-link" href="/fonts/OFL.txt">OFL.txt</a>). GitHub's state icons are from <a class="text-link" href="https://github.com/primer/octicons">Octicons</a>, under the MIT License, Copyright (c) GitHub Inc. Card artwork is drawn by this site's build. Photos of countries and sectors come from Unsplash and are credited where they are shown. The search box moves with <a class="text-link" href="https://gsap.com">GSAP</a>, Copyright GreenSock, under its <a class="text-link" href="https://gsap.com/standard-license">standard license</a>.</p>
</section>
${intel ? thirdPartyData(intel) : ''}`)}`;
}

/** Everything the site search finds. public/search.js fills it in; the bubble's "See all" links here. */
export function searchPage() {
  return html`${pageHero({ title: 'Search', blurb: 'VISI pages, events, posts, detection rules, reports, sandbox samples, threat actors, techniques and exploited vulnerabilities. What you type stays in your browser.' })}${sheet(html`<noscript><p class="empty">Searching needs JavaScript. You can browse the <a class="text-link" href="/detections/">detections</a> and the <a class="text-link" href="${REPORTS}">reports</a> without it.</p></noscript>
<form class="ti-filters rule-filters" role="search" data-search-form hidden>
<label class="ti-search"><span class="visually-hidden">Search VISI</span>${icon('search', 16)}<input type="search" name="q" maxlength="200" placeholder="Search, e.g. Mirai, T1566, CVE-2024-3400 or a hash" autocomplete="off" autocapitalize="none" spellcheck="false" enterkeyhint="search"></label>
</form>
<div class="filters" role="group" aria-label="Kind of result" data-search-kinds hidden></div>
<p class="meta-count" data-search-status role="status"></p>
<ul class="found-list" data-search-list></ul>
<div class="more-row"><button class="btn btn-ghost" type="button" data-search-more hidden><span class="btn-label">Show more</span></button></div>`)}`;
}

export function notFoundPage() {
  return html`${pageHero({ title: 'Page not found', blurb: 'There is no page at this address.', actions: [{ href: '/', label: 'Research home' }] })}${sheet(html`<section class="panel prose"><p>Try the <a class="text-link" href="/detections/">list of detections</a>, the <a class="text-link" href="${REPORTS}">${REPORTS_LABEL}</a> page or the <a class="text-link" href="/">home page</a>. If a link on this site brought you here, please <a class="text-link" href="${ISSUES}">report it</a>.</p></section>`)}`;
}

/* ---------------------------------------------------- threat intelligence */

const monthName = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', month: 'long', year: 'numeric' });
const monthOf = (date) => String(date).slice(0, 7);

function dl(href, text, size, { title = null, download = true } = {}) {
  return href ? html`<a class="dl" href="${href}"${download ? raw(' download') : ''}${title ? html` title="${title}"` : ''}>${icon('download', 13)}${text}${size ? html` <span class="dl-size">${size}</span>` : ''}</a>` : '';
}

function archiveAttrs(kind, date, search) {
  return ` data-archive-item data-kind="${kind}" data-date="${esc(date)}" data-month="${esc(monthOf(date))}" data-search="${esc(`${search} ${date} ${day(date)} ${monthName.format(new Date(`${date}T00:00:00Z`))}`.toLowerCase().replace(/\s+/g, ' '))}"`;
}

/** A digest's PDF, CSV, STIX and numbered SentinelOne files, together. */
function digestDownloads(d) {
  const s1 = d.s1.length > 1
    ? html`<a class="dl" href="${digestHref(d)}#sentinelone" title="SentinelOne IOC import files, each under its 1 MB upload limit">${icon('download', 13)}SentinelOne import <span class="dl-size">${d.s1.length} files</span></a>`
    : d.s1.map((x) => dl(x.url, 'SentinelOne import', kb(x.kb), { title: 'SentinelOne IOC import file (CSV)' }));

  return html`<p class="downloads-row">${dl(d.pdf, 'PDF report', kb(d.pdfKb), { download: false })}${dl(d.csv, 'CSV', kb(d.csvKb))}${dl(d.stix, 'STIX 2.1', kb(d.stixKb))}${s1}</p>`;
}

function weeklyDownloads(w) {
  return html`<p class="downloads-row">${dl(w.pdf, 'PDF report', kb(w.pdfKb), { download: false })}${dl(w.zip, "All of the week's IoCs (ZIP)", kb(w.zipKb, { mb: true }), { title: 'Every indicator of the week: CSV, STIX 2.1 and SentinelOne files in one ZIP' })}</p>`;
}

/** How a digest's headline was counted and scored, and any correction to its files: { method, version, note }. */
export function digestMethod(score, d) {
  const v = versionFor(score, d.date);
  const sel = score.versions.find((x) => x.selection.id === d.selection)?.selection ?? v.selection;
  const ver = d.scoreVersion ? score.versions.find((x) => x.version === d.scoreVersion) ?? v : v;
  const note = digestNote(score, d.date);

  return { method: sel.label, version: ver.scored ? `VISI score v${ver.version}` : null, note: note?.note ?? null };
}

function methodLine(m) {
  return html`<p class="method"><span>${m.method}</span>${m.version ? html`<span><a class="text-link" href="${REPORTS}#score">${m.version}</a></span>` : ''}</p>${m.note ? html`<p class="method-note"><strong>Note:</strong> ${m.note}</p>` : ''}`;
}

/**
 * A summary for an archive row: without the opening count, whose number, method and date
 * the row already shows, so its few lines say what was different that day or week.
 */
export const archiveSummary = (text) =>
  text.replace(/^Sources reported .+? Central on [A-Z][a-z]+\.? \d{1,2}\b[^.]*\.\s+(?:Each counts once:[^.]*\.\s+)?(?=\S)/, '');

function digestCard(d, size = 'sm', archive = false, score = null) {
  const p = { kind: 'digest', seed: d.date, href: digestHref(d), title: d.title, desc: '', date: d.date, meta: [d.indicators !== null ? { icon: 'fingerprint', text: `${num(d.indicators)} indicators` } : null, d.author ? { icon: 'person', text: html`Prepared by ${person(d.author)}` } : null] };
  const extra = html`${d.summary ? html`<p class="hcard-desc">${archive ? archiveSummary(d.summary) : d.summary}</p>` : ''}${score ? methodLine(digestMethod(score, d)) : ''}${digestDownloads(d)}`;

  return hcard(p, { size, extra, attrs: !archive ? '' : archiveAttrs('digest', d.date, `${d.title} ${d.summary} ${d.author} daily ioc digest`) });
}

function weeklyCard(w, size = 'sm', archive = false, score = null) {
  const p = { kind: 'weekly', seed: w.date, href: weeklyHref(w), title: w.title, desc: '', date: w.date, meta: [w.indicators !== null ? { icon: 'fingerprint', text: `${num(w.indicators)} indicators` } : null, w.author ? { icon: 'person', text: html`Prepared by ${person(w.author)}` } : null] };
  const note = score ? weeklyNote(score, w.date) : null;
  const extra = html`${w.summary ? html`<p class="hcard-desc">${archive ? archiveSummary(w.summary) : w.summary}</p>` : ''}${note ? html`<p class="method-note"><strong>Note:</strong> ${note.note}</p>` : ''}${weeklyDownloads(w)}`;

  return hcard(p, { size, extra, attrs: !archive ? '' : archiveAttrs('weekly', w.date, `${w.title} ${w.summary} weekly threat report`) });
}

/** The VISI score section: the current version from the config, then the earlier ones. */
function scoreSection(score, latestDate) {
  const cur = currentVersion(score);
  const inUse = latestDate && latestDate >= cur.from;
  const older = [...score.versions].reverse().filter((v) => v !== cur);

  return html`<section class="ti-section" id="score" aria-labelledby="score-title">
<div class="ti-head"><h2 id="score-title">VISI score</h2><span class="label">v${cur.version}</span></div>
<p>Our 0 to 100 rating of each indicator, printed in the digests and written to every download. VISI score v${cur.version} applies ${inUse ? `from the ${apDay(cur.from)} digest on` : `from the ${apDay(cur.from)} digest; files published before then use an earlier version, listed below`}. ${scoreExplanation(cur)}</p>
<h3 class="sub-head">Earlier versions</h3>
<ul class="tight versions">${older.map((v) => html`<li><strong>${v.scored ? `v${v.version}` : 'Before the score'}</strong>, digests ${v.to ? `${apDay(v.from)} to ${apDay(v.to)}` : span(v)}: ${scoreExplanation(v)}</li>`)}</ul>
<p class="note">Each digest in the archive names how it was counted and scored, with a note where its download files differ from its headline. The versions are also published as <a class="text-link" href="/visi-score.json">visi-score.json</a>, a copy of the file the digest worker scores from.</p>
</section>`;
}

function reportCard(r, size = 'sm', archive = false) {
  const p = { kind: 'report', seed: r.slug, href: `${REPORTS}${r.slug}/`, title: r.title, desc: '', date: r.date, image: r.image, meta: [r.author ? { icon: 'person', text: person(r.author) } : null, { icon: 'clock', text: `${r.minutes} min read` }] };
  const extra = r.description ? html`<p class="hcard-desc">${r.description}</p>` : '';

  return hcard(p, { size, extra, attrs: !archive ? '' : archiveAttrs('report', r.date, `${r.title} ${r.description} ${r.author} ${r.tags.join(' ')} highlighted report weekly`) });
}

export function tiPage(ti) {
  const score = ti?.score;
  const hero = (latest) =>
    pageHero({
      title: REPORTS_LABEL,
      blurb: 'Indicators of compromise and analyst reports, collected and reviewed in OpenCTI and published every morning. TLP:CLEAR, free to share.',
      actions: [
        latest ? { href: digestHref(latest), label: 'Read the latest digest' } : null,
        { href: '#subscribe', label: 'Get it by email', kind: 'ghost', icon: 'mail' },
        { href: '#archive', label: 'Search the archive', kind: 'ghost', icon: 'search' },
      ].filter(Boolean),
      current: REPORTS,
    });

  if (!ti?.loaded) {
    return html`${hero(null)}${sheet(html`<section class="panel prose" id="archive"><h2 class="section-head">Not loaded</h2><p>The threat intelligence data was not loaded into this build. The daily digests and weekly reports are on <a class="text-link" href="${MAIN}/threat-intelligence/">visiutrgv.org</a>, and new digests come through the <a class="text-link" href="${FEED}">RSS feed</a>.</p></section>
<section class="panel" id="subscribe"><h2 class="section-head">Get it by email</h2>${subscribeForm()}</section>`)}`;
  }

  const { digests, weeks, reports } = ti;
  const latest = digests[0] ?? null;
  // Averages only over digests counted the current way: before Dec. 12, 2026 a digest counted
  // URLhaus URLs only (feed score 70+), so mixing them would understate the daily volume.
  const since = currentSelectionSince(score);
  const curSel = currentVersion(score).selection;
  const oldSel = score.versions.filter((v) => v.selection.id !== curSel.id).at(-1) ?? null;
  const recent = digests.filter((d) => d.date >= since).slice(0, 30);
  const recentTotal = recent.reduce((a, d) => a + (d.indicators ?? 0), 0);
  const recentAvg = recent.length ? Math.round(recentTotal / recent.length) : 0;
  const archiveSize = digests.length + reports.length + weeks.length;
  const months = [...new Set([...digests, ...reports, ...weeks].map((x) => monthOf(x.date)))].sort().reverse();

  const toc = [
    ['subscribe', 'Get it by email'],
    ['weekly-reports', 'Weekly reports'],
    reports.length ? ['highlighted-reports', 'Highlighted reports'] : null,
    ti.sandbox || ti.samples ? ['sandbox', 'Sandbox'] : null,
    ['feeds', 'Feeds and downloads'],
    ['score', 'VISI score'],
    ['archive', 'Archive'],
    ['about', 'About this work'],
  ].filter(Boolean);

  const stats = latest
    ? statStrip([
        [num(latest.indicators ?? 0), `Indicators in the latest digest, ${day(latest.date)}`],
        [num(recentTotal), `Indicators across the ${recent.length} digests since ${apDay(since)} (${curSel.label.replace(/^All/, 'all')})`],
        [num(recentAvg), `Average per day since ${apDay(since)}; earlier digests counted URLhaus URLs only`],
        [num(archiveSize), 'Digests and reports in the archive, all TLP:CLEAR'],
      ])
    : '';

  const feeds = html`<section class="ti-section" id="feeds" aria-labelledby="feeds-title">
<h2 id="feeds-title">Feeds and downloads</h2>
<p id="feeds-video">How to get an API key, connect the threat feed to your tools, and sign up for lookalike alerts, in under two minutes.</p>
${video('free-threat-intelligence', 'feeds-video')}
<div class="feeds">
<a class="feed" href="${FEED}"><span class="feed-icon" data-hue="lime">${icon('rss', 18)}</span><span><strong>RSS feed</strong><small>New digests in your feed reader as they are published.</small></span></a>
<div class="feed"><span class="feed-icon" data-hue="blue">${icon('table', 18)}</span><span><strong>CSV, STIX 2.1 and SentinelOne</strong><small>Every indicator a digest counts, for spreadsheets, SIEM lookups and threat intelligence platforms, plus files ready for SentinelOne's IOC import. SentinelOne takes up to 1 MB per upload, so a busy day comes in numbered parts: upload each one. Linked on each digest, kept for the last 30.</small></span></div>
<a class="feed" href="#score"><span class="feed-icon" data-hue="cyan">${icon('gauge', 18)}</span><span><strong>VISI score</strong><small>Our 0 to 100 rating, in the PDF and every download: how it is worked out, and which version each digest used.</small></span></a>
<a class="feed" href="${HUB}/feed"><span class="feed-icon" data-hue="violet">${icon('plug', 18)}</span><span><strong>Threat feed</strong><small>TAXII 2.1 and firewall blocklists: pull the indicators into your SIEM, threat intelligence platform or firewall automatically. Free with an API key.</small></span></a>
<a class="feed" href="${LOOKALIKES}"><span class="feed-icon" data-hue="pink">${icon('mask', 18)}</span><span><strong>Lookalike domain alerts</strong><small>An email when somebody registers a domain that imitates your organization's. Free, for any organization.</small></span></a>
</div>
</section>
${scoreSection(score, latest?.date)}`;

  const main = html`<div class="ti-intro"><h2 class="statement">Indicators you can act on, every morning</h2>
<p>Each daily digest covers the 24 hours ending at 7:00 a.m. Central: indicators from Abuse.ch URLhaus, ThreatFox and AlienVault with a <a class="text-link" href="#score">VISI score</a> of ${currentVersion(score).min_score} or more, the most common malware tags, and the sectors those families have targeted before.${reports.length ? ' Highlighted reports add analysis from VISI student analysts, reviewed by an experienced analyst.' : ''}</p></div>
${stats}
<section class="ti-section" id="subscribe" aria-labelledby="subscribe-title">
<div class="ti-head"><h2 id="subscribe-title">Get it by email</h2><span class="label">TLP:CLEAR</span></div>
<p>The daily digest arrives around 8:00 Central with the key numbers, exploited vulnerabilities, recommended actions and highlighted indicators. The weekly report arrives Monday mornings. Both come with the full PDF attached, and both are free. After you confirm, you can pick the technology you run, and we'll email you as soon as CISA adds an exploited vulnerability in it.</p>
<div class="form-panel">${subscribeForm()}
<p class="field-note">We email you a link to confirm; nothing is sent until you click it. We keep your address, when you confirmed, which issues we've sent you and any technology you pick; the one-click unsubscribe in every email deletes all of it. <a class="text-link" href="${MAIN}/privacy/">Privacy</a></p></div>
</section>
<section class="ti-section" id="weekly-reports" aria-labelledby="weekly-reports-title">
<div class="ti-head"><h2 id="weekly-reports-title">Weekly reports</h2><span class="label">TLP:CLEAR</span></div>
<p>Every Monday: the week's trends in charts, the malware families and exploited vulnerabilities that mattered, the week in security news, and one download with every indicator of the week. <a class="text-link" href="${subscribeHref('weekly')}">Get the weekly report by email</a>.</p>
${score.weekly_total ? html`<p class="note">${score.weekly_total}</p>` : ''}
${weeks.length ? html`<div class="card-list">${weeks.slice(0, 2).map((w) => weeklyCard(w, 'lg', false, score))}</div>` : html`<p class="empty">No weekly reports yet. The first one appears here on a Monday morning.</p>`}
${reports.length ? '' : html`<p class="note" id="highlighted-reports">Highlighted reports, written by VISI student analysts and reviewed by an experienced analyst, will appear on this page once the first one is published.</p>`}
</section>
${reports.length ? html`<section class="ti-section" id="highlighted-reports" aria-labelledby="highlighted-reports-title">
<div class="ti-head"><h2 id="highlighted-reports-title">Highlighted reports</h2><span class="label">TLP:CLEAR</span></div>
<p>Weekly reports written by VISI student analysts and reviewed by an experienced analyst. Each one has a PDF you can download and share.</p>
<div class="card-list">${reports.slice(0, 3).map((r) => reportCard(r, 'lg'))}</div>
</section>` : ''}
${ti.sandbox || ti.samples ? sandboxPointer(ti.sandbox, ti.samples) : ''}
${feeds}
<section class="ti-section" id="archive" aria-labelledby="archive-title">
<div class="ti-head"><h2 id="archive-title">Archive</h2><span class="label">TLP:CLEAR</span></div>
<p>Every digest and report published here. Search by malware family, feed tag, date or author. ${oldSel ? `Each digest says how it was counted: up to ${apDay(oldSel.to)}, ${oldSel.selection.label}; from ${apDay(since)}, ${curSel.label.replace(/^All/, 'all')}.` : ''}</p>
<form class="ti-filters" role="search" data-ti-filters hidden>
<label class="ti-search"><span class="visually-hidden">Search reports</span>${icon('search', 16)}<input type="search" name="q" placeholder="Search, e.g. mirai, SmartLoader, Nov 28" autocomplete="off"></label>
<label><span class="visually-hidden">Type</span><select name="type"><option value="">All types</option><option value="weekly">Weekly reports</option><option value="digest">Daily digests</option>${reports.length ? html`<option value="report">Highlighted reports</option>` : ''}</select></label>
<label><span class="visually-hidden">Month</span><select name="month"><option value="">All months</option>${months.map((m) => html`<option value="${m}">${monthName.format(new Date(`${m}-01T00:00:00Z`))}</option>`)}</select></label>
</form>
<div class="count-row"><p class="meta-count" data-ti-count aria-live="polite"></p><button type="button" class="btn btn-small" data-ti-clear hidden>Clear filters</button></div>
${archiveSize ? html`<div class="card-list archive" data-ti-archive>${weeks.map((w) => weeklyCard(w, 'sm', true, score))}${reports.map((r) => reportCard(r, 'sm', true))}${digests.map((d) => digestCard(d, 'sm', true, score))}</div>
<p class="empty" data-ti-empty hidden>Nothing matches that search. Try a malware family, a feed tag or a date.</p>
<div class="more-row"><button class="btn btn-ghost" type="button" data-ti-more hidden><span class="btn-label">Show more</span></button></div>` : html`<p class="empty">The first digest appears here after 7:00 a.m. Central.</p>`}
</section>
<section class="ti-section credit" id="about" aria-labelledby="credit-name">
<img class="credit-photo" src="${HUB}/api/public/authors/damian/avatar" alt="" width="72" height="72" loading="lazy">
<div><p class="kicker">Created and maintained by</p><h2 id="credit-name">Damian Villarreal</h2><p class="muted">Founder &amp; Executive Director, VISI</p>
<p>Damian built and runs VISI's threat intelligence work: collection and analysis in OpenCTI, the daily IoC digests, and their publishing to this page.</p>
<p class="link-row"><a class="text-link" href="https://damianvillarreal.com/">Website</a><a class="text-link" href="https://www.linkedin.com/in/dsuyu">LinkedIn</a><a class="text-link" href="https://github.com/dsuyu1">GitHub</a></p></div>
</section>`;

  return html`${hero(latest)}
${sheet(html`<div class="article-layout ti-layout"><aside class="toc"><h2>On this page</h2><ul>${toc.map(([id, label]) => html`<li><a href="#${id}">${label}</a></li>`)}</ul></aside><div class="article-main">${main}</div></div>`)}`;
}

/* ------------------------------------------- digest and weekly report pages */

export const digestHref = (d) => `${REPORTS}digests/${d.date}/`;
export const weeklyHref = (w) => `${REPORTS}weekly/${w.date}/`;

/** A group of downloads under one heading: [{ href, label, size, note }]. */
export function fileGroup(id, title, note, files) {
  const list = files.filter((f) => f.href);

  if (!list.length) return '';

  return html`<section class="file-group"${id ? html` id="${id}"` : ''}><h3>${title}</h3>${note ? html`<p class="note">${note}</p>` : ''}<ul class="plain">${list.map(
    (f) => html`<li><a class="dl" href="${f.href}"${f.download === false ? '' : raw(' download')}>${icon('download', 13)}${f.label}${f.size ? html` <span class="dl-size">${f.size}</span>` : ''}</a></li>`,
  )}</ul></section>`;
}

/** One sentence a paragraph reads better than one block for the digests' run-on summaries. */
const summaryParas = (text) =>
  String(text ?? '')
    // Not after an AP month ("on Dec. 24").
    .split(/(?<=[.!?])(?<!\b(?:Jan|Feb|Aug|Sept|Oct|Nov|Dec)\.)\s+(?=[A-Z0-9])/)
    .reduce((acc, sentence, i) => {
      if (i % 2 === 0) acc.push(sentence);
      else acc[acc.length - 1] += ` ${sentence}`;

      return acc;
    }, [])
    .map((p) => html`<p>${p}</p>`);

/** The day's recommended actions, beside a digest's title. */
const actionsBox = (actions) => html`<section class="verdict files-box" aria-labelledby="actions"><h2 class="kicker" id="actions">Recommended actions</h2><ul class="actions">${actions.map((a) => html`<li>${a.what ? html`<strong>${a.what}.</strong> ` : ''}${a.text.split(/(CVE-\d{4}-\d{4,})/).map((t, i) => (i % 2 ? html`<span class="nowrap">${t}</span>` : t))}</li>`)}</ul></section>`;

/** The indicators the day's email highlights: defanged text, never links. */
function highlightedPanel(item) {
  const { indicators, prioritized } = item.details ?? {};

  if (!indicators?.length) return '';

  const scored = indicators.some((x) => x.score !== null);
  const rest = prioritized > indicators.length ? prioritized - indicators.length : 0;

  return html`<section class="panel prose"><h2 class="section-head">Highlighted indicators</h2>
<p>${prioritized ? `${indicators.length} of the ${prioritized} indicators we prioritized for review` : `${indicators.length} indicators we prioritized for review`}, defanged so they can’t be opened by accident.${rest && item.pdf ? html` The other ${rest} ${rest === 1 ? 'is' : 'are'} in the <a class="text-link" href="${item.pdf}">PDF report</a>.` : ''}</p>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Indicator</th>${scored ? html`<th scope="col">Tag</th><th scope="col">Score</th>` : ''}</tr></thead><tbody>${indicators.map((x) => html`<tr><td class="wrap mono">${x.value}</td>${scored ? html`<td>${x.tag ?? ''}</td><td>${x.score ?? ''}</td>` : ''}</tr>`)}</tbody></table></div></section>`;
}

/** The page for one daily digest or weekly report. kind: 'digest' or 'weekly'. */
export function tiItemPage(ti, item, kind) {
  const isDigest = kind === 'digest';
  const all = isDigest ? ti.digests : ti.weeks;
  const i = all.indexOf(item);
  const newer = i > 0 ? all[i - 1] : null;
  const older = i >= 0 && i < all.length - 1 ? all[i + 1] : null;
  const href = isDigest ? digestHref : weeklyHref;
  const score = ti.score;
  const method = isDigest && score ? digestMethod(score, item) : null;
  const weekNote = !isDigest && score ? weeklyNote(score, item.date) : null;

  const files = isDigest
    ? html`${fileGroup(null, 'The report', null, [{ href: item.pdf, label: 'PDF report', size: kb(item.pdfKb), download: false }])}
${fileGroup(null, 'Indicator files', 'Every indicator this digest counts, for spreadsheets, SIEM lookups and threat intelligence platforms.', [
  { href: item.csv, label: 'CSV', size: kb(item.csvKb) },
  { href: item.stix, label: 'STIX 2.1', size: kb(item.stixKb) },
])}
${fileGroup('sentinelone', 'SentinelOne import files', item.s1.length > 1 ? `SentinelOne takes up to 1 MB per upload, so this day comes in ${item.s1.length} parts. Upload each one.` : 'Ready for SentinelOne’s IOC import.', item.s1.map((x, n) => ({ href: x.url, label: item.s1.length > 1 ? `Part ${n + 1} of ${item.s1.length}` : 'SentinelOne import file', size: kb(x.kb) })))}`
    : html`${fileGroup(null, 'The report', null, [{ href: item.pdf, label: 'PDF report', size: kb(item.pdfKb), download: false }])}
${fileGroup(null, "The week's indicators", 'Every indicator of the week in one ZIP: CSV, STIX 2.1 and SentinelOne import files.', [{ href: item.zip, label: 'All indicators (ZIP)', size: kb(item.zipKb, { mb: true }) }])}`;

  const actions = item.details?.actions ?? [];
  const trend = item.details?.trend ?? null;
  const noFiles = !item.pdf && !(isDigest ? item.csv || item.stix || item.s1.length : item.zip);
  const downloads = html`<div class="verdict files-box"><h2 class="kicker">Downloads</h2>${noFiles ? html`<p class="muted">The files for this ${isDigest ? 'digest' : 'week'} are no longer kept. Digest files are kept for the last 30 days.</p>` : files}</div>`;

  return html`${articleHero({
    trail: [[REPORTS, REPORTS_LABEL], [isDigest ? `${REPORTS}#archive` : `${REPORTS}#weekly-reports`, isDigest ? 'Daily digests' : 'Weekly reports'], [null, day(item.date) || item.date]],
    meta: [{ label: KIND[isDigest ? 'digest' : 'weekly'].label, hue: KIND[isDigest ? 'digest' : 'weekly'].hue }, { label: 'TLP:CLEAR', tone: 'off' }, item.indicators !== null ? { icon: 'fingerprint', text: `${num(item.indicators)} indicators` } : null, item.author ? { icon: 'person', text: html`Prepared by ${person(item.author)}` } : null, { icon: 'calendar', text: day(item.date) }],
    title: item.title,
    after: item.pdf ? html`<div class="btn-row"><a class="btn btn-white" href="${item.pdf}"><span class="btn-label">Open the PDF report</span>${icon('file', 14)}</a><a class="btn btn-ghost" href="${subscribeHref(isDigest ? 'daily' : 'weekly')}"><span class="btn-label">Get it by email</span>${icon('mail', 14)}</a></div>` : null,
    media: actions.length ? actionsBox(actions) : downloads,
  })}
${sheet(html`<div class="${actions.length ? 'rule-grid' : 'ti-item'}"><div class="ti-item">
<section class="panel prose"><h2 class="section-head">Summary</h2>${item.summary ? summaryParas(item.summary) : html`<p class="muted">No summary was published with this ${isDigest ? 'digest' : 'report'}.</p>`}${trend ? html`<p>The count is ${trend}.</p>` : ''}
${method ? html`<h3>How it was counted</h3>${methodLine(method)}` : ''}${weekNote ? html`<p class="method-note"><strong>Note:</strong> ${weekNote.note}</p>` : ''}</section>
${highlightedPanel(item)}</div>${actions.length ? html`<aside>${downloads}</aside>` : ''}</div>
<nav class="item-nav" aria-label="${isDigest ? 'Other digests' : 'Other weekly reports'}">${newer ? html`<a class="btn btn-ghost" href="${href(newer)}"><span class="btn-label">Newer: ${day(newer.date)}</span></a>` : ''}${older ? html`<a class="btn btn-ghost" href="${href(older)}"><span class="btn-label">Older: ${day(older.date)}</span></a>` : ''}<a class="btn btn-ghost" href="${REPORTS}#archive">${icon('search', 14)}<span class="btn-label">Search the archive</span></a></nav>`)}`;
}

export function reportPage(ti, r, list) {
  const { html: body, toc } = renderMarkdown(r.body, { title: r.title, base: r.mainUrl });
  const others = list.filter((p) => p.href !== `${REPORTS}${r.slug}/` && p.kind !== 'detection').slice(0, 4);

  return html`${articleHero({
    trail: [[REPORTS, REPORTS_LABEL], [null, r.title]],
    meta: [{ label: KIND.report.label, hue: KIND.report.hue }, { icon: 'clock', text: `${r.minutes} min read` }, { icon: 'calendar', text: day(r.date) }],
    title: r.title,
    lede: r.description || null,
    byline: r.author ? html`By ${person(r.author)}` : null,
    media: r.image ? html`<div class="hero-art"><img src="${r.image}" alt=""></div>` : html`<div class="hero-art">${art('report', r.slug)}</div>`,
  })}
${sheet(html`<div class="article-layout has-side">
<aside class="toc">${toc.length ? html`<h2>Table of Contents</h2><ul>${toc.map((t) => html`<li><a href="#${t.id}">${raw(t.text)}</a></li>`)}</ul>` : ''}</aside>
<article class="article-main post-body">${raw(body)}</article>
<aside class="side">
<div class="side-box"><p class="kicker">This report</p>
${r.pdf ? html`<p><a class="btn btn-accent" href="${r.pdf}">${icon('download', 14)}<span class="btn-label">Download the PDF</span></a></p>` : ''}
<p><a class="text-link" href="${r.mainUrl}">Read it on visiutrgv.org</a></p>
<p class="muted">TLP:CLEAR, free to share.</p></div>
${others.length ? html`<div class="side-box"><p class="kicker">Explore</p><ul class="side-list">${others.map((p) => html`<li><a href="${p.href}">${p.title}</a>${metaLine([{ text: KIND[p.kind].label }, { icon: 'calendar', text: day(p.date) }])}</li>`)}</ul></div>` : ''}
</aside>
</div>`)}`;
}

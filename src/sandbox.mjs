// The Malware sandbox section (/sandbox/): VISI's detonation lab, from the weekly numbers the
// Control Center worker publishes as _data/sandbox_weekly.json (read by sandboxData in ti.mjs).
//
// Layout, so a page per detonated sample can join later without moving anything:
//   /sandbox/               the overview: what the lab is, the latest week, week by week,
//                           families and ATT&CK techniques (sandboxPage)
//   /sandbox/<sample id>/   one detonated sample and its IoCs (sampleHref; none yet)
//
// No per-sample data is published yet. sandboxData keeps weekly aggregates only and always
// returns samples: [], so sandboxPages writes the overview alone. Publishing samples needs a
// decision on what may be public first (hashes and defanged network IoCs, never the sample
// itself, screenshots or credentials), and on abuse.ch's terms for MalwareBazaar data.

import { apDay } from './score.mjs';
import { html, num } from './html.mjs';
import { pageHero, REPORTS, SANDBOX, SANDBOX_LABEL, sheet } from './layout.mjs';
import { statStrip } from './pages.mjs';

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
export function sandboxPointer(sb) {
  return html`<section class="ti-section" id="sandbox" aria-labelledby="sandbox-title">
<div class="ti-head"><h2 id="sandbox-title">From the VISI sandbox</h2><span class="label">TLP:CLEAR</span></div>
<p>Every week VISI detonates public malware samples in a sealed lab with no internet. ${num(sb.runs)} ${sb.runs === 1 ? 'sample' : 'samples'} from ${num(sb.families)} ${sb.families === 1 ? 'family' : 'families'} since ${apDay(sandboxSince(sb))}. The weekly numbers, families and ATT&amp;CK techniques now have their own section. <a class="text-link" href="${SANDBOX}">See the ${SANDBOX_LABEL.toLowerCase()}</a>.</p>
</section>`;
}

/** The sandbox overview: what the lab is, the latest week, week by week, families and techniques. */
export function sandboxPage(sb) {
  const latest = sb.weeks[0];
  const toc = [
    ['overview', 'Overview'],
    ['latest', 'The latest week'],
    sb.weeks.length > 1 ? ['weeks', 'Week by week'] : null,
    sb.familyTotals.length ? ['families', 'Families'] : null,
    sb.techniqueTotals.length ? ['techniques', 'ATT&CK techniques'] : null,
  ].filter(Boolean);

  const main = html`<section class="ti-section" id="overview" aria-labelledby="overview-title">
<div class="ti-head"><h2 id="overview-title">Overview</h2><span class="label">TLP:CLEAR</span></div>
<p>Every week VISI detonates public samples from MalwareBazaar's most reported families in a sealed lab with no internet: a Windows 11 guest under CAPEv2, and a Debian guest that records Sysmon for Linux and auditd. Whatever a sample tries to reach is answered inside the lab, so nothing it does leaves it. An analyst approves every run. Weeks run Tuesday to Monday, like the <a class="text-link" href="${REPORTS}#weekly-reports">weekly report</a>.</p>
${statStrip([
  [num(sb.runs), `Samples detonated since ${apDay(sandboxSince(sb))}`],
  [num(sb.families), 'Malware families'],
  [`${num(sb.contained)} of ${num(sb.runs)}`, 'Runs that stayed contained'],
  [num(latest.detonations), `Samples in the week to ${apDay(latest.week)}`],
])}
<p class="note">Weekly totals only: this section never offers samples or files to download.</p>
</section>
<section class="ti-section" id="latest" aria-labelledby="latest-title">
<div class="ti-head"><h2 id="latest-title">The week to ${apDay(latest.week)}</h2></div>
<p>${num(latest.detonations)} ${latest.detonations === 1 ? 'sample' : 'samples'}${latest.windows || latest.linux ? ` (${[latest.windows ? `${num(latest.windows)} on Windows` : '', latest.linux ? `${num(latest.linux)} on Linux` : ''].filter(Boolean).join(', ')})` : ''}. Families: ${fams(latest, 15)}.${latest.fileTypes.length ? ` File types: ${latest.fileTypes.map((f) => `${f.type} (${num(f.count)})`).join(', ')}.` : ''}</p>
${latest.techniques.length ? html`<p>ATT&amp;CK techniques seen: ${latest.techniques.map((t, i) => html`${i ? ', ' : ''}${ttp(t)}`)}.</p>` : ''}
</section>
${sb.weeks.length > 1 ? html`<section class="ti-section" id="weeks" aria-labelledby="weeks-title">
<div class="ti-head"><h2 id="weeks-title">Week by week</h2></div>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Week</th><th scope="col">Samples</th><th scope="col">Windows</th><th scope="col">Linux</th><th scope="col">Contained</th><th scope="col">Families</th></tr></thead><tbody>${sb.weeks.map(
  (w) => html`<tr><td class="nowrap">${weekOf(w)}</td><td>${num(w.detonations)}</td><td>${num(w.windows)}</td><td>${num(w.linux)}</td><td>${num(w.contained)}</td><td class="wrap">${fams(w, 5)}</td></tr>`,
)}</tbody></table></div>
</section>` : ''}
${sb.familyTotals.length ? html`<section class="ti-section" id="families" aria-labelledby="families-title">
<div class="ti-head"><h2 id="families-title">Families</h2></div>
<p>The malware families detonated since ${apDay(sandboxSince(sb))}, by number of samples, as MalwareBazaar tags them.</p>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Family</th><th scope="col">Samples</th><th scope="col">Weeks seen</th></tr></thead><tbody>${sb.familyTotals.map(
  (f) => html`<tr><td>${f.name}</td><td>${num(f.count)}</td><td>${num(f.weeks)}</td></tr>`,
)}</tbody></table></div>
</section>` : ''}
${sb.techniqueTotals.length ? html`<section class="ti-section" id="techniques" aria-labelledby="techniques-title">
<div class="ti-head"><h2 id="techniques-title">ATT&amp;CK techniques</h2></div>
<p>The ATT&amp;CK techniques the sandbox saw samples use, by number of runs.</p>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Technique</th><th scope="col">Runs</th><th scope="col">Weeks seen</th></tr></thead><tbody>${sb.techniqueTotals.map(
  (t) => html`<tr><td><a class="text-link" href="${attackUrl(t.id)}">${t.id}</a></td><td>${num(t.count)}</td><td>${num(t.weeks)}</td></tr>`,
)}</tbody></table></div>
</section>` : ''}`;

  return html`${pageHero({
    title: SANDBOX_LABEL,
    blurb: 'Public malware samples detonated every week in a sealed lab with no internet: how many, which families and the ATT&CK techniques they used. TLP:CLEAR, free to share.',
    actions: [
      sb.weeks.length > 1 ? { href: '#weeks', label: 'Week by week' } : { href: '#latest', label: 'The latest week' },
      { href: `${REPORTS}#weekly-reports`, label: 'Weekly reports', kind: 'ghost' },
    ],
    current: SANDBOX,
  })}
${sheet(html`<div class="article-layout ti-layout"><aside class="toc"><h2>On this page</h2><ul>${toc.map(([id, label]) => html`<li><a href="#${id}">${label}</a></li>`)}</ul></aside><div class="article-main">${main}</div></div>`)}`;
}

/**
 * Every page of the section, for the build to write: [{ path, title, body, description }].
 * The overview now; a page per sample (at sampleHref) once sandboxData returns samples.
 */
export function sandboxPages(sb) {
  if (!sb) return [];

  return [
    {
      path: 'sandbox/index.html',
      title: SANDBOX_LABEL,
      body: sandboxPage(sb),
      description: 'Public malware samples VISI detonates every week in a sealed lab: counts, families and ATT&CK techniques. TLP:CLEAR.',
    },
  ];
}

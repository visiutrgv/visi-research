// VISI Lapin (/lapin/): what VISI's fuzzing lab is, how it handles what it finds, and how to
// take part. The lab itself is private. What this page shows of it comes from one public file,
// _data/lapin_public.json in dsuyu1/visi (written by the Control Center worker, read by loadTi):
// totals, and the findings an officer marked published. Without the file it shows NUMBERS, a
// dated snapshot copied by hand. No project is named until a finding in it is published or an
// ordinary bug fix from our fuzzing is merged there (fuzzing-upstream.yml), and
// nothing here counts, names or hints at an open one.

import { day, html, num, safeUrl } from './html.mjs';
import { LAPIN, LAPIN_LABEL, pageHero, sheet } from './layout.mjs';
import { statStrip, upstreamBody } from './pages.mjs';
import { art } from './art.mjs';
import { dailyChart, stepArt } from './lapin-art.mjs';

/**
 * Totals over approved open-source projects, training targets left out, for whole days (Central).
 * Everything comes from the lab's per-run records, which start on Nov. 25: the first day of
 * fuzzing kept only running totals, so it is left out rather than estimated.
 */
export const NUMBERS = {
  since: '2026-11-25',
  asOf: '2026-12-21',
  projects: 22,
  targets: 34,
  billionRuns: 24.3,
  findings: [],
  // Hours of fuzzing finished each day. Runs go side by side, so a day can pass 24.
  daily: [249.4, 263.4, 249.0, 190.6, 155.9, 154.6, 157.0, 156.0, 157.0, 156.3, 149.9, 156.3, 141.8, 121.9, 112.4, 112.4, 112.4, 112.4, 111.7, 110.9, 88.8, 68.8, 31.2, 6.7, 111.5, 175.3, 142.3],
  // Languages are grouped so that no row describes one project.
  languages: [
    { name: 'Go and Java', projects: 4, targets: 6, hours: 2188.9 },
    { name: 'Python', projects: 7, targets: 9, hours: 1061.2 },
    { name: 'C and C++', projects: 11, targets: 19, hours: 505.9 },
  ],
};

const DAY = /^\d{4}-\d{2}-\d{2}$/;
const count = (v) => (Number.isInteger(v) && v >= 0 ? v : 0);
const hours = (v) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0);
const text = (v, max) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '');
const link = (v) => (typeof v === 'string' && /^https:\/\/[^\s<>"']+$/.test(v) ? v : null);

/** lapin_public.json, checked and trimmed to what the page shows; null when it isn't usable. */
export function lapinData(d, now = new Date()) {
  if (!d || !DAY.test(String(d.since)) || !DAY.test(String(d.as_of)) || !Array.isArray(d.daily) || !d.daily.length || !count(d.projects)) return null;
  if (d.daily.length !== (Date.parse(d.as_of) - Date.parse(d.since)) / 864e5 + 1) return null;
  const languages = (Array.isArray(d.languages) ? d.languages : []).map((l) => ({ name: text(l?.name, 40), projects: count(l?.projects), targets: count(l?.targets), hours: hours(l?.hours) }));

  return {
    since: d.since,
    asOf: d.as_of,
    projects: count(d.projects),
    targets: count(d.targets),
    billionRuns: Math.floor(count(d.runs) / 1e8) / 10,
    daily: d.daily.map(hours),
    // Four projects at least, or a row would describe one project; then the whole table goes.
    languages: languages.every((l) => l.name && l.projects >= 4) ? languages : [],
    findings: (Array.isArray(d.findings) ? d.findings : [])
      .map((f) => ({
        title: text(f?.title, 160),
        project: text(f?.project, 100),
        severity: ['low', 'medium', 'high', 'critical'].includes(f?.severity) ? f.severity : null,
        cve: /^CVE-\d{4}-\d{4,7}$/.test(String(f?.cve)) ? f.cve : null,
        advisory: link(f?.advisory),
        fix: link(f?.fix),
        fixedVersion: text(f?.fixed_version, 100),
        published: DAY.test(String(f?.published)) ? f.published : null,
      }))
      // Published means the advisory is out: a row without one stays off the page.
      .filter((f) => f.title && f.project && f.advisory && f.published)
      .sort((a, b) => b.published.localeCompare(a.published)),
    // Three days without a new file and the page stops saying it is updated daily.
    live: now - Date.parse(d.as_of) < 4 * 864e5,
    fed: true,
  };
}

/** The daily hours with their dates: [['2026-11-25', 249.4], ...]. */
export const dailyHours = (n = NUMBERS) => n.daily.map((v, i) => [new Date(Date.parse(`${n.since}T00:00:00Z`) + i * 864e5).toISOString().slice(0, 10), v]);

const SUPPORT = 'https://visiutrgv.org/support/';

const TOC = [
  ['overview', 'Overview'],
  ['findings', 'Published findings'],
  ['upstream', 'Upstream contributions'],
  ['hours', 'Fuzzing so far'],
  ['how', 'How it works'],
  ['ai', 'Where AI is used'],
  ['disclosure', 'How we report bugs'],
  ['maintainers', 'For maintainers'],
  ['join', 'Take part'],
];

const STEPS = [
  ['choose', 'Choose a project', 'We look for open-source code that reads untrusted input, such as network tools, file parsers and data services. An officer approves each project.'],
  ['target', 'Write a fuzz target', 'A small program passes generated input to the code under test. Projects use the OSS-Fuzz layout.'],
  ['fuzz', 'Fuzz it', 'C and C++ run with sanitizers under libFuzzer, and most also under AFL++. Go runs under libFuzzer, Java under Jazzer and Python under Atheris, all on a separate machine.'],
  ['reproduce', 'Reproduce the crash', 'Lapin reruns the input from a clean start, shrinks it, and groups crashes that look like the same bug.'],
  ['triage', 'Triage it', 'A member checks whether the project is at fault or our own test program is, and whether an attacker could reach the bug.'],
  ['fix', 'Test a fix', "We build the project with a proposed fix and run the crash again. That shows the fix stops that crash. Whether it is the right change is the maintainers' decision."],
];

const REPORTING = [
  ['Review', 'A member writes the report and a different VISI officer reviews it.'],
  ['Private report', 'We send it through the channel the project asks for: its security policy, GitHub private reporting, a bug bounty program or a maintainer.'],
  ['Fix', 'We aim for a fix within 90 days and work with the maintainers on timing.'],
  ['Publish', 'We publish after the fix is out, and request a CVE when the bug calls for one.'],
];

// The chart keeps the last eight weeks; the totals cover everything since the start.
const CHART_DAYS = 56;

function findingsTable(findings) {
  return html`<p>Bugs our members found and reported that are now fixed and public. The title links to the advisory.</p>
<div class="table-wrap findings-table"><table class="machines"><thead><tr><th scope="col">Finding</th><th scope="col">Project</th><th scope="col">Severity</th><th scope="col">Fix</th><th scope="col">Published</th></tr></thead><tbody data-all-rows>${findings.map(
    (f) => html`<tr><th scope="row"><a class="text-link" href="${safeUrl(f.advisory)}">${f.title}</a>${f.cve ? html` <span class="nowrap">${f.cve}</span>` : ''}</th><td>${f.project}</td><td>${f.severity ? f.severity[0].toUpperCase() + f.severity.slice(1) : 'Not rated'}</td><td>${f.fix ? html`<a class="text-link" href="${safeUrl(f.fix)}">${f.fixedVersion || 'Fix'}</a>` : f.fixedVersion || 'See the advisory'}</td><td class="nowrap">${day(f.published)}</td></tr>`,
  )}</tbody></table></div>
<p class="note">We don't list member names here. When the finder wants credit, we ask for it in the advisory.</p>`;
}

const section = (id, title, body) => html`<section class="ti-section" id="${id}" aria-labelledby="${id}-title">
<div class="ti-head"><h2 id="${id}-title">${title}</h2></div>
${body}
</section>`;

/** `fixes` and `work` are upstreamWork(site) from fuzzing (merged only) and from detections. */
export function lapinPage(n = NUMBERS, { fixes = [], work = [] } = {}) {
  const found = n.findings.length > 0;
  const later = found ? '' : 'A security finding is listed on this page once its fix is out and its advisory is public.';
  const fixed = upstreamBody(fixes, 'Fixes for ordinary bugs our fuzzing found, now part of other open projects.', { after: later, note: !work.length });
  const other = upstreamBody(
    work,
    `${fixed ? 'Other pull requests VISI has sent to open projects.' : 'Pull requests VISI has sent to other open projects.'} These come from our detection work, not from fuzzing.`,
    { after: fixed ? '' : later },
  );
  const upstream = fixed || other;
  const toc = TOC.filter(([id]) => (id !== 'findings' || found) && (id !== 'upstream' || upstream));
  const main = html`${section('overview', 'Overview', html`<div class="split-2 lapin-intro"><p>Fuzzing runs a program over and over on generated input and watches for crashes and broken rules. It is good at finding memory errors and parsing mistakes that ordinary tests miss. VISI Lapin is where our members do it: they choose open-source projects, write the test programs that feed them, and work through what breaks.</p><div class="hero-art">${art('fuzzing', 'lapin')}</div></div>
${statStrip([
  [num(n.projects), 'Open-source projects fuzzed'],
  [num(n.targets), 'Fuzz targets run'],
  [`${n.billionRuns}B`, 'Test runs'],
  found ? [num(n.findings.length), 'Published findings'] : [num(Math.round(n.daily.reduce((a, b) => a + b, 0))), 'Hours of fuzzing'],
])}
<p class="note">Totals from ${day(n.since)} to ${day(n.asOf)}, ${n.live ? 'updated daily' : n.fed ? 'the last update' : 'updated by hand'}. Practice programs are left out. A test run is one input given to one target; a high count shows effort, not bugs found.</p>`)}
${found ? section('findings', 'Published findings', findingsTable(n.findings)) : ''}
${upstream ? section('upstream', 'Upstream contributions', html`${fixed ? html`<div class="upstream">${fixed}</div>` : ''}${other ? html`<div class="upstream">${other}</div>` : ''}`) : ''}
${section('hours', 'Fuzzing so far', html`${dailyChart(dailyHours(n).slice(-CHART_DAYS), {
  title: 'Hours of fuzzing a day',
  caption: `Several runs go side by side, so a day can hold more than 24 hours.${n.daily.length > CHART_DAYS ? ' The last eight weeks are shown.' : ''}`,
})}
${n.languages.length ? html`<h3 class="sub-head">By language</h3>
<div class="table-wrap"><table class="machines lang-table"><thead><tr><th scope="col">Language</th><th scope="col">Projects</th><th scope="col">Targets</th><th scope="col">Hours</th></tr></thead><tbody>${n.languages.map(
  (l) => html`<tr><th scope="row">${l.name}</th><td>${num(l.projects)}</td><td>${num(l.targets)}</td><td class="bar-cell">${num(Math.round(l.hours))}<span class="bar" style="width:${Math.max(1, Math.round((l.hours / Math.max(...n.languages.map((x) => x.hours))) * 100))}%" aria-hidden="true"></span></td></tr>`,
)}</tbody></table></div>` : ''}`)}
${section('how', 'How it works', html`<ol class="tiles steps" role="list">${STEPS.map(([key, title, text], i) => html`<li class="tile">${stepArt(key)}<h3><span class="step-n">${i + 1}</span> ${title}</h3><p>${text}</p></li>`)}</ol>`)}
${section('ai', 'Where AI is used', html`<p>When a member asks, an AI model (Claude) reads a crash and the project's source, then drafts a report and a possible fix. To do that, Lapin sends Anthropic, the company that runs Claude, the crash's report, up to the first 2 KB of the input that caused it (often all of it), any note the member adds, and the project and test-program source the model reads. The draft can be wrong. A person checks and edits it, and only a person sends a report.</p>
<p>A separate AI scheduler starts and stops fuzzing runs on its own, within limits we set. It also uses Claude, so project names and run statistics go to Anthropic. It never sees crashes or reports from open-source projects.</p>`)}
${section('disclosure', 'How we report bugs', html`<ol class="timeline" role="list">${REPORTING.map(([title, text]) => html`<li><h3>${title}</h3><p>${text}</p></li>`)}</ol>
<p>Until then the finding stays private. We don't name the project here or hint that a report is open. Once the advisory is public, the finding is listed ${found ? html`under <a class="text-link" href="#findings">Published findings</a>` : 'on this page'}.</p>`)}
${section('maintainers', 'For maintainers', html`<p>If we've contacted you about a bug, reply to that message to reach the people working on it. To ask us to fuzz your project, to ask us to stop, or to check that a report really came from VISI, use the <a class="text-link" href="${SUPPORT}">contact form</a> and choose "Research collaboration". Please leave vulnerability details out of the form; we'll arrange a private way to share them.</p>`)}
${section('join', 'Take part', html`<p>Lapin is run by VISI members. You don't need fuzzing experience to start. The lab needs a member account, because any finding stays private until it is published.</p>
<p>To join, use the <a class="text-link" href="${SUPPORT}">contact form</a>, choose "Join VISI" and mention Lapin.</p>`)}`;

  return html`${pageHero({
    title: LAPIN_LABEL,
    blurb: 'VISI Lapin is our fuzzing lab. Members test open-source software for security bugs, check what they find and report it privately to the people who can fix it.',
    actions: [
      { href: '#join', label: 'Take part' },
      { href: '#disclosure', label: 'How we report bugs', icon: 'shield', kind: 'ghost' },
    ],
    current: LAPIN,
  })}
${sheet(html`<div class="article-layout ti-layout"><aside class="toc"><h2>On this page</h2><ul>${toc.map(([id, label]) => html`<li><a href="#${id}">${label}</a></li>`)}</ul></aside><div class="article-main">${main}</div></div>`)}`;
}

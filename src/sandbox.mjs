// The Malware sandbox section (/sandbox/): VISI's detonation lab, from the weekly numbers the
// Control Center worker publishes as _data/sandbox_weekly.json (read by sandboxData in ti.mjs).
//
// and the per-sample reports it publishes as _data/sandbox_samples.json (sandboxSamples in ti.mjs).
// Either file can be missing; the section is built from whichever is there.
//
//   /sandbox/                      the overview: what the lab is, the latest week, week by week,
//                                  families and ATT&CK techniques, and every sample (sandboxPage)
//   /sandbox/indicators.csv|json   every sample's indicators, raw
//   /sandbox/<sha256>/             one detonated sample's report (samplePage in sample-page.mjs)
//   /sandbox/<sha256>/indicators.csv|json
//   /sandbox/<sha256>/screen-N.png  pictures of the guest's screen
//
// What is public (VISI's decision of 2026-12-19): hashes, verdicts, ATT&CK techniques, signatures,
// network indicators (defanged on pages, raw only in the downloads), files, registry keys, mutexes
// and processes. Each network indicator says where it came from and how sure that is, and samples that
// share a server, a key or code link to each other. Control servers only read from a sample's
// configuration are public too (2026-12-24), and say so. Never the sample itself, screenshots, the rest of a malware config or credentials. Samples
// come from MalwareBazaar by abuse.ch, which is credited; VISI does not host them.

import { apDay } from './score.mjs';
import { day, html, num, plural, raw } from './html.mjs';
import { icon, pageHero, REPORTS, SANDBOX, SANDBOX_LABEL, sheet } from './layout.mjs';
import { statStrip } from './pages.mjs';
import { attackUrl, familyHref, ownPill, ownVerdict, sampleHref, samplePage, screenFile } from './sample-page.mjs';
import { indicatorCount, indicatorCsv, sampleIndicators } from './ti.mjs';

export { isSampleId, sampleHref, samplePage } from './sample-page.mjs';

const weekOf = (w) => (w.from ? `${apDay(w.from)} to ${apDay(w.week)}` : `Week to ${apDay(w.week)}`);
const fams = (w, n) => (w.families.length ? w.families.slice(0, n).map((f) => `${f.name} (${num(f.count)})`).join(', ') : 'Not named');
const ttp = (t) => html`<a class="text-link" href="${attackUrl(t.id)}">${t.id}</a> (${num(t.count)})`;

/** The first day the shown weeks cover. */
export const sandboxSince = (sb) => sb.weeks.at(-1).from ?? sb.weeks.at(-1).week;

/**
 * Every family with a sample report, by samples then name: [{ name, samples, runs }]. The weekly file only
 * lists each week's 15 most run families, so its own totals can miss one.
 */
export function sampleFamilies(samples) {
  const by = new Map();

  for (const { family, runs } of samples?.samples ?? []) {
    if (!family) continue;
    const f = by.get(family) ?? { name: family, samples: 0, runs: 0 };

    f.samples += 1;
    f.runs += runs;
    by.set(family, f);
  }

  return [...by.values()].sort((a, b) => b.samples - a.samples || b.runs - a.runs || a.name.localeCompare(b.name));
}

/** The short note Reports keeps where the sandbox section used to be (#sandbox). */
export function sandboxPointer(sb, samples = null) {
  const families = plural(sampleFamilies(samples).length || (sb?.families ?? 0), 'family', 'families');
  const what = sb
    ? `${samples ? `${plural(samples.samples.length, 'sample')} from ${families}, in ${plural(sb.runs, 'run')}` : `${plural(sb.runs, 'run')} from ${families}`} since ${apDay(sandboxSince(sb))}. The weekly numbers, families and ATT&amp;CK techniques now have their own section`
    : `${plural(samples.samples.length, 'sample report')} so far, each with its indicators. They have their own section`;

  return html`<section class="ti-section" id="sandbox" aria-labelledby="sandbox-title">
<div class="ti-head"><h2 id="sandbox-title">Sandbox</h2><span class="label">TLP:CLEAR</span></div>
<p>Every week VISI detonates public malware samples in a sealed lab with no internet. ${raw(what)}. <a class="text-link" href="${SANDBOX}">See the ${SANDBOX_LABEL.toLowerCase()}</a>.</p>
</section>`;
}

/** The sandbox overview: what the lab is, the latest week, week by week, families and techniques. */
export function sandboxPage(sb, samples = null) {
  const latest = sb?.weeks[0];
  const families = sampleFamilies(samples);
  const toc = [
    ['overview', 'Overview'],
    sb ? ['latest', 'Latest week'] : null,
    sb?.weeks.length > 1 ? ['weeks', 'Weekly totals'] : null,
    samples ? ['samples', 'Samples'] : null,
    sb?.familyTotals.length ? ['families', 'Families'] : null,
    sb?.techniqueTotals.length ? ['techniques', 'ATT&CK techniques'] : null,
  ].filter(Boolean);

  const main = html`<section class="ti-section" id="overview" aria-labelledby="overview-title">
<div class="ti-head"><h2 id="overview-title">Overview</h2><span class="label">TLP:CLEAR</span></div>
<p>Every week VISI detonates public samples from MalwareBazaar's most reported families in a sealed lab with no internet: a Windows 11 guest under CAPEv2, and a Debian guest that records Sysmon for Linux and auditd. Whatever a sample tries to reach is answered inside the lab. Each run is approved by an analyst, or started by the daily pick under the owner's standing policy (at most 10 a day).${sb ? html` Weeks run Tuesday to Monday, like the <a class="text-link" href="${REPORTS}#weekly-reports">weekly report</a>.` : ''}</p>
${sb ? statStrip([
  ...(samples ? [[num(samples.samples.length), samples.samples.length === 1 ? 'Sample with a report' : 'Samples, each with a report']] : []),
  [num(families.length || sb.families), 'Malware families'],
  [num(sb.runs), `Runs since ${apDay(sandboxSince(sb))}`],
  [num(latest.detonations), `Runs in the week to ${apDay(latest.week)}`],
]) : ''}
${sb ? html`<p class="note">A run is one detonation. Some samples run more than once, so runs can outnumber samples.${samples ? ' Each report shows its sample’s latest run.' : ''}</p>` : ''}
<p class="note">Samples from <a class="text-link" href="https://bazaar.abuse.ch/">MalwareBazaar by abuse.ch</a>. VISI does not host the samples: this section never offers a sample to download, only what it did and its indicators.</p>
</section>
${sb ? html`<section class="ti-section" id="latest" aria-labelledby="latest-title">
<div class="ti-head"><h2 id="latest-title">Latest week</h2></div>
<p>The week to ${apDay(latest.week)}: ${plural(latest.detonations, 'run')}${latest.windows || latest.linux ? ` (${[latest.windows ? `${num(latest.windows)} on Windows` : '', latest.linux ? `${num(latest.linux)} on Linux` : ''].filter(Boolean).join(', ')})` : ''}. Top families, by runs: ${fams(latest, 15)}.${latest.fileTypes.length ? ` File types: ${latest.fileTypes.map((f) => `${f.type} (${num(f.count)})`).join(', ')}.` : ''}</p>
${latest.techniques.length ? html`<p>ATT&amp;CK techniques seen: ${latest.techniques.map((t, i) => html`${i ? ', ' : ''}${ttp(t)}`)}.</p>` : ''}
</section>` : ''}
${sb?.weeks.length > 1 ? html`<section class="ti-section" id="weeks" aria-labelledby="weeks-title">
<div class="ti-head"><h2 id="weeks-title">Weekly totals</h2></div>
<p>The number after each family is its runs that week.</p>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Week</th><th scope="col">Runs</th><th scope="col">Windows</th><th scope="col">Linux</th><th scope="col">Top families</th></tr></thead><tbody>${sb.weeks.map(
  (w) => html`<tr><td class="nowrap">${weekOf(w)}</td><td>${num(w.detonations)}</td><td>${num(w.windows)}</td><td>${num(w.linux)}</td><td class="wrap">${fams(w, 5)}</td></tr>`,
)}</tbody></table></div>
</section>` : ''}
${samples ? samplesSection(samples) : ''}
${sb?.familyTotals.length ? html`<section class="ti-section" id="families" aria-labelledby="families-title">
<div class="ti-head"><h2 id="families-title">Families</h2></div>
${families.length ? html`<p>The malware families detonated so far, by number of samples, as MalwareBazaar tags them.</p>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Family</th><th scope="col">Samples</th><th scope="col">Runs</th></tr></thead><tbody>${families.map(
  (f) => html`<tr><td><a class="text-link" href="${familyHref(f.name)}">${f.name}</a></td><td>${num(f.samples)}</td><td>${num(f.runs)}</td></tr>`,
)}</tbody></table></div>` : html`<p>The malware families detonated since ${apDay(sandboxSince(sb))}, by number of runs, as MalwareBazaar tags them.</p>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Family</th><th scope="col">Runs</th><th scope="col">Weeks seen</th></tr></thead><tbody>${sb.familyTotals.map(
  (f) => html`<tr><td>${f.name}</td><td>${num(f.count)}</td><td>${num(f.weeks)}</td></tr>`,
)}</tbody></table></div>`}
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
${sheet(html`<div class="article-layout ti-layout"><aside class="toc"><h2>Contents</h2><ul>${toc.map(([id, label]) => html`<li><a href="#${id}">${label}</a></li>`)}</ul></aside><div class="article-main">${main}</div></div>`)}`;
}

/* ------------------------------------------------------------ samples */

const dlLink = (href, text) => html`<a class="dl" href="${href}" download>${icon('download', 13)}${text}</a>`;

/** The overview's Samples section: every sample report, searchable, with all the indicators to download. */
export function samplesSection(samples) {
  const list = samples.samples;
  const guests = [...new Set(list.map((x) => x.guest).filter(Boolean))].sort();
  // Every hash is its own sample. Families are counted as named: two names that may be one family stay two.
  const families = sampleFamilies(samples);

  return html`<section class="ti-section" id="samples" aria-labelledby="samples-title">
<div class="ti-head"><h2 id="samples-title">Samples</h2><span class="label">TLP:CLEAR</span></div>
<p>Each report shows what one sample did in the lab: the ATT&amp;CK techniques and signatures it matched, where it tried to connect, the files and registry keys it wrote and the processes it started. Indicators on these pages are defanged (hxxp://, [.]); the downloads have the raw values, with each one’s source and confidence. MalwareBazaar lists every sample here as malware; our verdict is what our own sandbox could tell from the file and the run, and each report says why. No samples can be downloaded here.</p>
<p class="downloads-row">${dlLink(`${SANDBOX}indicators.csv`, 'All indicators (CSV)')}${dlLink(`${SANDBOX}indicators.json`, 'All indicators (JSON)')}</p>
<form class="ti-filters" role="search" data-sb-filters hidden>
<label class="ti-search"><span class="visually-hidden">Search samples</span>${icon('search', 16)}<input type="search" name="q" placeholder="Search, e.g. a family, a hash or a date" autocomplete="off"></label>
<label><span class="visually-hidden">Family</span><select name="family"><option value="">All families</option>${families.map((f) => html`<option value="${f.name}">${f.name} (${num(f.samples)})</option>`)}</select></label>
<label><span class="visually-hidden">Guest</span><select name="guest"><option value="">All guests</option>${guests.map((g) => html`<option value="${g}">${g}</option>`)}</select></label>
<label><span class="visually-hidden">Our verdict</span><select name="verdict"><option value="">All verdicts</option>${['malicious', 'suspicious', 'did not run', 'too little to judge', 'nothing found', 'unknown'].filter((v) => list.some((x) => ownVerdict(x).words === v)).map((v) => html`<option value="${v}">${v}</option>`)}</select></label>
</form>
<div class="count-row"><p class="meta-count" data-sb-count aria-live="polite">${plural(list.length, 'sample')}, newest first</p><button type="button" class="btn btn-small" data-sb-clear hidden>Clear filters</button></div>
<div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Date</th><th scope="col">Sample</th><th scope="col">File type</th><th scope="col">Guest</th><th scope="col">Our verdict</th><th scope="col">Indicators</th></tr></thead><tbody>${list.map(
  (x) => html`<tr data-sb-row data-family="${x.family}" data-guest="${x.guest}" data-verdict="${ownVerdict(x).words}" data-search="${`${x.family} ${x.sha256} ${x.sha1} ${x.md5} ${x.fileType} ${x.guest} ${ownVerdict(x).words} ${x.date} ${day(x.date)} ${x.attack.join(' ')}`.toLowerCase()}"><td class="nowrap">${day(x.date)}</td><td class="wrap"><a class="text-link" href="${sampleHref(x.sha256)}">${x.family || 'Unnamed family'}</a> <code>${x.sha256.slice(0, 12)}</code></td><td>${x.fileType}</td><td>${x.guest}</td><td>${ownPill(x)}</td><td>${num(indicatorCount(x))}</td></tr>`,
)}</tbody></table></div>
<p class="empty" data-sb-empty hidden>Nothing matches that search. Try a malware family, a hash or a date.</p>
</section>`;
}

const indicatorJson = (samples, rows) => `${JSON.stringify({ generated: samples.generated, source: "Public MalwareBazaar samples detonated in VISI's sealed sandbox. VISI does not host the samples. TLP:CLEAR.", indicators: rows }, null, 1)}\n`;

/**
 * Every page of the section, for the build to write: [{ path, title, body, description }] for pages
 * (in the sitemap) and [{ path, content }] for the indicator downloads. Either input can be null. `ctx`: the site's
 * { rules, techName }, for the rules that fired on a sample and the techniques' names.
 */
export function sandboxPages(sb, samples = null, ctx = {}) {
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
          body: samplePage(samples, x, ctx),
          description: `What ${x.family ? `a ${x.family} sample` : 'a MalwareBazaar sample'} did in VISI's sealed sandbox: techniques, network indicators, files and processes.`,
        },
        { path: `${dir}indicators.csv`, content: indicatorCsv(rows) },
        { path: `${dir}indicators.json`, content: indicatorJson(samples, rows) },
        ...x.screens.list.map((p, i) => ({ path: `${dir}${screenFile(i)}`, content: p.data })),
      );
    }
  }

  return pages;
}

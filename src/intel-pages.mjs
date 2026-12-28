// The intel pages: actors, countries (with the world map), sectors and the
// section's overview. Every value from data/ is untrusted (ATT&CK text keeps
// placeholders such as <DOMAIN>, actor names can be anything): it goes through
// html`` and every URL through safeUrl(). Indicators are never shown; report
// titles are text, never auto-linked.

import { art } from './art.mjs';
import { day, html, num, plural, safeUrl } from './html.mjs';
import { LIBRARY, LIBRARY_LABEL, articleHero, icon, pageHero, panel, pill, sheet } from './layout.mjs';
import { statStrip } from './pages.mjs';
import { countryShape, worldMap } from './geo.mjs';
import { heroPhoto } from './photos.mjs';
import { actorMalware, actorRules, canonicalReports, defang, heatBuckets, isCve, kevStats, licenseShort, sectorSlug } from './intel.mjs';

const CURRENT = LIBRARY;
const ATTACK = 'https://attack.mitre.org';

/* -------------------------------------------------------------- pieces */

const NAV = [
  ['home', '/library/', 'Overview'],
  ['actors', '/library/actors/', 'Actors'],
  ['countries', '/library/countries/', 'Countries'],
  ['sectors', '/library/sectors/', 'Sectors'],
  ['attack', '/library/attack/', 'ATT&CK matrix'],
  ['kev', '/library/kev/', 'KEV'],
  ['query', '/library/query/', 'Query'],
];

/** The section's own links, under each hero. sub: which one is current. */
export function intelNav(sub) {
  return html`<div class="container"><nav class="filter-bar intel-nav" aria-label="${LIBRARY_LABEL}"><div class="filters">${NAV.map(
    ([key, href, label]) => html`<a class="filter-pill" href="${href}"${key === sub ? html` aria-current="page"` : ''}>${label}</a>`,
  )}</div><a hidden data-intel-root href="${LIBRARY}">${LIBRARY_LABEL}</a></nav></div>`;
}

/**
 * A "⋯" menu of secondary actions. items: { href, label, download }, { copy: true }, or
 * { action, label } for a button a page script shows and handles (data-action). A menu
 * of script-only buttons starts hidden; scripts show it once one of them is shown.
 */
export function moreMenu(items) {
  const real = items.filter(Boolean);
  const scriptOnly = real.every((i) => i.copy || i.action);
  const links = real.map((i) =>
    i.copy
      ? html`<button type="button" class="more-link" data-copy-url hidden>Copy link</button>`
      : i.action
        ? html`<button type="button" class="more-link" data-action="${i.action}" hidden>${i.label}</button>`
        : i.href
          ? html`<a class="more-link" href="${i.href}"${i.download ? html` download` : ''}>${i.label}</a>`
          : '',
  );

  return html`<details class="more-menu"${scriptOnly ? html` hidden` : ''}><summary class="btn btn-ghost btn-small btn-sq" aria-label="More actions" title="More actions"><span aria-hidden="true">⋯</span></summary><div class="more-panel">${links}</div></details>`;
}

/** "Sources and terms": the lines for the data a page shows, read from the data's meta files. */
export function intelSources(intel, keys) {
  const m = intel.meta;
  const want = new Set([...keys, 'abusech']);
  const terms = safeUrl(m.attack.terms);
  const lic = safeUrl(m.misp.license_url);
  const lines = [
    want.has('attack') && m.attack.attribution
      ? html`<li>${m.attack.attribution} ATT&amp;CK ${m.attack.version ?? ''}.${terms ? html` <a class="text-link" href="${terms}">Terms of use</a>` : ''}</li>`
      : '',
    want.has('misp') && m.misp.commit
      ? html`<li>MISP Galaxy threat-actor data, ${licenseShort(m.misp.license)}, commit ${String(m.misp.commit).slice(0, 7)}.${lic ? html` <a class="text-link" href="${lic}">License</a>` : ''} Attributed origin is from MISP Galaxy, not a VISI finding.</li>`
      : '',
    want.has('kev') && m.kev.catalog_version ? html`<li>CISA Known Exploited Vulnerabilities catalog ${m.kev.catalog_version}. ${m.kev.terms ?? ''}</li>` : '',
    want.has('otx') ? html`<li>Targeting and malware links come from VISI evidence, mostly AlienVault OTX (LevelBlue) pulses. Only titles, vendors, dates and links are shown.</li>` : '',
    html`<li>Indicators from abuse.ch feeds (URLhaus, ThreatFox, MalwareBazaar) are not published.</li>`,
    want.has('map') ? html`<li>Map: Natural Earth (public domain) via world-atlas ${intel.geoVersion ?? '2.0.2'}, ISC license. <a class="text-link" href="/license/#third-party">Notices</a></li>` : '',
  ];

  return html`<section class="panel"><h2 class="section-head">Sources and terms</h2><ul class="tight refs">${lines}</ul></section>`;
}

/** The ATT&CK credit under ATT&CK text. */
const attackCredit = (intel) => {
  const terms = safeUrl(intel.meta.attack.terms);

  return html`<p class="note">${intel.meta.attack.attribution ?? 'MITRE ATT&CK.'}${terms ? html` <a class="text-link" href="${terms}">Terms of use</a>` : ''}</p>`;
};

const table = (head, rows, { id = null, cls = '', body = '' } = {}) =>
  html`<div class="table-wrap"><table class="machines${cls ? ` ${cls}` : ''}"${id ? html` id="${id}"` : ''}><thead><tr>${head.map((h) => html`<th scope="col">${h}</th>`)}</tr></thead><tbody${body}>${rows}</tbody></table></div>`;

const n0 = (v) => html`<span class="num">${num(v)}</span>`;
const dash = html`<span class="muted">-</span>`;

/** Report titles, vendors and dates; a link only when it is https. */
export function reportList(r) {
  if (!r?.items?.length) return '';

  const rows = r.items.map(
    (x) => html`<tr><th scope="row">${x.url ? html`<a class="text-link" href="${x.url}">${defang(x.title)}</a>` : defang(x.title)}${x.host === 'news.google.com' ? html`<span class="m-sub">via Google News</span>` : ''}</th><td>${x.vendor ?? dash}</td><td class="nowrap">${day(x.date) || dash}</td></tr>`,
  );

  return html`${table(['Title', 'Vendor', 'Date'], rows)}${r.total > r.items.length ? html`<p class="muted">and ${num(r.total - r.items.length)} more</p>` : ''}`;
}

/** A technique's page here when it has one, else its ATT&CK page (or null). */
const techHref = (intel, t) => (intel.techPages?.has(t.id) ? `/library/attack/${t.id}/` : safeUrl(t.url));
const linkOr = (href, text) => (href ? html`<a class="text-link" href="${href}">${text}</a>` : text);
const actorLink = (a) => html`<a class="m-name text-link" href="/library/actors/${a.id}/">${a.name}</a>`;
const countryHref = (iso2) => `/library/countries/${iso2.toLowerCase()}/`;
const sectorHref = (slug) => `/library/sectors/${slug}/`;
const attackSoftware = (id) => (/^S\d{4}$/.test(String(id ?? '')) ? `${ATTACK}/software/${id}/` : null);
const attackCampaign = (id) => (/^C\d{4}$/.test(String(id ?? '')) ? `${ATTACK}/campaigns/${id}/` : null);

/** The list filter (site.js block 9): a search box and any selects, then the live count. */
function listFilter(selects = [], { placeholder = 'Search', label = 'Search' } = {}) {
  return html`<form class="ti-filters" role="search" data-list-filter hidden>
<label class="ti-search"><span class="visually-hidden">${label}</span>${icon('search', 16)}<input type="search" name="q" placeholder="${placeholder}" autocomplete="off"></label>
${selects.map((s) => html`<label><span class="visually-hidden">${s.label}</span><select name="${s.name}">${s.options.map(([v, t]) => html`<option value="${v}">${t}</option>`)}</select></label>`)}
</form>`;
}

const listCount = (one, many) => html`<p class="meta-count" data-list-count data-one="${one}" data-many="${many}" aria-live="polite"></p>`;
const listEmpty = html`<p class="empty" data-list-empty hidden>Nothing matches.</p>`;

/** Buttons that set data-metric on the target (site.js block 10); the first is the default. */
const metricSwitch = (target, options = [['targeted', 'Targeted'], ['origin', 'Attributed origin']]) =>
  html`<div class="filters metric-switch" data-metric-switch hidden>${options.map(
    ([value, label], i) => html`<button type="button" class="btn btn-ghost btn-small" data-value="${value}" aria-controls="${target}" aria-pressed="${i === 0 ? 'true' : 'false'}">${label}</button>`,
  )}</div>`;

/** The map, with heat from reports per country and actors per attributed origin. */
export function intelMap(intel, { describedBy = null, caption = null } = {}) {
  if (!intel.geo) return html`<p class="note">The world map is not in this build; the tables list every country.</p>`;

  const countries = new Map(intel.countries.map((c) => [c.iso2, { name: c.name, reports: c.reports, actors: c.actors.length, origin: c.originActors.length, href: countryHref(c.iso2) }]));
  const targeted = heatBuckets(new Map(intel.countries.map((c) => [c.iso2, c.reports])));
  const origin = heatBuckets(new Map(intel.countries.map((c) => [c.iso2, c.originActors.length])));

  return html`${metricSwitch('world-map')}${worldMap(intel.geo, { countries, targeted, origin, describedBy, caption })}`;
}

const pageFoot = (intel, keys) => intelSources(intel, keys);

/* ------------------------------------------------------------ overview */

const DATA_FILES = [
  ['actors.json', 'Actors'],
  ['targets.json', 'Countries and sectors'],
  ['techniques.json', 'ATT&CK techniques'],
  ['kev.json', 'KEV'],
  ['meta.json', 'Sources'],
];

/** Download links for the data files; scripts read their URLs from data-intel-src. */
export function dataFiles(files, names = DATA_FILES.map(([n]) => n)) {
  const links = DATA_FILES.filter(([name]) => names.includes(name) && files[name]).map(
    ([name, label]) =>
      html`<a class="dl" href="/library/data/${name}" data-intel-src="${name.replace(/\.json$/, '')}" download>${icon('download', 13)}${label} <span class="dl-size">${Math.max(1, Math.round(files[name] / 1024))} KB</span></a>`,
  );

  return html`<p class="downloads-row">${links}</p>`;
}

const topTable = (head, rows, empty) => (rows.length ? table(head, rows) : html`<p class="muted">${empty}</p>`);

/** /library/: the map, the headline numbers, the top of each list and the way into each section. */
export function intelHomePage(intel, { files = {} } = {}) {
  const targeted = intel.countries.filter((c) => c.reports > 0);
  const A = intel.attack;
  const topCountries = targeted.slice(0, 10);
  const edu = intel.sectors.find((s) => s.slug === 'education');
  const topSectors = intel.sectors.slice(0, 10);

  if (edu && !topSectors.includes(edu)) topSectors.push(edu);

  const topTech = [...intel.techById.values()]
    .map((t) => ({ t, g: A.groupCount.get(t.id) ?? 0 }))
    .filter((x) => x.g > 0)
    .sort((a, b) => b.g - a.g || a.t.name.localeCompare(b.t.name))
    .slice(0, 10);
  const newest = intel.kevRows.slice(0, 10);
  const seen = intel.actors.filter((a) => a.in_visi_evidence).length;
  const mapped = intel.actors.filter((a) => a.in_visi_evidence && a.ids?.attack).length;

  return html`${pageHero({
    title: LIBRARY_LABEL,
    blurb: 'Threat actors, the countries and sectors VISI evidence shows them targeting, the ATT&CK techniques they use and the vulnerabilities known to be exploited.',
    actions: [
      { href: '/library/actors/', label: 'Actors' },
      { href: '/library/countries/', label: 'Countries', kind: 'ghost' },
      { href: '/library/attack/', label: 'ATT&CK matrix', kind: 'ghost' },
      { href: '/library/kev/', label: 'KEV', kind: 'ghost' },
      { href: '/library/query/', label: 'Query', kind: 'ghost' },
    ],
    current: CURRENT,
  })}
${intelNav('home')}
${sheet(html`${statStrip([
    [num(intel.actors.length), 'Actors'],
    [num(intel.actors.filter((a) => a.in_visi_evidence).length), 'In VISI evidence'],
    [num(targeted.length), 'Countries targeted'],
    [num(intel.kevRows.length), 'KEV entries'],
  ])}
${panel('Map', intelMap(intel, { caption: html`Brighter means more. Pick a country for its actors and reports, or see the <a class="text-link" href="/library/countries/">full country table</a>.` }))}
<div class="prose-grid">
${panel('Most targeted countries', topTable(['Country', 'Reports', 'Actors'], topCountries.map((c) => html`<tr><th scope="row"><a class="text-link" href="${countryHref(c.iso2)}">${c.name}</a></th><td>${n0(c.reports)}</td><td>${n0(c.actors.length)}</td></tr>`), 'No targeting in VISI evidence yet.'), { aside: html`<a class="text-link" href="/library/countries/">All countries</a>` })}
${panel('Most targeted sectors', topTable(['Sector', 'Reports', 'Actors'], topSectors.map((s) => html`<tr><th scope="row"><a class="text-link" href="${sectorHref(s.slug)}">${s.name}</a></th><td>${n0(s.reports)}</td><td>${n0(s.actors.length)}</td></tr>`), 'No sectors in VISI evidence yet.'), { aside: html`<a class="text-link" href="/library/sectors/">All sectors</a>` })}
${panel('Most used techniques', html`${topTable(['Technique', 'ATT&CK groups'], topTech.map(({ t, g }) => html`<tr><th scope="row">${linkOr(techHref(intel, t), t.name)}<span class="m-sub">${t.id}</span></th><td>${n0(g)}</td></tr>`), 'No ATT&CK group data.')}${topTech.length ? html`<p class="note">Counts come from MITRE ATT&amp;CK's group profiles, not from VISI evidence. ${num(mapped)} of the ${num(seen)} actors in VISI evidence have an ATT&amp;CK profile.</p>` : ''}`, { aside: html`<a class="text-link" href="/library/attack/">ATT&amp;CK matrix</a>` })}
${panel('Newest KEV entries', topTable(['CVE', 'Vendor', 'Added'], newest.map((k) => html`<tr><th scope="row">${cveLink(k.cve)}<span class="m-sub">${k.short}</span></th><td>${k.vendor}<span class="m-sub">${k.product}</span></td><td class="nowrap">${day(k.added) || dash}</td></tr>`), 'The KEV catalog is not in this build.'), { aside: html`<a class="text-link" href="/library/kev/">All KEV entries</a>` })}
</div>
${panel(
  'How to read this',
  html`<ul class="tight">
<li>VISI evidence is what the reports VISI analysts collect show: which actors and malware target which countries and sectors.</li>
<li>Attributed origin comes from MISP Galaxy. It is what public sources say, not a VISI finding.</li>
<li>ATT&amp;CK is MITRE's public catalog of attacker techniques and the groups known to use them.</li>
<li>Report text is not copied. Each report is listed by title, vendor, date and link.</li>
</ul>`,
)}
${panel('Data files', html`${dataFiles(files)}<p class="note">The JSON behind these pages, for your own tools. Same terms as below. The <a class="text-link" href="/library/query/">query console</a> reads them in your browser.</p>`)}
${pageFoot(intel, ['attack', 'misp', 'kev', 'otx', 'map'])}`)}`;
}

/* ------------------------------------------------------------- ATT&CK */

/** ATT&CK text as plain text: no "(Citation: X)" markers or Markdown links, hosts and IPs defanged. */
const attackText = (s) =>
  defang(
    String(s ?? '')
      .replace(/\(Citation:[^)]*\)/g, '')
      .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
      .replace(/[ \t]+([.,;:])/g, '$1')
      .replace(/[ \t]{2,}/g, ' ')
      .trim(),
  );
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1).replace(/\s+\S*$/, '')}…` : s);
const paras = (s) =>
  attackText(s)
    .split(/\n\s*\n/)
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => html`<p>${p}</p>`);

/** One matrix cell; sub-techniques sit in a native disclosure. */
function matrixCell(intel, t, subs = null, { counts = true } = {}) {
  const A = intel.attack;
  const href = techHref(intel, t);
  const g = A.groupCount.get(t.id) ?? 0;

  return html`<li class="mx-cell" data-t="${t.id}" data-hg="${A.hg.level(t.id)}" data-hd="${A.hd.level(t.id)}">${href ? html`<a href="${href}">${t.name}</a>` : t.name}${counts ? html`<span class="m-sub">${plural(g, 'group')}</span>` : ''}${A.ruleCount.get(t.id) ? html`<span class="mx-det">${icon('shield', 12)}<span class="sr-only">VISI detection</span></span>` : ''}${subs?.length ? html`<details><summary>${plural(subs.length, 'sub-technique')}</summary><ul>${subs.map((s) => matrixCell(intel, s, null, { counts }))}</ul></details>` : ''}</li>`;
}

/** /library/attack/: the Enterprise matrix, shaded by groups or by VISI detections. */
export function matrixPage(intel, { subCounts = true } = {}) {
  const cols = intel.attack.columns;
  const withTech = intel.actors.filter((a) => a.tech.resolved.length);
  const matrix = html`<div class="table-wrap mx-scroll" data-mx-scroll><div class="matrix heatmap" id="attack-matrix" data-metric="groups">${cols.map(
    ({ tactic, techs }) =>
      html`<div class="mx-col" data-tactic="${tactic.shortname}"><h3>${tactic.name}<span class="m-sub">${plural(techs.length, 'technique')}</span></h3><ul>${techs.map(({ tech, subs }) => matrixCell(intel, tech, subs, { counts: subCounts || !tech.parent }))}</ul></div>`,
  )}</div></div>`;
  const controls = html`<div class="panel-head mx-controls"><div class="ti-filters">${metricSwitch('attack-matrix', [['groups', 'Groups'], ['detections', 'VISI detections']])}<label data-matrix-actor-label hidden><span class="visually-hidden">Highlight an actor</span><select data-matrix-actor><option value="">Highlight an actor</option>${withTech.map((a) => html`<option value="${a.id}">${a.name}</option>`)}</select></label></div><div class="mx-tools"><button type="button" class="btn btn-ghost btn-small mx-expand" data-mx-expand hidden>${icon('expand', 14)}${icon('collapse', 14)}<span class="btn-label" data-mx-label>Expand</span></button>${moreMenu([
    { href: '/library/data/techniques.json', label: 'Download techniques JSON', download: true },
    { href: 'https://attack.mitre.org/matrices/enterprise/', label: 'Open on attack.mitre.org' },
    { copy: true },
  ])}</div></div>
<p class="meta-count" data-matrix-count aria-live="polite"></p>
<p class="note" data-matrix-nojs>Actor pages list each actor's techniques by tactic.</p>
<a hidden data-intel-src="actors" href="/library/data/actors.json">Actors data</a>`;

  return html`${pageHero({
    title: 'ATT&CK matrix',
    blurb: 'Enterprise techniques by tactic. Shading shows how many groups use each one.',
    current: CURRENT,
  })}
${intelNav('attack')}
${sheet(html`${panel(
    'Enterprise techniques',
    html`<div class="mx-view" data-mx-view>${controls}${matrix}</div><p class="note">Each cell gives the number of ATT&amp;CK groups that use the technique (a technique counts its sub-techniques' groups). A shield marks a technique a VISI detection covers. Brighter means more.</p>`,
    { aside: plural(cols.length, 'tactic') },
  )}
${pageFoot(intel, ['attack'])}`)}`;
}

/** /library/attack/<id>/: one technique, its groups (with how they use it), VISI rules, software and campaigns. */
export function techniquePage(intel, t) {
  const A = intel.attack;
  const parent = t.parent ? intel.techById.get(t.parent) : null;
  const subs = A.subsOf.get(t.id) ?? [];
  const tacticName = (sn) => intel.tacticsInOrder.find((x) => x.shortname === sn)?.name ?? sn;
  const tactics = (t.tactics ?? []).map(tacticName);
  const url = safeUrl(t.url);
  const direct = [...(A.groupsByTech.get(t.id) ?? new Map())].map(([gid, proc]) => ({ gid, proc, via: [] }));
  const seen = new Map(direct.map((g) => [g.gid, g]));

  for (const s of subs) {
    for (const gid of A.groupsByTech.get(s.id)?.keys() ?? []) {
      const g = seen.get(gid) ?? { gid, proc: null, via: [], subOnly: true };

      if (g.subOnly) g.via.push(s.id);
      seen.set(gid, g);
    }
  }

  const groups = [...seen.values()]
    .map((g) => ({ ...g, actor: intel.actorByAttackId.get(g.gid) ?? null, name: String(A.groupById.get(g.gid)?.name ?? g.gid) }))
    .sort((a, b) => a.name.localeCompare(b.name));
  const rules = intel.rulesByTech.get(t.id) ?? [];
  const software = A.softwareByTech.get(t.id) ?? [];
  const campaigns = A.campaignsByTech.get(t.id) ?? [];
  const capped = (items, href) =>
    html`${chips(items.slice(0, 30).map((x) => html`<li>${linkOr(href(x.id), x.name)}<span class="m-sub">${x.id}</span></li>`))}${items.length > 30 ? html`<p class="muted">and ${num(items.length - 30)} more</p>` : ''}`;
  const subLinks = subs.map((s, i) => html`${i ? ', ' : ''}${linkOr(techHref(intel, s), s.name)}`);

  const facts = html`<dl class="facts">
<dt>ID</dt><dd>${url ? html`<a class="text-link" href="${url}">${t.id}</a>` : t.id}</dd>
<dt>Tactics</dt><dd>${tactics.join(', ') || dash}</dd>
<dt>Platforms</dt><dd>${(t.platforms ?? []).map(String).join(', ') || dash}</dd>
${parent ? html`<dt>Parent</dt><dd>${linkOr(techHref(intel, parent), parent.name)}<span class="m-sub">${parent.id}</span></dd>` : ''}
${subs.length ? html`<dt>Sub-techniques</dt><dd>${subLinks}</dd>` : ''}
<dt>Groups</dt><dd>${n0(A.groupCount.get(t.id) ?? 0)}</dd>
<dt>Software</dt><dd>${n0(software.length)}</dd>
<dt>Campaigns</dt><dd>${n0(campaigns.length)}</dd>
</dl>`;
  const menu = moreMenu([url ? { href: url, label: 'View on ATT&CK' } : null, { href: '/library/attack/', label: 'Back to the matrix' }, { copy: true }]);

  const groupRows = groups.map(
    (g) =>
      html`<tr><th scope="row">${g.actor ? actorLink(g.actor) : g.name}<span class="m-sub">${g.gid}</span></th><td>${g.proc ? clip(attackText(g.proc), 280) : g.via.length ? html`${dash}<span class="m-sub">Through ${g.via.join(', ')}</span>` : dash}</td></tr>`,
  );

  const main = html`<div class="rule-main">
${t.description ? html`<section class="panel prose"><h2 class="section-head">Description (ATT&amp;CK)</h2>${paras(t.description)}${attackCredit(intel)}</section>` : ''}
${groups.length ? panel('Groups that use it', table(['Actor', 'How (ATT&CK)'], groupRows), { aside: plural(groups.length, 'group') }) : panel('Groups that use it', html`<p class="muted">ATT&amp;CK lists no group for this technique.</p>`)}
${panel(
  'VISI detections',
  rules.length
    ? table(['Rule', 'Match'], rules.map((r) => html`<tr><th scope="row"><a class="text-link" href="/detections/${r.slug}/">${r.title}</a></th><td>${r.match}</td></tr>`))
    : html`<p class="muted">No VISI detection covers this technique yet.</p>`,
)}
${software.length ? panel('Software', capped(software, attackSoftware), { aside: plural(software.length, 'item') }) : ''}
${campaigns.length ? panel('Campaigns', capped(campaigns, attackCampaign), { aside: plural(campaigns.length, 'campaign') }) : ''}
</div>`;
  const rail = html`<aside class="rule-rail"><section class="panel"><div class="panel-head"><h2 class="section-head">Facts</h2>${menu}</div>${facts}</section></aside>`;

  return html`${articleHero({
    trail: [[LIBRARY, LIBRARY_LABEL], ['/library/attack/', 'ATT&CK matrix'], [null, t.id]],
    meta: [...tactics.map((name) => ({ label: name, tone: 'off' })), parent ? { text: html`Sub-technique of ${linkOr(techHref(intel, parent), parent.id)}` } : null],
    title: t.name,
    media: html`<div class="hero-art">${art('intel', t.id)}</div>`,
  })}
${intelNav('attack')}
${sheet(html`<div class="rule-grid">${main}${rail}</div>
${pageFoot(intel, ['attack'])}`)}`;
}

/* ---------------------------------------------------------------- KEV */

const NVD = 'https://nvd.nist.gov/vuln/detail/';
const CISA_KEV = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog';
const cveLink = (cve) => (isCve(cve) ? html`<a class="text-link" href="${NVD}${cve}">${cve}</a>` : cve);

/** A KEV table row as the page renders it (intel.js block B builds the same with DOM calls). */
function kevRow(k) {
  return html`<tr><th scope="row" class="nowrap">${cveLink(k.cve)}</th><td>${k.vendor}<span class="m-sub">${k.product}</span></td><td>${k.short}</td><td class="nowrap">${day(k.added) || dash}</td><td class="nowrap">${day(k.due) || dash}</td><td>${k.ransomware ? pill('fail', 'Known') : dash}</td><td>${k.actors.length ? k.actors.map((a, i) => html`${i ? ', ' : ''}${actorLink(a)}`) : k.malware.length ? '' : dash}${k.malware.length ? html`<span class="m-sub">Malware: ${k.malware.slice(0, 5).join(', ')}${k.malware.length > 5 ? ` and ${k.malware.length - 5} more` : ''}</span>` : ''}</td></tr>`;
}

/** /library/kev/: CISA's KEV catalog, the newest 100 rendered, all of it searchable with JS. */
export function kevPage(intel, { now = new Date(), files = {} } = {}) {
  const rows = intel.kevRows;
  const st = kevStats(rows, { now });
  const m = intel.meta.kev;
  const maxYear = Math.max(1, ...st.years.map(([, n]) => n));
  const select = (name, label, options) =>
    html`<label><span class="visually-hidden">${label}</span><select name="${name}">${options.map(([v, t]) => html`<option value="${v}">${t}</option>`)}</select></label>`;
  const filters = html`<form class="ti-filters" role="search" data-kev-filters hidden>
<label class="ti-search"><span class="visually-hidden">Search KEV</span>${icon('search', 16)}<input type="search" name="q" placeholder="CVE, vendor, product or name" autocomplete="off"></label>
${select('vendor', 'Vendor', [['', 'All vendors'], ...st.vendors.slice(0, 40).map(([v, n]) => [v, `${v} (${num(n)})`])])}
${select('year', 'Year added', [['', 'Any year'], ...st.years.map(([y]) => [y, y])])}
${select('ransomware', 'Ransomware use', [['', 'Any ransomware use'], ['yes', 'Known ransomware use']])}
${select('visi', 'VISI evidence', [['', 'Any evidence'], ['yes', 'Seen in VISI evidence']])}
</form>`;

  return html`${pageHero({
    title: 'Known exploited vulnerabilities',
    blurb: `CISA's catalog of vulnerabilities attackers are known to exploit${m.catalog_version ? `, version ${m.catalog_version}` : ''}${m.date_released ? ` released ${day(m.date_released)}` : ''}, with the actors VISI evidence ties to each one.`,
    actions: [{ href: CISA_KEV, label: 'CISA catalog', kind: 'ghost' }],
    current: CURRENT,
  })}
${intelNav('kev')}
${sheet(html`${statStrip([
    [num(st.total), 'Entries'],
    [num(st.ransomware), 'Known ransomware use'],
    [num(st.recent), 'Added in the last 30 days'],
    [num(st.visi), 'Seen in VISI evidence'],
  ])}
${panel(
  'The catalog at a glance',
  html`<div class="split-3">
<div><h3 class="sub-head">Added per year</h3>${table(['Year', 'Count', 'Of busiest year'], st.years.map(([y, n]) => { const pct = Math.max(1, Math.round((n / maxYear) * 100)); return html`<tr><th scope="row">${y}</th><td>${n0(n)}</td><td class="bar-cell"><span class="bar" style="width:${pct}%" aria-hidden="true"></span><span class="visually-hidden">${pct}%</span></td></tr>`; }))}</div>
<div><h3 class="sub-head">Top vendors</h3>${table(['Vendor', 'Entries'], st.vendors.slice(0, 10).map(([v, n]) => html`<tr><th scope="row">${v}</th><td>${n0(n)}</td></tr>`))}</div>
<div><h3 class="sub-head">Top weaknesses</h3>${table(['CWE', 'Entries'], st.cwes.map(([c, n]) => html`<tr><th scope="row">${c}</th><td>${n0(n)}</td></tr>`))}</div>
</div>`,
)}
${panel(
  'Entries',
  html`${filters}<p class="meta-count" data-kev-count aria-live="polite">Showing ${num(Math.min(100, rows.length))} of ${num(rows.length)} ${rows.length === 1 ? 'entry' : 'entries'}, newest first</p>${table(['CVE', 'Vendor and product', 'Name', 'Added', 'Due', 'Ransomware', 'VISI evidence'], rows.slice(0, 100).map(kevRow), { body: html` data-kev-rows` })}<p class="empty" data-kev-empty hidden>Nothing matches.</p><p class="btn-row"><button type="button" class="btn btn-ghost btn-small" data-kev-more hidden><span class="btn-label">Show 100 more</span></button></p><p class="note" data-kev-note hidden>Full search needs the data file.</p>${dataFiles(files, ['kev.json', 'actors.json'])}<p class="note">VISI evidence: actors (and malware) that VISI reports tie to the CVE. Names are the catalog's, after the vendor and product.</p>`,
  { aside: plural(rows.length, 'entry', 'entries') },
)}
${pageFoot(intel, ['kev', 'attack', 'otx'])}`)}`;
}

/* -------------------------------------------------------------- query */

/** The fields each table offers in the query console (public/intel-query.js has the same list). */
export const QUERY_FIELDS = {
  actors: 'id, name, alias[], origin, visi, attack, techniques#, technique[], countries#, country[], sectors#, sector[], reports#',
  techniques: 'id, name, tactic[], parent, sub, groups#, detections#',
  countries: 'iso2, name, reports#, actors#, actor[], malware#, origin_actors#',
  sectors: 'name, reports#, actors#, actor[], malware#',
  kev: 'cve, vendor, product, name, added, year#, ransomware, cwe[], actor[], visi',
};

export const QUERY_EXAMPLES = [
  'actors where origin=CN sort techniques desc take 20',
  'actors where country has US and visi=yes',
  'actors where technique has T1566.001',
  'countries sort reports desc take 15',
  'sectors where name=Education',
  'techniques where tactic has initial-access sort groups desc take 20',
  'kev where vendor=Microsoft and ransomware=yes sort added desc',
  'kev where visi=yes',
];

/** /library/query/: a small query language over the data files, run in the browser. */
export function queryPage(intel, { files = {} } = {}) {
  const ex = QUERY_EXAMPLES.map((q) => html`<a class="filter-pill" href="/library/query/?q=${encodeURIComponent(q)}">${q}</a>`);
  const menu = moreMenu([{ action: 'query-csv', label: 'Download CSV' }, { copy: true }]);

  return html`${pageHero({
    title: 'Query',
    blurb: 'Ask the threat library a question in a small query language. It runs in your browser on the data files below; nothing is sent anywhere.',
    current: CURRENT,
  })}
${intelNav('query')}
${sheet(html`<section class="panel"><div class="panel-head"><h2 class="section-head">Query</h2>${menu}</div>
<p class="note" data-query-nojs>The query console needs JavaScript. The data files are below.</p>
<form class="ti-filters query-form" role="search" data-query-form hidden>
<label class="ti-search query-input"><span class="visually-hidden">Query</span>${icon('search', 16)}<input type="search" name="q" maxlength="500" placeholder="actors where country has US sort techniques desc" autocomplete="off" spellcheck="false"></label>
<label><span class="visually-hidden">Insert a table</span><select data-query-table><option value="">Insert a table</option>${Object.keys(QUERY_FIELDS).map((t) => html`<option value="${t}">${t}</option>`)}</select></label>
<button type="submit" class="btn btn-white"><span class="btn-label">Run</span>${icon('arrow', 14)}</button>
</form>
<div class="filters query-examples" role="group" aria-label="Example queries">${ex}</div>
<p class="meta-count" data-query-count aria-live="polite"></p>
<div class="table-wrap" data-query-out hidden><table class="machines"><thead></thead><tbody></tbody></table></div>
</section>
${panel(
  'How to write a query',
  html`<p><code>table [where field op value and ...] [sort field asc|desc] [take N]</code></p>
<ul class="tight">
<li>Operators: <code>=</code> <code>!=</code> <code>&gt;</code> <code>&gt;=</code> <code>&lt;</code> <code>&lt;=</code>, <code>~</code> (contains, any case) and <code>has</code> (a list holds the value).</li>
<li>Quote values with spaces: <code>sectors where name="Financial services"</code>. Yes and no work for true and false. Dates compare as text, such as <code>added &gt;= 2026-01-01</code>.</li>
<li>Up to 8 conditions and 500 characters. Results show 100 rows unless you <code>take</code> up to 500.</li>
</ul>
${table(['Table', 'Fields'], Object.entries(QUERY_FIELDS).map(([t, f]) => html`<tr><th scope="row"><code>${t}</code></th><td>${f}</td></tr>`))}
<p class="note"># marks a number, [] a list.</p>`,
)}
${panel('Data files', html`${dataFiles(files)}<p class="note">The console reads these files. Same terms as below.</p>`)}
${pageFoot(intel, ['attack', 'misp', 'kev', 'otx'])}`)}`;
}

/* -------------------------------------------------------------- actors */

const SRC_LABEL = { visi: 'VISI evidence', attack: 'ATT&CK', both: 'Both' };

export function actorsPage(intel) {
  const actors = intel.actors;
  const origins = new Map();

  for (const a of actors) if (a.origin) origins.set(a.origin.iso2, (origins.get(a.origin.iso2) ?? 0) + 1);

  const originOpts = [...origins.entries()]
    .map(([iso2, n]) => ({ iso2, n, name: intel.countriesByIso.get(iso2)?.name ?? iso2 }))
    .sort((a, b) => b.n - a.n || a.name.localeCompare(b.name));

  const rows = actors.map((a) => {
    const aliases = (a.aliases ?? []).map(String).filter((x) => x !== a.name);
    const src = [a.in_visi_evidence ? 'visi' : null, a.ids?.attack ? 'attack' : null];

    if (src[0] && src[1]) src.push('both');

    const search = [a.name, ...aliases, a.id, a.ids?.attack ?? ''].join(' ').toLowerCase();

    return html`<tr data-search="${search}" data-src="${src.filter(Boolean).join(' ')}" data-origin="${a.origin?.iso2 ?? ''}" data-sort-name="${String(a.name).toLowerCase()}" data-sort-techniques="${a.tech.resolved.length}" data-sort-targets="${a.countries.length}">
<th scope="row">${actorLink(a)}${aliases.length ? html`<span class="m-sub">${aliases.slice(0, 3).join(', ')}${aliases.length > 3 ? ` +${aliases.length - 3}` : ''}</span>` : ''}</th>
<td>${a.origin ? html`${intel.countriesByIso.get(a.origin.iso2)?.name ?? a.origin.country}<span class="m-sub">MISP Galaxy</span>` : dash}</td>
<td>${a.in_visi_evidence ? pill('pass', 'VISI evidence') : ''}${a.ids?.attack ? html` <span class="label">ATT&amp;CK ${a.ids.attack}</span>` : ''}</td>
<td>${n0(a.tech.resolved.length)}</td>
<td>${a.countries.length || a.sectors.length ? html`${plural(a.countries.length, 'country', 'countries')}<span class="m-sub">${plural(a.sectors.length, 'sector')}</span>` : dash}</td>
</tr>`;
  });

  const filters = listFilter(
    [
      { name: 'src', label: 'Source', options: [['', 'All sources'], ['visi', SRC_LABEL.visi], ['attack', SRC_LABEL.attack], ['both', SRC_LABEL.both]] },
      { name: 'origin', label: 'Attributed origin', options: [['', 'Any origin'], ...originOpts.map((o) => [o.iso2, `${o.name} (${o.n})`])] },
      { name: 'sort', label: 'Sort', options: [['name', 'Sort by name'], ['techniques', 'Most techniques'], ['targets', 'Most targets']] },
    ],
    { placeholder: 'Search names, aliases, ATT&CK ids', label: 'Search actors' },
  );

  return html`${pageHero({
    title: 'Threat actors',
    blurb: 'Groups named in ATT&CK, MISP Galaxy and VISI evidence. Origin is attributed by public sources, not a VISI finding.',
    current: CURRENT,
  })}
${intelNav('actors')}
${sheet(html`${statStrip([
    [num(actors.length), 'Actors'],
    [num(actors.filter((a) => a.in_visi_evidence).length), 'In VISI evidence'],
    [num(actors.filter((a) => a.ids?.attack).length), 'In ATT&CK'],
    [num(actors.filter((a) => a.origin).length), 'With attributed origin'],
  ])}
${panel('Actors', html`${filters}${listCount('actor', 'actors')}${table(['Actor', 'Attributed origin', 'Sources', 'Techniques', 'Targets'], rows, { body: html` data-list` })}${listEmpty}`, { aside: plural(actors.length, 'actor') })}
${pageFoot(intel, ['attack', 'misp', 'otx'])}`)}`;
}

/** "Known as A, B, C and 3 more". */
function knownAs(a) {
  const aliases = (a.aliases ?? []).map(String).filter((x) => x.toLowerCase() !== String(a.name).toLowerCase());

  if (!aliases.length) return null;

  const shown = aliases.slice(0, 6);
  const more = aliases.length - shown.length;

  if (more) return `Known as ${shown.join(', ')} and ${more} more`;

  return `Known as ${shown.length > 1 ? `${shown.slice(0, -1).join(', ')} and ${shown.at(-1)}` : shown[0]}`;
}

const chips = (items) => html`<ul class="chip-list">${items}</ul>`;

export function actorPage(intel, a) {
  const originName = a.origin ? (intel.countriesByIso.get(a.origin.iso2)?.name ?? a.origin.country) : null;
  const attackUrl = safeUrl(a.attack_url);
  const malware = actorMalware(intel, a);
  const rules = actorRules(intel, a);
  const similar = intel.similar.get(a.id) ?? [];
  const reports = canonicalReports(a.reportIds, intel.reportsById, { limit: 20 });

  const menu = moreMenu([
    attackUrl ? { href: attackUrl, label: 'View on ATT&CK' } : null,
    a.tech.resolved.length ? { href: `/library/attack/?actor=${a.id}`, label: 'Show on matrix' } : null,
    { copy: true },
  ]);
  const facts = html`<dl class="facts">
<dt>ATT&amp;CK</dt><dd>${a.ids?.attack ? (attackUrl ? html`<a class="text-link" href="${attackUrl}">${a.ids.attack}</a>` : a.ids.attack) : dash}</dd>
<dt>Attributed origin</dt><dd>${a.origin ? html`<a class="text-link" href="${countryHref(a.origin.iso2)}">${originName}</a><span class="m-sub">MISP Galaxy, matched by ${a.origin.basis === 'attack_id' ? 'ATT&CK id' : 'name'}${a.origin.confidence !== null && a.origin.confidence !== undefined ? `, confidence ${a.origin.confidence}` : ''}</span>${a.origin.state_sponsor ? html`<span class="m-sub">State sponsor: ${a.origin.state_sponsor}</span>` : ''}` : dash}</dd>
<dt>Techniques</dt><dd>${n0(a.tech.resolved.length)}</dd>
<dt>Software</dt><dd>${n0((a.software ?? []).length)}</dd>
<dt>Campaigns</dt><dd>${n0((a.campaigns ?? []).length)}</dd>
<dt>VISI reports</dt><dd>${n0(reports.total)}</dd>
</dl>`;

  // Techniques under each tactic, in kill-chain order; one with several tactics is listed under each.
  const byTactic = intel.tacticsInOrder
    .map((t) => ({ tactic: t, techs: a.tech.resolved.filter((x) => x.tactics.includes(t.shortname)).sort((x, y) => x.name.localeCompare(y.name)) }))
    .filter((x) => x.techs.length);
  const techTable = byTactic.length
    ? table(
        ['Tactic', 'Techniques'],
        byTactic.map(
          ({ tactic, techs }) =>
            html`<tr><th scope="row">${tactic.name}<span class="m-sub">${plural(techs.length, 'technique')}</span></th><td>${chips(techs.map((t) => html`<li>${linkOr(techHref(intel, t), t.name)}<span class="m-sub">${t.id}</span></li>`))}</td></tr>`,
        ),
      )
    : '';
  const retired = a.tech.retired.length ? html`<p class="note">Retired in ATT&amp;CK ${intel.meta.attack.version ?? ''}: ${a.tech.retired.join(', ')}</p>` : '';

  const targets = a.countries.length || a.sectors.length
    ? html`<div class="split-2">
${a.countries.length ? table(['Country', 'Reports'], [...a.countries].sort((x, y) => y.count - x.count).map((c) => html`<tr><th scope="row"><a class="text-link" href="${countryHref(c.iso2)}">${intel.countriesByIso.get(c.iso2)?.name ?? c.name}</a></th><td>${n0(c.count)}</td></tr>`)) : html`<p class="muted">No countries named.</p>`}
${a.sectors.length ? table(['Sector', 'Reports'], [...a.sectors].sort((x, y) => y.count - x.count).map((s) => { const sec = intel.sectorsBySlug.get(sectorSlug(s.name)); return html`<tr><th scope="row">${sec ? html`<a class="text-link" href="${sectorHref(sec.slug)}">${s.name}</a>` : s.name}</th><td>${n0(s.count)}</td></tr>`; })) : html`<p class="muted">No sectors named.</p>`}
</div>${reports.items.length ? html`<h3 class="sub-head">Reports</h3>${reportList(reports)}` : ''}`
    : html`<p class="muted">No VISI evidence names a target for this actor yet.</p>`;

  const ref = a.reference_targeting;
  const refPanel =
    ref && ((ref.victims ?? []).length || (ref.categories ?? []).length)
      ? panel(
          'Reference targeting (MISP Galaxy, CFR)',
          html`<dl class="facts">${(ref.victims ?? []).length ? html`<dt>Victims</dt><dd>${ref.victims.map(String).join(', ')}</dd>` : ''}${(ref.categories ?? []).length ? html`<dt>Categories</dt><dd>${ref.categories.map(String).join(', ')}</dd>` : ''}</dl><p class="note">Reference data from MISP Galaxy, not VISI evidence.</p>`,
        )
      : '';

  const software = (a.software ?? []).filter((s) => s?.name);
  const campaigns = (a.campaigns ?? []).filter((c) => c?.name);

  const main = html`<div class="rule-main">
${a.ids?.attack && a.description ? html`<section class="panel prose"><h2 class="section-head">ATT&amp;CK description</h2>${paras(a.description)}${attackCredit(intel)}</section>` : ''}
${panel('Targets in VISI evidence', targets)}
${refPanel}
${byTactic.length || retired ? panel('Techniques', html`${techTable}${retired}`, { aside: plural(a.tech.resolved.length, 'technique') }) : ''}
${malware.length ? panel('Malware linked in VISI evidence', table(['Name', 'Reports'], malware.map((m) => html`<tr><th scope="row">${m.name}</th><td>${n0(m.reports)}</td></tr>`)), { aside: plural(malware.length, 'family', 'families') }) : ''}
${software.length ? panel('Software (ATT&CK)', chips(software.map((s) => html`<li>${linkOr(attackSoftware(s.id), s.name)}<span class="m-sub">${s.id}</span></li>`)), { aside: plural(software.length, 'item') }) : ''}
${campaigns.length ? panel('Campaigns (ATT&CK)', chips(campaigns.map((c) => html`<li>${linkOr(attackCampaign(c.id), c.name)}<span class="m-sub">${c.id}</span></li>`)), { aside: plural(campaigns.length, 'campaign') }) : ''}
${panel(
  'VISI detections for these techniques',
  rules.length
    ? table(['Rule', 'Techniques matched', 'Match'], rules.map((r) => html`<tr><th scope="row"><a class="text-link" href="/detections/${r.slug}/">${r.title}</a></th><td>${r.techniques.join(', ')}</td><td>${r.match}</td></tr>`))
    : html`<p class="muted">No VISI detection covers these techniques yet.</p>`,
)}
${similar.length ? panel('Similar actors', html`${table(['Actor', 'Shared techniques', 'Overlap'], similar.map((s) => html`<tr><th scope="row">${actorLink(s)}</th><td>${n0(s.shared)}</td><td><span class="num">${Math.round(s.jaccard * 100)}%</span></td></tr>`))}<p class="note">Overlap of ATT&amp;CK techniques, computed at build time.</p>`) : ''}
</div>`;

  const rail = html`<aside class="rule-rail"><section class="panel"><div class="panel-head"><h2 class="section-head">Facts</h2>${menu}</div>${facts}</section></aside>`;

  return html`${articleHero({
    trail: [[LIBRARY, LIBRARY_LABEL], ['/library/actors/', 'Actors'], [null, a.name]],
    meta: [a.in_visi_evidence ? { label: 'VISI evidence', tone: 'ok' } : null, a.ids?.attack ? { label: `ATT&CK ${a.ids.attack}`, tone: 'off' } : null, a.origin ? { text: `Attributed origin: ${originName}` } : null],
    title: a.name,
    lede: knownAs(a),
    media: html`<div class="hero-art">${art('intel', a.id)}</div>`,
  })}
${intelNav('actors')}
${sheet(html`<div class="rule-grid">${main}${rail}</div>
${pageFoot(intel, ['attack', 'misp', 'otx'])}`)}`;
}

/* ----------------------------------------------------------- countries */

export function countriesPage(intel) {
  const rows = intel.countries.map(
    (c) => html`<tr data-search="${`${c.name} ${c.iso2}`.toLowerCase()}"><th scope="row"><a class="m-name text-link" href="${countryHref(c.iso2)}">${c.name}</a></th><td>${n0(c.reports)}</td><td>${n0(c.actors.length)}</td><td>${n0(c.malware.length)}</td><td>${c.originActors.length ? n0(c.originActors.length) : dash}</td></tr>`,
  );

  return html`${pageHero({
    title: 'Countries',
    blurb: 'Where VISI evidence shows targeting, and where public sources attribute actors.',
    current: CURRENT,
  })}
${intelNav('countries')}
${sheet(html`${panel('Map', intelMap(intel, { describedBy: 'country-table', caption: html`Targeted: distinct VISI reports naming the country. Attributed origin: actors MISP Galaxy attributes to it. The <a class="text-link" href="#country-table">country table</a> below has every number.` }))}
${panel(
  'All countries',
  html`${listFilter([], { placeholder: 'Search countries', label: 'Search countries' })}${listCount('country', 'countries')}${table(['Country', 'Reports', 'Actors targeting', 'Malware', 'Actors attributed here'], rows, { id: 'country-table', body: html` data-list` })}${listEmpty}`,
  { aside: plural(intel.countries.length, 'country', 'countries') },
)}
${pageFoot(intel, ['attack', 'misp', 'otx', 'map'])}`)}`;
}

/** Actors and malware targeting a country or a sector, then their reports. */
function targetPanels(intel, t, name) {
  const malwareLink = (m) => {
    const href = attackSoftware(m.attack_id);

    return href ? html`<a class="text-link" href="${href}">${m.name}</a>` : m.name;
  };
  const reports = canonicalReports([...t.actors.flatMap((x) => x.reports), ...t.malware.flatMap((x) => x.reports)], intel.reportsById, { limit: 25 });

  return html`${t.actors.length ? panel(`Actors seen targeting ${name}`, table(['Actor', 'Reports'], t.actors.map((x) => html`<tr><th scope="row">${actorLink(x)}</th><td>${n0(x.count)}</td></tr>`)), { aside: plural(t.actors.length, 'actor') }) : ''}
${t.malware.length ? panel(`Malware seen targeting ${name}`, table(['Name', 'Reports'], t.malware.map((m) => html`<tr><th scope="row">${malwareLink(m)}</th><td>${n0(m.count)}</td></tr>`)), { aside: plural(t.malware.length, 'family', 'families') }) : ''}
${reports.items.length ? panel('Reports', reportList(reports), { aside: plural(reports.total, 'report') }) : ''}`;
}

export function countryPage(intel, c) {
  const targeted = c.actors.length || c.malware.length;
  const rail = html`<aside class="rule-rail"><section class="panel"><div class="panel-head"><h2 class="section-head">Facts</h2>${moreMenu([{ copy: true }])}</div><dl class="facts">
<dt>Reports</dt><dd>${n0(c.reports)}</dd>
<dt>Actors targeting</dt><dd>${n0(c.actors.length)}</dd>
<dt>Malware</dt><dd>${n0(c.malware.length)}</dd>
<dt>Actors with this attributed origin</dt><dd>${n0(c.originActors.length)}</dd>
</dl></section></aside>`;

  const main = html`<div class="rule-main">
${targeted ? targetPanels(intel, c, c.name) : panel('Targeting', html`<p class="muted">VISI evidence has no targeting for this country yet.</p>`)}
${c.originActors.length ? panel(`Actors with attributed origin in ${c.name}`, html`${table(['Actor', 'ATT&CK id', 'Techniques'], c.originActors.map((a) => html`<tr><th scope="row">${actorLink(a)}</th><td>${a.ids?.attack ?? dash}</td><td>${n0(a.tech.resolved.length)}</td></tr>`))}<p class="note">Attributed by MISP Galaxy, not a VISI finding.</p>`, { aside: plural(c.originActors.length, 'actor') }) : ''}
</div>`;

  return html`${articleHero({
    trail: [[LIBRARY, LIBRARY_LABEL], ['/library/countries/', 'Countries'], [null, c.name]],
    meta: [{ label: 'Country', tone: 'off' }, { text: plural(c.reports, 'report') }, { text: plural(c.actors.length, 'actor') }],
    title: c.name,
    media: c.photo ? heroPhoto(c.photo, c.name) : html`<div class="hero-art">${countryShape(intel.geo, c.iso2, { name: c.name }) || art('intel', c.iso2)}</div>`,
  })}
${intelNav('countries')}
${sheet(html`<div class="rule-grid">${main}${rail}</div>
${pageFoot(intel, ['attack', 'misp', 'otx'])}`)}`;
}

/* ------------------------------------------------------------- sectors */

export function sectorsPage(intel) {
  const rows = intel.sectors.map(
    (s) => html`<tr data-search="${s.name.toLowerCase()}"><th scope="row"><a class="m-name text-link" href="${sectorHref(s.slug)}">${s.name}</a></th><td>${n0(s.reports)}</td><td>${n0(s.actors.length)}</td><td>${n0(s.malware.length)}</td></tr>`,
  );

  return html`${pageHero({
    title: 'Sectors',
    blurb: 'Industries VISI evidence shows as targeted, from Education and Healthcare to Finance and Government.',
    current: CURRENT,
  })}
${intelNav('sectors')}
${sheet(html`${panel(
    'All sectors',
    html`${listFilter([], { placeholder: 'Search sectors, e.g. Education', label: 'Search sectors' })}${listCount('sector', 'sectors')}${table(['Sector', 'Reports', 'Actors', 'Malware'], rows, { body: html` data-list` })}${listEmpty}<p class="note">Reports: distinct VISI reports naming the sector as a target.</p>`,
    { aside: plural(intel.sectors.length, 'sector') },
  )}
${pageFoot(intel, ['attack', 'otx'])}`)}`;
}

export function sectorPage(intel, s) {
  const rail = html`<aside class="rule-rail"><section class="panel"><div class="panel-head"><h2 class="section-head">Facts</h2>${moreMenu([{ copy: true }])}</div><dl class="facts">
<dt>Reports</dt><dd>${n0(s.reports)}</dd>
<dt>Actors targeting</dt><dd>${n0(s.actors.length)}</dd>
<dt>Malware</dt><dd>${n0(s.malware.length)}</dd>
</dl></section></aside>`;
  const targeted = s.actors.length || s.malware.length;

  return html`${articleHero({
    trail: [[LIBRARY, LIBRARY_LABEL], ['/library/sectors/', 'Sectors'], [null, s.name]],
    meta: [{ label: 'Sector', tone: 'off' }, { text: plural(s.reports, 'report') }, { text: plural(s.actors.length, 'actor') }],
    title: s.name,
    media: s.photo ? heroPhoto(s.photo, s.name) : html`<div class="hero-art">${art('intel', s.slug)}</div>`,
  })}
${intelNav('sectors')}
${sheet(html`<div class="rule-grid"><div class="rule-main">${targeted ? targetPanels(intel, s, s.name) : panel('Targeting', html`<p class="muted">VISI evidence has no targeting for this sector yet.</p>`)}</div>${rail}</div>
${pageFoot(intel, ['attack', 'otx'])}`)}`;
}

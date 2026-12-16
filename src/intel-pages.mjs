// The intel pages: actors, countries (with the world map), sectors and the
// section's overview. Every value from data/ is untrusted (ATT&CK text keeps
// placeholders such as <DOMAIN>, actor names can be anything): it goes through
// html`` and every URL through safeUrl(). Indicators are never shown; report
// titles are text, never auto-linked.

import { art } from './art.mjs';
import { day, html, num, plural, safeUrl } from './html.mjs';
import { articleHero, icon, pageHero, panel, pill, sheet } from './layout.mjs';
import { statStrip } from './pages.mjs';
import { worldMap } from './geo.mjs';
import { actorMalware, actorRules, canonicalReports, heatBuckets, licenseShort, sectorSlug } from './intel.mjs';

const CURRENT = '/intel/';
const ATTACK = 'https://attack.mitre.org';

/* -------------------------------------------------------------- pieces */

const NAV = [
  ['home', '/intel/', 'Overview'],
  ['actors', '/intel/actors/', 'Actors'],
  ['countries', '/intel/countries/', 'Countries'],
  ['sectors', '/intel/sectors/', 'Sectors'],
];

/** The section's own links, under each hero. sub: which one is current. */
export function intelNav(sub) {
  return html`<div class="container"><nav class="filter-bar intel-nav" aria-label="Intel"><div class="filters">${NAV.map(
    ([key, href, label]) => html`<a class="filter-pill" href="${href}"${key === sub ? html` aria-current="page"` : ''}>${label}</a>`,
  )}</div><a hidden data-intel-root href="/intel/">Intel</a></nav></div>`;
}

/** A "⋯" menu of secondary actions. items: [{ href, label }] or { copy: true }. */
export function moreMenu(items) {
  const links = items.filter(Boolean).map((i) =>
    i.copy
      ? html`<button type="button" class="more-link" data-copy-url hidden>Copy link</button>`
      : i.href
        ? html`<a class="more-link" href="${i.href}">${i.label}</a>`
        : '',
  );

  return html`<details class="more-menu"><summary class="btn btn-ghost btn-small btn-sq" aria-label="More actions" title="More actions"><span aria-hidden="true">⋯</span></summary><div class="more-panel">${links}</div></details>`;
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
    want.has('map') ? html`<li>Map: Natural Earth via world-atlas ${intel.geoVersion ?? '2.0.2'} (ISC).</li>` : '',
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
    (x) => html`<tr><th scope="row">${x.url ? html`<a class="text-link" href="${x.url}">${x.title}</a>` : x.title}${x.host === 'news.google.com' ? html`<span class="m-sub">via Google News</span>` : ''}</th><td>${x.vendor ?? dash}</td><td class="nowrap">${day(x.date) || dash}</td></tr>`,
  );

  return html`${table(['Title', 'Vendor', 'Date'], rows)}${r.total > r.items.length ? html`<p class="muted">and ${num(r.total - r.items.length)} more</p>` : ''}`;
}

const actorLink = (a) => html`<a class="m-name text-link" href="/intel/actors/${a.id}/">${a.name}</a>`;
const countryHref = (iso2) => `/intel/countries/${iso2.toLowerCase()}/`;
const sectorHref = (slug) => `/intel/sectors/${slug}/`;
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

/** The Targeted / Attributed origin switch for a map (site.js block 10). */
const metricSwitch = (target) =>
  html`<div class="filters metric-switch" data-metric-switch hidden><button type="button" class="btn btn-ghost btn-small" data-value="targeted" aria-controls="${target}" aria-pressed="true">Targeted</button><button type="button" class="btn btn-ghost btn-small" data-value="origin" aria-controls="${target}" aria-pressed="false">Attributed origin</button></div>`;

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

/** /intel/ (Part 1): the map, the headline numbers and the way into each list. */
export function intelHomePage(intel, { files = {} } = {}) {
  const targeted = intel.countries.filter((c) => c.reports > 0).length;
  const dl = (name, label) =>
    files[name] ? html`<a class="dl" href="/intel/data/${name}" data-intel-src="${name.replace(/\.json$/, '')}" download>${icon('download', 13)}${label} <span class="dl-size">${Math.max(1, Math.round(files[name] / 1024))} KB</span></a>` : '';

  return html`${pageHero({
    title: 'Intel',
    blurb: 'Threat actors, the countries and sectors VISI evidence shows them targeting, and the techniques ATT&CK lists for them.',
    actions: [
      { href: '/intel/actors/', label: 'Actors' },
      { href: '/intel/countries/', label: 'Countries', kind: 'ghost' },
    ],
    current: CURRENT,
  })}
${intelNav('home')}
${sheet(html`${statStrip([
    [num(intel.actors.length), 'Actors'],
    [num(intel.actors.filter((a) => a.in_visi_evidence).length), 'In VISI evidence'],
    [num(targeted), 'Countries targeted in VISI evidence'],
    [num(intel.sectors.length), 'Sectors'],
  ])}
${panel('Map', intelMap(intel, { caption: html`Brighter means more. Pick a country for its actors and reports, or see the <a class="text-link" href="/intel/countries/">full country table</a>.` }))}
${panel('Data files', html`<p class="downloads-row">${dl('actors.json', 'Actors')}${dl('targets.json', 'Countries and sectors')}${dl('meta.json', 'Sources')}</p><p class="note">The JSON behind these pages, for your own tools. Same terms as below.</p>`)}
${pageFoot(intel, ['attack', 'misp', 'otx', 'map'])}`)}`;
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

  const menu = moreMenu([attackUrl ? { href: attackUrl, label: 'View on ATT&CK' } : null, { copy: true }]);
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
            html`<tr><th scope="row">${tactic.name}<span class="m-sub">${plural(techs.length, 'technique')}</span></th><td>${chips(techs.map((t) => html`<li>${t.url ? html`<a class="text-link" href="${t.url}">${t.name}</a>` : t.name}<span class="m-sub">${t.id}</span></li>`))}</td></tr>`,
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
  const linkOr = (href, text) => (href ? html`<a class="text-link" href="${href}">${text}</a>` : text);

  const main = html`<div class="rule-main">
${a.ids?.attack && a.description ? html`<section class="panel prose"><h2 class="section-head">ATT&amp;CK description</h2><p>${a.description}</p>${attackCredit(intel)}</section>` : ''}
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
    trail: [['/intel/', 'Intel'], ['/intel/actors/', 'Actors'], [null, a.name]],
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
${sheet(html`${panel('Map', intelMap(intel, { describedBy: 'country-table', caption: 'Targeted: distinct VISI reports naming the country. Attributed origin: actors MISP Galaxy attributes to it. The table below has every number.' }))}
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
    trail: [['/intel/', 'Intel'], ['/intel/countries/', 'Countries'], [null, c.name]],
    meta: [{ label: 'Country', tone: 'off' }, { text: plural(c.reports, 'report') }, { text: plural(c.actors.length, 'actor') }],
    title: c.name,
    media: html`<div class="hero-art">${art('intel', c.iso2)}</div>`,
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
    trail: [['/intel/', 'Intel'], ['/intel/sectors/', 'Sectors'], [null, s.name]],
    meta: [{ label: 'Sector', tone: 'off' }, { text: plural(s.reports, 'report') }, { text: plural(s.actors.length, 'actor') }],
    title: s.name,
    media: html`<div class="hero-art">${art('intel', s.slug)}</div>`,
  })}
${intelNav('sectors')}
${sheet(html`<div class="rule-grid"><div class="rule-main">${targeted ? targetPanels(intel, s, s.name) : panel('Targeting', html`<p class="muted">VISI evidence has no targeting for this sector yet.</p>`)}</div>${rail}</div>
${pageFoot(intel, ['attack', 'otx'])}`)}`;
}

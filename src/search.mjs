// The site search: one index of every public page, which public/search.js reads in the browser.
//
// The build writes it to /search.json. Nothing goes in that the pages don't already show, and what
// people type stays in their browser (the results page keeps it after the #, which is never sent).
//
//   { kinds: [[key, label, group]], start: [row], rows: [[kind, path, title, note, words, holds]], cves: [[cve, note]] }
//
// path is relative to the site's base. words are more ways to find the row, split by "|": an
// actor's other names, a sample's hashes, a digest's date. holds, when there is any, is what is in it:
// a digest's highlighted indicators (defanged, as text), the malware seen in a country or sector.

import { day, num, plural } from './html.mjs';
import { isCve, safeJson } from './intel.mjs';
import { LAPIN, LAPIN_LABEL, LIBRARY, LIBRARY_LABEL, LOOKALIKES, REPORTS, REPORTS_LABEL, SANDBOX, SANDBOX_LABEL } from './layout.mjs';
import { ruleSearchText } from './pages.mjs';
import { familyHref, ownVerdict, sampleHref } from './sample-page.mjs';
import { sampleFamilies } from './sandbox.mjs';

/** Each kind of result: [key, the label beside a result, the filter it belongs to on the results page]. */
export const KINDS = [
  ['page', 'Page', 'Pages'],
  ['detection', 'Detection', 'Detections'],
  ['digest', 'Daily digest', 'Reports'],
  ['weekly', 'Weekly report', 'Reports'],
  ['report', 'Highlighted report', 'Reports'],
  ['family', 'Malware family', 'Sandbox'],
  ['sample', 'Sandbox sample', 'Sandbox'],
  ['actor', 'Threat actor', 'Threat actors'],
  ['technique', 'ATT&CK technique', 'Techniques'],
  ['country', 'Country', 'Countries and sectors'],
  ['sector', 'Sector', 'Countries and sectors'],
  ['cve', 'Exploited CVE', 'Vulnerabilities'],
];

const squash = (s) => String(s ?? '').replace(/\s+/g, ' ').trim();
const clip = (s, n = 120) => (squash(s).length > n ? `${squash(s).slice(0, n - 1).replace(/\s+\S*$/, '')}…` : squash(s));
const words = (...xs) => [...new Set(xs.flat().map(squash).filter(Boolean))].map((x) => x.replaceAll('|', ' ')).join('|');

/** "December 26, 2026" and "12/26/2026": the ways a date is typed that its row doesn't show. */
function dates(iso) {
  const [y, m, d] = String(iso).split('-').map(Number);

  return [`${new Date(Date.UTC(y, m - 1, d)).toLocaleDateString('en-US', { month: 'long', timeZone: 'UTC' })} ${d}, ${y}`, `${m}/${d}/${y}`];
}

// What else people call the countries and sectors they look for most; ISO codes come from the data.
const COUNTRY_WORDS = {
  US: ['USA', 'America', 'American'], GB: ['UK', 'Britain', 'British', 'England'], KP: ['DPRK', 'North Korean'], KR: ['South Korean'], CN: ['Chinese', 'PRC'], RU: ['Russian'],
  IR: ['Iranian'], MX: ['Mexican'], UA: ['Ukrainian'], IN: ['Indian'], IL: ['Israeli'], AE: ['UAE'], TR: ['Turkey', 'Turkish'],
};
const SECTOR_WORDS = [
  [/education/i, ['school', 'schools', 'college', 'university', 'universities', 'K-12', 'higher education', 'students']],
  [/health/i, ['hospital', 'hospitals', 'medical', 'clinics']],
  [/financ/i, ['bank', 'banks', 'banking', 'financial services', 'credit unions']],
  [/government/i, ['public sector', 'city', 'county', 'agencies']],
];

/** The pages that aren't one of many: [path, title, note, words, shown when]. */
function sitePages({ ti, intel, sandbox }) {
  return [
    ['/', 'Research home', 'The latest from VISI Research'],
    ['/detections/', 'Detections', 'Every rule, with its test results', 'sigma rules splunk sentinelone queries'],
    [REPORTS, REPORTS_LABEL, 'Daily digests, weekly reports and feeds', 'threat intelligence feeds ioc indicators archive'],
    [`${REPORTS}#subscribe`, 'Subscribe', 'The daily digest and the weekly report by email', 'get reports by email sign up newsletter', ti.loaded],
    [`${REPORTS}#feeds`, 'Feeds', 'RSS, STIX and CSV', 'rss stix csv taxii blocklist download', ti.loaded],
    [`${REPORTS}#score`, 'VISI score', 'How we score indicators', 'confidence rating', ti.loaded],
    [LIBRARY, LIBRARY_LABEL, 'Actors, targets, techniques and exploited vulnerabilities', 'intel', intel],
    [`${LIBRARY}actors/`, 'Threat actors', 'Every group, with its techniques and targets', 'apt groups adversaries', intel],
    [`${LIBRARY}countries/`, 'Countries', 'Who gets targeted, and where groups come from', 'map targeting', intel],
    [`${LIBRARY}sectors/`, 'Sectors', 'The industries groups target', 'industries targeting', intel],
    [`${LIBRARY}attack/`, 'ATT&CK matrix', 'Techniques by tactic, with our coverage', 'mitre attack techniques heatmap', intel],
    [`${LIBRARY}kev/`, 'Exploited vulnerabilities', "CISA's KEV catalog, searchable", 'known exploited vulnerabilities kev cve cisa', intel],
    [`${LIBRARY}query/`, 'Query', 'Ask the threat library in a small query language', 'console', intel],
    [SANDBOX, SANDBOX_LABEL, 'What public malware does in our sealed lab', 'detonation cape samples', sandbox],
    [LAPIN, LAPIN_LABEL, 'VISI Lapin finds crashes in open source software', 'lapin fuzzing crashes afl libfuzzer oss'],
    [LOOKALIKES, 'Lookalike alerts', 'An email when a domain imitates yours', 'domains typosquatting phishing impersonation'],
    ['/methodology/', 'Testing', 'The method behind every result', 'how we test methodology'],
    ['/baseline/', 'Benign baseline', 'The normal activity rules must stay quiet on', 'false positives'],
    ['/replay/', 'Rerun it', 'Run our tests yourself', 'replay reproduce docker zircolite'],
    ['/license/', 'License', 'How you may use the rules, data and reports', 'apache tlp copyright'],
  ].filter((p) => p[4] !== undefined ? p[4] : true);
}

/**
 * The index as an object. list: posts() from pages.mjs, so titles match the cards'.
 * techPages: the techniques that have a page.
 */
export function searchIndex({ site, ti, intel, list }) {
  const at = Object.fromEntries(KINDS.map(([key], i) => [key, i]));
  const rows = [];
  const add = (kind, path, title, note = '', more = '', holds = '') => rows.push([at[kind], String(path).replace(/^\//, ''), squash(title), clip(note), more, ...(holds ? [holds] : [])]);
  const samples = ti.samples?.samples ?? [];

  for (const [path, title, note, more = ''] of sitePages({ ti, intel: intel.loaded, sandbox: Boolean(ti.sandbox || ti.samples) })) add('page', path, title, note, words(more));

  const ruleBySlug = new Map(site.rules.map((r) => [`/detections/${r.slug}/`, r]));
  const digestByDate = new Map(ti.digests.map((d) => [d.date, d]));
  const weekByDate = new Map(ti.weeks.map((w) => [w.date, w]));

  for (const p of list) {
    if (p.kind === 'detection') {
      add('detection', p.href, p.title, p.desc, words(ruleSearchText(ruleBySlug.get(p.href), site)));
      continue;
    }
    const item = (p.kind === 'digest' ? digestByDate : p.kind === 'weekly' ? weekByDate : null)?.get(p.date);
    // Highlighted indicators are defanged already, as the digest's email has them.
    const shown = (item?.details?.indicators ?? []).flatMap((x) => [x.value, x.tag]);

    add(p.kind, p.href, p.title, item ? (item.indicators === null ? '' : `${num(item.indicators)} indicators`) : p.desc, words(p.date, day(p.date), dates(p.date), p.kind === 'digest' ? '' : p.search), words(shown));
  }

  for (const f of sampleFamilies(ti.samples)) add('family', familyHref(f.name), f.name, `${plural(f.samples, 'sample')} detonated in our sandbox`, 'malware');
  for (const x of samples) {
    if (!sampleHref(x.sha256)) continue;
    add('sample', sampleHref(x.sha256), `${x.family || 'Unnamed family'} ${x.sha256.slice(0, 12)}`, [x.fileType, day(x.date)].filter(Boolean).join(', '), words(x.sha256, x.sha1, x.md5, x.guest, ownVerdict(x).words, x.attack, x.date));
  }

  if (intel.loaded) {
    for (const a of intel.actors) {
      const names = [...new Set((a.aliases ?? []).map(squash))].filter((n) => n && n.toLowerCase() !== squash(a.name).toLowerCase());

      add('actor', `${LIBRARY}actors/${a.id}/`, a.name, names.length ? `Also called ${names.slice(0, 3).join(', ')}` : '', words(names, a.ids?.attack ?? ''));
    }
    for (const id of [...intel.techPages].sort()) {
      const t = intel.techById.get(id);

      if (!t) continue;
      add('technique', `${LIBRARY}attack/${id}/`, t.name, id, words(id, (t.tactics ?? []).map((x) => String(x).replaceAll('-', ' ')), t.parent ? intel.techById.get(t.parent)?.name ?? '' : ''));
    }
    const seen = (x) => words((x.malware ?? []).map((m) => m.name));
    const counts = (x) => [plural(x.reports, 'report'), x.actors?.length ? `${plural(x.actors.length, 'actor')} targeting it` : '', x.originActors?.length ? `${plural(x.originActors.length, 'actor')} linked to it` : ''].filter(Boolean).join(', ');

    for (const c of intel.countries) add('country', `${LIBRARY}countries/${c.iso2.toLowerCase()}/`, c.name, counts(c), words(c.iso2, COUNTRY_WORDS[c.iso2.toUpperCase()] ?? []), seen(c));
    for (const s of intel.sectors) add('sector', `${LIBRARY}sectors/${s.slug}/`, s.name, counts(s), words(SECTOR_WORDS.filter(([re]) => re.test(s.name)).flatMap(([, w]) => w)), seen(s));
  }

  // Before anyone types: the newest of each kind, then where people most often go next.
  const newest = (kind) => rows.findIndex((r) => r[0] === at[kind]);
  const page = (path) => rows.findIndex((r) => r[0] === at.page && r[1] === path.replace(/^\//, ''));
  const start = [newest('digest'), newest('weekly'), newest('detection'), newest('sample'), page(`${LIBRARY}actors/`), page(`${REPORTS}#subscribe`)].filter((i) => i !== -1);

  return {
    kinds: KINDS,
    start,
    rows,
    cves: intel.loaded ? intel.kevRows.filter((k) => isCve(k.cve)).map((k) => [k.cve, clip([k.vendor, k.product, k.short].filter(Boolean).filter((x, i, all) => !all.slice(i + 1).some((y) => y.toLowerCase().includes(x.toLowerCase()))).join(' '))]) : [],
  };
}

export const searchJson = (input) => `${safeJson(searchIndex(input))}\n`;

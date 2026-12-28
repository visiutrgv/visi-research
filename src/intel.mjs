// The intel section's data: reads data/ (ATT&CK, MISP Galaxy, KEV, VISI's
// OpenCTI export and their join), refuses the made-up fixture, drops what may
// not be published, and shapes plain indexes for the pages. Every helper here
// is pure; nothing renders HTML.
//
// Not published, ever: indicators (opencti/indicators.json is never read),
// abuse.ch-created malware (until abuse.ch allows redistribution) and reports
// hosted on abuse.ch. Report text is never read either: titles, vendors, dates
// and links only.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { SAFE_NAME } from './load.mjs';
import { techniques as ruleTechniques } from './pages.mjs';
import { safeUrl } from './html.mjs';
import { photoMap } from './photos.mjs';

/* ----------------------------------------------------------- validators */

export const isActorId = (id) => typeof id === 'string' && SAFE_NAME.test(id) && id === id.toLowerCase();
export const isIso2 = (v) => typeof v === 'string' && /^[A-Z]{2}$/.test(v);
export const isTechId = (v) => typeof v === 'string' && /^T\d{4}(\.\d{3})?$/.test(v);

/** "Agriculture and agribusiness" -> "agriculture-and-agribusiness"; null when not usable as a path. */
export function sectorSlug(name) {
  const s = String(name ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');

  return SAFE_NAME.test(s) ? s : null;
}

const regionNames = new Intl.DisplayNames(['en'], { type: 'region' });

/** The English name of a region code, or null when Intl does not know it. */
export function knownCountry(iso2) {
  if (!isIso2(iso2)) return null;

  try {
    const n = regionNames.of(iso2);

    return n && n !== iso2 && n !== 'Unknown Region' ? n : null;
  } catch {
    return null;
  }
}

/** Country name from Intl, else the name the data gives. */
export const countryName = (iso2, fallback = null) => knownCountry(iso2) ?? (fallback ? String(fallback) : String(iso2 ?? ''));

/* -------------------------------------------------------------- loading */

function readJson(path, warnings) {
  let text;

  try {
    text = readFileSync(path, 'utf8');
  } catch {
    warnings.push(`${path}: missing`);

    return null;
  }
  try {
    return JSON.parse(text);
  } catch (e) {
    warnings.push(`${path}: not valid JSON (${e.message})`);

    return null;
  }
}

const list = (v) => (Array.isArray(v) ? v : []);

// Top-level domains defang() treats as live hosts. Lowercase only, and none that is
// also a common file extension (.so, .sh, .py, .js, .app ...), so "cmd.exe",
// "Node.js" and "ASP.NET" stay as they are.
const TLDS = 'com|net|org|info|biz|xyz|top|site|online|live|club|shop|store|space|website|tech|cloud|link|icu|buzz|fun|host|press|pro|mobi|ru|su|cn|hk|tw|kp|kr|jp|ir|ua|by|kz|de|fr|uk|nl|eu|us|ca|br|mx|tk|ml|ga|cf|gq|pw|cc|tv|ws|me|io|co|in|vn|th|pk|tr|sa|ae|il|it|es|cz|ro|bg|gr|se|fi|dk|ch|at|be|pt|au|nz|za|ng|eg|ar|cl|ly|sy|iq|af';
const HOST = new RegExp(`\\b((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+)(${TLDS})(?![A-Za-z0-9-])`, 'g');
const NOT_HOSTS = new Set(['asp.net', 'ado.net', 'vb.net']);
const IPV4 = /\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3})(25[0-5]|2[0-4]\d|1?\d?\d)\b(?!\.\d)/g;

/**
 * Text with every host name and IPv4 address defanged: a host's dots and an address's
 * last dot become "[.]" ("a.evil.com" -> "a[.]evil[.]com", "10.0.0.1" -> "10.0.0[.]1"). Text already defanged
 * is left alone. For third-party text (ATT&CK procedures, descriptions, titles) on
 * pages students read: indicators can be copied, never followed by accident.
 */
export function defang(text) {
  return String(text ?? '')
    .replace(HOST, (m) => (NOT_HOSTS.has(m.toLowerCase()) ? m : m.replaceAll('.', '[.]')))
    .replace(IPV4, (m, head, last) => `${head.slice(0, -1)}[.]${last}`);
}
const isAbuseHost = (host) => /(^|\.)abuse\.ch$/i.test(String(host ?? ''));
const isAbuseCreator = (by) => /abuse\.ch/i.test(String(by ?? ''));

/** True when the report's link (or its recorded host) is on abuse.ch. */
export function abuseReport(r) {
  if (isAbuseHost(r?.url_host)) return true;

  try {
    return isAbuseHost(new URL(String(r?.url ?? '')).hostname);
  } catch {
    return false;
  }
}

/** Refuses the join's made-up fixture (`join.mjs --fixture`): it must never be published. */
export function refuseFixture(meta) {
  if (meta?.fixture === true || String(meta?.inputs?.opencti ?? '').startsWith('FIXTURE')) {
    throw new Error('intel data is a fixture; refusing to publish');
  }
}

const NOT_LOADED = (warnings) => ({ loaded: false, warnings, actors: [], countries: [], sectors: [] });

/**
 * Reads the data folder. Returns { loaded:false } with warnings when it is not
 * there; throws when it is the fixture.
 */
export function loadIntel(dir, { rules = [] } = {}) {
  const warnings = [];

  if (!dir) return NOT_LOADED(warnings);

  const rd = (p) => readJson(join(dir, p), warnings);
  const meta = rd('intel/meta.json');

  if (meta) refuseFixture(meta);

  const rawActors = rd('intel/actors.json');
  const targeting = rd('intel/targeting.json');

  if (!meta || !Array.isArray(rawActors) || !targeting) {
    warnings.push(`--intel ${dir}: no intel/ join found; intel pages not built`);

    return NOT_LOADED(warnings);
  }

  const attackMeta = rd('attack/meta.json') ?? {};
  const tactics = list(rd('attack/tactics.json'));
  const techList = list(rd('attack/techniques.json'));
  const groups = list(rd('attack/groups.json'));
  const software = list(rd('attack/software.json'));
  const campaigns = list(rd('attack/campaigns.json'));
  const relationships = list(rd('attack/relationships.json'));
  const kev = rd('kev/kev.json') ?? {};
  const mispMeta = rd('misp/meta.json') ?? {};
  const reports = list(rd('opencti/reports.json'));
  const malware = list(rd('opencti/malware.json'));
  const uses = list(rd('opencti/uses.json'));
  const vulnerabilities = list(rd('opencti/vulnerabilities.json'));

  // abuse.ch-created malware: hidden everywhere until the redistribution question is settled.
  const blockedMalware = new Set();

  for (const m of malware) {
    if (!isAbuseCreator(m?.created_by)) continue;
    if (m.id) blockedMalware.add(String(m.id));
    if (m.name) blockedMalware.add(String(m.name).toLowerCase());
  }

  const isBlocked = (m) => blockedMalware.has(String(m?.opencti_id ?? m?.id ?? '')) || blockedMalware.has(String(m?.name ?? '').toLowerCase());
  // Malware names by OpenCTI id, blocked ones left out (for the KEV join).
  const malwareById = new Map();

  for (const m of malware) if (m?.id && m.name && !isBlocked(m)) malwareById.set(String(m.id), String(m.name));

  const reportsById = new Map();

  for (const r of reports) if (r?.id) reportsById.set(String(r.id), r);

  const techById = new Map();

  for (const t of techList) if (isTechId(t?.id)) techById.set(t.id, t);

  const tacticsInOrder = [...tactics].filter((t) => t?.shortname).sort((a, b) => (a.order ?? 0) - (b.order ?? 0));

  // Actors: an id that can't be a lowercase URL path gets no page and is left out.
  const actors = [];
  const actorsById = new Map();

  for (const a of rawActors) {
    if (!isActorId(a?.id)) {
      warnings.push(`intel/actors.json: actor id ${JSON.stringify(String(a?.id ?? '')).slice(0, 80)} not usable in a URL, skipped`);
      continue;
    }
    if (actorsById.has(a.id)) {
      warnings.push(`intel/actors.json: duplicate actor id ${a.id}, skipped`);
      continue;
    }

    const tech = actorTechniques(a, techById);
    const countries = list(a.targeting?.countries).filter((c) => knownCountry(c?.iso2));
    const sectors = list(a.targeting?.sectors).filter((s) => sectorSlug(s?.name));
    const reportIds = [...new Set([...countries, ...sectors, ...list(a.targeting?.regions)].flatMap((x) => list(x?.reports)).map(String))];
    const origin = a.origin && typeof a.origin === 'object' && knownCountry(a.origin.iso2) ? a.origin : null;
    // Lists the pages walk are arrays here, whatever the file holds; a bad entry is dropped.
    const ref = a.reference_targeting && typeof a.reference_targeting === 'object' ? a.reference_targeting : null;
    const actor = {
      ...a,
      name: String(a.name ?? a.id),
      aliases: list(a.aliases).filter((x) => typeof x === 'string' || typeof x === 'number').map(String),
      software: list(a.software).filter((x) => x && typeof x === 'object'),
      campaigns: list(a.campaigns).filter((x) => x && typeof x === 'object'),
      description: typeof a.description === 'string' ? a.description : null,
      reference_targeting: ref ? { ...ref, victims: list(ref.victims).map(String), categories: list(ref.categories).map(String) } : null,
      origin,
      tech,
      countries,
      sectors,
      reportIds,
      techSet: new Set(tech.resolved.map((t) => t.id)),
    };

    actors.push(actor);
    actorsById.set(a.id, actor);
  }
  actors.sort((a, b) => byName(a, b));

  const actorByAttackId = new Map();
  const actorByOpenctiId = new Map();

  for (const a of actors) {
    if (a.ids?.attack) actorByAttackId.set(a.ids.attack, a);
    for (const o of list(a.ids?.opencti)) actorByOpenctiId.set(String(o), a);
  }

  // Malware an actor uses, per VISI evidence (Intrusion-Set -> Malware).
  const malwareByActor = new Map();

  for (const u of uses) {
    if (u?.from?.type !== 'Intrusion-Set' || u?.to?.type !== 'Malware') continue;

    const actor = actorByOpenctiId.get(String(u.from.id));

    if (!actor || isBlocked({ opencti_id: u.to.id, name: u.to.name })) continue;

    const byMal = malwareByActor.get(actor.id) ?? new Map();
    const key = String(u.to.id);
    const entry = byMal.get(key) ?? { name: String(u.to.name ?? ''), reports: new Set(), total: 0 };

    for (const e of list(u.evidence)) if (e?.report_id) entry.reports.add(String(e.report_id));
    entry.total = Math.max(entry.total, Number(u.reports_total) || 0);
    byMal.set(key, entry);
    malwareByActor.set(actor.id, byMal);
  }

  const shapeTargetActors = (xs) =>
    list(xs)
      .filter((x) => actorsById.has(x?.id))
      .map((x) => ({ id: x.id, name: actorsById.get(x.id).name, count: Number(x.count) || 0, reports: list(x.reports).map(String) }))
      .sort((a, b) => b.count - a.count || byName(a, b));
  const shapeMalware = (xs) =>
    list(xs)
      .filter((m) => m?.name && !isBlocked(m))
      .map((m) => ({ name: String(m.name), attack_id: m.attack_id ?? null, count: Number(m.count) || 0, reports: list(m.reports).map(String) }))
      .sort((a, b) => b.count - a.count || byName(a, b));

  // Countries: everything VISI evidence shows as targeted, plus every attributed origin.
  const originActors = new Map();

  for (const a of actors) {
    if (!a.origin) continue;

    const l = originActors.get(a.origin.iso2) ?? [];

    l.push(a);
    originActors.set(a.origin.iso2, l);
  }

  const countryMap = new Map();

  for (const c of list(targeting.countries)) {
    if (!isIso2(c?.iso2) || !knownCountry(c.iso2)) {
      warnings.push(`intel/targeting.json: country ${JSON.stringify(String(c?.iso2 ?? '')).slice(0, 20)} is not a known ISO2 code, skipped`);
      continue;
    }
    countryMap.set(c.iso2, { iso2: c.iso2, name: countryName(c.iso2, c.name), reports: Number(c.reports) || 0, actors: shapeTargetActors(c.actors), malware: shapeMalware(c.malware), originActors: [] });
  }
  for (const [iso2, as] of originActors) {
    const c = countryMap.get(iso2) ?? { iso2, name: countryName(iso2, as[0].origin.country), reports: 0, actors: [], malware: [], originActors: [] };

    c.originActors = as;
    countryMap.set(iso2, c);
  }

  const countries = [...countryMap.values()].sort((a, b) => b.reports - a.reports || byName(a, b));
  // Hero photos (optional): a country without one keeps its outline.
  const photos = photoMap(rd('intel/photos.json'), warnings);

  for (const c of countries) c.photo = photos.get(c.iso2) ?? null;

  const sectorPhotos = photoMap(rd('intel/sector-photos.json'), warnings, 'sector');
  const sectors = [];
  const seenSector = new Set();

  for (const s of list(targeting.sectors)) {
    const slug = sectorSlug(s?.name);

    if (!slug || seenSector.has(slug)) {
      warnings.push(`intel/targeting.json: sector ${JSON.stringify(String(s?.name ?? '')).slice(0, 60)} has no usable slug, skipped`);
      continue;
    }
    seenSector.add(slug);
    sectors.push({ slug, name: String(s.name), reports: Number(s.reports) || 0, actors: shapeTargetActors(s.actors), malware: shapeMalware(s.malware), photo: sectorPhotos.get(slug) ?? null });
  }
  sectors.sort((a, b) => b.reports - a.reports || byName(a, b));

  const rulesByTech = rulesByTechnique(rules, techById.keys());
  const attack = attackIndex({ techById, tacticsInOrder, groups, software, campaigns, relationships, rulesByTech });
  const kevRows = kevIndex(list(kev.vulnerabilities), vulnerabilities, { actorByOpenctiId, malwareById });

  return {
    loaded: true,
    warnings,
    meta: {
      intel: meta,
      attack: { version: attackMeta.version ?? meta.inputs?.attack?.version ?? null, attribution: attackMeta.attribution ?? meta.inputs?.attack?.attribution ?? null, terms: attackMeta.terms ?? null },
      misp: { commit: mispMeta.commit ?? meta.inputs?.misp?.commit ?? null, license: mispMeta.license ?? meta.inputs?.misp?.license ?? null, license_url: mispMeta.license_url ?? null },
      kev: { catalog_version: kev.catalog_version ?? null, date_released: kev.date_released ?? null, terms: kev.terms ?? null, count: kev.count ?? null },
    },
    actors,
    actorsById,
    actorByAttackId,
    actorByOpenctiId,
    techById,
    tacticsInOrder,
    groups,
    software,
    campaigns,
    relationships,
    kev: list(kev.vulnerabilities),
    kevRows,
    vulnerabilities,
    malwareById,
    attack,
    techPages: attack.pages,
    reportsById,
    blockedMalware,
    isBlocked,
    malwareByActor,
    countries,
    countriesByIso: countryMap,
    sectors,
    sectorsBySlug: new Map(sectors.map((s) => [s.slug, s])),
    similar: similarActors(actors.map((a) => ({ id: a.id, name: a.name, techniques: a.techSet }))),
    rulesByTech,
  };
}

/* ------------------------------------------------------------- helpers */

const collator = new Intl.Collator('en', { sensitivity: 'base', numeric: true });

/** Sort by name, case-insensitively, then by id. */
export const byName = (a, b) => collator.compare(String(a?.name ?? ''), String(b?.name ?? '')) || String(a?.id ?? '').localeCompare(String(b?.id ?? ''));

/** Follows duplicate_of to the report that stands for an article (loop-safe). */
export function canonicalReport(id, reportsById) {
  let r = reportsById.get(String(id));
  const seen = new Set();

  while (r?.duplicate_of && !seen.has(r.id)) {
    seen.add(r.id);

    const next = reportsById.get(String(r.duplicate_of));

    if (!next) break;
    r = next;
  }

  return r ?? null;
}

/**
 * Report ids -> the canonical reports, once each, without abuse.ch hosts, newest
 * first: { items: [{ id, title, vendor, date, url, host }], total }. url is null unless https.
 */
export function canonicalReports(ids, reportsById, { limit = 20 } = {}) {
  const seen = new Map();

  for (const id of ids ?? []) {
    const r = canonicalReport(id, reportsById);

    if (!r || seen.has(r.id) || abuseReport(r)) continue;
    seen.set(r.id, r);
  }

  const all = [...seen.values()]
    .map((r) => ({ id: r.id, title: String(r.name ?? r.title ?? 'Untitled report'), vendor: r.vendor ? String(r.vendor) : null, date: r.published ?? null, url: safeUrl(r.url), host: r.url_host ? String(r.url_host) : null }))
    .sort((a, b) => String(b.date ?? '').localeCompare(String(a.date ?? '')) || a.title.localeCompare(b.title));

  return { items: all.slice(0, limit), total: all.length, limit };
}

/**
 * Key -> number, to heat levels 0..5: 0 for nothing, the rest split into five
 * quantile buckets (equal values share one). legend: [min, max] per bucket, or null.
 */
export function heatBuckets(map) {
  const entries = (map instanceof Map ? [...map.entries()] : Object.entries(map ?? {})).map(([k, v]) => [k, Number(v) || 0]);
  const values = entries.map(([, v]) => v).filter((v) => v > 0).sort((a, b) => a - b);
  const first = new Map();

  values.forEach((v, i) => {
    if (!first.has(v)) first.set(v, i);
  });

  const levels = new Map();
  const legend = [null, null, null, null, null];

  for (const [k, v] of entries) {
    if (v <= 0) continue;

    const b = Math.min(5, 1 + Math.floor((first.get(v) * 5) / values.length));
    const r = legend[b - 1];

    levels.set(k, b);
    legend[b - 1] = r ? [Math.min(r[0], v), Math.max(r[1], v)] : [v, v];
  }

  return { levels, legend, level: (k) => levels.get(k) ?? 0 };
}

/** |a ∩ b| / |a ∪ b| for two Sets; 0 when both are empty. */
export function jaccard(a, b) {
  let inter = 0;

  for (const x of a) if (b.has(x)) inter++;

  const union = a.size + b.size - inter;

  return union ? inter / union : 0;
}

/**
 * For each actor ({ id, name, techniques: Set }), the five most similar others by
 * ATT&CK technique overlap: Jaccard >= 0.2 and at least 5 shared techniques.
 * Map id -> [{ id, name, shared, jaccard }].
 */
export function similarActors(actors, { min = 0.2, minShared = 5, top = 5 } = {}) {
  const out = new Map();

  for (const a of actors) {
    const found = [];

    for (const b of actors) {
      if (a === b || a.id === b.id || !a.techniques.size || !b.techniques.size) continue;

      let shared = 0;

      for (const x of a.techniques) if (b.techniques.has(x)) shared++;
      if (shared < minShared) continue;

      const j = shared / (a.techniques.size + b.techniques.size - shared);

      if (j >= min) found.push({ id: b.id, name: b.name, shared, jaccard: j });
    }
    found.sort((x, y) => y.jaccard - x.jaccard || byName(x, y));
    out.set(a.id, found.slice(0, top));
  }

  return out;
}

/**
 * Technique id -> VISI rules that cover it: [{ slug, title, match: 'exact'|'parent' }].
 * A sub-technique rule also covers its parent, and a parent rule its sub-techniques,
 * both as 'parent'. rules: the site's rules ({ slug, rule }). allIds: every known technique id.
 */
export function rulesByTechnique(rules, allIds = []) {
  const exact = new Map();

  for (const r of rules ?? []) {
    const title = String(r.rule?.title ?? r.title ?? r.slug);

    for (const t of ruleTechniques(r.rule ?? {})) {
      const l = exact.get(t.id) ?? [];

      if (!l.some((x) => x.slug === r.slug)) l.push({ slug: r.slug, title });
      exact.set(t.id, l);
    }
  }

  const out = new Map();
  const add = (id, rule, match) => {
    const l = out.get(id) ?? [];
    const had = l.find((x) => x.slug === rule.slug);

    if (had) {
      if (match === 'exact') had.match = 'exact';
    } else {
      l.push({ slug: rule.slug, title: rule.title, match });
    }
    out.set(id, l);
  };
  const ids = new Set([...allIds, ...exact.keys()]);

  for (const [id, rs] of exact) {
    for (const r of rs) add(id, r, 'exact');

    const parent = id.includes('.') ? id.split('.')[0] : null;

    if (parent) for (const r of rs) add(parent, r, 'parent');
    else for (const sub of ids) if (sub.startsWith(`${id}.`)) for (const r of rs) add(sub, r, 'parent');
  }
  for (const l of out.values()) l.sort((a, b) => (a.match === b.match ? a.slug.localeCompare(b.slug) : a.match === 'exact' ? -1 : 1));

  return out;
}

/**
 * An actor's techniques: resolved (in this ATT&CK release, with name, tactics and url)
 * and retired (ids the release no longer has, listed as text).
 */
export function actorTechniques(actor, techById) {
  const resolved = [];
  const retired = [];
  const seen = new Set();

  for (const t of list(actor?.techniques)) {
    const id = String(t?.id ?? '');

    if (!isTechId(id) || seen.has(id)) continue;
    seen.add(id);

    const known = techById.get(id);

    if (known) resolved.push({ id, name: String(known.name ?? id), tactics: list(known.tactics).map(String), url: safeUrl(known.url), parent: known.parent ?? null });
    else retired.push(id);
  }
  resolved.sort((a, b) => a.id.localeCompare(b.id));
  retired.sort();

  return { resolved, retired };
}

/** The malware an actor uses per VISI evidence: [{ name, reports }], most reports first. */
export function actorMalware(intel, actor) {
  return [...(intel.malwareByActor.get(actor.id)?.values() ?? [])]
    .map((m) => ({ name: m.name, reports: Math.max(m.reports.size, m.total) }))
    .sort((a, b) => b.reports - a.reports || byName(a, b));
}

/** VISI rules for an actor's techniques, one row per rule: [{ slug, title, techniques: [id], match }]. */
export function actorRules(intel, actor) {
  const rows = new Map();

  for (const t of actor.tech.resolved) {
    for (const r of intel.rulesByTech.get(t.id) ?? []) {
      const row = rows.get(r.slug) ?? { slug: r.slug, title: r.title, techniques: [], match: 'parent' };

      if (!row.techniques.includes(t.id)) row.techniques.push(t.id);
      if (r.match === 'exact') row.match = 'exact';
      rows.set(r.slug, row);
    }
  }

  return [...rows.values()].sort((a, b) => (a.match === b.match ? b.techniques.length - a.techniques.length || a.title.localeCompare(b.title) : a.match === 'exact' ? -1 : 1));
}

/* ------------------------------------------------------------- ATT&CK */

/**
 * The matrix and technique pages' indexes, from ATT&CK's relationships and VISI's rules:
 *   subsOf: parent id -> its sub-techniques, by name
 *   groupsByTech: id -> Map(G-id -> procedure text or null), direct "uses" only
 *   groupCount: id -> distinct groups using it (a parent counts its sub-techniques' groups too)
 *   softwareByTech, campaignsByTech: id -> [{ id, name }], direct "uses" only, by name
 *   ruleCount: id -> VISI rules covering it (exact and parent matches)
 *   pages: ids that get a page (used by a group or covered by a rule, plus their parents)
 *   hg, hd: heat buckets for groups and detections
 *   columns: [{ tactic, techs: [{ tech, subs }] }] in kill-chain order, parents by name
 */
export function attackIndex({ techById, tacticsInOrder, groups = [], software = [], campaigns = [], relationships = [], rulesByTech = new Map() }) {
  const groupById = new Map(groups.filter((g) => g?.id).map((g) => [g.id, g]));
  const softwareById = new Map(software.filter((s) => s?.id).map((s) => [s.id, s]));
  const campaignById = new Map(campaigns.filter((c) => c?.id).map((c) => [c.id, c]));
  const subsOf = new Map();

  for (const t of techById.values()) {
    if (!t.parent || !techById.has(t.parent)) continue;

    const l = subsOf.get(t.parent) ?? [];

    l.push(t);
    subsOf.set(t.parent, l);
  }
  for (const l of subsOf.values()) l.sort(byName);

  const groupsByTech = new Map();
  const softwareByTech = new Map();
  const campaignsByTech = new Map();
  const push = (map, key, value) => {
    const l = map.get(key) ?? [];

    if (!l.some((x) => x.id === value.id)) l.push(value);
    map.set(key, l);
  };

  for (const r of relationships) {
    if (r?.rel !== 'uses' || !techById.has(r.to)) continue;

    const from = String(r.from ?? '');

    if (groupById.has(from)) {
      const m = groupsByTech.get(r.to) ?? new Map();

      if (!m.get(from)) m.set(from, r.procedure ? String(r.procedure) : null);
      groupsByTech.set(r.to, m);
    } else if (softwareById.has(from)) {
      push(softwareByTech, r.to, { id: from, name: String(softwareById.get(from).name ?? from) });
    } else if (campaignById.has(from)) {
      push(campaignsByTech, r.to, { id: from, name: String(campaignById.get(from).name ?? from) });
    }
  }
  for (const m of [softwareByTech, campaignsByTech]) for (const l of m.values()) l.sort(byName);

  const groupCount = new Map();
  const ruleCount = new Map();

  for (const t of techById.values()) {
    const ids = new Set(groupsByTech.get(t.id)?.keys() ?? []);

    for (const s of subsOf.get(t.id) ?? []) for (const g of groupsByTech.get(s.id)?.keys() ?? []) ids.add(g);
    groupCount.set(t.id, ids.size);
    ruleCount.set(t.id, (rulesByTech.get(t.id) ?? []).length);
  }

  const pages = new Set();

  for (const t of techById.values()) {
    if (!(groupsByTech.get(t.id)?.size || ruleCount.get(t.id))) continue;
    pages.add(t.id);
    if (t.parent && techById.has(t.parent)) pages.add(t.parent);
  }

  const columns = tacticsInOrder.map((tactic) => {
    const has = (t) => (Array.isArray(t.tactics) ? t.tactics : []).includes(tactic.shortname);
    const techs = [...techById.values()]
      .filter((t) => !t.parent && has(t))
      .sort(byName)
      .map((tech) => {
        const subs = subsOf.get(tech.id) ?? [];
        const inColumn = subs.filter((s) => has(s) || !(s.tactics ?? []).length);

        return { tech, subs: inColumn.length ? inColumn : subs };
      });

    return { tactic, techs };
  });

  return {
    groupById,
    subsOf,
    groupsByTech,
    groupCount,
    softwareByTech,
    campaignsByTech,
    ruleCount,
    pages,
    hg: heatBuckets(groupCount),
    hd: heatBuckets(ruleCount),
    columns,
  };
}

/* ---------------------------------------------------------------- KEV */

export const isCve = (v) => typeof v === 'string' && /^CVE-\d{4}-\d{4,}$/.test(v);

/** "Microsoft Windows Win32k Privilege Escalation Vulnerability" -> "Win32k Privilege Escalation Vulnerability" (vendor and product have their own column). */
export function kevShortName(v) {
  const name = String(v?.name ?? '');
  const prefix = `${v?.vendor ?? ''} ${v?.product ?? ''} `;

  return name.length > prefix.length && name.toLowerCase().startsWith(prefix.toLowerCase()) ? name.slice(prefix.length) : name;
}

/**
 * KEV entries joined to VISI evidence, newest first: [{ cve, vendor, product, name, short,
 * added, due, ransomware, cwes, actors: [actor], malware: [name] }]. The join: an OpenCTI
 * vulnerability with the same CVE, its targeted_by ids read as actors, else as malware
 * (blocked malware is already out of malwareById).
 */
export function kevIndex(entries, vulnerabilities, { actorByOpenctiId = new Map(), malwareById = new Map() } = {}) {
  const byCve = new Map();

  for (const v of vulnerabilities ?? []) if (v?.name) byCve.set(String(v.name), v);

  return (entries ?? [])
    .filter((v) => v && typeof v.cve === 'string')
    .map((v) => {
      const actors = new Map();
      const malware = new Set();

      for (const id of byCve.get(v.cve)?.targeted_by ?? []) {
        const a = actorByOpenctiId.get(String(id));

        if (a) actors.set(a.id, a);
        else if (malwareById.has(String(id))) malware.add(malwareById.get(String(id)));
      }

      return {
        cve: v.cve,
        vendor: String(v.vendor ?? ''),
        product: String(v.product ?? ''),
        name: String(v.name ?? ''),
        short: kevShortName(v),
        added: /^\d{4}-\d{2}-\d{2}$/.test(String(v.added ?? '')) ? v.added : '',
        due: /^\d{4}-\d{2}-\d{2}$/.test(String(v.due ?? '')) ? v.due : '',
        ransomware: v.ransomware === true,
        cwes: (Array.isArray(v.cwes) ? v.cwes : []).map(String).filter((c) => /^CWE-\d+$|^NVD-CWE-/.test(c)),
        actors: [...actors.values()].sort(byName),
        malware: [...malware].sort((a, b) => collator.compare(a, b)),
      };
    })
    .sort((a, b) => b.added.localeCompare(a.added) || b.cve.localeCompare(a.cve));
}

/** Counts for the KEV page: per year, top vendors and weaknesses, recent and ransomware. now: the build's clock. */
export function kevStats(rows, { now = new Date(), top = 10 } = {}) {
  const tally = (keyOf) => {
    const m = new Map();

    for (const r of rows) for (const k of [keyOf(r)].flat()) if (k) m.set(k, (m.get(k) ?? 0) + 1);

    return [...m.entries()].sort((a, b) => b[1] - a[1] || collator.compare(String(a[0]), String(b[0])));
  };
  const since = new Date(now.getTime() - 30 * 864e5).toISOString().slice(0, 10);
  const years = tally((r) => r.added.slice(0, 4)).sort((a, b) => b[0].localeCompare(a[0]));

  return {
    total: rows.length,
    ransomware: rows.filter((r) => r.ransomware).length,
    recent: rows.filter((r) => r.added && r.added > since).length,
    visi: rows.filter((r) => r.actors.length || r.malware.length).length,
    years,
    vendors: tally((r) => r.vendor),
    cwes: tally((r) => r.cwes).slice(0, top),
  };
}

/* -------------------------------------------------------- public JSON */

/** The fixed lines every intel page shows under "Sources and terms", as plain text. */
export function sourceLines(meta) {
  return [
    meta.attack.attribution ? `${meta.attack.attribution} ATT&CK ${meta.attack.version ?? ''}.`.replace(' .', '.') : null,
    meta.misp.commit ? `MISP Galaxy threat-actor data, ${licenseShort(meta.misp.license)}, commit ${String(meta.misp.commit).slice(0, 7)}.` : null,
    meta.kev.catalog_version ? `CISA Known Exploited Vulnerabilities catalog ${meta.kev.catalog_version}. ${meta.kev.terms ?? ''}`.trim() : null,
    'Targeting and malware links come from VISI evidence, mostly AlienVault OTX (LevelBlue) pulses. Only titles, vendors, dates and links are shown.',
    'Indicators from abuse.ch feeds (URLhaus, ThreatFox, MalwareBazaar) are not published.',
  ].filter(Boolean);
}

/** JSON with <, > and & as \u escapes: still the same data, but never markup if mis-served. */
export const safeJson = (value) => JSON.stringify(value).replace(/[<>&]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

/** "CC0-1.0 OR BSD-2-Clause (dual-licensed ...)" -> "CC0-1.0 OR BSD-2-Clause". */
export const licenseShort = (l) => String(l ?? '').replace(/\s*\(.*$/, '').trim();

const isoTime = (v) => (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}(T[\d:.]+Z?)?$/.test(v) && !Number.isNaN(Date.parse(v)) ? new Date(v).toISOString() : null);

/** The newest input date: intel/meta.json's generated time or KEV's release date (or null). */
export function dataAsOf(meta) {
  const times = [meta?.intel?.generated, meta?.kev?.date_released].map(isoTime).filter(Boolean).sort();

  return times.at(-1) ?? null;
}

/**
 * The slim public JSON for the intel pages' scripts: { 'meta.json', 'actors.json',
 * 'targets.json', 'techniques.json', 'kev.json' } -> serialized text. Blocked malware
 * never reaches it; kev.json gives only the number of malware links (m), not names.
 */
export function slimIndex(intel) {
  const actors = intel.actors.map((a) => ({
    i: a.id,
    n: String(a.name ?? a.id),
    a: list(a.aliases).map(String).filter((x) => x !== a.name).slice(0, 8),
    g: a.ids?.attack ?? null,
    o: a.origin?.iso2 ?? null,
    v: a.in_visi_evidence ? 1 : 0,
    t: a.tech.resolved.map((t) => t.id),
    c: a.countries.map((c) => [c.iso2, Number(c.count) || 0]),
    s: a.sectors.map((s) => [String(s.name), Number(s.count) || 0]),
    r: a.reportIds.length,
  }));
  const pairs = (xs, key) => xs.map((x) => [String(x[key]), x.count]);
  const targets = {
    countries: intel.countries.map((c) => ({ i: c.iso2, n: c.name, r: c.reports, a: pairs(c.actors, 'id'), m: pairs(c.malware, 'name'), o: c.originActors.length })),
    sectors: intel.sectors.map((s) => ({ i: s.slug, n: s.name, r: s.reports, a: pairs(s.actors, 'id'), m: pairs(s.malware, 'name') })),
  };
  // techniques.json and kev.json are tables (field names once, then one array per row): as
  // objects, kev.json alone would be over its 260 KB budget. kev.json's vendor, product,
  // name and CWE columns hold indexes into "lookups" (VisiQuery.records() resolves them):
  // the same names repeat across the catalog, and the catalog grows every week.
  const techniques = {
    fields: ['i', 'n', 'k', 'p', 'g', 'd', 'p1'],
    rows: [...intel.techById.values()]
      .sort((a, b) => a.id.localeCompare(b.id))
      .map((t) => [t.id, String(t.name ?? t.id), list(t.tactics).map(String), t.parent ?? null, intel.attack.groupCount.get(t.id) ?? 0, intel.attack.ruleCount.get(t.id) ?? 0, intel.techPages.has(t.id) ? 1 : 0]),
  };
  const lookup = (values) => {
    const names = [...new Set(values.flat().map(String))].sort();
    const at = new Map(names.map((n, i) => [n, i]));

    return { names, at: (v) => (Array.isArray(v) ? v.map((x) => at.get(String(x))) : at.get(String(v))) };
  };
  const kv = {
    v: lookup(intel.kevRows.map((k) => k.vendor ?? '')),
    p: lookup(intel.kevRows.map((k) => k.product ?? '')),
    n: lookup(intel.kevRows.map((k) => k.short ?? '')),
    w: lookup(intel.kevRows.map((k) => k.cwes)),
  };
  const kev = {
    fields: ['c', 'v', 'p', 'n', 'a', 'd', 'r', 'w', 'x', 'm'],
    lookups: Object.fromEntries(Object.entries(kv).map(([f, l]) => [f, l.names])),
    rows: intel.kevRows.map((k) => [k.cve, kv.v.at(k.vendor ?? ''), kv.p.at(k.product ?? ''), kv.n.at(k.short ?? ''), k.added, k.due, k.ransomware ? 1 : 0, kv.w.at(k.cwes), k.actors.map((a) => a.id), k.malware.length]),
  };
  const files = {
    'actors.json': [safeJson(actors), actors.length],
    'targets.json': [safeJson(targets), targets.countries.length + targets.sectors.length],
    'techniques.json': [safeJson(techniques), techniques.rows.length],
    'kev.json': [safeJson(kev), kev.rows.length],
  };
  const meta = {
    // From the inputs, not the clock: the same data/ gives the same file.
    data_as_of: dataAsOf(intel.meta),
    attack: { version: intel.meta.attack.version, attribution: intel.meta.attack.attribution, terms: intel.meta.attack.terms },
    misp: { commit: intel.meta.misp.commit, license: licenseShort(intel.meta.misp.license) },
    kev: { catalog_version: intel.meta.kev.catalog_version, terms: intel.meta.kev.terms },
    sources: sourceLines(intel.meta),
    files: Object.fromEntries(Object.entries(files).map(([name, [text, records]]) => [name, { bytes: Buffer.byteLength(text), records }])),
  };

  return { 'meta.json': safeJson(meta), ...Object.fromEntries(Object.entries(files).map(([name, [text]]) => [name, text])) };
}

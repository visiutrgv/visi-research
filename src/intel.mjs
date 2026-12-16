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
    const reportIds = [...new Set([...countries, ...sectors, ...list(a.targeting?.regions)].flatMap((x) => list(x.reports)).map(String))];
    const origin = a.origin && knownCountry(a.origin.iso2) ? a.origin : null;
    const actor = { ...a, origin, tech, countries, sectors, reportIds, techSet: new Set(tech.resolved.map((t) => t.id)) };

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

  const sectors = [];
  const seenSector = new Set();

  for (const s of list(targeting.sectors)) {
    const slug = sectorSlug(s?.name);

    if (!slug || seenSector.has(slug)) {
      warnings.push(`intel/targeting.json: sector ${JSON.stringify(String(s?.name ?? '')).slice(0, 60)} has no usable slug, skipped`);
      continue;
    }
    seenSector.add(slug);
    sectors.push({ slug, name: String(s.name), reports: Number(s.reports) || 0, actors: shapeTargetActors(s.actors), malware: shapeMalware(s.malware) });
  }
  sectors.sort((a, b) => b.reports - a.reports || byName(a, b));

  const rulesByTech = rulesByTechnique(rules, techById.keys());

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
    vulnerabilities,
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

/**
 * The slim public JSON for the intel pages' scripts: { 'meta.json', 'actors.json',
 * 'targets.json' } -> serialized text. Blocked malware never reaches it.
 */
export function slimIndex(intel, { now = new Date() } = {}) {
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
  const files = { 'actors.json': [safeJson(actors), actors.length], 'targets.json': [safeJson(targets), targets.countries.length + targets.sectors.length] };
  const meta = {
    generated: now.toISOString(),
    attack: { version: intel.meta.attack.version, attribution: intel.meta.attack.attribution, terms: intel.meta.attack.terms },
    misp: { commit: intel.meta.misp.commit, license: licenseShort(intel.meta.misp.license) },
    kev: { catalog_version: intel.meta.kev.catalog_version, terms: intel.meta.kev.terms },
    sources: sourceLines(intel.meta),
    files: Object.fromEntries(Object.entries(files).map(([name, [text, records]]) => [name, { bytes: Buffer.byteLength(text), records }])),
  };

  return { 'meta.json': safeJson(meta), ...Object.fromEntries(Object.entries(files).map(([name, [text]]) => [name, text])) };
}

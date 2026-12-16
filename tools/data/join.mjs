#!/usr/bin/env node
// Joins VISI's OpenCTI export with MITRE ATT&CK groups and MISP Galaxy actors:
//
//   data/intel/actors.json     one record per actor for the intel app's actor library
//   data/intel/targeting.json  per country (ISO2), sector and region: the actors AND malware
//                              VISI's evidence shows targeting it. The globe reads this file.
//   data/intel/meta.json       inputs, counts, and everything that needs a human look
//
//   node tools/data/join.mjs [--opencti DIR|FILE] [--out data/intel]
//   node tools/data/join.mjs --fixture --out DIR     test fixture; refuses to write under data/
//
// Matching (only unambiguous matches are used; ambiguous aliases are reported):
//   OpenCTI -> ATT&CK : G-id on the OpenCTI record, else ATT&CK name, else ATT&CK alias,
//                       else through MISP: the matched MISP actor's G-ids, or its name and
//                       synonyms looked up in ATT&CK, when they give exactly one group.
//   actor   -> MISP   : the ATT&CK G-id in MISP synonyms, else name, else synonym.
//                       A name-only MISP match is refused when names-review.json denies it, or
//                       when VISI's data has malware of the same name while the MISP actor is
//                       described as hacktivist and not ransomware (DragonForce the ransomware
//                       operation is not DragonForce the Malaysian hacktivists). Refused
//                       matches are listed in meta.json.
//   Two OpenCTI records that reach the same ATT&CK group or the same MISP actor become one
//   actor. A MISP actor belongs to one actor only, except that MISP may list several ATT&CK
//   groups as one actor (APT17 = G0001 + G0025): those distinct ATT&CK groups all keep it.
//
// Fields (actors.json):
//   origin     MISP Galaxy "country", labelled "attributed origin". Not a VISI finding.
//   targeting  ONLY what VISI's own evidence (OpenCTI) shows: countries and sectors, each with
//              the number of distinct exported TLP:CLEAR reports behind it (the union of report
//              ids, the same article counted once) and up to REPORT_IDS_MAX report ids.
//   reference_targeting  MISP/CFR victims and categories, kept apart from VISI evidence.
//   techniques ATT&CK group "uses" plus OpenCTI "uses", with the source of each.
//
// OpenCTI input:
//   1. the export directory written by tools/data/opencti_export.py (data/opencti/), or
//      --opencti DIR: actors, malware, targeting, uses and reports (shard indexes followed).
//      Only relationships with at least one exported TLP:CLEAR report count as VISI evidence.
//   2. --opencti FILE: a single actors file in the tolerant shape below (no report ids, so
//      counts are summed, not unioned).
//   3. --fixture: tools/data/fixtures/opencti/ (made-up data; meta says FIXTURE). Without
//      the flag a missing export is an error, never a quiet fallback.
//
// Tolerant single-file shape: an array, or {actors: [...]}, of
//   {id|standard_id, name, aliases|x_opencti_aliases, mitre_id|x_mitre_id|external_id,
//    description?, first_seen?, last_seen?, tlp|marking?, evidence|reports|report_count?,
//    countries|targeted_countries|targets.countries: [ "US" | "Mexico" | {iso2|code|name, count} ],
//    sectors|targeted_sectors|targets.sectors:       [ "Education" | {name, count} ],
//    techniques|attack_patterns|uses:                [ "T1566" | {id|mitre_id|x_mitre_id, count} ]}

import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';

import { DATA_DIR, TOOLS_DIR, flags, isMain, normAlias, readJsonIf, slug, writeJson } from './lib.mjs';

export const FIXTURE = join(TOOLS_DIR, 'fixtures', 'opencti-actors.json');
export const FIXTURE_EXPORT = join(TOOLS_DIR, 'fixtures', 'opencti');
export const NAMES_REVIEW = join(TOOLS_DIR, 'names-review.json');
export const REPORT_IDS_MAX = 25;
export const FIXTURE_LABEL = 'FIXTURE';

/** Countries never drawn, with the reason (recorded in meta.json). */
export const DROP_COUNTRIES = {
  IO: 'British Indian Ocean Territory: an upstream mis-mapping in AlienVault pulses (it appears next to India)',
};

const G_RE = /^G\d{4}$/;
const T_RE = /^T\d{4}(?:\.\d{3})?$/;
const num = (x) => (Number.isFinite(Number(x)) && Number(x) > 0 ? Math.round(Number(x)) : 1);
const first = (...xs) => xs.find((x) => x !== undefined && x !== null && x !== '');
const arr = (x) => (Array.isArray(x) ? x : x == null ? [] : [x]);
const byNum = (a, b) => a.localeCompare(b, 'en', { numeric: true });

// ---- countries -------------------------------------------------------------

const regionNames = new Intl.DisplayNames(['en'], { type: 'region' });
const COUNTRY_BY_NAME = new Map();

for (let a = 65; a <= 90; a++) {
  for (let b = 65; b <= 90; b++) {
    const code = String.fromCharCode(a, b);
    let name;

    try {
      name = regionNames.of(code);
    } catch {
      continue;
    }
    if (name && name !== code) COUNTRY_BY_NAME.set(normAlias(name), code);
  }
}
for (const [alias, code] of Object.entries({
  'United States of America': 'US', USA: 'US', 'U.S.': 'US', America: 'US', 'United Kingdom of Great Britain and Northern Ireland': 'GB', UK: 'GB', 'Great Britain': 'GB', England: 'GB',
  'Russian Federation': 'RU', 'Korea, Republic of': 'KR', 'Republic of Korea': 'KR', 'South Korea': 'KR', 'North Korea': 'KP', "Korea, Democratic People's Republic of": 'KP', DPRK: 'KP',
  Iran: 'IR', 'Iran, Islamic Republic of': 'IR', "People's Republic of China": 'CN', PRC: 'CN', Taiwan: 'TW', 'Viet Nam': 'VN', Vietnam: 'VN', Syria: 'SY', 'Syrian Arab Republic': 'SY',
  Turkey: 'TR', Türkiye: 'TR', Czechia: 'CZ', 'Czech Republic': 'CZ', UAE: 'AE', 'United Arab Emirates': 'AE', Palestine: 'PS', 'Palestine, State of': 'PS', 'Hong Kong': 'HK', Macau: 'MO', Macao: 'MO', Laos: 'LA', Moldova: 'MD',
  Bolivia: 'BO', 'Bolivia, Plurinational State of': 'BO', Venezuela: 'VE', 'Venezuela, Bolivarian Republic of': 'VE', Tanzania: 'TZ', Kosovo: 'XK',
})) COUNTRY_BY_NAME.set(normAlias(alias), code);

/** "Mexico" | "MX" | "mx" -> "MX"; unknown -> null. */
export function countryIso2(x) {
  const s = String(x ?? '').trim();

  if (/^[A-Za-z]{2}$/.test(s)) {
    const code = s.toUpperCase();

    try {
      if (regionNames.of(code) !== code) return code;
    } catch {
      /* fall through */
    }
  }

  return COUNTRY_BY_NAME.get(normAlias(s)) ?? null;
}

export const countryName = (iso2) => {
  try {
    return regionNames.of(iso2) ?? iso2;
  } catch {
    return iso2;
  }
};

// ---- name review (same lists and rules as opencti_export.py) ---------------

const FILE_NAME = /\.(dll|exe|sys|so|ocx|drv|tmp|dat|bin|js|vbs|ps1|bat|cmd|msi|zip|rar|7z|lnk|py|sh|jar|apk|elf|inc|php|aspx?)$/i;
const COMPANY = /(^|\s)(co|co\.,? ltd|ltd|inc|llc|l\.l\.c|spa|s\.p\.a|gmbh|ag|corp|corporation|s\.a|plc|limited|pte|bv|b\.v)\.?$/i;
const DESCRIPTIVE = /\b(linked|affiliated|government|group of|unknown|unidentified)\b|^the group$/i;

export function loadNamesReview(file = NAMES_REVIEW) {
  const d = readJsonIf(file) ?? {};
  const lower = (o) => new Map(Object.entries(o ?? {}).filter(([k]) => !k.startsWith('_')).map(([k, v]) => [k.trim().toLowerCase(), v]));
  const kind = (k) => ({ deny: lower(d[k]?.deny), rename: lower(d[k]?.rename), allow: lower(d[k]?.allow) });

  return { actors: kind('actors'), malware: kind('malware'), misp: { deny: lower(d.misp?.deny), force: lower(d.misp?.force) } };
}

const count = (s, ch) => s.split(ch).length - 1;

/** -> {decision: keep|rename|deny|hold, reason, name, aliases}. */
export function reviewName(review, kind, name) {
  const n = String(name ?? '').trim();
  const low = n.toLowerCase();
  const r = review?.[kind];

  if (r?.deny.has(low)) return { decision: 'deny', reason: r.deny.get(low), name: null };
  if (r?.rename.has(low)) return { decision: 'rename', reason: r.rename.get(low).reason ?? null, name: r.rename.get(low).name, aliases: r.rename.get(low).aliases ?? [] };
  if (r?.allow.has(low)) return { decision: 'keep', name: n };
  if (FILE_NAME.test(n)) return { decision: 'hold', reason: 'looks like a file name', name: null };
  if (COMPANY.test(n)) return { decision: 'hold', reason: 'looks like a company name', name: null };
  if (count(n, '(') !== count(n, ')') || count(n, '[') !== count(n, ']')) return { decision: 'hold', reason: 'cut-off name (unbalanced brackets)', name: null };
  if (DESCRIPTIVE.test(n)) return { decision: 'hold', reason: 'a description, not a name', name: null };
  if (n.length < 3) return { decision: 'hold', reason: 'too short to be a name', name: null };

  return { decision: 'keep', name: n };
}

// ---- OpenCTI normalisation -------------------------------------------------

function tallied(items, keyOf) {
  const out = new Map();

  for (const it of arr(items)) {
    const obj = it && typeof it === 'object' ? it : { name: it };
    const key = keyOf(obj);

    if (!key) continue;
    const prev = out.get(key.key) ?? { ...key.rec, count: 0 };

    prev.count += num(first(obj.count, obj.evidence, obj.evidence_count, obj.reports, obj.report_count));
    out.set(key.key, prev);
  }

  return [...out.values()];
}

const CLEAR = /^(tlp:)?(clear|white)$/i;

/** One OpenCTI actor (any of the tolerated shapes) -> canonical shape, or null if not publishable. */
export function normalizeOpenCti(a) {
  if (!a || typeof a !== 'object' || !String(a.name ?? '').trim()) return null;
  const tlp = first(a.tlp, a.marking, a.objectMarking?.[0]?.definition);

  if (tlp && !CLEAR.test(String(tlp).trim())) return null; // public site: TLP:CLEAR only
  const targets = a.targets ?? {};
  const mitre = String(first(a.mitre_id, a.x_mitre_id, a.attack_id, a.external_id, arr(a.mitre).map((m) => m?.id).find((id) => G_RE.test(String(id ?? '').toUpperCase()))) ?? '').toUpperCase();
  const unknownCountries = [];
  const countries = tallied(first(a.countries, a.targeted_countries, a.target_countries, targets.countries), (o) => {
    const iso2 = countryIso2(first(o.iso2, o.code, o.x_opencti_aliases?.[0], o.name));

    if (!iso2) {
      if (o.name) unknownCountries.push(String(o.name));

      return null;
    }

    return DROP_COUNTRIES[iso2] ? null : { key: iso2, rec: { iso2, name: countryName(iso2) } };
  });
  const sectors = tallied(first(a.sectors, a.targeted_sectors, a.target_sectors, targets.sectors), (o) => {
    const name = String(o.name ?? '').trim();

    return name ? { key: normAlias(name), rec: { name } } : null;
  });
  const techniques = tallied(first(a.techniques, a.attack_patterns, a.uses), (o) => {
    const id = String(first(o.id, o.mitre_id, o.x_mitre_id, o.external_id, o.name) ?? '').toUpperCase();

    return T_RE.test(id) ? { key: id, rec: { id } } : null;
  });

  return {
    id: first(a.id, a.standard_id) ?? null,
    name: String(a.name).trim(),
    aliases: arr(first(a.aliases, a.x_opencti_aliases)).map((s) => String(s).trim()).filter(Boolean),
    attack_id: G_RE.test(mitre) ? mitre : null,
    first_seen: a.first_seen ?? null,
    last_seen: a.last_seen ?? null,
    evidence: Number.isFinite(Number(first(a.evidence, a.evidence_count, a.reports, a.report_count))) ? Number(first(a.evidence, a.evidence_count, a.reports, a.report_count)) : null,
    report_ids: null, // the single-file shape carries counts, not report ids
    countries,
    sectors,
    regions: [],
    techniques,
    unknown_countries: unknownCountries,
  };
}

export function loadOpenCti(data) {
  const list = Array.isArray(data) ? data : arr(data?.actors ?? data?.data ?? data?.items);
  const out = list.map(normalizeOpenCti).filter(Boolean);

  out.malware = [];

  return out;
}

/** A list from the export directory, following a {sharded, shards} index. Missing -> []. */
export function readExportList(dir, name) {
  const d = readJsonIf(join(dir, `${name}.json`));

  if (!d) return [];

  return Array.isArray(d) ? d : arr(d.shards).flatMap((s) => readJsonIf(join(dir, s.path)) ?? []);
}

/**
 * The opencti_export.py directory -> canonical actors (with .malware, .skipped, .review,
 * .dropped_countries). Targeting and uses count only when at least one exported
 * (TLP:CLEAR) report backs them; counts are numbers of distinct canonical report ids.
 */
export function loadOpenCtiExport(dir, review = loadNamesReview()) {
  const reports = readExportList(dir, 'reports');
  const reportIds = new Set(reports.map((r) => r.id));
  const canon = new Map(reports.map((r) => [r.id, r.duplicate_of && reportIds.has(r.duplicate_of) ? r.duplicate_of : r.id]));
  // Evidence must point at an exported report; with no reports.json at all (old layout) trust the ids.
  const canonId = (id) => (reports.length ? canon.get(id) ?? null : id);
  const reviewed = [];
  const skipped = { targeting_without_evidence: 0, uses_without_evidence: 0, targeting_other: 0, name_review: 0 };
  const droppedCountries = {};
  const containedIn = new Map(); // entity id -> Set(canonical report id)

  for (const r of reports) {
    for (const ids of Object.values(r.objects ?? {})) for (const i of ids) (containedIn.get(i) ?? containedIn.set(i, new Set()).get(i)).add(canon.get(r.id));
  }

  const entity = (x, kind) => {
    if (x.marking && !CLEAR.test(x.marking)) return null;
    const rv = reviewName(review, kind, x.name);

    if (rv.decision === 'deny' || rv.decision === 'hold') {
      reviewed.push({ kind, name: x.name, decision: rv.decision, reason: rv.reason });

      return null;
    }
    const base = normalizeOpenCti({ ...x, name: rv.name, aliases: [...new Set([...arr(x.aliases), ...arr(rv.aliases)])], countries: [], sectors: [], techniques: [], evidence: x.counts?.reports });

    if (!base) return null;
    if (rv.decision === 'rename') reviewed.push({ kind, name: x.name, decision: 'rename', renamed_to: rv.name });
    if (reports.length) {
      base.report_ids = containedIn.get(x.id) ?? new Set();
      base.evidence = base.report_ids.size;
    }

    return base;
  };
  const actors = readExportList(dir, 'actors').map((a) => entity(a, 'actors')).filter(Boolean);
  const malware = readExportList(dir, 'malware').map((m) => entity(m, 'malware')).filter(Boolean);
  const byId = new Map([...actors, ...malware].map((a) => [a.id, a]));
  const actorIds = new Set(actors.map((a) => a.id));
  const evidenceOf = (r) => [...new Set(arr(r.evidence).map((e) => canonId(e.report_id)).filter(Boolean))];

  for (const r of readExportList(dir, 'targeting')) {
    const a = byId.get(r.from?.id);

    if (!a || (r.marking && !CLEAR.test(r.marking))) continue;
    const ids = evidenceOf(r);

    if (!ids.length) {
      skipped.targeting_without_evidence++;
      continue;
    }
    const rec = { count: ids.length, reports: ids };
    const to = r.to ?? {};

    if (to.type === 'Country') {
      const iso2 = countryIso2(to.iso2) ?? countryIso2(to.name);

      if (iso2 && DROP_COUNTRIES[iso2]) droppedCountries[iso2] = (droppedCountries[iso2] ?? 0) + 1;
      else if (iso2) a.countries.push({ iso2, name: countryName(iso2), ...rec });
      else a.unknown_countries.push(String(to.name));
    } else if (to.type === 'Sector') a.sectors.push({ name: to.name, ...rec });
    else if (to.type === 'Region') a.regions.push({ name: to.name, ...rec });
    else skipped.targeting_other++; // organisations: not drawn, not published here
  }
  for (const r of readExportList(dir, 'uses')) {
    const a = byId.get(r.from?.id);
    const id = String(r.to?.mitre_id ?? '').toUpperCase();

    if (!a || !actorIds.has(a.id) || r.to?.type !== 'Attack-Pattern' || !T_RE.test(id)) continue;
    const ids = evidenceOf(r);

    if (!ids.length) skipped.uses_without_evidence++;
    a.techniques.push({ id, count: ids.length, reports: ids });
  }
  skipped.name_review = reviewed.filter((x) => x.decision !== 'rename').length;
  actors.malware = malware;
  actors.skipped = skipped;
  actors.review = reviewed;
  actors.dropped_countries = droppedCountries;

  return actors;
}

// ---- indexes ---------------------------------------------------------------

/** alias norm -> Set(key); used for unique-only lookups. */
function aliasIndex(records, namesOf, keyOf) {
  const byName = new Map();
  const byAlias = new Map();

  for (const r of records) {
    const add = (map, n) => {
      const k = normAlias(n);

      if (!k) return;
      if (!map.has(k)) map.set(k, new Set());
      map.get(k).add(keyOf(r));
    };
    const [name, ...aliases] = namesOf(r);

    add(byName, name);
    for (const al of aliases) add(byAlias, al);
  }

  return { byName, byAlias };
}

function lookup(index, names, ambiguous) {
  for (const map of [index.byName, index.byAlias]) {
    for (const n of names) {
      const hits = map.get(normAlias(n));

      if (!hits) continue;
      if (hits.size === 1) return [...hits][0];
      ambiguous?.add(`${n} -> ${[...hits].sort().join(', ')}`);
    }
  }

  return null;
}

/** Every key any of the names reaches unambiguously (by name or alias). */
function lookupAll(index, names) {
  const out = new Set();

  for (const n of names) {
    for (const map of [index.byName, index.byAlias]) {
      const hits = map.get(normAlias(n));

      if (hits?.size === 1) out.add([...hits][0]);
    }
  }

  return out;
}

// ---- tallies ---------------------------------------------------------------

/**
 * Merges tallies keyed by `key`. With report ids on both sides the count is the
 * size of the union (one article is one report); without ids counts add up.
 */
function mergeTally(into, list, key) {
  for (const x of list) {
    const prev = into.get(x[key]);

    if (!prev) {
      into.set(x[key], { ...x, ...(x.reports ? { reports: new Set(x.reports) } : {}) });
      continue;
    }
    if (prev.reports && x.reports) {
      for (const r of x.reports) prev.reports.add(r);
      prev.count = prev.reports.size;
    } else {
      prev.count += x.count;
      if (x.reports) prev.reports = new Set([...(prev.reports ?? []), ...x.reports]);
    }
  }
}

/** Tally map -> sorted public list, report ids capped at REPORT_IDS_MAX (the count is not). */
function tallyList(map) {
  return [...map.values()]
    .map(({ reports, ...rest }) => (reports ? { ...rest, count: reports.size || rest.count, reports: [...reports].sort().slice(0, REPORT_IDS_MAX) } : rest))
    .sort((a, b) => b.count - a.count || (a.name ?? a.iso2 ?? '').localeCompare(b.name ?? b.iso2 ?? ''));
}

const RANSOM = /ransom/i;
const HACKTIVIST = /hacktivis|defac|\bddos\b|\bop[a-z]+\b.*hacktiv/i;
const S_IN_NAME = /\b(S\d{4})\b/;

function countBy(list, key) {
  const out = {};

  for (const x of list) out[key(x)] = (out[key(x)] ?? 0) + 1;

  return out;
}

// ---- join ------------------------------------------------------------------

/**
 * @param {{attack: {groups, techniques, software, campaigns, relationships, meta}, misp: {actors, meta}, opencti: object[], review?: object}} input
 */
export function joinActors({ attack, misp, opencti, openctiSource = null, review = loadNamesReview() }) {
  const ambiguous = new Set();
  const groups = new Map(attack.groups.map((g) => [g.id, g]));
  const techniques = new Map(attack.techniques.map((t) => [t.id, t]));
  const softwareById = new Map(attack.software.map((s) => [s.id, s]));
  const campaignsById = new Map(attack.campaigns.map((c) => [c.id, c]));
  const groupIdx = aliasIndex(attack.groups, (g) => [g.name, ...g.aliases], (g) => g.id);
  const softwareIdx = aliasIndex(attack.software, (s) => [s.name, ...(s.aliases ?? [])], (s) => s.id);

  const mispById = new Map(misp.actors.map((m) => [m.uuid, m]));
  const mispIdx = aliasIndex(misp.actors, (m) => [m.name, ...m.synonyms], (m) => m.uuid);
  const mispByG = new Map();

  for (const m of misp.actors) for (const g of m.attack_ids) (mispByG.get(g) ?? mispByG.set(g, []).get(g)).push(m);

  const malware = opencti.malware ?? [];
  const malwareNames = new Set(malware.flatMap((m) => [m.name, ...m.aliases]).map(normAlias));

  const uses = new Map(); // G -> {techniques: Set, software: Set, campaigns: Set}
  const usesOf = (g) => uses.get(g) ?? uses.set(g, { techniques: new Set(), software: new Set(), campaigns: new Set() }).get(g);

  for (const r of attack.relationships) {
    if (r.from.startsWith('G') && r.to.startsWith('T')) usesOf(r.from).techniques.add(r.to);
    else if (r.from.startsWith('G') && r.to.startsWith('S')) usesOf(r.from).software.add(r.to);
    else if (r.rel === 'attributed-to' && r.from.startsWith('C') && r.to.startsWith('G')) usesOf(r.to).campaigns.add(r.from);
  }

  const stats = {
    opencti_actors: opencti.length, attack_by_id: 0, attack_by_name_or_alias: 0, attack_via_misp: 0, attack_unmatched: 0,
    misp_by_attack_id: 0, misp_by_name_or_alias: 0, misp_refused: 0, misp_unmatched: 0,
  };
  const mispRefused = [];
  const mispNameMatches = [];

  /** Name-only MISP match for an OpenCTI actor, after the review lists and the type check. */
  const mispByName = (o) => {
    const names = [o.name, ...o.aliases];
    const forced = review.misp.force.get(o.name.toLowerCase());

    if (forced) {
      const want = typeof forced === 'string' ? forced : forced.uuid ?? forced.misp_name;
      const m = misp.actors.find((x) => x.uuid === want || normAlias(x.name) === normAlias(want));

      if (m) return m;
    }
    const uuid = lookup(mispIdx, names, ambiguous);

    if (!uuid) return null;
    const m = mispById.get(uuid);
    const denied = review.misp.deny.get(o.name.toLowerCase());

    if (denied && (!denied.misp_name || normAlias(denied.misp_name) === normAlias(m.name)) && (!denied.uuid || denied.uuid === m.uuid)) {
      mispRefused.push({ actor: o.name, misp: m.name, reason: denied.reason ?? 'names-review.json' });

      return null;
    }
    const mispText = [m.name, ...m.synonyms, m.incident_type ?? '', ...m.target_categories, ...(m.refs ?? [])].join(' ');

    if (names.some((n) => malwareNames.has(normAlias(n))) && HACKTIVIST.test(mispText) && !RANSOM.test(mispText)) {
      mispRefused.push({ actor: o.name, misp: m.name, reason: 'VISI data has malware of this name; the MISP actor is a hacktivist group' });

      return null;
    }

    return m;
  };

  // Phase 1: key every OpenCTI actor by ATT&CK G-id, else MISP uuid, else name.
  const entries = new Map();

  for (const o of opencti) {
    let g = o.attack_id && groups.has(o.attack_id) ? o.attack_id : null;
    let m = null;

    if (g) stats.attack_by_id++;
    else {
      g = lookup(groupIdx, [o.name, ...o.aliases], ambiguous);
      if (g) stats.attack_by_name_or_alias++;
    }
    if (!g) {
      m = mispByName(o);
      if (m) {
        const viaMisp = new Set([...m.attack_ids.filter((id) => groups.has(id)), ...lookupAll(groupIdx, [m.name, ...m.synonyms])]);

        if (viaMisp.size === 1) {
          g = [...viaMisp][0];
          stats.attack_via_misp++;
        } else if (viaMisp.size > 1) ambiguous.add(`${o.name} (via MISP ${m.name}) -> ${[...viaMisp].sort().join(', ')}`);
      }
      if (!g) stats.attack_unmatched++;
    }
    const key = g ?? (m ? `misp:${m.uuid}` : `visi:${normAlias(o.name)}`);
    const e = entries.get(key) ?? { g, opencti: [], m: null, how: null };

    e.opencti.push(o);
    if (m && !e.m) Object.assign(e, { m, how: 'name' });
    entries.set(key, e);
  }
  for (const g of groups.keys()) if (!entries.has(g)) entries.set(g, { g, opencti: [], m: null, how: null });

  // Phase 2: the MISP actor of each ATT&CK entry (G-id first).
  for (const e of entries.values()) {
    if (e.g) {
      const viaG = mispByG.get(e.g) ?? [];

      if (viaG.length) {
        const gname = normAlias(groups.get(e.g)?.name);

        e.m = (e.m && viaG.includes(e.m) ? e.m : null) ?? viaG.find((m) => normAlias(m.name) === gname) ?? viaG.find((m) => m.country) ?? viaG[0];
        e.how = 'attack_id';
      } else if (!e.m) {
        const grp = groups.get(e.g);
        const uuid = lookup(mispIdx, [grp.name, ...grp.aliases], ambiguous);

        if (uuid) Object.assign(e, { m: mispById.get(uuid), how: 'name' });
      }
    }
  }

  // Phase 3: one MISP actor belongs to one actor. ATT&CK groups that MISP itself lists
  // under one actor (its G-ids) all keep it; any other claimant loses it to the entry
  // matched through a G-id whose group shares the MISP name, then any G-id match.
  const mispConflicts = [];
  const byUuid = new Map();
  const listedByMisp = (e) => e.how === 'attack_id' && e.g && e.m.attack_ids.includes(e.g);

  for (const [key, e] of entries) if (e.m) (byUuid.get(e.m.uuid) ?? byUuid.set(e.m.uuid, []).get(e.m.uuid)).push([key, e]);
  for (const [uuid, all] of byUuid) {
    const list = all.some(([, e]) => listedByMisp(e)) ? all.filter(([, e]) => !listedByMisp(e)).concat([all.find(([, e]) => listedByMisp(e))]) : all;

    if (list.length < 2) continue;
    const score = ([, e]) => (e.how === 'attack_id' ? 4 : 0) + (e.g && normAlias(groups.get(e.g)?.name) === normAlias(e.m.name) ? 2 : 0) + (e.g && e.m.attack_ids.includes(e.g) ? 1 : 0) + (e.opencti.length ? 0.5 : 0);
    const keep = [...list].sort((a, b) => score(b) - score(a) || a[0].localeCompare(b[0]))[0];

    for (const [key, e] of list) {
      if (key === keep[0]) continue;
      mispConflicts.push({ misp: mispById.get(uuid).name, kept_for: keep[0], dropped_for: key });
      e.m = null;
      e.how = null;
    }
  }
  for (const e of entries.values()) {
    if (!e.opencti.length) continue;
    if (e.how === 'attack_id') stats.misp_by_attack_id += e.opencti.length;
    else if (e.how === 'name') stats.misp_by_name_or_alias += e.opencti.length;
    else stats.misp_unmatched += e.opencti.length;
    if (e.how === 'name') mispNameMatches.push({ actors: e.opencti.map((o) => o.name), misp: e.m.name, attack: e.g });
  }
  stats.misp_refused = mispRefused.length;

  const actors = [];
  const tallies = [];

  for (const e of entries.values()) {
    const grp = e.g ? groups.get(e.g) : null;
    const m = e.m;
    const name = grp?.name ?? m?.name ?? e.opencti[0].name;
    const names = [name, ...(grp?.aliases ?? []), ...e.opencti.flatMap((o) => [o.name, ...o.aliases])];

    // Aliases: everything, deduped by normalised form, minus the display name.
    const seen = new Set([normAlias(name)]);
    const aliases = [];

    for (const a of [...names.slice(1), ...(m ? [m.name, ...m.synonyms] : [])]) {
      const k = normAlias(a);

      if (!k || seen.has(k) || G_RE.test(a)) continue;
      seen.add(k);
      aliases.push(a);
    }

    const countries = new Map();
    const sectors = new Map();
    const regions = new Map();
    const visiTech = new Map();
    const reportIds = new Set();
    let summed = 0;

    for (const o of e.opencti) {
      mergeTally(countries, o.countries, 'iso2');
      mergeTally(regions, o.regions ?? [], 'name');
      mergeTally(sectors, o.sectors, 'name');
      mergeTally(visiTech, o.techniques, 'id');
      if (o.report_ids) for (const r of o.report_ids) reportIds.add(r);
      else summed += o.evidence ?? 0;
    }
    for (const t of [...countries.values(), ...sectors.values(), ...regions.values(), ...visiTech.values()]) for (const r of t.reports ?? []) reportIds.add(r);
    const u = e.g ? uses.get(e.g) : null;
    const techIds = new Set([...(u?.techniques ?? []), ...visiTech.keys()]);
    const techList = [...techIds].sort(byNum).map((id) => {
      const t = techniques.get(id);
      const src = [];

      if (u?.techniques.has(id)) src.push('attack');
      if (visiTech.has(id)) src.push(visiTech.get(id).count ? 'visi' : 'opencti');

      return { id, name: t?.name ?? null, tactics: t?.tactics ?? [], sources: src, ...(visiTech.has(id) ? { visi_count: visiTech.get(id).count } : {}) };
    });
    const evidence = reportIds.size + summed;
    const dates = (k) => e.opencti.map((o) => o[k]).filter(Boolean).sort();
    const rec = {
      id: e.g ? `${slug(name)}-${e.g.toLowerCase()}` : slug(name),
      name,
      aliases,
      // Backed by at least one exported TLP:CLEAR report in VISI's OpenCTI.
      in_visi_evidence: evidence > 0 || countries.size > 0 || sectors.size > 0 || regions.size > 0 || [...visiTech.values()].some((t) => t.count > 0),
      in_opencti: e.opencti.length > 0,
      ids: { attack: e.g ?? null, opencti: e.opencti.map((o) => o.id).filter(Boolean), misp: m?.uuid ?? null },
      description: grp?.description ?? null, // ATT&CK text only; see data/attack/meta.json for attribution
      attack_url: grp?.url ?? null,
      origin: m?.country
        ? { iso2: m.country, country: m.country_name, label: 'attributed origin', source: 'MISP Galaxy', basis: e.how, state_sponsor: m.state_sponsor, confidence: m.attribution_confidence }
        : null,
      targeting: { source: 'VISI evidence', evidence: evidence || null, countries: tallyList(countries), sectors: tallyList(sectors), regions: tallyList(regions) },
      reference_targeting: m && (m.victims.length || m.target_categories.length) ? { source: 'MISP Galaxy (CFR)', victims: m.victims, categories: m.target_categories } : null,
      first_seen: dates('first_seen')[0] ?? null,
      last_seen: dates('last_seen').at(-1) ?? null,
      techniques: techList,
      software: [...(u?.software ?? [])].sort(byNum).map((id) => ({ id, name: softwareById.get(id)?.name ?? null })),
      campaigns: [...(u?.campaigns ?? [])].sort(byNum).map((id) => ({ id, name: campaignsById.get(id)?.name ?? null })),
    };

    actors.push(rec);
    tallies.push({ rec, countries, sectors, regions });
  }

  // Stable unique ids.
  const used = new Map();

  for (const a of actors) {
    const n = used.get(a.id) ?? 0;

    used.set(a.id, n + 1);
    if (n) a.id = `${a.id}-${n + 1}`;
  }
  actors.sort((a, b) => Number(b.in_visi_evidence) - Number(a.in_visi_evidence) || (b.targeting.evidence ?? 0) - (a.targeting.evidence ?? 0) || a.name.localeCompare(b.name));

  const targeting = buildTargeting(tallies, malware, softwareIdx, new Set(softwareById.keys()));
  const unknownCountries = [...new Set([...opencti, ...malware].flatMap((o) => o.unknown_countries ?? []))].sort();
  const meta = {
    generated: new Date().toISOString(),
    fixture: String(openctiSource ?? '').startsWith(FIXTURE_LABEL),
    inputs: {
      attack: attack.meta ? { version: attack.meta.version, sha256: attack.meta.sha256, attribution: attack.meta.attribution } : null,
      misp: misp.meta ? { commit: misp.meta.commit, license: misp.meta.license } : null,
      opencti: openctiSource,
    },
    notes: 'origin = MISP Galaxy attributed origin (not a VISI finding); origin.basis says whether it came through an ATT&CK G-id or a name. targeting = VISI evidence only, counted as distinct reports. reference_targeting = MISP/CFR, not VISI evidence. targeting.json = per country, sector and region, the actors and malware VISI evidence shows.',
    counts: {
      actors: actors.length,
      in_visi_evidence: actors.filter((a) => a.in_visi_evidence).length,
      in_opencti: actors.filter((a) => a.in_opencti).length,
      with_origin: actors.filter((a) => a.origin).length,
      with_visi_targeting: actors.filter((a) => a.targeting.countries.length || a.targeting.sectors.length || a.targeting.regions.length).length,
      with_visi_countries: actors.filter((a) => a.targeting.countries.length).length,
      malware: malware.length,
      malware_with_countries: malware.filter((m) => m.countries.length).length,
      targeting_countries: targeting.countries.length,
      targeting_sectors: targeting.sectors.length,
      targeting_regions: targeting.regions.length,
      ...stats,
    },
    opencti_skipped: opencti.skipped ?? null,
    name_review: countBy(opencti.review ?? [], (x) => `${x.kind} ${x.decision}`),
    dropped_countries: Object.fromEntries(Object.entries(opencti.dropped_countries ?? {}).map(([k, n]) => [k, { links: n, reason: DROP_COUNTRIES[k] }])),
    misp_name_matches: mispNameMatches.sort((a, b) => a.misp.localeCompare(b.misp)),
    misp_refused: mispRefused,
    misp_conflicts: mispConflicts,
    ambiguous_aliases: [...ambiguous].sort(),
    unresolved_countries: unknownCountries,
  };

  return { actors, targeting, meta };
}

/** Per country / sector / region: actors and malware with distinct-report counts. */
function buildTargeting(tallies, malware, softwareIdx, softwareIds) {
  const places = { countries: new Map(), sectors: new Map(), regions: new Map() };
  const add = (kind, key, base, who, t) => {
    const p = places[kind].get(key) ?? places[kind].set(key, { ...base, reports: new Set(), actors: [], malware: [] }).get(key);

    for (const r of t.reports ?? []) p.reports.add(r);
    p[who.kind].push({ ...who.rec, count: t.reports?.size ?? t.count, reports: [...(t.reports ?? [])].sort().slice(0, REPORT_IDS_MAX) });
  };
  const each = (who, countries, sectors, regions) => {
    for (const [iso2, c] of countries) add('countries', iso2, { iso2, name: c.name }, who, c);
    for (const s of sectors.values()) add('sectors', normAlias(s.name), { name: s.name }, who, s);
    for (const r of regions.values()) add('regions', normAlias(r.name), { name: r.name }, who, r);
  };
  const tallyOf = (list, key) => {
    const map = new Map();

    mergeTally(map, list ?? [], key);

    return map;
  };

  for (const { rec, countries, sectors, regions } of tallies) each({ kind: 'actors', rec: { id: rec.id, name: rec.name } }, countries, sectors, regions);
  for (const m of malware) {
    const sid = m.name.match(S_IN_NAME)?.[1];
    const plain = m.name.replace(/\s*-\s*S\d{4}\s*$/, '');
    const who = { kind: 'malware', rec: { id: slug(plain), opencti_id: m.id, name: plain, attack_id: sid && softwareIds.has(sid) ? sid : lookup(softwareIdx, [plain, ...m.aliases]) } };

    each(who, tallyOf(m.countries, 'iso2'), tallyOf(m.sectors, 'name'), tallyOf(m.regions, 'name'));
  }
  const byCount = (a, b) => b.count - a.count || a.name.localeCompare(b.name);
  const list = (map) =>
    [...map.values()]
      .map((p) => ({ ...p, reports: p.reports.size, actors: p.actors.sort(byCount), malware: p.malware.sort(byCount) }))
      .sort((a, b) => b.reports - a.reports || (a.iso2 ?? a.name).localeCompare(b.iso2 ?? b.name));

  return {
    source: 'VISI evidence',
    notes: 'reports = distinct exported TLP:CLEAR reports behind any link to the place; count per actor or malware likewise; report ids capped at 25 (titles and links in data/opencti/reports.json).',
    countries: list(places.countries),
    sectors: list(places.sectors),
    regions: list(places.regions),
  };
}

function loadAttack(dir) {
  const read = (n) => readJsonIf(join(dir, `${n}.json`));
  const out = { groups: read('groups'), techniques: read('techniques'), software: read('software'), campaigns: read('campaigns'), relationships: read('relationships'), meta: read('meta') };

  if (!out.groups || !out.relationships) throw new Error(`${dir}: run tools/data/attack.mjs first`);

  return out;
}

/** Export dir, else a single actors file; the fixture only when asked for. */
export function pickOpenCti(override, dataDir = join(DATA_DIR, 'opencti'), { fixture = false } = {}) {
  if (fixture) return { opencti: loadOpenCtiExport(FIXTURE_EXPORT), source: `${FIXTURE_LABEL} (tools/data/fixtures/opencti; made-up data, never publish)` };
  if (override) {
    return existsSync(join(override, 'actors.json'))
      ? { opencti: loadOpenCtiExport(override), source: override }
      : { opencti: loadOpenCti(JSON.parse(readFileSync(override, 'utf8'))), source: override };
  }
  if (existsSync(join(dataDir, 'actors.json'))) {
    const isExport = existsSync(join(dataDir, 'targeting.json')) || existsSync(join(dataDir, 'uses.json'));

    return { opencti: isExport ? loadOpenCtiExport(dataDir) : loadOpenCti(readJsonIf(join(dataDir, 'actors.json'))), source: isExport ? 'data/opencti (export)' : 'data/opencti/actors.json' };
  }
  throw new Error(`${dataDir} has no OpenCTI export: copy it from pve (tools/data/opencti_export.py), or pass --fixture --out DIR for a test run`);
}

export function insideDir(child, parent) {
  const rel = relative(resolve(parent), resolve(child));

  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

async function main() {
  const opts = flags();
  const attack = loadAttack(join(DATA_DIR, 'attack'));
  const misp = { actors: readJsonIf(join(DATA_DIR, 'misp', 'actors.json')), meta: readJsonIf(join(DATA_DIR, 'misp', 'meta.json')) };

  if (!misp.actors) throw new Error('data/misp/actors.json missing: run tools/data/misp_galaxy.mjs first');
  const dir = opts.out ?? join(DATA_DIR, 'intel');

  if (opts.fixture && insideDir(dir, DATA_DIR)) throw new Error('--fixture output must not go under data/ (it would be published): pass --out to a scratch folder');
  const { opencti, source } = pickOpenCti(opts.opencti, undefined, { fixture: Boolean(opts.fixture) });

  if (opts.fixture) console.warn('warning: built from the test fixture; meta.json says FIXTURE; never publish this output');
  const out = joinActors({ attack, misp, opencti, openctiSource: source });
  const sizes = {
    'actors.json': writeJson(join(dir, 'actors.json'), out.actors),
    'targeting.json': writeJson(join(dir, 'targeting.json'), out.targeting),
    'meta.json': writeJson(join(dir, 'meta.json'), out.meta, { pretty: true }),
  };

  console.log(JSON.stringify({ source: 'join', opencti: source, counts: out.meta.counts, ambiguous: out.meta.ambiguous_aliases.length, sizes }));
}

if (isMain(import.meta)) {
  main().catch((err) => {
    console.error(`error: ${err.message}`);
    process.exitCode = 1;
  });
}

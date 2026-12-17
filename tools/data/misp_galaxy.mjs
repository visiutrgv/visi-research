#!/usr/bin/env node
// MISP Galaxy threat-actor cluster -> data/misp/actors.json (+ meta.json).
//
//   node tools/data/misp_galaxy.mjs            download the pinned commit, verify sha256, write data/misp/
//   node tools/data/misp_galaxy.mjs --in FILE  use a local copy (still sha256-checked)
//   node tools/data/misp_galaxy.mjs --check    report whether threat-actor.json changed upstream since the pin
//   node tools/data/misp_galaxy.mjs --bump     pin the newest commit in tools/data/sources.json
//
// The galaxy JSON is dual-licensed CC0-1.0 / BSD-2-Clause. We still leave out the
// free-text descriptions: many are quoted from vendor reports, which are not
// ours to republish. Kept: names, synonyms, ATT&CK ids, attributed country,
// CFR state sponsor, victims, target categories and reference URLs.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { DATA_DIR, fetchBytes, flags, githubJson, isMain, readSources, reportCheck, sha256, verifySha256, writeJson, writeSources } from './lib.mjs';

export const REFS_MAX = 10;
// Public site rule: no images from reports, so no links to image files either.
export const IMAGE_URL = /\.(png|jpe?g|gif|webp|svg|bmp|ico|tiff?)$/i;

const regionNames = new Intl.DisplayNames(['en'], { type: 'region' });

export function countryName(iso2) {
  try {
    return regionNames.of(iso2) ?? iso2;
  } catch {
    return iso2;
  }
}

const list = (x) => (Array.isArray(x) ? x : x == null || x === '' ? [] : [x]).map((v) => String(v).trim()).filter(Boolean);
const uniq = (xs) => [...new Set(xs)];

function parseIso2(x) {
  const v = String(x ?? '').trim().toUpperCase();

  return /^[A-Z]{2}$/.test(v) ? v : null;
}

function parseConfidence(x) {
  const n = Number(x);

  return Number.isFinite(n) && n >= 0 && n <= 100 ? n : null;
}

/** One galaxy cluster value -> compact actor record. Pure. */
export function transformActor(v) {
  const meta = v.meta ?? {};
  const name = String(v.value ?? '').trim();
  const synonyms = uniq(list(meta.synonyms)).filter((s) => s !== name);
  const attackIds = uniq([...synonyms, ...list(meta['name-attribution']).map((s) => s.split(':')[0])].map((s) => s.toUpperCase()).filter((s) => /^G\d{4}$/.test(s)));
  const iso2 = parseIso2(meta.country);

  return {
    uuid: v.uuid,
    name,
    synonyms: synonyms.filter((s) => !/^G\d{4}$/i.test(s)),
    attack_ids: attackIds,
    country: iso2,
    country_name: iso2 ? countryName(iso2) : null,
    state_sponsor: list(meta['cfr-suspected-state-sponsor'])[0] ?? null,
    attribution_confidence: parseConfidence(meta['attribution-confidence']),
    victims: uniq([...list(meta['cfr-suspected-victims']), ...list(meta['suspected-victims'])]),
    target_categories: uniq([...list(meta['cfr-target-category']), ...list(meta['targeted-sector'])]),
    incident_type: list(meta['cfr-type-of-incident'])[0] ?? null,
    refs: list(meta.refs).filter((u) => /^https?:\/\//.test(u) && !IMAGE_URL.test(u.split(/[?#]/)[0])).slice(0, REFS_MAX),
  };
}

export function transformGalaxy(galaxy, source = {}) {
  const actors = (galaxy.values ?? []).filter((v) => v && v.value).map(transformActor).sort((a, b) => a.name.localeCompare(b.name));
  const meta = {
    source: 'MISP Galaxy threat-actor cluster',
    galaxy_version: galaxy.version ?? null,
    commit: source.commit ?? null,
    commit_date: source.commit_date ?? null,
    url: source.url ?? null,
    sha256: source.sha256 ?? null,
    retrieved: source.retrieved ?? null,
    license: source.license ?? 'CC0-1.0 OR BSD-2-Clause',
    license_url: source.license_url ?? null,
    notes: 'Descriptions omitted (often quoted from vendor reports). "country" is the attributed origin as recorded by MISP Galaxy, not a VISI finding.',
    counts: {
      actors: actors.length,
      with_country: actors.filter((a) => a.country).length,
      with_attack_id: actors.filter((a) => a.attack_ids.length).length,
      with_victims: actors.filter((a) => a.victims.length).length,
      with_target_categories: actors.filter((a) => a.target_categories.length).length,
    },
  };

  return { actors, meta };
}

export async function latestCommit(pin) {
  const commits = await githubJson(`/repos/${pin.repo}/commits?per_page=1&path=${encodeURIComponent(pin.path)}`);
  const c = commits?.[0];

  if (!c?.sha) throw new Error('GitHub: no commits found for the galaxy file');

  return { sha: c.sha, date: c.commit?.committer?.date ?? c.commit?.author?.date ?? null };
}

async function main() {
  const opts = flags();
  const sources = readSources();
  const pin = sources.misp_galaxy;

  if (opts.check || opts.bump) {
    const latest = await latestCommit(pin);
    const newer = latest.sha !== pin.commit;

    reportCheck({ source: 'misp_galaxy', pinned: pin.commit, latest: latest.sha, latest_date: latest.date, newer });
    if (opts.bump && newer) {
      const url = `https://raw.githubusercontent.com/${pin.repo}/${latest.sha}/${pin.path}`;
      const buf = await fetchBytes(url);

      sources.misp_galaxy = {
        ...pin,
        commit: latest.sha,
        commit_date: latest.date,
        url,
        sha256: sha256(buf),
        license_url: `https://github.com/${pin.repo}/blob/${latest.sha}/LICENSE.md`,
        pinned: new Date().toISOString().slice(0, 10),
      };
      writeSources(sources);
      console.log(`pinned MISP Galaxy ${latest.sha} (${buf.length} bytes); review LICENSE.md at that commit`);
    }

    return;
  }

  const buf = opts.in ? readFileSync(opts.in) : await fetchBytes(pin.url);
  const hash = verifySha256(buf, pin.sha256, `MISP Galaxy ${pin.commit.slice(0, 8)}`);
  const out = transformGalaxy(JSON.parse(buf.toString('utf8')), { ...pin, sha256: hash, retrieved: new Date().toISOString() });
  const dir = opts.out ?? join(DATA_DIR, 'misp');
  const sizes = { 'actors.json': writeJson(join(dir, 'actors.json'), out.actors), 'meta.json': writeJson(join(dir, 'meta.json'), out.meta, { pretty: true }) };

  console.log(JSON.stringify({ source: 'misp_galaxy', commit: pin.commit, bytes_in: buf.length, counts: out.meta.counts, sizes }));
}

if (isMain(import.meta)) {
  main().catch((err) => {
    console.error(`error: ${err.message}`);
    process.exitCode = 1;
  });
}

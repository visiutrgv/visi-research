#!/usr/bin/env node
// MITRE ATT&CK Enterprise -> data/attack/*.json (compact, public).
//
//   node tools/data/attack.mjs            download the pinned release, verify sha256, write data/attack/
//   node tools/data/attack.mjs --in FILE  use a local copy of the pinned bundle (still sha256-checked)
//   node tools/data/attack.mjs --check    report whether a newer Enterprise release exists upstream
//   node tools/data/attack.mjs --bump     pin the newest release in tools/data/sources.json (for the weekly bump PR)
//
// Revoked and deprecated objects are dropped, and so is every relationship that
// touches one. Descriptions keep only their first paragraph with citations
// removed; procedure text on "uses" relationships is trimmed. ATT&CK text is
// reused under the ATT&CK terms of use, with the attribution in meta.json.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import {
  DATA_DIR, fetchBytes, redactEmails, fetchJson, firstParagraph, flags, isMain, plainMarkup, readSources, reportCheck,
  stripCitations, trimText, unlink, verifySha256, sha256, writeJson, writeSources,
} from './lib.mjs';

/** The wording the ATT&CK terms of use ask for, with the release year. */
export const attribution = (year) => `© ${year} The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.`;
export const DESCRIPTION_MAX = 800;
export const PROCEDURE_MAX = 280;

const extId = (o) => o.external_references?.find((r) => r.source_name === 'mitre-attack' && r.external_id)?.external_id ?? null;
const extUrl = (o) => o.external_references?.find((r) => r.source_name === 'mitre-attack')?.url ?? null;
const active = (o) => !o.revoked && !o.x_mitre_deprecated;
const desc = (o) => trimText(redactEmails(firstParagraph(o.description)), DESCRIPTION_MAX);
const aliasesOf = (list, name) => [...new Set((list ?? []).map((a) => String(a).trim()).filter((a) => a && a !== name))];
const byId = (a, b) => a.id.localeCompare(b.id, 'en', { numeric: true });

/** Version string compare: "20.1" < "20.10" < "21". */
export function newerVersion(a, b) {
  const pa = String(a).split('.').map(Number);
  const pb = String(b).split('.').map(Number);

  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);

    if (d) return d > 0;
  }

  return false;
}

/** STIX bundle -> {groups, software, techniques, tactics, campaigns, relationships, meta}. Pure. */
export function transformAttack(bundle, source = {}) {
  const objects = bundle.objects ?? [];
  const idOf = new Map(); // stix id -> ATT&CK id, for active objects only
  const filtered = { revoked: 0, deprecated: 0 };
  const keep = [];

  for (const o of objects) {
    if (o.revoked) filtered.revoked++;
    else if (o.x_mitre_deprecated) filtered.deprecated++;
    if (!active(o) || o.type === 'relationship') continue;
    keep.push(o);
    const id = extId(o);

    if (id) idOf.set(o.id, id);
  }

  const of = (type) => keep.filter((o) => o.type === type && extId(o));

  const matrix = keep.find((o) => o.type === 'x-mitre-matrix');
  const order = new Map((matrix?.tactic_refs ?? []).map((ref, i) => [ref, i]));
  const tactics = of('x-mitre-tactic')
    .map((o) => ({ id: extId(o), name: o.name, shortname: o.x_mitre_shortname, order: order.get(o.id) ?? 99, description: desc(o), url: extUrl(o) }))
    .sort((a, b) => a.order - b.order || byId(a, b));

  const techniques = of('attack-pattern')
    .map((o) => {
      const id = extId(o);
      const sub = Boolean(o.x_mitre_is_subtechnique);

      return {
        id,
        name: o.name,
        tactics: (o.kill_chain_phases ?? []).filter((k) => k.kill_chain_name === 'mitre-attack').map((k) => k.phase_name),
        platforms: o.x_mitre_platforms ?? [],
        ...(sub ? { parent: id.split('.')[0] } : {}),
        description: desc(o),
        url: extUrl(o),
      };
    })
    .sort(byId);

  const groups = of('intrusion-set')
    .map((o) => ({ id: extId(o), name: o.name, aliases: aliasesOf(o.aliases, o.name), description: desc(o), url: extUrl(o), created: o.created?.slice(0, 10), modified: o.modified?.slice(0, 10) }))
    .sort(byId);

  const software = [...of('malware'), ...of('tool')]
    .map((o) => ({ id: extId(o), name: o.name, type: o.type, aliases: aliasesOf(o.x_mitre_aliases, o.name), platforms: o.x_mitre_platforms ?? [], description: desc(o), url: extUrl(o) }))
    .sort(byId);

  const campaigns = of('campaign')
    .map((o) => ({
      id: extId(o),
      name: o.name,
      aliases: aliasesOf(o.aliases, o.name),
      first_seen: o.first_seen?.slice(0, 10) ?? null,
      last_seen: o.last_seen?.slice(0, 10) ?? null,
      description: desc(o),
      url: extUrl(o),
    }))
    .sort(byId);

  // Relationships: active, both ends active and with ATT&CK ids.
  const relationships = [];
  const seen = new Set();

  for (const r of objects) {
    if (r.type !== 'relationship' || !active(r)) continue;
    if (r.relationship_type !== 'uses' && r.relationship_type !== 'attributed-to') continue;
    const from = idOf.get(r.source_ref);
    const to = idOf.get(r.target_ref);

    if (!from || !to) continue;
    // Keep group/campaign/software -> technique, group/campaign -> software, campaign -> group.
    if (!/^[GCS]\d/.test(from) || !/^(T|S|G)\d/.test(to)) continue;
    if (from.startsWith('S') && !to.startsWith('T')) continue;
    const key = `${from}|${r.relationship_type}|${to}`;

    if (seen.has(key)) continue;
    seen.add(key);
    const rec = { from, rel: r.relationship_type, to };
    // Procedure text only where it says how a group or campaign used a technique.
    const text = /^[GC]/.test(from) && to.startsWith('T') ? trimText(redactEmails(plainMarkup(unlink(stripCitations(r.description)))), PROCEDURE_MAX) : '';

    if (text) rec.procedure = text;
    relationships.push(rec);
  }
  relationships.sort((a, b) => a.from.localeCompare(b.from, 'en', { numeric: true }) || a.to.localeCompare(b.to, 'en', { numeric: true }));

  const collection = objects.find((o) => o.type === 'x-mitre-collection');
  const count = (pred) => relationships.filter(pred).length;
  const meta = {
    source: 'MITRE ATT&CK Enterprise',
    version: collection?.x_mitre_version ?? source.version ?? null,
    modified: collection?.modified ?? null,
    url: source.url ?? null,
    sha256: source.sha256 ?? null,
    retrieved: source.retrieved ?? null,
    attribution: attribution(String(collection?.modified ?? source.released ?? new Date().toISOString()).slice(0, 4)),
    markup: 'Plain text: ATT&CK <code> markup is turned into `backticks` and other tags are removed. Escape text when rendering.',
    terms: 'https://attack.mitre.org/resources/legal-and-branding/terms-of-use/',
    notes: `Revoked and deprecated objects removed. Descriptions are the first paragraph (max ${DESCRIPTION_MAX} chars) without citations; procedure text max ${PROCEDURE_MAX} chars.`,
    filtered,
    counts: {
      tactics: tactics.length,
      techniques: techniques.length,
      subtechniques: techniques.filter((t) => t.parent).length,
      groups: groups.length,
      software: software.length,
      campaigns: campaigns.length,
      relationships: relationships.length,
      group_technique: count((r) => r.from.startsWith('G') && r.to.startsWith('T')),
      group_software: count((r) => r.from.startsWith('G') && r.to.startsWith('S')),
      software_technique: count((r) => r.from.startsWith('S')),
      campaign_technique: count((r) => r.from.startsWith('C') && r.to.startsWith('T')),
      campaign_software: count((r) => r.from.startsWith('C') && r.to.startsWith('S')),
      campaign_group: count((r) => r.rel === 'attributed-to'),
    },
  };

  return { groups, software, techniques, tactics, campaigns, relationships, meta };
}

export function writeAttack(out, dir = join(DATA_DIR, 'attack')) {
  const sizes = {};

  for (const name of ['groups', 'software', 'techniques', 'tactics', 'campaigns', 'relationships']) {
    sizes[`${name}.json`] = writeJson(join(dir, `${name}.json`), out[name]);
  }
  sizes['meta.json'] = writeJson(join(dir, 'meta.json'), out.meta, { pretty: true });

  return sizes;
}

const tagUrl = (v) => `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v${v}/enterprise-attack/enterprise-attack-${v}.json`;

export async function latestEnterprise(indexUrl) {
  const index = await fetchJson(indexUrl);
  const col = index.collections?.find((c) => /^enterprise att&ck$/i.test(c.name)) ?? index.collections?.find((c) => /enterprise/i.test(c.name));
  const versions = (col?.versions ?? []).map((v) => v.version).filter(Boolean);

  if (!versions.length) throw new Error('ATT&CK index.json: no Enterprise versions found');

  return versions.reduce((best, v) => (newerVersion(v, best) ? v : best));
}

async function main() {
  const opts = flags();
  const sources = readSources();
  const pin = sources.attack;

  if (opts.check || opts.bump) {
    const latest = await latestEnterprise(pin.index_url);
    const newer = newerVersion(latest, pin.version);

    reportCheck({ source: 'attack', pinned: pin.version, latest, newer });
    if (opts.bump && newer) {
      const url = tagUrl(latest);
      const buf = await fetchBytes(url);

      sources.attack = { ...pin, version: latest, tag: `v${latest}`, url, sha256: sha256(buf), pinned: new Date().toISOString().slice(0, 10) };
      writeSources(sources);
      console.log(`pinned ATT&CK ${latest} (${buf.length} bytes)`);
    }

    return;
  }

  const buf = opts.in ? readFileSync(opts.in) : await fetchBytes(pin.url);
  const hash = verifySha256(buf, pin.sha256, `ATT&CK ${pin.version}`);
  const bundle = JSON.parse(buf.toString('utf8'));
  const out = transformAttack(bundle, { version: pin.version, url: pin.url, sha256: hash, retrieved: new Date().toISOString() });

  if (out.meta.version !== pin.version) throw new Error(`bundle says version ${out.meta.version}, pinned ${pin.version}`);
  const sizes = writeAttack(out, opts.out ?? join(DATA_DIR, 'attack'));

  console.log(JSON.stringify({ source: 'attack', version: out.meta.version, bytes_in: buf.length, counts: out.meta.counts, filtered: out.meta.filtered, sizes }));
}

if (isMain(import.meta)) {
  main().catch((err) => {
    console.error(`error: ${err.message}`);
    process.exitCode = 1;
  });
}

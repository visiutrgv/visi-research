#!/usr/bin/env node
// CISA Known Exploited Vulnerabilities -> data/kev/kev.json.
//
//   node tools/data/kev.mjs            download the live catalog and write data/kev/kev.json
//   node tools/data/kev.mjs --in FILE  use a local copy
//   node tools/data/kev.mjs --check    report whether CISA published a newer catalogVersion than ours
//
// KEV is a live daily feed, so it is not pinned. Each run records the
// catalogVersion, release date and sha256 of what it read, and checks that the
// entry count matches the catalog's own "count".

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { DATA_DIR, fetchBytes, fetchJson, flags, isMain, readJsonIf, readSources, reportCheck, sha256 } from './lib.mjs';

const KEV_FILE = join(DATA_DIR, 'kev', 'kev.json');

/** CISA feed -> {meta..., vulnerabilities: [...]}, newest first. Pure. */
export function transformKev(feed, source = {}) {
  const vulns = (feed.vulnerabilities ?? [])
    .filter((v) => /^CVE-\d{4}-\d{4,}$/.test(v.cveID ?? ''))
    .map((v) => ({
      cve: v.cveID,
      vendor: v.vendorProject ?? null,
      product: v.product ?? null,
      name: v.vulnerabilityName ?? null,
      added: v.dateAdded ?? null,
      due: v.dueDate ?? null,
      ransomware: v.knownRansomwareCampaignUse === 'Known',
      cwes: Array.isArray(v.cwes) ? v.cwes : [],
      description: v.shortDescription ?? null,
      action: v.requiredAction ?? null,
    }))
    .sort((a, b) => (b.added ?? '').localeCompare(a.added ?? '') || b.cve.localeCompare(a.cve, 'en', { numeric: true }));

  if (Number.isFinite(feed.count) && feed.count !== vulns.length) {
    throw new Error(`KEV: catalog says count=${feed.count} but ${vulns.length} valid entries were read`);
  }

  return {
    source: 'CISA Known Exploited Vulnerabilities catalog',
    url: source.url ?? null,
    catalog_version: feed.catalogVersion ?? null,
    date_released: feed.dateReleased ?? null,
    sha256: source.sha256 ?? null,
    retrieved: source.retrieved ?? null,
    terms: 'U.S. Government work; public domain in the U.S.',
    count: vulns.length,
    ransomware_known: vulns.filter((v) => v.ransomware).length,
    vulnerabilities: vulns,
  };
}

async function main() {
  const opts = flags();
  const pin = readSources().kev;

  if (opts.check) {
    const feed = await fetchJson(pin.url);
    const ours = readJsonIf(KEV_FILE)?.catalog_version ?? null;
    const latest = feed.catalogVersion ?? null;

    reportCheck({ source: 'kev', pinned: ours, latest, newer: Boolean(latest && latest !== ours) });

    return;
  }

  const buf = opts.in ? readFileSync(opts.in) : await fetchBytes(pin.url);
  const out = transformKev(JSON.parse(buf.toString('utf8')), { url: pin.url, sha256: sha256(buf), retrieved: new Date().toISOString() });
  const { vulnerabilities, ...head } = out;
  // Header keys on their own lines, then one CVE per line.
  const text = `{\n${Object.entries(head).map(([k, v]) => `${JSON.stringify(k)}: ${JSON.stringify(v)}`).join(',\n')},\n"vulnerabilities": [\n${vulnerabilities.map((v) => JSON.stringify(v)).join(',\n')}\n]\n}\n`;
  const file = opts.out ? join(opts.out, 'kev.json') : KEV_FILE;

  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, text);

  console.log(JSON.stringify({ source: 'kev', catalog_version: out.catalog_version, date_released: out.date_released, count: out.count, ransomware_known: out.ransomware_known, bytes: Buffer.byteLength(text) }));
}

if (isMain(import.meta)) {
  main().catch((err) => {
    console.error(`error: ${err.message}`);
    process.exitCode = 1;
  });
}

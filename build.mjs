#!/usr/bin/env node
// Builds research.visiutrgv.org into a folder of static HTML.
//
//   node build.mjs --detections ../visi-detections --evidence evidence \
//     [--history history.json] [--upstream-state upstream-state.json] --out dist
//
// Only --detections is required. Missing evidence, history or upstream state
// shows on the pages as "not run yet" rather than failing the build.

import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { layout, resetIds } from './src/layout.mjs';
import { loadSite } from './src/load.mjs';
import { baselinePage, detectionsPage, homePage, licensePage, methodologyPage, notFoundPage, replayPage, rulePage } from './src/pages.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const PUBLIC = join(HERE, 'public');
const DEFAULT_ZIRCOLITE = 'b5e15df09eb0e1eb9d812b36a11a8ecef97817e3';
const BUILD_MARKER = '.visi-research-build';

/** The Zircolite commit CI pins, read from the detections workflow so the two never drift. */
function zircoliteSha(detections) {
  try {
    const wf = readFileSync(join(detections, '.github', 'workflows', 'detections.yml'), 'utf8');
    const m = /ZIRCOLITE_SHA:\s*([0-9a-f]{40})/.exec(wf);

    return m ? m[1] : DEFAULT_ZIRCOLITE;
  } catch {
    return DEFAULT_ZIRCOLITE;
  }
}

const hashOf = (path) => createHash('sha256').update(readFileSync(path)).digest('hex').slice(0, 10);

export function build({ detections, evidence = null, history = null, upstreamState = null, out }) {
  const resolveOpt = (p) => (p ? resolve(p) : null);
  const optional = (p, label, warnings) => {
    if (p && !existsSync(p)) {
      warnings.push(`${label} ${p} not found; building without it`);

      return null;
    }

    return p;
  };
  const early = [];
  const site = loadSite({
    detections: resolve(detections),
    evidence: optional(resolveOpt(evidence), '--evidence', early),
    history: optional(resolveOpt(history), '--history', early),
    upstreamState: optional(resolveOpt(upstreamState), '--upstream-state', early),
  });

  site.warnings.unshift(...early);
  site.zircoliteSha = zircoliteSha(resolve(detections));

  const dist = resolve(out);
  const inside = (child, parent) => {
    const rel = relative(parent, child);

    return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
  };

  // The output folder is emptied first, so never let it be this repo, the checkout, a folder holding either,
  // or a folder holding one of the inputs.
  if (inside(HERE, dist) || inside(resolve(detections), dist) || existsSync(join(dist, '.git'))) {
    throw new Error(`--out ${out}: refusing to empty a folder that holds a repository`);
  }
  for (const [flag, p] of [['--evidence', evidence], ['--history', history], ['--upstream-state', upstreamState]]) {
    if (p && inside(resolve(p), dist)) throw new Error(`--out ${out}: refusing to empty a folder that holds ${flag} ${p}`);
  }
  // Only empty a folder this build made: missing, empty, or carrying the marker it writes.
  if (existsSync(dist)) {
    let entries;

    try {
      entries = readdirSync(dist);
    } catch {
      throw new Error(`--out ${out}: refusing to empty something that is not a folder`);
    }
    if (entries.length && !entries.includes(BUILD_MARKER)) {
      throw new Error(`--out ${out}: refusing to empty a folder this build did not make (no ${BUILD_MARKER}); pick an empty or new folder`);
    }
  }

  rmSync(dist, { recursive: true, force: true });
  mkdirSync(dist, { recursive: true });
  writeFileSync(join(dist, BUILD_MARKER), 'Written by visi-research build.mjs. The build empties this folder on every run.\n');
  cpSync(PUBLIC, dist, { recursive: true });

  const assets = {
    css: `/site.css?v=${hashOf(join(PUBLIC, 'site.css'))}`,
    js: `/site.js?v=${hashOf(join(PUBLIC, 'site.js'))}`,
    theme: `/theme.js?v=${hashOf(join(PUBLIC, 'theme.js'))}`,
  };
  const pages = [];
  const write = (path, page) => {
    resetIds();

    const file = join(dist, path);

    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, layout({ ...page, assets }));
    pages.push(path.replaceAll('\\', '/'));
  };

  // The replay output the pages were built from, served next to them so a reader can check the numbers.
  if (site.summary || site.rules.some((r) => r.evidence)) {
    mkdirSync(join(dist, 'evidence'), { recursive: true });
    if (site.summary) writeFileSync(join(dist, 'evidence', 'summary.json'), `${JSON.stringify(site.summary, null, 1)}\n`);
    for (const r of site.rules) {
      if (r.evidence) writeFileSync(join(dist, 'evidence', `${r.slug}.json`), `${JSON.stringify(r.evidence, null, 1)}\n`);
    }
  }

  write('index.html', { title: null, current: '/', body: homePage(site), description: 'Linux detection rules from VISI, each with the recorded attack it should catch, the benign activity it was tested against, and one command to rerun it.' });
  write('detections/index.html', { title: 'Detections', current: '/detections/', body: detectionsPage(site) });

  for (const r of site.rules) {
    write(`detections/${r.slug}/index.html`, {
      title: String(r.rule.title ?? r.slug),
      current: '/detections/',
      body: rulePage(site, r),
      description: String(r.rule.description ?? '').replace(/\s+/g, ' ').trim().slice(0, 200) || null,
    });
  }

  write('baseline/index.html', { title: 'Benign baseline', current: '/baseline/', body: baselinePage(site) });
  write('replay/index.html', { title: 'Rerun it', current: '/replay/', body: replayPage(site) });
  write('methodology/index.html', { title: 'Methodology', current: '/methodology/', body: methodologyPage(site) });
  write('license/index.html', { title: 'License', current: null, body: licensePage(site) });
  write('404.html', { title: 'Page not found', current: null, body: notFoundPage(site) });

  return { pages, warnings: site.warnings, rules: site.rules.map((r) => r.slug) };
}

function main() {
  const { values } = parseArgs({
    options: {
      detections: { type: 'string' },
      evidence: { type: 'string' },
      history: { type: 'string' },
      'upstream-state': { type: 'string' },
      out: { type: 'string', default: 'dist' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  if (values.help || !values.detections) {
    console.error('usage: node build.mjs --detections <visi-detections checkout> [--evidence DIR] [--history history.json] [--upstream-state upstream-state.json] [--out dist]');

    return values.help ? 0 : 2;
  }

  const result = build({
    detections: values.detections,
    evidence: values.evidence,
    history: values.history,
    upstreamState: values['upstream-state'],
    out: values.out,
  });

  for (const w of result.warnings) console.warn(`warning: ${w}`);
  console.log(`built ${result.pages.length} pages (${result.rules.length} rules) into ${values.out}`);

  return 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = main();
  } catch (e) {
    console.error(`build failed: ${e.message}`);
    process.exitCode = 1;
  }
}

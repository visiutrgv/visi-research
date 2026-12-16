#!/usr/bin/env node
// Builds VISI Research (visiutrgv.org/research/) into a folder of static HTML.
//
//   node build.mjs --detections ../visi-detections --evidence evidence \
//     [--history history.json] [--upstream-state upstream-state.json] \
//     [--ti ../visi] [--base /research/] --out dist
//
// Only --detections is required. Missing evidence, history or upstream state
// shows on the pages as "not run yet" rather than failing the build; without
// --ti (a checkout of dsuyu1/visi) the threat intelligence pages say so.

import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { configureSections, layout, resetIds } from './src/layout.mjs';
import { loadSite } from './src/load.mjs';
import { baselinePage, detectionsPage, evidenceSource, homePage, licensePage, methodologyPage, notFoundPage, posts, recentPosts, replayPage, reportPage, rulePage, tiPage } from './src/pages.mjs';
import { loadTi } from './src/ti.mjs';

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

export function build({ detections, evidence = null, history = null, upstreamState = null, ti: tiDir = null, out, base: baseOpt = '/', origin = 'https://visiutrgv.org', now = new Date() }) {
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

  const ti = loadTi(optional(resolveOpt(tiDir), '--ti', site.warnings));

  site.warnings.push(...ti.warnings);
  site.zircoliteSha = zircoliteSha(resolve(detections));
  // What produced the published replay (sigma_test.py's source block), for the replay page.
  site.pin = evidenceSource(site, {});
  // Highlighted reports join the shared navigation once the first one exists.
  configureSections({ reports: ti.reports.length > 0 });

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
  for (const [flag, p] of [['--evidence', evidence], ['--history', history], ['--upstream-state', upstreamState], ['--ti', tiDir]]) {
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

  const base = normalizeBase(baseOpt);
  rmSync(dist, { recursive: true, force: true });
  mkdirSync(dist, { recursive: true });
  writeFileSync(join(dist, BUILD_MARKER), 'Written by visi-research build.mjs. The build empties this folder on every run.\n');
  cpSync(PUBLIC, dist, { recursive: true });
  const css = join(dist, 'site.css');
  writeFileSync(css, readFileSync(css, 'utf8').replaceAll('url("/', `url("${base}`));

  const assets = {
    base,
    css: `/site.css?v=${hashOf(join(PUBLIC, 'site.css'))}`,
    js: `/site.js?v=${hashOf(join(PUBLIC, 'site.js'))}`,
  };
  const list = posts(site, ti);
  const recent = recentPosts(list);
  const pages = [];
  const write = (path, page) => {
    resetIds();

    const file = join(dist, path);
    const public_ = path === '404.html' ? null : `${origin}${base}${path.replace(/index\.html$/, '')}`;

    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, withBase(layout({ ...page, assets, recent, url: public_, year: now.getUTCFullYear() }), base));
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

  // The VISI score versions the threat intelligence pages explain, as read (see src/score.mjs).
  writeFileSync(join(dist, 'visi-score.json'), `${JSON.stringify(ti.score, null, 2)}\n`);

  write('index.html', { title: null, current: '/', body: homePage(site, ti, list), description: 'Threat research and detections from VISI, a Texas nonprofit: detection rules with their test evidence, daily indicators of compromise and weekly threat reports.' });
  write('detections/index.html', { title: 'Detections', current: '/detections/', body: detectionsPage(site) });

  for (const r of site.rules) {
    write(`detections/${r.slug}/index.html`, {
      title: String(r.rule.title ?? r.slug),
      current: '/detections/',
      body: rulePage(site, r),
      description: String(r.rule.description ?? '').replace(/\s+/g, ' ').trim().slice(0, 200) || null,
    });
  }

  write('threat-intelligence/index.html', {
    title: 'Threat Intelligence',
    current: '/threat-intelligence/',
    body: tiPage(ti),
    description: 'Daily indicators of compromise and analyst reports from VISI, collected and reviewed in OpenCTI. TLP:CLEAR, free to share.',
  });
  for (const r of ti.reports) {
    write(`threat-intelligence/${r.slug}/index.html`, { title: r.title, current: '/threat-intelligence/', body: reportPage(ti, r, list), description: r.description || null });
  }

  write('baseline/index.html', { title: 'Benign baseline', current: '/baseline/', body: baselinePage(site) });
  write('replay/index.html', { title: 'Rerun it', current: '/replay/', body: replayPage(site) });
  write('methodology/index.html', { title: 'Methodology', current: '/methodology/', body: methodologyPage(site) });
  write('license/index.html', { title: 'License', current: null, body: licensePage(site) });
  write('404.html', { title: 'Page not found', current: null, body: notFoundPage(site) });

  return { pages, warnings: site.warnings, rules: site.rules.map((r) => r.slug), ti: { loaded: ti.loaded, digests: ti.digests.length, weeks: ti.weeks.length, reports: ti.reports.map((r) => r.slug) } };
}

/** '/research' or 'research/' -> '/research/'; '' or '/' -> '/'. */
export function normalizeBase(b) {
  const parts = String(b ?? '/').split('/').filter(Boolean);

  if (parts.some((p) => !/^[A-Za-z0-9._-]+$/.test(p) || p === '..' || p === '.')) throw new Error(`--base ${b}: use a plain path such as /research/`);

  return parts.length ? `/${parts.join('/')}/` : '/';
}

/** Pages are written with root-absolute links; served under a path, every one gets that path in front. */
export function withBase(html, base) {
  if (base === '/') return html;

  return html.replace(/\b(href|src|action)="\/(?!\/)/g, `$1="${base}`);
}

function main() {
  const { values } = parseArgs({
    options: {
      detections: { type: 'string' },
      evidence: { type: 'string' },
      history: { type: 'string' },
      'upstream-state': { type: 'string' },
      ti: { type: 'string' },
      out: { type: 'string', default: 'dist' },
      base: { type: 'string', default: '/' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  if (values.help || !values.detections) {
    console.error('usage: node build.mjs --detections <visi-detections checkout> [--evidence DIR] [--history history.json] [--upstream-state upstream-state.json] [--ti <dsuyu1/visi checkout>] [--out dist] [--base /research/]');

    return values.help ? 0 : 2;
  }

  // A --ti folder that isn't there would quietly build a site with no threat
  // intelligence (the page says "not loaded"); on the command line that's a mistake.
  if (values.ti && !existsSync(resolve(values.ti))) {
    console.error(`build failed: --ti ${values.ti} not found`);

    return 1;
  }

  const result = build({
    detections: values.detections,
    evidence: values.evidence,
    history: values.history,
    upstreamState: values['upstream-state'],
    ti: values.ti,
    out: values.out,
    base: values.base,
  });

  for (const w of result.warnings) console.warn(`warning: ${w}`);
  const n = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

  console.log(`built ${n(result.pages.length, 'page')} (${n(result.rules.length, 'rule')}, ${result.ti.loaded ? `${n(result.ti.digests, 'digest')}, ${n(result.ti.weeks, 'weekly report')}, ${n(result.ti.reports.length, 'highlighted report')}` : 'no threat intelligence'}) into ${values.out}`);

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

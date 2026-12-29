#!/usr/bin/env node
// Builds VISI Research (visiutrgv.org/research/) into a folder of static HTML.
//
//   node build.mjs --detections ../visi-detections --evidence evidence \
//     [--history history.json] [--upstream-state upstream-state.json] \
//     [--fuzzing fuzzing-upstream.yml] [--ti ../visi] [--intel data] [--geo countries-110m.json] [--base /research/] --out dist
//
// Only --detections is required. Missing evidence, history or upstream state
// shows on the pages as "not run yet" rather than failing the build; without
// --ti (a checkout of dsuyu1/visi) the Reports and feeds page (/reports/) says so.
// Without --intel (this repo's data/ folder) no Threat library pages (/library/)
// are built and the section is left out of the navigation; likewise the Malware sandbox
// (/sandbox/) without --ti's _data/sandbox_weekly.json or sandbox_samples.json. --geo defaults to
// world-atlas's countries-110m.json; without it the library pages skip the map.
//
// Both sections used to live elsewhere (/threat-intelligence/ and /intel/); every
// page under the new paths gets a redirect stub at its old path, so old links work.

import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { configureSections, LAPIN, LAPIN_LABEL, layout, LIBRARY, LIBRARY_LABEL, MOVED, REPORTS, REPORTS_LABEL, resetIds, SANDBOX } from './src/layout.mjs';
import { esc } from './src/html.mjs';
import { loadSite } from './src/load.mjs';
import { baselinePage, detectionsPage, evidenceSource, homePage, licensePage, methodologyPage, notFoundPage, posts, recentPosts, replayPage, reportPage, rulePage, searchPage, tiPage, tiItemPage, upstreamWork } from './src/pages.mjs';
import { loadTi } from './src/ti.mjs';
import { sandboxPages } from './src/sandbox.mjs';
import { lapinPage } from './src/lapin.mjs';
import { searchJson } from './src/search.mjs';
import { isTechId, loadIntel, slimIndex } from './src/intel.mjs';
import { actorPage, actorsPage, countriesPage, countryPage, intelHomePage, kevPage, matrixPage, queryPage, sectorPage, sectorsPage, techniquePage } from './src/intel-pages.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const PUBLIC = join(HERE, 'public');
// Pages with no canonical address and no place in the sitemap.
const UNLISTED = new Set(['404.html', 'search/index.html']);
const GSAP = createRequire(import.meta.url).resolve('gsap/dist/gsap.min.js');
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

const hashOfText = (text) => createHash('sha256').update(text).digest('hex').slice(0, 10);
const hashOf = (path) => hashOfText(readFileSync(path));

/** world-atlas's countries-110m.json as installed, or null. */
function defaultGeo() {
  try {
    return createRequire(import.meta.url).resolve('world-atlas/countries-110m.json');
  } catch {
    return null;
  }
}

/** The map topology and the world-atlas version it came from, or nulls and a warning. */
function loadGeo(path, warnings) {
  if (path === false) return { topo: null, version: null };

  const file = path ?? defaultGeo();

  if (!file) {
    warnings.push('world-atlas is not installed and no --geo was given; the intel map is left out');

    return { topo: null, version: null };
  }
  try {
    const topo = JSON.parse(readFileSync(file, 'utf8'));
    let version = null;

    try {
      const pkg = JSON.parse(readFileSync(join(dirname(file), 'package.json'), 'utf8'));

      if (pkg.name === 'world-atlas' && /^[\d.]+$/.test(String(pkg.version))) version = pkg.version;
    } catch {
      // A hand-made topology (the tests) has no package.json next to it.
    }

    return { topo, version };
  } catch (e) {
    warnings.push(`--geo ${file}: not readable (${e.message.split('\n')[0]}); the intel map is left out`);

    return { topo: null, version: null };
  }
}

export function build({ detections, evidence = null, history = null, upstreamState = null, fuzzing = null, ti: tiDir = null, intel: intelDir = null, geo: geoFile = null, out, base: baseOpt = '/', origin = 'https://visiutrgv.org', now = new Date() }) {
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
    fuzzing: optional(resolveOpt(fuzzing), '--fuzzing', early),
  });

  site.warnings.unshift(...early);

  const ti = loadTi(optional(resolveOpt(tiDir), '--ti', site.warnings));

  site.warnings.push(...ti.warnings);

  // Intel: data/ from this repo. A fixture throws here and stops the build.
  if (!intelDir) site.warnings.push('no --intel: intel pages not built');
  const intel = loadIntel(optional(resolveOpt(intelDir), '--intel', site.warnings), { rules: site.rules });

  site.warnings.push(...intel.warnings);
  if (intel.loaded) {
    const geo = loadGeo(geoFile ? optional(resolveOpt(geoFile), '--geo', site.warnings) ?? false : null, site.warnings);

    intel.geo = geo.topo;
    intel.geoVersion = geo.version;
  }
  site.zircoliteSha = zircoliteSha(resolve(detections));
  // What produced the published replay (sigma_test.py's source block), for the replay page.
  site.pin = evidenceSource(site, {});
  // The Threat library and the Malware sandbox join the shared navigation when their data was loaded.
  configureSections({ intel: intel.loaded, sandbox: Boolean(ti.sandbox || ti.samples) });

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
  for (const [flag, p] of [['--evidence', evidence], ['--history', history], ['--upstream-state', upstreamState], ['--fuzzing', fuzzing], ['--ti', tiDir], ['--intel', intelDir], ['--geo', geoFile]]) {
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
    // Page-specific scripts (layout's extraJs), cache-busted the same way as site.js.
    extra: Object.fromEntries(
      readdirSync(PUBLIC)
        .filter((f) => f.endsWith('.js') && f !== 'site.js')
        .map((f) => [f.replace(/\.js$/, ''), `/${f}?v=${hashOf(join(PUBLIC, f))}`]),
    ),
  };
  const list = posts(site, ti);
  // The site search: its index, and GSAP for the search bubble's motion (public/search.js loads both).
  const index = searchJson({ site, ti, intel, list });

  writeFileSync(join(dist, 'search.json'), index);
  mkdirSync(join(dist, 'vendor'), { recursive: true });
  cpSync(GSAP, join(dist, 'vendor', 'gsap.min.js'));
  // On visiutrgv.org the search finds the main site's pages too, from the list that site publishes.
  assets.search = { js: assets.extra.search, css: `/search.css?v=${hashOf(join(PUBLIC, 'search.css'))}`, index: `search.json?v=${hashOfText(index)}${base === '/' ? '' : ' /search.json'}`, gsap: `vendor/gsap.min.js?v=${hashOf(GSAP)}` };
  const recent = recentPosts(list);
  const pages = [];
  const write = (path, page) => {
    resetIds();

    const file = join(dist, path);
    const public_ = UNLISTED.has(path) ? null : `${origin}${base}${path.replace(/index\.html$/, '')}`;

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
      body: rulePage(site, r, intel.loaded ? intel : null, new Set((ti.samples?.samples ?? []).map((s) => s.sha256))),
      description: String(r.rule.description ?? '').replace(/\s+/g, ' ').trim().slice(0, 200) || null,
    });
  }

  write('reports/index.html', {
    title: REPORTS_LABEL,
    current: REPORTS,
    body: tiPage(ti),
    description: 'Daily indicators of compromise and analyst reports from VISI, collected and reviewed in OpenCTI. TLP:CLEAR, free to share.',
  });
  for (const d of ti.digests) {
    write(`reports/digests/${d.date}/index.html`, { title: d.title, current: '/reports/', body: tiItemPage(ti, d, 'digest'), description: d.summary ? d.summary.slice(0, 200) : null });
  }
  for (const w of ti.weeks) {
    write(`reports/weekly/${w.date}/index.html`, { title: w.title, current: '/reports/', body: tiItemPage(ti, w, 'weekly'), description: w.summary ? w.summary.slice(0, 200) : null });
  }
  for (const r of ti.reports) {
    write(`reports/${r.slug}/index.html`, { title: r.title, current: REPORTS, body: reportPage(ti, r, list), description: r.description || null });
  }

  // The Malware sandbox: the overview, a page per detonated sample and the indicator downloads (src/sandbox.mjs).
  for (const p of sandboxPages(ti.sandbox, ti.samples, { rules: site.rules, techName: (id) => site.attackNames?.[id] ?? intel.techById?.get(id)?.name ?? '' })) {
    if ('content' in p) {
      mkdirSync(dirname(join(dist, p.path)), { recursive: true });
      writeFileSync(join(dist, p.path), p.content);
    } else {
      write(p.path, { title: p.title, current: SANDBOX, body: p.body, description: p.description });
    }
  }

  const intelOut = { loaded: intel.loaded, actors: 0, countries: 0, sectors: 0, techniquePages: 0 };

  if (intel.loaded) {
    // The slim JSON first: the overview page shows its sizes.
    const data = slimIndex(intel, { now });
    const files = {};

    mkdirSync(join(dist, 'library', 'data'), { recursive: true });
    for (const [name, text] of Object.entries(data)) {
      writeFileSync(join(dist, 'library', 'data', name), text);
      files[name] = Buffer.byteLength(text);
    }

    write('library/index.html', { title: LIBRARY_LABEL, current: LIBRARY, body: intelHomePage(intel, { files }), description: 'Threat actors, the countries and sectors VISI evidence shows them targeting, and their ATT&CK techniques.' });
    write('library/actors/index.html', { title: 'Threat actors', current: LIBRARY, body: actorsPage(intel), description: 'Threat actor groups named in ATT&CK, MISP Galaxy and VISI evidence, with their techniques and targets.' });
    for (const a of intel.actors) {
      write(`library/actors/${a.id}/index.html`, { title: String(a.name), current: LIBRARY, body: actorPage(intel, a), description: `${a.name}: techniques, targets in VISI evidence and related detections.` });
      intelOut.actors++;
    }
    write('library/countries/index.html', { title: 'Countries', current: LIBRARY, body: countriesPage(intel), description: 'Where VISI evidence shows targeting, and where public sources attribute threat actors.' });
    for (const c of intel.countries) {
      write(`library/countries/${c.iso2.toLowerCase()}/index.html`, { title: c.name, current: LIBRARY, body: countryPage(intel, c), description: `Threat actors and malware VISI evidence shows targeting ${c.name}.` });
      intelOut.countries++;
    }
    write('library/sectors/index.html', { title: 'Sectors', current: LIBRARY, body: sectorsPage(intel), description: 'Industries VISI evidence shows as targeted, from Education to Finance.' });
    for (const s of intel.sectors) {
      write(`library/sectors/${s.slug}/index.html`, { title: s.name, current: LIBRARY, body: sectorPage(intel, s), description: `Threat actors and malware VISI evidence shows targeting the ${s.name} sector.` });
      intelOut.sectors++;
    }

    // Part 2: the ATT&CK matrix and technique pages, KEV and the query console. These load intel.js.
    const scripts = ['intel-query', 'intel'];

    write('library/attack/index.html', { title: 'ATT&CK matrix', current: LIBRARY, body: matrixPage(intel), extraJs: [...scripts, 'matrix'], description: 'ATT&CK Enterprise techniques by tactic, shaded by how many groups use each one and by VISI detection coverage.' });
    for (const id of [...intel.techPages].sort()) {
      const t = intel.techById.get(id);

      if (!t || !isTechId(id)) {
        site.warnings.push(`technique ${JSON.stringify(String(id)).slice(0, 20)} has no usable id, no page`);
        continue;
      }
      write(`library/attack/${id}/index.html`, { title: `${t.name} (${id})`, current: LIBRARY, body: techniquePage(intel, t), description: `${id} ${t.name}: the groups that use it, how, and the VISI detections that cover it.` });
      intelOut.techniquePages++;
    }
    write('library/kev/index.html', { title: 'Known exploited vulnerabilities', current: LIBRARY, body: kevPage(intel, { now, files }), extraJs: scripts, description: "CISA's Known Exploited Vulnerabilities catalog, searchable, with the threat actors VISI evidence ties to each CVE." });
    write('library/query/index.html', { title: 'Query', current: LIBRARY, body: queryPage(intel, { files }), extraJs: scripts, description: 'A small query language over the threat library data: actors, techniques, countries, sectors and KEV.' });
  }

  write('lapin/index.html', { title: LAPIN_LABEL, current: LAPIN, body: lapinPage(ti.lapin ?? undefined, { fixes: upstreamWork(site, ['fuzzing']) }), description: 'VISI Lapin, the fuzzing lab where VISI members test open-source software for security bugs and report what they find privately.' });
  write('baseline/index.html', { title: 'Benign baseline', current: '/methodology/', body: baselinePage(site) });
  write('replay/index.html', { title: 'Rerun it', current: '/methodology/', body: replayPage(site) });
  write('methodology/index.html', { title: 'How we test', current: '/methodology/', body: methodologyPage(site) });
  write('license/index.html', { title: 'License', current: null, body: licensePage(site, intel.loaded ? intel : null) });
  write('search/index.html', { title: 'Search', current: null, noindex: true, body: searchPage() });
  write('404.html', { title: 'Page not found', current: null, body: notFoundPage(site) });

  // Old addresses: a stub at /threat-intelligence/... and /intel/... for every page now under
  // /reports/ and /library/. Not pages: left out of the page list and the sitemap.
  const redirects = [];

  for (const path of pages) {
    const moved = MOVED.find((m) => path.startsWith(m.to));

    if (!moved) continue;
    const old = moved.from + path.slice(moved.to.length);
    const target = `${base}${path.replace(/index\.html$/, '')}`;

    mkdirSync(dirname(join(dist, old)), { recursive: true });
    writeFileSync(join(dist, old), redirectStub({ target, canonical: `${origin}${target}`, label: moved.label, css: `${base}${assets.css.slice(1)}` }));
    redirects.push(old);
  }

  writeFileSync(join(dist, 'sitemap.xml'), sitemap(pages.filter((p) => !UNLISTED.has(p)).map((p) => `${origin}${base}${p.replace(/index\.html$/, '')}`)));

  return { pages, redirects, warnings: site.warnings, rules: site.rules.map((r) => r.slug), ti: { loaded: ti.loaded, digests: ti.digests.length, weeks: ti.weeks.length, reports: ti.reports.map((r) => r.slug), sandbox: Boolean(ti.sandbox || ti.samples), samples: ti.samples?.samples.length ?? 0 }, intel: intelOut };
}

/**
 * A page that sends the reader on to where it moved: a script that keeps ?query and #hash
 * (an actor highlight, a subscribe preselection), a meta refresh without JavaScript, and a link.
 * target: site-relative with the base, e.g. /research/library/actors/x/.
 */
export function redirectStub({ target, canonical, label, css = null }) {
  // JSON in a <script>: escape < so no "</script>" can close it early.
  const js = JSON.stringify(target).replace(/</g, '\\u003c');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Moved to ${esc(label)} | VISI Research</title>
<link rel="canonical" href="${esc(canonical)}">
<script>location.replace(${js} + location.search + location.hash);</script>
<meta http-equiv="refresh" content="0; url=${esc(target)}">
${css ? `<link rel="stylesheet" href="${esc(css)}">\n` : ''}</head>
<body>
<main id="main" class="container"><p>This page moved to <a class="text-link" href="${esc(target)}">${esc(label)}</a>.</p></main>
</body>
</html>
`;
}

/** sitemap.xml for the given absolute URLs. */
export function sitemap(urls) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map((u) => `<url><loc>${esc(u)}</loc></url>`).join('\n')}
</urlset>
`;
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
      fuzzing: { type: 'string' },
      ti: { type: 'string' },
      intel: { type: 'string' },
      geo: { type: 'string' },
      out: { type: 'string', default: 'dist' },
      base: { type: 'string', default: '/' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  if (values.help || !values.detections) {
    console.error('usage: node build.mjs --detections <visi-detections checkout> [--evidence DIR] [--history history.json] [--upstream-state upstream-state.json] [--fuzzing fuzzing-upstream.yml] [--ti <dsuyu1/visi checkout>] [--intel data] [--geo countries-110m.json] [--out dist] [--base /research/]');

    return values.help ? 0 : 2;
  }

  // A --ti folder that isn't there would quietly build a site with no threat
  // intelligence (the page says "not loaded"); on the command line that's a mistake.
  if (values.ti && !existsSync(resolve(values.ti))) {
    console.error(`build failed: --ti ${values.ti} not found`);

    return 1;
  }
  // Likewise --intel: asked for and missing is a mistake, not a build without intel.
  if (values.intel && !existsSync(resolve(values.intel))) {
    console.error(`build failed: --intel ${values.intel} not found`);

    return 1;
  }

  const result = build({
    detections: values.detections,
    evidence: values.evidence,
    history: values.history,
    upstreamState: values['upstream-state'],
    fuzzing: values.fuzzing,
    ti: values.ti,
    intel: values.intel,
    geo: values.geo,
    out: values.out,
    base: values.base,
  });

  for (const w of result.warnings) console.warn(`warning: ${w}`);
  const n = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

  console.log(`built ${n(result.pages.length, 'page')} (${n(result.rules.length, 'rule')}, ${result.ti.loaded ? `${n(result.ti.digests, 'digest')}, ${n(result.ti.weeks, 'weekly report')}, ${n(result.ti.reports.length, 'highlighted report')}${result.ti.samples ? `, ${n(result.ti.samples, 'sandbox report')}` : ''}` : 'reports and feeds not loaded'}${result.intel.loaded ? `, threat library: ${n(result.intel.actors, 'actor')}, ${n(result.intel.countries, 'country', 'countries')}, ${n(result.intel.sectors, 'sector')}, ${n(result.intel.techniquePages, 'technique')}` : ''}${result.redirects.length ? `; ${n(result.redirects.length, 'redirect')} from old addresses` : ''}) into ${values.out}`);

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

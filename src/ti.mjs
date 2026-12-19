// Reads VISI's threat intelligence from a checkout of dsuyu1/visi (the
// visiutrgv.org source): the daily IoC digests, the weekly reports and the
// highlighted-report posts. Files (PDF, CSV, STIX, ZIP) stay on visiutrgv.org,
// so their links are made absolute there. Anything missing becomes a warning
// and the pages say the data was not loaded.

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Marked } from 'marked';
import { parse } from 'yaml';

import { esc } from './html.mjs';
import { checkScore, FALLBACK_SCORE } from './score.mjs';

export const MAIN = 'https://visiutrgv.org';
const SLUG = /^\d{4}-\d{2}-\d{2}-([a-z0-9][a-z0-9-]{0,120})\.(md|markdown)$/i;

/** A main-site path ("/assets/x.pdf") or an https URL, made absolute; anything else is dropped. */
export function mainUrl(value) {
  const s = String(value ?? '').trim();

  if (/^\/(?!\/)[^\s"'<>\\]*$/.test(s)) return `${MAIN}${s}`;
  if (/^https:\/\/[^\s"'<>]+$/i.test(s)) return s;

  return null;
}

// Jekyll (and the main site) dates posts in America/Chicago, so a post dated
// "2026-12-10 20:00:00 -0600" stays on Dec 10 instead of becoming Dec 11 in UTC.
const chicagoDay = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Chicago', year: 'numeric', month: '2-digit', day: '2-digit' });

export const isoDay = (v) => {
  if (v instanceof Date) {
    if (Number.isNaN(v.getTime())) return null;

    // A bare date (midnight UTC) is a calendar day, not an instant.
    return v.getTime() % 86400000 === 0 ? v.toISOString().slice(0, 10) : chicagoDay.format(v);
  }

  const s = String(v ?? '').trim();
  const m = /^(\d{4}-\d{2}-\d{2})(?:[T ](\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?)\s*(Z|[+-]\d{2}:?\d{2})?)?$/i.exec(s);

  if (!m) {
    const d = /^(\d{4}-\d{2}-\d{2})/.exec(s);

    return d ? d[1] : null;
  }
  // A date with a time and an offset names one instant; show its Chicago day.
  if (m[2] && m[3]) {
    const off = m[3].toUpperCase() === 'Z' ? 'Z' : m[3].replace(/^([+-]\d{2}):?(\d{2})$/, '$1:$2');
    const t = new Date(`${m[1]}T${m[2].replace(/^(\d):/, '0$1:')}${off}`);

    if (!Number.isNaN(t.getTime())) return chicagoDay.format(t);
  }

  // A bare date, or a time without an offset, is already Chicago time.
  return m[1];
};

const num = (v) => (Number.isFinite(Number(v)) && v !== null && v !== '' ? Number(v) : null);

function readJsonList(path, warnings) {
  if (!existsSync(path)) {
    warnings.push(`--ti: ${path} not found`);

    return [];
  }
  try {
    const data = JSON.parse(readFileSync(path, 'utf8'));

    if (!Array.isArray(data)) throw new Error('not a list');

    return data.filter((d) => d && typeof d === 'object');
  } catch (e) {
    warnings.push(`--ti: ${path} is not a JSON list (${e.message})`);

    return [];
  }
}

function digest(d) {
  const date = isoDay(d.date);

  if (!date) return null;

  const parts = Array.isArray(d.s1_parts) ? d.s1_parts.map((p) => ({ url: mainUrl(p?.url), kb: num(p?.kb) })).filter((p) => p.url) : [];

  return {
    kind: 'digest',
    date,
    title: String(d.title ?? `IoC digest ${date}`),
    summary: d.summary ? String(d.summary) : '',
    author: d.author ? String(d.author) : '',
    indicators: num(d.indicators),
    pdf: mainUrl(d.pdf),
    pdfKb: num(d.size_kb),
    csv: mainUrl(d.csv),
    csvKb: num(d.csv_kb),
    stix: mainUrl(d.stix),
    stixKb: num(d.stix_kb),
    s1: parts.length ? parts : mainUrl(d.s1) ? [{ url: mainUrl(d.s1), kb: num(d.s1_kb) }] : [],
    // Stamped by the worker from Dec. 16, 2026; older entries are placed by date (score.mjs).
    selection: typeof d.selection === 'string' ? d.selection : null,
    scoreVersion: typeof d.score_version === 'string' ? d.score_version : null,
    exported: num(d.exported),
  };
}

function weekly(w) {
  const date = isoDay(w.date);

  if (!date) return null;

  return {
    kind: 'weekly',
    date,
    title: String(w.title ?? `Weekly report ${date}`),
    summary: w.summary ? String(w.summary) : '',
    author: w.author ? String(w.author) : '',
    indicators: num(w.indicators),
    pdf: mainUrl(w.pdf),
    pdfKb: num(w.size_kb),
    zip: mainUrl(w.zip),
    zipKb: num(w.zip_kb),
    scoreVersion: typeof w.score_version === 'string' ? w.score_version : null,
  };
}

/** "---\nyaml\n---\nbody" -> { data, body }. */
export function frontMatter(text) {
  const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/.exec(text);

  if (!m) return { data: {}, body: text };

  const data = parse(m[1]);

  return { data: data && typeof data === 'object' ? data : {}, body: m[2] };
}

const tagsOf = (t) => (Array.isArray(t) ? t.map(String) : typeof t === 'string' ? t.split(/[\s,]+/) : []);

/** Words, for "N min read". */
export const readMinutes = (text) => Math.max(1, Math.round(String(text).split(/\s+/).filter(Boolean).length / 200));

export function loadTi(dir) {
  const warnings = [];

  if (!dir) return { loaded: false, digests: [], weeks: [], reports: [], sandbox: null, score: FALLBACK_SCORE, scoreFrom: 'fallback', warnings };

  const root = existsSync(join(dir, 'jekyll', '_data')) ? join(dir, 'jekyll') : dir;

  if (!existsSync(join(root, '_data'))) {
    warnings.push(`--ti ${dir}: no jekyll/_data folder; building without threat intelligence`);

    return { loaded: false, digests: [], weeks: [], reports: [], sandbox: null, score: FALLBACK_SCORE, scoreFrom: 'fallback', warnings };
  }

  const byDate = (a, b) => b.date.localeCompare(a.date);
  const digests = readJsonList(join(root, '_data', 'ioc_digests.json'), warnings).map(digest).filter(Boolean).sort(byDate);
  const weeks = readJsonList(join(root, '_data', 'weekly_reports.json'), warnings).map(weekly).filter(Boolean).sort(byDate);
  const reports = [];
  const postsDir = join(root, '_posts');

  for (const name of existsSync(postsDir) ? readdirSync(postsDir).sort() : []) {
    const m = SLUG.exec(name);

    if (!m) continue;

    let fm;

    try {
      fm = frontMatter(readFileSync(join(postsDir, name), 'utf8'));
    } catch (e) {
      warnings.push(`--ti: ${name}: front matter is not valid YAML (${String(e.message).split('\n')[0]})`);
      continue;
    }

    const { data, body } = fm;

    if (!tagsOf(data.tags).includes('highlighted-report')) continue;

    const date = isoDay(data.date) ?? name.slice(0, 10);
    const slug = m[1].toLowerCase();

    reports.push({
      kind: 'report',
      slug,
      date,
      title: String(data.title ?? slug),
      description: data.description ? String(data.description) : '',
      author: data.author ? String(data.author) : '',
      image: mainUrl(data.image),
      pdf: mainUrl(data.pdf),
      tags: tagsOf(data.tags).filter((t) => t && t !== 'highlighted-report'),
      body,
      minutes: readMinutes(body),
      mainUrl: `${MAIN}/blog/${date.slice(0, 4)}/${slug}/`,
    });
  }
  reports.sort(byDate);

  // The VISI score versions, as the worker publishes them; this repo's copy until it does.
  let score = null;
  const scorePath = join(root, '_data', 'visi_score.json');

  if (existsSync(scorePath)) {
    try {
      score = checkScore(JSON.parse(readFileSync(scorePath, 'utf8')));
      if (!score) warnings.push(`--ti: ${scorePath} is not a VISI score config; using src/visi-score.json`);
    } catch (e) {
      warnings.push(`--ti: ${scorePath} is not valid JSON (${e.message}); using src/visi-score.json`);
    }
  }

  // The malware sandbox's weekly numbers (the Control Center worker's sandboxsite.mjs); none until the first run.
  let sandbox = null;
  const sandboxPath = join(root, '_data', 'sandbox_weekly.json');

  if (existsSync(sandboxPath)) {
    try {
      sandbox = sandboxData(JSON.parse(readFileSync(sandboxPath, 'utf8')));
      if (!sandbox) warnings.push(`--ti: ${sandboxPath} has no sandbox weeks; leaving the sandbox section out`);
    } catch (e) {
      warnings.push(`--ti: ${sandboxPath} is not valid JSON (${e.message}); leaving the sandbox section out`);
    }
  }

  return { loaded: true, digests, weeks, reports, sandbox, score: score ?? FALLBACK_SCORE, scoreFrom: score ? 'site' : 'fallback', warnings };
}

const DAY = /^\d{4}-\d{2}-\d{2}$/;
const count = (v) => (Number.isInteger(v) && v >= 0 ? v : 0);
const named = (list, key, test) =>
  (Array.isArray(list) ? list : [])
    .map((x) => ({ [key]: String(x?.[key] ?? '').replace(/[^\w .()/-]/g, '').trim().slice(0, 60), count: count(x?.count) }))
    .filter((x) => x[key] && x.count > 0 && (!test || test.test(x[key])));

/** The sandbox's weekly numbers, checked and trimmed to what the page shows; null when there are none. */
export function sandboxData(d) {
  if (!d || !Array.isArray(d.weeks)) return null;
  const weeks = d.weeks
    .filter((w) => DAY.test(String(w?.week)) && count(w.detonations) > 0)
    .map((w) => ({
      week: w.week,
      from: DAY.test(String(w.from)) ? w.from : null,
      detonations: count(w.detonations),
      windows: count(w.windows),
      linux: count(w.linux),
      contained: count(w.contained),
      families: named(w.families, 'name'),
      techniques: named(w.techniques, 'id', /^T\d{4}(\.\d{3})?$/),
      fileTypes: named(w.file_types, 'type', /^[a-z0-9]{1,10}$/),
    }))
    .sort((a, b) => b.week.localeCompare(a.week));

  if (!weeks.length) return null;
  const familyTotals = totals(weeks, 'families', 'name');

  return {
    weeks,
    runs: weeks.reduce((a, w) => a + w.detonations, 0),
    contained: weeks.reduce((a, w) => a + w.contained, 0),
    // From the weeks shown, so every number on the strip covers the same weeks.
    families: familyTotals.length,
    familyTotals,
    techniqueTotals: totals(weeks, 'techniques', 'id'),
    // Per-sample pages (/sandbox/<sha256>/) are not published yet: whatever per-sample data the
    // file carries is left out until VISI decides what may be public. See src/sandbox.mjs.
    samples: [],
  };
}

/** One list summed over the weeks: [{ [key], count, weeks }], most first, then by name. */
function totals(weeks, list, key) {
  const by = new Map();

  for (const w of weeks) {
    for (const x of w[list]) {
      const t = by.get(x[key]) ?? { [key]: x[key], count: 0, weeks: 0 };

      t.count += x.count;
      t.weeks += 1;
      by.set(x[key], t);
    }
  }

  return [...by.values()].sort((a, b) => b.count - a.count || a[key].localeCompare(b[key]));
}

/* ------------------------------------------------------------- markdown */

const slugify = (s) =>
  String(s)
    .toLowerCase()
    .replace(/<[^>]*>/g, '')
    .replace(/&[a-z#0-9]+;/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 80) || 'section';

/**
 * A relative path in a post ("assets/a.pdf", "../x/") resolved against the
 * post's page on visiutrgv.org, as a browser there would. Anything with a
 * scheme, "//", a backslash or a quote is not relative and is left alone.
 */
function relativeUrl(s, base) {
  if (!base || !s || /^[a-z][a-z0-9+.-]*:|^\/|\\|^#/i.test(s) || /[\s"'<>]/.test(s)) return null;
  try {
    const u = new URL(s, base);

    return u.origin === MAIN ? u.href : null;
  } catch {
    return null;
  }
}

/** Links in posts: main-site paths go to visiutrgv.org, relative paths resolve against the post's page there, http(s) and mailto stay, anchors stay, the rest are dropped. */
function linkUrl(href, base) {
  const s = String(href ?? '').trim();

  if (/^#[\w-]+$/.test(s)) return /^#s-/.test(s) ? s : `#s-${s.slice(1)}`;
  if (/^mailto:[^\s"'<>]+$/i.test(s)) return s;
  if (/^http:\/\/[^\s"'<>]+$/i.test(s)) return s;

  return mainUrl(s) ?? relativeUrl(s, base);
}

/**
 * Markdown to HTML for a post. Raw HTML in the post is shown as text, never
 * run; link and image URLs are filtered. Returns the HTML and the h2 headings
 * for a table of contents.
 */
export function renderMarkdown(text, { title = '', base = '' } = {}) {
  const toc = [];
  const used = new Set();
  const marked = new Marked({ gfm: true, async: false });
  let src = String(text ?? '');

  // The posts repeat their title as a first-level heading; the page already shows it.
  const first = /^\s*#\s+(.+)\n/.exec(src);

  if (first && first[1].trim().replace(/\s+/g, ' ') === String(title).trim()) src = src.slice(first[0].length);

  // The shallowest heading in the post becomes h2 (the page title is the h1).
  const depths = marked.lexer(src).filter((t) => t.type === 'heading').map((t) => t.depth);
  const top = depths.length ? Math.min(...depths) : 1;

  marked.use({
    renderer: {
      html({ text: h, block }) {
        return block ? `<p>${esc(h.trim())}</p>\n` : esc(h);
      },
      heading({ tokens, depth }) {
        const inner = this.parser.parseInline(tokens);
        // Prefixed so a heading like "Main" can't take the page's own ids (main, subscribe, ...).
        let id = `s-${slugify(inner)}`;

        while (used.has(id)) id += '-x';
        used.add(id);

        const level = Math.min(6, depth - top + 2);

        if (level === 2) toc.push({ id, text: inner.replace(/<[^>]*>/g, '') });

        return `<h${level} id="${id}">${inner}</h${level}>\n`;
      },
      link({ href, title: t, tokens }) {
        const inner = this.parser.parseInline(tokens);
        const url = linkUrl(href, base);

        return url ? `<a class="text-link" href="${esc(url)}"${t ? ` title="${esc(t)}"` : ''}>${inner}</a>` : inner;
      },
      image({ href, title: t, text: alt }) {
        const url = mainUrl(href) ?? relativeUrl(String(href ?? '').trim(), base);

        return url ? `<img src="${esc(url)}" alt="${esc(alt)}"${t ? ` title="${esc(t)}"` : ''} loading="lazy">` : esc(alt);
      },
    },
  });

  return { html: marked.parse(src), toc };
}

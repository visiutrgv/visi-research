// Reads VISI's threat intelligence from a checkout of dsuyu1/visi (the
// visiutrgv.org source): the daily IoC digests, the weekly reports and the
// highlighted-report posts. Files (PDF, CSV, STIX, ZIP) stay on visiutrgv.org,
// so their links are made absolute there. Anything missing becomes a warning
// and the pages say the data was not loaded.

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { join } from 'node:path';
import { Marked } from 'marked';
import { parse } from 'yaml';

import { esc } from './html.mjs';
import { lapinData } from './lapin.mjs';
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

const unesc = (s) => s.replace(/&(amp|lt|gt|quot|#39);/g, (_, e) => ({ amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" })[e]);

/**
 * What the day's email has and the list entry doesn't: { trend, actions: [{ what, text }],
 * indicators: [{ value, tag, score }], prioritized }. mail is ioc-digest-<date>.email.json, written
 * by the same worker (ctimail.mjs in visi-dashboard). The words come from its text version; the
 * tags and scores are only in its HTML table, and are used only when every row matches the text.
 * Null when there is nothing to show.
 */
export function digestDetails(mail) {
  if (typeof mail?.text !== 'string') return null;

  const text = mail.text.replace(/\r/g, '');
  const items = (heading) => {
    const m = new RegExp(`^${heading}[^\\n]*\\n((?:- [^\\n]*(?:\\n|$))+)`, 'm').exec(text);

    return m ? { heading: m[0].split('\n')[0], list: m[1].trimEnd().split('\n').map((l) => l.slice(2).trim()).filter(Boolean) } : { heading: '', list: [] };
  };
  const actions = items('RECOMMENDED ACTIONS').list.map((l) => {
    const m = /^([^.]{1,60})\. (.+)$/.exec(l);

    return m ? { what: m[1], text: m[2] } : { what: null, text: l };
  });
  const top = items('HIGHLIGHTED (?:INDICATORS|URLS)');
  const rows = [...String(mail.html ?? '').matchAll(/word-break:break-all">([^<]+)<\/span><\/td><td[^>]*>([^<]*)<\/td><td[^>]*>([^<]*)<\/td>/g)].map((m) => m.slice(1).map(unesc));
  const matched = rows.length === top.list.length && top.list.every((v, i) => v === rows[i][0]);
  const indicators = top.list.map((value, i) => ({ value, tag: (matched && rows[i][1]) || null, score: matched ? num(rows[i][2]) : null }));
  const trend = /That[\u2019']s ([^\n]*?(?:previous digest|seven-day average))\./.exec(text)?.[1] ?? null;

  if (!actions.length && !indicators.length && !trend) return null;

  return { trend, actions, indicators, prioritized: num(/ OF THE (\d+) PRIORITIZED/.exec(top.heading)?.[1]) };
}

/** The day's email file, or null: digests from before Dec. 2, 2026 have none. */
function readDetails(root, date, warnings) {
  const path = join(root, 'assets', 'threat-intel', `ioc-digest-${date}.email.json`);

  if (!existsSync(path)) return null;
  try {
    return digestDetails(JSON.parse(readFileSync(path, 'utf8')));
  } catch (e) {
    warnings.push(`--ti: ${path} is not JSON (${e.message})`);

    return null;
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

  if (!dir) return { loaded: false, digests: [], weeks: [], reports: [], sandbox: null, samples: null, lapin: null, score: FALLBACK_SCORE, scoreFrom: 'fallback', warnings };

  const root = existsSync(join(dir, 'jekyll', '_data')) ? join(dir, 'jekyll') : dir;

  if (!existsSync(join(root, '_data'))) {
    warnings.push(`--ti ${dir}: no jekyll/_data folder; building without threat intelligence`);

    return { loaded: false, digests: [], weeks: [], reports: [], sandbox: null, samples: null, lapin: null, score: FALLBACK_SCORE, scoreFrom: 'fallback', warnings };
  }

  const byDate = (a, b) => b.date.localeCompare(a.date);
  const digests = readJsonList(join(root, '_data', 'ioc_digests.json'), warnings).map(digest).filter(Boolean).sort(byDate);

  for (const d of digests) d.details = readDetails(root, d.date, warnings);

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

  // The sandbox's per-sample reports and indicators (sandboxsite.mjs again); none until the first run.
  let samples = null;
  const samplesPath = join(root, '_data', 'sandbox_samples.json');

  if (existsSync(samplesPath)) {
    try {
      samples = sandboxSamples(JSON.parse(readFileSync(samplesPath, 'utf8')));
      for (const x of samples?.samples ?? []) loadScreens(x, join(root, '_data', 'sandbox_screens'));
      if (!samples) warnings.push(`--ti: ${samplesPath} has no usable samples; leaving the sandbox reports out`);
    } catch (e) {
      warnings.push(`--ti: ${samplesPath} is not valid JSON (${e.message}); leaving the sandbox reports out`);
    }
  }

  // The fuzzing lab's public totals and published findings (the worker's lapinsite.mjs); the page has a dated copy.
  let lapin = null;
  const lapinPath = join(root, '_data', 'lapin_public.json');

  if (existsSync(lapinPath)) {
    try {
      lapin = lapinData(JSON.parse(readFileSync(lapinPath, 'utf8')));
      if (!lapin) warnings.push(`--ti: ${lapinPath} is not usable; the Fuzzing lab page shows its dated copy`);
    } catch (e) {
      warnings.push(`--ti: ${lapinPath} is not valid JSON (${e.message}); the Fuzzing lab page shows its dated copy`);
    }
  }

  return { loaded: true, digests, weeks, reports, sandbox, samples, lapin, score: score ?? FALLBACK_SCORE, scoreFrom: score ? 'site' : 'fallback', warnings };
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
    // From the weeks shown, so every number on the strip covers the same weeks.
    families: familyTotals.length,
    familyTotals,
    techniqueTotals: totals(weeks, 'techniques', 'id'),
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

/* ------------------------------------------------- sandbox sample reports */

// Every string from sandbox_samples.json is untrusted: control characters out, trimmed, capped.
// The exporter already keeps lab internals out; the checks here are a second line, not the first.
const CTRL = /[\u0000-\u001f\u007f-\u009f]/g;
const text = (v, max = 500) => (typeof v === 'string' || typeof v === 'number' ? String(v).replace(CTRL, ' ').replace(/\s+/g, ' ').trim().slice(0, max) : '');
const texts = (list, cap, test = null) => [...new Set((Array.isArray(list) ? list : []).map((x) => text(x)).filter((x) => x && (!test || test(x))))].slice(0, cap);
const hex = (v, n) => (new RegExp(`^[0-9a-f]{${n}}$`).test(String(v ?? '').toLowerCase()) ? String(v).toLowerCase() : '');
// Never "clean": a run can show that a file is harmful, not that it is harmless.
const VERDICTS = new Set(['malicious', 'suspicious', 'unknown']);
// How the sandbox's own verdict can end (visi-dashboard, platform/sandbox/cape/visi_verdict.py), in words.
const RESULTS = { malicious: 'malicious', suspicious: 'suspicious', did_not_run: 'did not run', too_little: 'too little to judge', nothing_found: 'nothing found' };

/** The sandbox's own verdict on a run, with its reasons, or null for a run from before it gave any. */
function assessmentOf(v) {
  if (!v || typeof v !== 'object' || typeof v.result !== 'string' || !Object.hasOwn(RESULTS, v.result)) return null;
  return {
    result: RESULTS[v.result], verdict: VERDICTS.has(v.result) ? v.result : 'unknown', why: text(v.why, 300),
    reasons: (Array.isArray(v.reasons) ? v.reasons : []).slice(0, 30).map((x) => text(x, 200)).filter(Boolean),
  };
}
const TECH = /^T\d{4}(\.\d{3})?$/;

// Addresses and names that are never a sample's real infrastructure: the lab's own ranges and test names.
const LAB_IPV4 = [/^0\./, /^10\./, /^127\./, /^169\.254\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./, /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, /^192\.0\.[02]\./, /^198\.1[89]\./, /^198\.51\.100\./, /^203\.0\.113\./, /^(22[4-9]|2[3-5]\d)\./];
const LAB_NAME = /(\.(invalid|local|internal|lan|localdomain|arpa|test|example)$|visi|^localhost$|^(ct|vm)-\d+)/i;
// WHATWG host parsing: hex, octal and short IPv4 forms become dotted quads, IPv6 is compressed; null when it is no valid host.
const canonHost = (h) => {
  try {
    return new URL(`http://${isIP(h) === 6 ? `[${h}]` : h}/`).hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
  } catch {
    return null;
  }
};

/** The bare host of an address, host:port, [v6]:port or URL, normalized; '' when it does not parse. */
const hostOf = (s) => {
  if (isIP(s)) return canonHost(s) ?? '';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    let url;

    try {
      url = new URL(s);
    } catch {
      return '';
    }

    return url.hostname ? canonHost(url.hostname.replace(/^\[|\]$/g, '')) ?? '' : '';
  }

  const m = /^\[([0-9a-f:.]+)\](?::\d{1,5})?$/i.exec(s) ?? /^([^:]+?)(?::\d{1,5})?$/.exec(s);

  if (!m || (s.startsWith('[') && isIP(m[1]) !== 6)) return '';

  return canonHost(m[1]) ?? '';
};

const publicV4 = (h) => !LAB_IPV4.some((r) => r.test(h));

// Only global unicast IPv6: not loopback, unspecified, unique-local, link-local, multicast, documentation,
// nor a mapped, compatible or NAT64 form of a non-public IPv4.
const publicV6 = (h) => {
  const [l, r] = h.includes('::') ? h.split('::') : [h, null];
  const left = l ? l.split(':') : [];
  const right = r ? r.split(':') : [];
  const g = (r === null ? left : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right]).map((x) => parseInt(x, 16));

  if (g.length !== 8 || g.some((x) => !(x >= 0 && x <= 0xffff))) return false;
  if ((g[0] & 0xfe00) === 0xfc00 || (g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xff00) === 0xff00) return false;
  if (g[0] === 0x2001 && g[1] === 0x0db8) return false;

  const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;

  if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0 || g[5] === 0xffff)) return g[5] === 0xffff ? publicV4(v4) : false;
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return publicV4(v4);

  return true;
};

/** ip:port as the exporter writes it: IPv4:port or [v6]:port, never a bare address. */
const CONTACTED = /^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f.:]+\]):\d{1,5}$/i;

export const publicHost = (s) => {
  const h = hostOf(s);

  if (!h) return false;
  if (isIP(h) === 4) return publicV4(h);
  if (isIP(h) === 6) return publicV6(h);

  return !LAB_NAME.test(h);
};

const isIpValue = (s) => /^[0-9a-f.:]+$/i.test(s) && publicHost(s);
const isDomainValue = (s) => /^[a-z0-9_.-]+$/i.test(s) && s.includes('.') && publicHost(s);
// Web and FTP URLs only.
const isUrlValue = (s) => /^(?:https?|ftp):\/\/\S+$/i.test(s) && publicHost(s);
const INDICATOR = { ip: isIpValue, domain: isDomainValue, url: isUrlValue };
const CONFIDENCE = new Set(['high', 'medium', 'low']);

/**
 * network.indicators: each value with where it came from and how sure that makes it, or empty for an
 * export from before they had sources. Control servers only read from a malware configuration are
 * public (VISI's decision of 2026-12-24). `hidden` holds what that does not cover, a ransom site or a
 * mining pool only read from one: the exporter leaves them out, and this drops any that still get here.
 */
function indicatorList(list) {
  const rows = new Map();
  const hidden = new Set();

  for (const i of Array.isArray(list) ? list : []) {
    const type = Object.hasOwn(INDICATOR, i?.type ?? '') ? i.type : '';
    const raw = text(i?.value);

    if (!type || !INDICATOR[type](raw)) continue;
    const value = type === 'url' ? noUserinfo(raw) : raw;
    const sources = ['network', 'configuration'].filter((s) => Array.isArray(i.sources) && i.sources.includes(s));

    if (!value || !sources.length) continue;
    if (i.shared_service === true && !sources.includes('network')) {
      hidden.add(`${type} ${value}`);
      continue;
    }
    rows.set(`${type} ${value}`, { type, value, sources, confidence: CONFIDENCE.has(i.confidence) ? i.confidence : null, shared: i.shared_service === true });
  }

  return { rows: [...rows.values()].slice(0, 200), hidden };
}

const whole = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : null);
const shaped = (v, re) => (typeof v === 'string' && re.test(v) ? v : '');
const rowsOf = (v, cap) => (Array.isArray(v) ? v : []).filter((x) => x && typeof x === 'object').slice(0, cap);
const VERSION_KEYS = ['CompanyName', 'ProductName', 'FileDescription', 'FileVersion', 'OriginalFilename', 'InternalName', 'LegalCopyright'];

/** What the file is, as the sandbox's static reader saw it; every field empty for an export without it. */
function fileDetails(v) {
  const d = v && typeof v === 'object' ? v : {};
  const info = d.version_info && typeof d.version_info === 'object' ? d.version_info : {};

  return {
    ssdeep: shaped(d.ssdeep, /^\d{1,12}:[A-Za-z0-9+/]{0,64}:[A-Za-z0-9+/]{0,64}$/),
    tlsh: shaped(d.tlsh, /^T1[0-9A-F]{70}$/),
    telfhash: shaped(d.telfhash, /^t1[0-9a-f]{70}$/),
    imphash: hex(d.imphash, 32),
    type: text(d.type, 300),
    arch: text(d.arch, 60),
    entry: shaped(d.entry, /^0x[0-9a-f]{1,16}$/),
    compiled: shaped(d.compiled, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/),
    subsystem: text(d.subsystem, 40),
    linker: shaped(d.linker, /^\d{1,3}\.\d{1,3}$/),
    linking: shaped(d.linking, /^(?:static|dynamic)$/),
    interpreter: text(d.interpreter, 200),
    compiler: texts(d.compiler, 8).map((t) => t.slice(0, 120)),
    packer: texts(d.packer, 8).map((t) => t.slice(0, 40)),
    libraries: texts(d.libraries, 60),
    stripped: typeof d.stripped === 'boolean' ? d.stripped : null,
    signed: d.signed === true,
    exports: whole(d.exports),
    overlay: whole(d.overlay),
    expectedSize: whole(d.expected_size),
    sections: rowsOf(d.sections, 40).map((s) => ({ name: text(s.name, 40), size: whole(s.size), virtualSize: whole(s.virtual_size), entropy: typeof s.entropy === 'number' && s.entropy >= 0 && s.entropy <= 8 ? s.entropy : null, flags: shaped(s.flags, /^[rwxa]{0,4}$/) })),
    sectionsTotal: whole(d.sections_total),
    imports: rowsOf(d.imports, 60).map((i) => ({ library: text(i.library, 120), count: whole(i.count), names: texts(i.names, 300) })),
    importsTotal: whole(d.imports_total),
    version: Object.fromEntries(VERSION_KEYS.map((k) => [k, text(info[k], 200)]).filter(([, t]) => t)),
  };
}

const ACTIVITY = [['processes', 'processes'], ['written', 'written'], ['deleted', 'deleted'], ['registry', 'registry_written'], ['mutexes', 'mutexes']];

/**
 * How many of each the sample made (`totals`), what the guest did by itself (`background`: { count, list })
 * and which lists the run's record cut short (`cut`). An older export has none of it: its lists are counted.
 */
function activity(x) {
  const own = { processes: x.processes, written: x.files?.written, deleted: x.files?.deleted, registry: x.registry_written, mutexes: x.mutexes };
  const of = (v, key) => (v && typeof v === 'object' && Object.hasOwn(v, key) ? v[key] : null);

  return {
    totals: Object.fromEntries(ACTIVITY.map(([k, key]) => [k, whole(of(x.totals, key)) ?? texts(own[k], 1000).length])),
    background: Object.fromEntries(
      [...ACTIVITY, ['dropped', 'dropped']].map(([k, key]) => [k, of(x.background, key)])
        .filter(([, b]) => whole(b?.count))
        .map(([k, b]) => [k, { count: b.count, list: texts(b.list, 100) }]),
    ),
    cut: ACTIVITY.filter(([, key]) => Array.isArray(x.cut) && x.cut.includes(key)).map(([k]) => k),
  };
}

/** Who runs an address or registered a domain: Map(value → { asn, owner, country } or { domain, registered, registrar }). */
function hostFacts(v) {
  const out = new Map();

  for (const [h, f] of Object.entries(v && typeof v === 'object' && !Array.isArray(v) ? v : {}).slice(0, 5000)) {
    if (!f || typeof f !== 'object' || !(isIpValue(h) || isDomainValue(h))) continue;
    out.set(h, isIP(h)
      ? { asn: whole(f.asn) || null, owner: text(f.owner, 120), country: shaped(f.country, /^[A-Z]{2}$/) }
      : { domain: isDomainValue(text(f.domain, 253)) ? text(f.domain, 253) : '', registered: DAY.test(String(f.registered)) ? f.registered : '', registrar: text(f.registrar, 120) });
  }

  return out;
}

/** The pictures of the guest's screen that a report lists and that are there as PNG files, with their real size. */
function loadScreens(x, dir) {
  x.screens.list = x.screens.list.flatMap((p) => {
    const path = join(dir, p.file);
    const data = existsSync(path) ? readFileSync(path) : Buffer.alloc(0);

    if (data.length < 33 || data.length > 1024 * 1024 || data.subarray(0, 8).toString('latin1') !== '\x89PNG\r\n\x1a\n') return [];
    return [{ ...p, width: data.readUInt32BE(16), height: data.readUInt32BE(20), data }];
  });
}

/** One sample from sandbox_samples.json, checked and trimmed to what the pages show; null when it has no sha256 or day. */
function sample(x) {
  const sha256 = hex(x?.sha256, 64);

  if (!sha256 || !DAY.test(String(x?.date))) return null;
  const net = x.network ?? {};
  const files = x.files ?? {};
  const malscore = Number(x.malscore);
  const { rows: indicators, hidden } = indicatorList(net.indicators);
  const shared = new Set(indicators.filter((i) => i.shared).map((i) => `${i.type} ${i.value}`));
  const plain = (type) => (v) => v && !hidden.has(`${type} ${v}`) && !shared.has(`${type} ${v}`);

  return {
    sha256,
    md5: hex(x.md5, 32),
    sha1: hex(x.sha1, 40),
    fileType: /^[a-z0-9]{1,10}$/.test(String(x.file_type)) ? x.file_type : '',
    size: Number.isInteger(x.size) && x.size >= 0 ? x.size : null,
    os: x.os === 'windows' || x.os === 'linux' ? x.os : '',
    guest: text(x.guest, 60),
    engine: text(x.engine, 60),
    date: x.date,
    runs: Math.max(1, count(x.runs)),
    family: text(x.family, 60).replace(/[^\w .()/-]/g, '').trim(),
    verdict: VERDICTS.has(x.verdict) ? x.verdict : 'unknown',
    // MalwareBazaar lists only malware, so a real sample's verdict can be its listing's; the sandbox's own is kept beside it.
    verdictBy: x.verdict_by === 'MalwareBazaar' ? 'MalwareBazaar' : 'sandbox',
    sandboxVerdict: VERDICTS.has(x.sandbox_verdict) ? x.sandbox_verdict : null,
    assessment: assessmentOf(x.assessment),
    malscore: typeof x.malscore === 'number' && Number.isFinite(malscore) && malscore >= 0 && malscore <= 10 ? malscore : null,
    attack: texts(x.attack, 60, (t) => TECH.test(t)),
    signatures: (Array.isArray(x.signatures) ? x.signatures : [])
      .map((g) => ({ name: text(g?.name, 120), description: text(g?.description), severity: Number.isInteger(g?.severity) && g.severity >= 0 && g.severity <= 5 ? g.severity : null }))
      .filter((g) => g.name)
      .slice(0, 40),
    network: {
      indicators,
      ips: texts(net.ips, 200, isIpValue).filter(plain('ip')),
      domains: texts(net.domains, 200, isDomainValue).filter(plain('domain')),
      // With any user:password@ removed: never publish credentials.
      urls: texts(net.urls, 200, isUrlValue).map(noUserinfo).filter(plain('url')),
      contacted: texts(net.contacted, 200, (s) => CONTACTED.test(s) && publicHost(s)),
      http: (Array.isArray(net.http) ? net.http : [])
        .map((h) => ({ method: text(h?.method, 10).toUpperCase().replace(/[^A-Z]/g, ''), host: text(h?.host, 255), uri: text(h?.uri) }))
        .filter((h) => h.host && publicHost(h.host))
        .slice(0, 100),
      dns: (Array.isArray(net.dns) ? net.dns : [])
        .map((d) => ({ type: text(d?.type, 10).toUpperCase().replace(/[^A-Z0-9]/g, ''), request: text(d?.request, 255) }))
        .filter((d) => d.request && publicHost(d.request))
        .slice(0, 100),
    },
    files: {
      dropped: (Array.isArray(files.dropped) ? files.dropped : [])
        .map((f) => ({ sha256: hex(f?.sha256, 64), name: text(f?.name, 255), type: text(f?.type, 200), size: Number.isInteger(f?.size) && f.size >= 0 ? f.size : null }))
        .filter((f) => f.sha256 || f.name)
        .slice(0, 50),
      written: texts(files.written, 100),
      deleted: texts(files.deleted, 100),
    },
    registry: texts(x.registry_written, 100),
    mutexes: texts(x.mutexes, 100),
    processes: texts(x.processes, 40),
    screens: {
      changed: x.screens?.changed === true,
      list: (Array.isArray(x.screens?.list) ? x.screens.list : [])
        .filter((p) => /^[0-9a-f]{64}-\d{1,2}\.png$/.test(String(p?.file)) && p.file.startsWith(sha256))
        .map((p) => ({ file: p.file }))
        .slice(0, 12),
    },
    details: fileDetails(x.details),
    ...activity(x),
    // Our rules a test on this sample's own telemetry showed firing.
    rules: (Array.isArray(x.rules) ? x.rules : [])
      .filter((r) => /^[a-z0-9_]{3,120}$/.test(String(r?.name)) && Number.isInteger(r.matches) && r.matches > 0)
      .map((r) => ({ name: r.name, title: text(r.title, 200), matches: r.matches }))
      .slice(0, 20),
    bazaarUrl: `https://bazaar.abuse.ch/sample/${sha256}/`,
  };
}

/** The bare address of an ip:port pair. */
export const addressOf = (s) => s.slice(0, s.lastIndexOf(':')).replace(/^\[|\]$/g, '');

/** The URL without its user:password@ part, or '' when it does not parse. */
export function noUserinfo(s) {
  try {
    const u = new URL(s);

    if (!u.username && !u.password) return s;
    u.username = '';
    u.password = '';

    return u.href;
  } catch {
    return '';
  }
}

// What a group shares, said in words. The exporter never sends the value itself; anything shaped like one is dropped.
const VALUE_LIKE = /[0-9a-f]{16,}|[a-z0-9]\.[a-z0-9]|:\/\//i;

/** The export's groups of related samples, among the samples shown; null when the export has none to give (an older one). */
function sampleGroups(list, known) {
  if (!Array.isArray(list)) return null;

  return list
    .filter((g) => g?.basis === 'operator' || g?.basis === 'code')
    .map((g) => ({
      basis: g.basis,
      samples: [...new Set((Array.isArray(g.samples) ? g.samples : []).map((s) => hex(s, 64)))].filter((s) => known.has(s)),
      shared: texts(g.shared, 20, (s) => !VALUE_LIKE.test(s)),
    }))
    .filter((g) => g.samples.length > 1);
}

/** The sandbox's per-sample reports, newest first, one per sha256, at most 500, and their groups; null when there are none. */
export function sandboxSamples(d) {
  if (!d || !Array.isArray(d.samples)) return null;
  const seen = new Set();
  const samples = [];

  for (const x of d.samples) {
    let s = null;

    try {
      s = sample(x);
    } catch {
      s = null;
    }
    if (!s || seen.has(s.sha256)) continue;
    seen.add(s.sha256);
    samples.push(s);
  }
  samples.sort((a, b) => b.date.localeCompare(a.date));
  if (!samples.length) return null;

  const shown = samples.slice(0, 500);

  return { generated: text(d.generated, 40), samples: shown, groups: sampleGroups(d.groups, new Set(shown.map((s) => s.sha256))), hosts: hostFacts(d.hosts) };
}

/**
 * A sample's indicators with their raw values, for the downloads: [{ type, value, sha256, family, date,
 * sources, confidence }]. Services everyone uses are not indicators and are left out (sharedServices).
 * sources is empty and confidence null for hashes and for an export that did not record them.
 */
export function sampleIndicators(s) {
  const listed = s.network.indicators.filter((i) => !i.shared);
  const rated = new Map(listed.map((i) => [`${i.type} ${i.value}`, i]));
  // An address and port the sample connected to was seen on the network, and is as sure as its address.
  const facts = (type, value) => {
    const i = rated.get(type === 'ip:port' ? `ip ${hostOf(value)}` : `${type} ${value}`);

    return { sources: type === 'ip:port' ? ['network'] : i?.sources ?? [], confidence: i?.confidence ?? null };
  };
  const rows = [
    ['sha256', s.sha256],
    ['sha1', s.sha1],
    ['md5', s.md5],
    ...s.network.ips.map((v) => ['ip', v]),
    ...s.network.domains.map((v) => ['domain', v]),
    ...s.network.urls.map((v) => ['url', v]),
    ...listed.map((i) => [i.type, i.value]),
    // Not a resolver it only asked for names (kept out of the addresses), nor a service everyone uses.
    ...s.network.contacted.filter((v) => !(v.endsWith(':53') && !s.network.ips.includes(hostOf(v))) && !s.network.indicators.some((i) => i.shared && i.value === hostOf(v))).map((v) => ['ip:port', v]),
    ...s.files.dropped.filter((f) => f.sha256).map((f) => ['dropped-sha256', f.sha256]),
  ];
  const seen = new Set();

  return rows
    .filter(([type, value]) => value && !seen.has(`${type} ${value}`) && seen.add(`${type} ${value}`))
    .map(([type, value]) => ({ type, value, sha256: s.sha256, family: s.family, date: s.date, ...facts(type, value) }));
}

/** What a sample looked up or used that everyone uses (Telegram, Steam): shown on its page, never an indicator. */
export const sharedServices = (s) => s.network.indicators.filter((i) => i.shared);

/** What a sample did on the network, counted for the index table (its own hashes are not counted). */
export const indicatorCount = (s) => sampleIndicators(s).filter((r) => !['sha256', 'sha1', 'md5'].includes(r.type)).length;

/** One CSV cell: a cell a spreadsheet would run as a formula starts with a quote; quoted when it needs to be. */
export function csvCell(v) {
  let s = String(v ?? '');

  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;

  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Indicator rows as CSV with a header line; two sources are written "network;configuration". */
export const indicatorCsv = (rows) => `type,value,sha256,family,date,sources,confidence\r\n${rows.map((r) => [r.type, r.value, r.sha256, r.family, r.date, r.sources.join(';'), r.confidence].map(csvCell).join(',')).join('\r\n')}${rows.length ? '\r\n' : ''}`;

/** An indicator made safe to show: hxxp:// for URLs, [.] for the dots in a host, so nobody clicks it by accident. */
export function defang(value) {
  const s = String(value ?? '');
  const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)(.*)$/i.exec(s);

  // An address anywhere else in a URL (a beacon's query string, say) is defanged too.
  const ips = (t) => t.replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, '$1[.]$2[.]$3[.]$4');

  if (m) return `${m[1].replace(/^http/i, 'hxxp').replace(/^ftp/i, 'fxp')}://${m[2].replace(/\./g, '[.]')}${ips(m[3])}`;

  return s.replace(/\./g, '[.]');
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

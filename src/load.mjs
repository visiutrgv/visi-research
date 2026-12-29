// Reads everything the site is built from: the visi-detections checkout, the
// evidence the replay wrote, and the optional CI history and upstream state.
// Every input may be missing or broken; what can't be read becomes null and a
// warning, and the pages then say "not run yet" instead of guessing.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { parse } from 'yaml';

/** Rule names become URL paths and file names, so only plain ones are used. */
export const SAFE_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,120}$/;

function readText(path) {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return null;
  }
}

function readYaml(path, warnings) {
  const text = readText(path);

  if (text === null) return null;

  try {
    return parse(text);
  } catch (e) {
    warnings.push(`${path}: not valid YAML (${e.message.split('\n')[0]})`);

    return null;
  }
}

function readJson(path, warnings) {
  const text = readText(path);

  if (text === null) return null;

  try {
    return JSON.parse(text);
  } catch (e) {
    warnings.push(`${path}: not valid JSON (${e.message})`);

    return null;
  }
}

const isDir = (p) => {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
};

/** First file named `name` anywhere under `dir`. */
function findFile(dir, name) {
  if (!isDir(dir)) return null;

  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const p = join(dir, entry.name);

    if (entry.isDirectory()) {
      const hit = findFile(p, name);

      if (hit) return hit;
    } else if (entry.name === name) {
      return p;
    }
  }

  return null;
}

const posix = (p) => p.replaceAll('\\', '/');

/** "true_positive", "True positive" -> "true positive". */
export const normCase = (c) => String(c ?? '').toLowerCase().replaceAll('_', ' ').trim();

/** The upstream file is a list of entries, or an object with them under a key or by rule. */
function upstreamEntries(data) {
  if (!data) return [];

  let list = Array.isArray(data) ? data : Array.isArray(data.entries) ? data.entries : Array.isArray(data.submissions) ? data.submissions : null;

  if (!list && typeof data === 'object') {
    list = Object.entries(data).flatMap(([rule, v]) => (Array.isArray(v) ? v : [v]).map((e) => ({ rule, ...(e && typeof e === 'object' ? e : {}) })));
  }

  return (list ?? []).filter((e) => e && typeof e === 'object' && e.rule);
}

/** Wall-clock hours the chunks cover; chunks that overlap (several hosts, same day) count once, as in sigma_test.py. */
export function coveredHours(chunks) {
  const spans = chunks
    .map((c) => [Date.parse(c.start), Date.parse(c.end)])
    .filter(([a, b]) => Number.isFinite(a) && Number.isFinite(b) && b > a)
    .sort((x, y) => x[0] - y[0]);
  let total = 0;
  let cur = null;

  for (const [a, b] of spans) {
    if (!cur || a > cur[1]) {
      if (cur) total += cur[1] - cur[0];
      cur = [a, b];
    } else {
      cur[1] = Math.max(cur[1], b);
    }
  }

  if (cur) total += cur[1] - cur[0];

  return Math.round((total / 3_600_000) * 100) / 100;
}

/** The baseline manifest, with each chunk's hours and the totals worked out. */
export function summarizeManifest(manifest) {
  if (!manifest || typeof manifest !== 'object') return null;

  const chunks = (Array.isArray(manifest.chunks) ? manifest.chunks : []).filter((c) => c && typeof c === 'object').map((c) => {
    const start = Date.parse(c.start);
    const end = Date.parse(c.end);
    const hours = Number.isFinite(start) && Number.isFinite(end) && end > start ? (end - start) / 3_600_000 : null;

    return { ...c, hours, events: Number.isFinite(Number(c.events)) ? Number(c.events) : null };
  });
  const starts = chunks.map((c) => Date.parse(c.start)).filter(Number.isFinite);
  const ends = chunks.map((c) => Date.parse(c.end)).filter(Number.isFinite);

  return {
    about: manifest.about ?? '',
    maxMatches: manifest.max_matches ?? 0,
    hosts: (Array.isArray(manifest.hosts) ? manifest.hosts : []).filter((h) => h && typeof h === 'object'),
    chunks,
    totals: {
      chunks: chunks.length,
      events: chunks.reduce((a, c) => a + (c.events ?? 0), 0),
      hours: coveredHours(chunks),
      hosts: new Set(chunks.map((c) => c.host).filter(Boolean)).size,
      first: starts.length ? new Date(Math.min(...starts)).toISOString() : null,
      last: ends.length ? new Date(Math.max(...ends)).toISOString() : null,
    },
  };
}

/** CI results of one rule in one run: 'pass', 'fail' or null (not in that run). */
export function ciStatus(run, rule) {
  const mine = (run?.results ?? []).filter((r) => r && r.rule === rule && (r.engine ?? 'sigma') === 'sigma');

  if (!mine.length) return null;
  if (mine.some((r) => r.result === 'fail')) return 'fail';
  if (mine.some((r) => r.result === 'pass')) return 'pass';

  return 'skip';
}

/**
 * Which recorded test wrote each event of datasets/<rule>/<prefix>-sysmon_linux.log,
 * as tools/record.py lays it out (each test's events in order, counts in
 * recording.json): [{ n, name, ids: Set(EventRecordID) }], or null when the
 * file doesn't line up with the recording.
 */
export function scenarioIds(recording, text, kind) {
  const tests = (Array.isArray(recording?.tests) ? recording.tests : []).filter((t) => t && t.kind === kind);
  const lines = String(text ?? '').split(/\r?\n/).filter((l) => l.includes('<Event>'));

  if (!tests.length || tests.reduce((a, t) => a + (Number(t.sysmon_events) || 0), 0) !== lines.length) return null;

  let at = 0;
  const out = tests.map((t) => {
    const n = Number(t.sysmon_events) || 0;
    const ids = new Set(lines.slice(at, at + n).map((l) => /<EventRecordID>(\d+)<\/EventRecordID>/.exec(l)?.[1]).filter(Boolean));

    at += n;

    return { n: t.n, name: String(t.name ?? ''), ids };
  });

  return out.reduce((a, x) => a + x.ids.size, 0) === lines.length ? out : null;
}

// A VISI username as the hub knows it, and the most of a name a page shows.
const USERNAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/**
 * A display name: anything that looks like an email address, and anything in brackets
 * (an affiliation such as "(VISI)", an address in <...>), taken out.
 */
export function cleanName(value) {
  return String(value ?? '')
    .replace(/<[^>]*>|\([^)]*\)|\[[^\]]*\]/g, ' ')
    .replace(/\S+@\S+/g, ' ')
    .replace(/[()[\]<>]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 100);
}

/**
 * owners.json at the root of visi-detections, written by VISI Ocelot:
 * { "<rule file stem>": [{ "username": "damian", "name": "Damian Villarreal" }, ...] }.
 * Only the username and name are kept; a missing file is fine (owners then fall back to
 * the Sigma author), a broken one is a warning.
 */
export function readOwners(detections, warnings) {
  const path = join(detections, 'owners.json');

  if (!existsSync(path)) return {};

  const data = readJson(path, warnings);

  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    if (data !== null) warnings.push(`${path}: expected an object of rule name to owners`);

    return {};
  }

  const out = {};

  for (const [rule, list] of Object.entries(data)) {
    if (!SAFE_NAME.test(rule) || !Array.isArray(list)) continue;

    const seen = new Set();
    const owners = [];

    for (const o of list) {
      if (!o || typeof o !== 'object') continue;

      const username = typeof o.username === 'string' && USERNAME.test(o.username) ? o.username : null;
      const name = cleanName(o.name) || username;

      if (!name || seen.has(username ?? name)) continue;
      seen.add(username ?? name);
      owners.push({ username, name });
    }
    if (owners.length) out[rule] = owners;
  }

  return out;
}

/** The people in a Sigma author field ("A, B and C <a@b.org>"), emails dropped. */
export function sigmaAuthors(value) {
  const text = value === null || value === undefined ? '' : Array.isArray(value) ? value.join(', ') : String(value);

  return text
    .split(/\s*(?:,|;|&|\band\b)\s*/i)
    .map(cleanName)
    .filter(Boolean)
    .map((name) => ({ username: null, name }));
}

// A model id as a Sigma file may name it ("claude-opus-5-5"); anything else is not shown.
const MODEL = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,79}$/;

/**
 * Whether a rule was drafted by AI, from its Sigma keys: x_visi_ai_drafted: true,
 * x_visi_drafted_by: "<model id>", x_visi_approved_by: "<hub username>". Returns null for a
 * rule people wrote, else { model, approver } where either may be null when the file does
 * not record a usable one. The approver's display name comes from owners.json when Ocelot has
 * it; otherwise the username stands in (the hub card still finds them by username).
 */
export function aiDrafted(rule, names = {}) {
  const flag = rule?.x_visi_ai_drafted;

  if (!(flag === true || (typeof flag === 'string' && flag.trim().toLowerCase() === 'true'))) return null;

  const model = typeof rule.x_visi_drafted_by === 'string' && MODEL.test(rule.x_visi_drafted_by.trim()) ? rule.x_visi_drafted_by.trim() : null;
  const by = typeof rule.x_visi_approved_by === 'string' ? rule.x_visi_approved_by.trim() : '';
  const username = USERNAME.test(by) ? by : null;

  return { model, approver: username ? { username, name: Object.hasOwn(names, username) ? names[username] : username } : null };
}

/** username -> display name, from every owner listed in owners.json. */
export function ownerNames(owners) {
  const out = Object.create(null);

  for (const list of Object.values(owners ?? {})) {
    for (const o of list) if (o.username && !Object.hasOwn(out, o.username)) out[o.username] = o.name;
  }

  return out;
}

export function loadSite({ detections, evidence = null, history = null, upstreamState = null, fuzzing = null }) {
  const warnings = [];

  if (!detections || !isDir(detections)) throw new Error(`--detections ${detections}: not a folder`);

  const attackNames = readYaml(join(detections, 'tools', 'attack_names.yml'), warnings) ?? {};
  const manifest = summarizeManifest(readYaml(join(detections, 'baseline', 'manifest.yml'), warnings));
  const upstream = upstreamEntries(readYaml(join(detections, 'upstream.yml'), warnings));
  const summary = evidence ? readJson(join(evidence, 'summary.json'), warnings) : null;
  let runs = history ? readJson(history, warnings) : null;

  if (runs !== null && !Array.isArray(runs)) {
    warnings.push(`${history}: expected a list of runs`);
    runs = null;
  }

  runs = (runs ?? []).filter((r) => r && typeof r === 'object').sort((a, b) => String(a.date ?? '').localeCompare(String(b.date ?? '')));

  const owners = readOwners(detections, warnings);
  const names = ownerNames(owners);
  const state = upstreamState ? readJson(upstreamState, warnings) : null;
  const prState = state && typeof state.prs === 'object' && state.prs ? state.prs : {};

  // Fuzzing fixes sent to other projects (fuzzing-upstream.yml in this repo).
  const fuzzingList = fuzzing ? readYaml(fuzzing, warnings) : null;
  const fuzzingFixes = (Array.isArray(fuzzingList) ? fuzzingList : [])
    .filter((e) => e && typeof e === 'object' && typeof e.url === 'string')
    .map(({ url }) => ({ url, state: prState[url]?.state ?? null, title: String(prState[url]?.title ?? '').trim(), checked: prState[url]?.checked ?? null }));

  const sigmaDir = join(detections, 'sigma');
  const files = isDir(sigmaDir) ? readdirSync(sigmaDir).filter((f) => /\.ya?ml$/.test(f)).sort() : [];
  const rules = [];

  for (const file of files) {
    const slug = file.replace(/\.ya?ml$/, '');

    if (!SAFE_NAME.test(slug)) {
      warnings.push(`sigma/${file}: name not usable in a URL, skipped`);
      continue;
    }

    const source = readText(join(sigmaDir, file));
    let rule;

    try {
      rule = parse(source);
    } catch (e) {
      warnings.push(`sigma/${file}: not valid YAML, skipped (${e.message.split('\n')[0]})`);
      continue;
    }

    if (!rule || typeof rule !== 'object') {
      warnings.push(`sigma/${file}: empty, skipped`);
      continue;
    }

    const dsDir = join(detections, 'datasets', slug);
    const dataset = readYaml(join(dsDir, 'dataset.yml'), warnings);
    const recording = readJson(join(dsDir, 'recording.json'), warnings);
    const scenarios = recording
      ? { 'true positive': scenarioIds(recording, readText(join(dsDir, 'tp-sysmon_linux.log')), 'true_positive'), benign: scenarioIds(recording, readText(join(dsDir, 'benign-sysmon_linux.log')), 'benign') }
      : null;
    // Splunk names Windows detections windows_*, where our Sigma rules use win_*.
    const splunkPath = findFile(join(detections, 'content', 'detections'), `${slug}.yml`)
      ?? (slug.startsWith('win_') ? findFile(join(detections, 'content', 'detections'), `windows_${slug.slice(4)}.yml`) : null);
    const s1Dir = join(detections, 'sentinelone', `${slug}-latest`);
    const s1File = isDir(s1Dir) ? readdirSync(s1Dir).filter((f) => f.endsWith('.conf')).sort()[0] : null;
    const ev = evidence ? readJson(join(evidence, `${slug}.json`), warnings) : null;
    const emulation = existsSync(join(detections, 'emulation', `${slug}.yaml`)) ? `emulation/${slug}.yaml` : null;

    rules.push({
      slug,
      file: `sigma/${file}`,
      rule,
      source,
      dataset: dataset && typeof dataset === 'object' ? dataset : null,
      recording: recording && typeof recording === 'object' ? recording : null,
      scenarios,
      emulation,
      splunk: splunkPath ? { path: posix(splunkPath.slice(detections.length + 1)), text: readText(splunkPath) } : null,
      s1: s1File ? { path: `sentinelone/${slug}-latest/${s1File}`, text: readText(join(s1Dir, s1File)) } : null,
      evidence: ev && typeof ev === 'object' && !Array.isArray(ev) ? ev : null,
      summary: summary?.rules && typeof summary.rules === 'object' ? (summary.rules[slug] ?? null) : null,
      ci: runs.map((run) => ({ run, status: ciStatus(run, slug) })),
      // Who looks after the rule: owners.json, else the Sigma author.
      owners: owners[slug] ?? sigmaAuthors(rule.author),
      ownersFrom: owners[slug] ? 'owners' : 'author',
      ai: aiDrafted(rule, names),
      upstream: upstream
        .filter((u) => u.rule === slug)
        .map((u) => ({ ...u, state: u.url ? (prState[u.url]?.state ?? null) : 'not opened', title: u.url ? String(prState[u.url]?.title ?? '').trim() : '', checked: u.url ? (prState[u.url]?.checked ?? null) : null })),
    });
  }

  return {
    detections,
    rules,
    attackNames,
    manifest,
    summary: summary && typeof summary === 'object' ? summary : null,
    runs,
    upstream,
    fuzzingFixes,
    upstreamChecked: state?.generated ?? null,
    warnings,
  };
}

/**
 * The real malware sample a rule was checked against, from dataset.yml's sandbox_check: its counts, and the
 * matched events when visi-detections publishes them and the replay ran over them. null without a check.
 * `result` is the replay's verdict on those events ('pass' or 'fail'), or null when it has none.
 */
export function sandboxCheck(r) {
  const c = r.dataset?.sandbox_check;

  if (!c || typeof c !== 'object') return null;

  const matches = Number(c.matches);
  const events = Number(c.events);

  if (!Number.isInteger(matches) || !Number.isInteger(events) || matches < 1 || events < matches) return null;

  const family = String(c.family ?? '');
  const sha256 = String(c.malwarebazaar_sha256 ?? '');
  const file = String(c.path ?? '');
  const ev = r.evidence?.sandbox && typeof r.evidence.sandbox === 'object' ? r.evidence.sandbox : null;

  return {
    matches,
    events,
    family: /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}$/.test(family) ? family : '',
    sha256: /^[0-9a-f]{64}$/.test(sha256) ? sha256 : null,
    file: /^sandbox-[a-z0-9_-]+\.log$/.test(file) ? file : null,
    result: ev ? (ev.passed === true && !ev.error ? 'pass' : 'fail') : null,
    error: ev?.error ? String(ev.error) : '',
    replayed: Number.isInteger(ev?.matches) ? ev.matches : null,
    replayedEvents: Number.isInteger(ev?.events_total) ? ev.events_total : null,
    sample: Array.isArray(ev?.sample) ? ev.sample.filter((e) => e && typeof e === 'object') : [],
  };
}

/** Evidence files of one case, each joined with its thresholds from dataset.yml. */
export function evidenceFiles(r, kind) {
  const files = (r.evidence?.files ?? []).filter((f) => f && normCase(f.case) === kind);
  const entries = kind === 'true positive' ? (r.dataset?.true_positive ?? []) : (r.dataset?.benign ?? []);

  return files.map((f) => {
    const entry = entries.find((d) => d && basename(String(d.path)) === basename(String(f.path ?? '').replaceAll('\\', '/'))) ?? null;
    const matches = f.matches === null || f.matches === undefined ? NaN : Number(f.matches);
    const lo = kind === 'true positive' ? Number(entry?.min_matches ?? 1) : null;
    const hi = kind === 'benign' ? Number(entry?.max_matches ?? 0) : null;
    const computed = Number.isFinite(matches) && (lo === null || matches >= lo) && (hi === null || matches <= hi);
    // The replay's own verdict wins; the thresholds here only fill in when it is missing.
    const ok = typeof f.passed === 'boolean' ? f.passed && !f.error : computed && !f.error;

    return { ...f, name: basename(String(f.path ?? '').replaceAll('\\', '/')), matches: Number.isFinite(matches) ? matches : null, lo, hi, ok };
  });
}

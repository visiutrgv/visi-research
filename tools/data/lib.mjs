// Shared helpers for the public reference loaders in tools/data/.
// No dependencies beyond Node 24 (fetch, crypto).

import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const TOOLS_DIR = dirname(fileURLToPath(import.meta.url));
export const ROOT = resolve(TOOLS_DIR, '..', '..');
export const DATA_DIR = join(ROOT, 'data');
export const SOURCES_FILE = join(TOOLS_DIR, 'sources.json');

const UA = 'visi-research-data/1.0 (+https://visiutrgv.org/research/)';

export function sha256(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

/** GET a URL as bytes, with a few retries on network errors and 5xx. */
export async function fetchBytes(url, { retries = 3, headers = {} } = {}) {
  let last;

  for (let i = 0; i <= retries; i++) {
    try {
      const res = await fetch(url, { headers: { 'User-Agent': UA, ...headers } });

      if (res.ok) return Buffer.from(await res.arrayBuffer());
      last = new Error(`GET ${url}: ${res.status} ${res.statusText}`);
      if (res.status < 500 && res.status !== 429) throw last;
    } catch (err) {
      last = err;
      if (/: 4\d\d /.test(err.message) && !/: 429 /.test(err.message)) throw err;
    }
    if (i < retries) await new Promise((r) => setTimeout(r, 1000 * 2 ** i));
  }
  throw last;
}

export async function fetchJson(url, opts) {
  return JSON.parse((await fetchBytes(url, opts)).toString('utf8'));
}

/** GitHub API GET; uses GITHUB_TOKEN from the environment if set (CI), never prints it. */
export async function githubJson(path) {
  const headers = { Accept: 'application/vnd.github+json' };

  if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;

  return fetchJson(`https://api.github.com${path}`, { headers });
}

/** Throws unless the bytes hash to the pinned sha256. */
export function verifySha256(buf, expected, label) {
  const got = sha256(buf);

  if (!expected) throw new Error(`${label}: no pinned sha256 in tools/data/sources.json`);
  if (got !== expected) throw new Error(`${label}: sha256 mismatch (pinned ${expected}, got ${got}); refusing to use it`);

  return got;
}

export function readSources(file = SOURCES_FILE) {
  return JSON.parse(readFileSync(file, 'utf8'));
}

export function writeSources(sources, file = SOURCES_FILE) {
  writeFileSync(file, `${JSON.stringify(sources, null, 2)}\n`);
}

/**
 * JSON with one array element (or one top-level key) per line: small diffs in git,
 * still parseable by anything.
 */
export function stringifyLines(value) {
  if (Array.isArray(value)) return value.length ? `[\n${value.map((v) => JSON.stringify(v)).join(',\n')}\n]\n` : '[]\n';
  if (value && typeof value === 'object') {
    const keys = Object.keys(value);

    return keys.length ? `{\n${keys.map((k) => `${JSON.stringify(k)}: ${JSON.stringify(value[k])}`).join(',\n')}\n}\n` : '{}\n';
  }

  return `${JSON.stringify(value)}\n`;
}

export function writeJson(file, value, { pretty = false } = {}) {
  mkdirSync(dirname(file), { recursive: true });
  const text = pretty ? `${JSON.stringify(value, null, 2)}\n` : stringifyLines(value);

  writeFileSync(file, text);

  return Buffer.byteLength(text);
}

export function readJsonIf(file) {
  return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null;
}

/** Drops ATT&CK "(Citation: X)" markers and tidies the space they leave. */
export function stripCitations(text) {
  return String(text ?? '')
    .replace(/\s*\(Citation:[^)]*\)/g, '')
    .replace(/[ \t]+([.,;:])/g, '$1')
    .replace(/[ \t]{2,}/g, ' ')
    .trim();
}

/** Public-site rule: no e-mail addresses, even inside quoted upstream text. */
export function redactEmails(text) {
  return String(text ?? '').replace(/[\w.%+-]+(?:@|\[@\])[\w-]+(?:(?:\.|\[\.\])[\w-]+)*(?:\.|\[\.\])[A-Za-z]{2,}/g, '[e-mail removed]');
}

/** Turns ATT&CK markdown links [text](url) into plain text. */
export function unlink(text) {
  return String(text ?? '').replace(/\[([^\]]+)\]\((?:https?:\/\/[^)]+)\)/g, '$1');
}

/**
 * ATT&CK text carries a little HTML (<code>, the odd <br>). The site renders
 * our text as plain text, so code becomes `backticks` and other tags go.
 */
export function plainMarkup(text) {
  return String(text ?? '')
    .replace(/<code>([\s\S]*?)<\/code>/gi, '`$1`')
    .replace(/<br\s*\/?>/gi, ' ')
    .replace(/<\/?(?:b|i|em|strong|p|span|sup|sub|a|pre|ul|ol|li)(?:\s[^<>]*)?>/gi, '');
}

export function firstParagraph(text) {
  const clean = plainMarkup(unlink(stripCitations(text)));

  return clean.split(/\n\s*\n/)[0].trim();
}

/** Cuts text to at most `max` characters on a word boundary, adding an ellipsis. */
export function trimText(text, max) {
  const t = String(text ?? '').replace(/\s+/g, ' ').trim();

  if (t.length <= max) return t;
  const cut = t.slice(0, max - 1);
  const sp = cut.lastIndexOf(' ');

  return `${(sp > max * 0.6 ? cut.slice(0, sp) : cut).replace(/[\s,;:.]+$/, '')}…`;
}

/** Lowercase, letters and digits only: "Fancy Bear" == "FANCY-BEAR" == "fancybear". */
export function normAlias(name) {
  return String(name ?? '')
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '');
}

export function slug(name) {
  return String(name ?? '')
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
}

export function uniqBy(list, key) {
  const seen = new Set();
  const out = [];

  for (const x of list) {
    const k = key(x);

    if (!k || seen.has(k)) continue;
    seen.add(k);
    out.push(x);
  }

  return out;
}

export function today(now = new Date()) {
  return now.toISOString().slice(0, 10);
}

/** Minimal flag parser: --check, --bump, --out DIR, --in FILE. */
export function flags(argv = process.argv.slice(2)) {
  const out = { check: false, bump: false };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];

    if (a === '--check') out.check = true;
    else if (a === '--bump') out.bump = true;
    else if (a.startsWith('--') && argv[i + 1] && !argv[i + 1].startsWith('--')) out[a.slice(2)] = argv[++i];
    else if (a.startsWith('--')) out[a.slice(2)] = true;
  }

  return out;
}

export function isMain(meta) {
  return process.argv[1] && resolve(process.argv[1]) === fileURLToPath(meta.url);
}

/** Print a --check result; in GitHub Actions also set step outputs. */
export function reportCheck(result) {
  console.log(JSON.stringify(result));
  if (process.env.GITHUB_OUTPUT) {
    writeFileSync(process.env.GITHUB_OUTPUT, `newer=${result.newer}\nlatest=${result.latest}\n`, { flag: 'a' });
  }
}

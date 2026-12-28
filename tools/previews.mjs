#!/usr/bin/env node
// What the cards over GitHub links show (site.js): reads the built pages, finds every link to a
// pull request, issue or commit, and asks GitHub about each one.
//
//   node tools/previews.mjs --dist dist [--state github-previews.json]
//
// Writes dist/github.json: {icons, items: {"owner/repo/pull/1": {...}}}. The visitor's browser reads
// that file and never calls GitHub. --state keeps the last answers, for links GitHub doesn't answer
// for this time. What GitHub says is gone, which is also its answer for a repository made private, is
// dropped. A link without an entry simply has no card.

import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { GH_ICONS } from '../src/github-icons.mjs';
import { createGitHub } from './github.mjs';

const MAX_LINKS = 300;
const TEXT_MAX = 260;
// A description can be 65,000 characters; its start is enough, and keeps the patterns below fast.
const READ_MAX = 8000;
// GitHub being slow must not hold up the build: after this, the rest keep their last answers.
const TIME_MAX = 120_000;
const GONE = [404, 410, 451];

// site.js has the same pattern: both must turn a link into the same key.
const LINK = /^https:\/\/github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+)\/(?:(pull|issues)\/(\d+)|(commit)\/([0-9a-f]{7,40}))(?:[/?#].*)?$/;

/** A link to a pull request, issue or commit -> {key, kind, repo, id}, else null. */
export function parseLink(url) {
  const m = LINK.exec(String(url ?? '').trim());

  if (!m) return null;

  const repo = `${m[1]}/${m[2]}`;
  const kind = m[3] ?? m[5];
  const id = m[4] ?? m[6];

  return { key: `${repo}/${kind}/${id}`, kind, repo, id };
}

/** Every such link in a page, by key. */
export function linksIn(html, out = new Map()) {
  for (const [, href] of String(html).matchAll(/\bhref="(https:\/\/github\.com\/[^"]+)"/g)) {
    const link = parseLink(href.replaceAll('&amp;', '&'));

    if (link) out.set(link.key, link);
  }

  return out;
}

// Only real tags: "/home/<user>/.cache" keeps its placeholder.
const HTML_TAG = /<\/?(?:a|b|blockquote|br|code|details|div|em|h[1-6]|hr|i|img|kbd|li|ol|p|picture|pre|source|span|strong|sub|summary|sup|table|tbody|td|th|thead|tr|ul)\b[^>\n]*>/gi;

const EMAIL = /[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,}/g;
const TRAILER = /^\s*[A-Z][A-Za-z-]+-[Bb]y:/;

/** A title or name on one line, without email addresses. */
const line = (s) => String(s ?? '').replace(EMAIL, '').replace(/<\s*>/g, '').replace(/\s+/g, ' ').trim();

/** The first words of a Markdown description, as plain text: no template headings, checkboxes, code or addresses. */
export function excerpt(markdown, max = TEXT_MAX) {
  const source = String(markdown ?? '');
  const text = (source.length <= READ_MAX ? source : source.slice(0, READ_MAX).replace(/\S*$/, ''))
    .replace(/\r/g, '')
    .replace(/<!--[\s\S]*?(-->|$)/g, ' ')
    .replace(/(```|~~~)[\s\S]*?(\1|$)/g, ' ')
    .replace(/!\[[^\]]*\]\([^)]*\)/g, ' ')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(HTML_TAG, ' ')
    .split('\n')
    .filter((l) => !/^\s*(#{1,6}\s|[-*+]\s*\[[ xX]\]|[|]|[-=*_]{3,}\s*$|\*\*[^*]+\*\*:?\s*$)/.test(l) && !TRAILER.test(l))
    .map((l) => l.replace(/^\s*(?:>|[-*+]|\d+[.)])\s+/, ''))
    .join(' ')
    .replace(/(\*\*|__|~~|`|\*)(\S(?:.*?\S)?)\1/g, '$2')
    .replace(EMAIL, '')
    .replace(/\s+/g, ' ')
    .trim();

  return text.length <= max ? text : `${text.slice(0, max - 1).replace(/\s+\S*$/, '')}…`;
}

const count = (n) => (Number.isInteger(n) && n >= 0 ? n : null);

/** GitHub's answer -> what the card shows. */
export function toPreview({ kind, repo, id }, d) {
  if (kind === 'commit') {
    let [title, ...rest] = String(d.commit?.message ?? '').split('\n');
    const named = rest.findIndex((l) => l.trim() && !TRAILER.test(l));

    // "Merge pull request #60 from x/y" says less than the pull request's own title under it.
    if (/^Merge pull request #\d+ /.test(title) && named >= 0) [title, rest] = [rest[named].trim(), rest.slice(named + 1)];

    // A commit without a GitHub account has only the name its author set; never the email.
    return { kind, repo, id: id.slice(0, 7), state: 'commit', title: line(title), text: excerpt(rest.join('\n')), author: line(d.author?.login ?? d.commit?.author?.name), date: d.commit?.author?.date ?? null, added: count(d.stats?.additions), removed: count(d.stats?.deletions), files: Array.isArray(d.files) && d.files.length < 300 ? d.files.length : null };
  }

  const base = { kind, repo, id, title: line(d.title), text: excerpt(d.body), author: d.user?.login ?? '', date: d.created_at ?? null, comments: count(d.comments) };

  // GitHub answers /issues/ for a pull request too; its link opens the pull request.
  if (kind === 'issues') return { ...base, state: d.pull_request ? (d.pull_request.merged_at ? 'merged' : d.state === 'open' ? 'open' : 'closed') : d.state === 'open' ? 'issue-open' : 'issue-closed', ended: d.closed_at ?? null };

  return { ...base, state: d.merged_at ? 'merged' : d.state === 'open' ? (d.draft ? 'draft' : 'open') : 'closed', ended: d.merged_at ?? d.closed_at ?? null, added: count(d.additions), removed: count(d.deletions), files: count(d.changed_files) };
}

const API_PATH = { pull: 'pulls', issues: 'issues', commit: 'commits' };

/** links: Map from linksIn(). previous: the last items, kept for a link that can't be read now. */
export async function fetchPreviews(gh, links, previous = {}, { now = Date.now } = {}) {
  const items = {};
  const repos = new Map();
  const end = now() + TIME_MAX;
  const read = async (path) => {
    if (now() > end) throw new Error('out of time');

    return gh.get(path);
  };

  for (const link of links.values()) {
    try {
      // Asked once per repository, also when that fails.
      if (!repos.has(link.repo)) repos.set(link.repo, await read(`/repos/${link.repo}`).then((r) => ({ open: r.private === false }), (error) => ({ error })));

      const { open, error } = repos.get(link.repo);

      if (error) throw error;
      if (!open) continue;
      items[link.key] = toPreview(link, await read(`/repos/${link.repo}/${API_PATH[link.kind]}/${link.id}`));
    } catch (err) {
      console.warn(`warning: ${link.key}: ${err.message}`);
      if (!GONE.includes(err.status) && Object.hasOwn(previous, link.key)) items[link.key] = previous[link.key];
    }
  }

  return items;
}

async function main() {
  const { values } = parseArgs({ options: { dist: { type: 'string', default: 'dist' }, state: { type: 'string' } } });
  const dist = resolve(values.dist);
  const links = new Map();

  for (const f of readdirSync(dist, { recursive: true })) if (f.endsWith('.html')) linksIn(readFileSync(join(dist, f), 'utf8'), links);
  if (links.size > MAX_LINKS) {
    console.warn(`warning: ${links.size} GitHub links; only the first ${MAX_LINKS} get a preview`);
    for (const key of [...links.keys()].slice(MAX_LINKS)) links.delete(key);
  }

  let previous = {};

  if (values.state && existsSync(values.state)) {
    try {
      previous = JSON.parse(readFileSync(values.state, 'utf8')) ?? {};
    } catch {
      console.warn(`warning: ${values.state} is not valid JSON; starting without it`);
    }
  }

  const items = await fetchPreviews(createGitHub(), links, previous);

  if (values.state) writeFileSync(values.state, `${JSON.stringify(items, null, 1)}\n`);
  writeFileSync(join(dist, 'github.json'), JSON.stringify({ icons: GH_ICONS, items }));
  console.log(`${Object.keys(items).length} of ${links.size} GitHub links have a preview`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();

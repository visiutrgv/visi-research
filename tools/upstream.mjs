#!/usr/bin/env node
// Where each rule and each fuzzing fix stands upstream: reads upstream.yml from the
// visi-detections checkout and fuzzing-upstream.yml from this repo and, for entries
// with a pull request URL, asks GitHub whether it is open, merged or closed.
//
//   node tools/upstream.mjs --detections detections [--fuzzing fuzzing-upstream.yml] [--out upstream-state.json]
//
// Writes {generated, prs: {<url>: {state, title, checked}}}. Entries without a
// URL are shown as "not opened" by the build and need no request. A PR that
// can't be read keeps its last known state from the old file, if any.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { parse } from 'yaml';

import { createGitHub } from './github.mjs';

/** "https://github.com/OWNER/REPO/pull/123" -> {owner, repo, number}, else null. */
export function parsePrUrl(url) {
  const m = /^https:\/\/github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+)\/pull\/(\d+)\/?(?:[#?].*)?$/.exec(String(url ?? '').trim());

  return m ? { owner: m[1], repo: m[2], number: Number(m[3]) } : null;
}

/** The entries of upstream.yml (or, by `key`, another list), whatever its top-level shape. */
export function entries(data, key = 'rule') {
  const list = Array.isArray(data) ? data : Array.isArray(data?.entries) ? data.entries : [];

  return list.filter((e) => e && typeof e === 'object' && e[key]);
}

export async function fetchStates(gh, list, previous = {}, now = new Date()) {
  const prs = {};

  for (const e of list) {
    const pr = parsePrUrl(e.url);

    if (!pr || prs[e.url]) continue;

    try {
      const data = await gh.get(`/repos/${pr.owner}/${pr.repo}/pulls/${pr.number}`);

      prs[e.url] = { state: data.merged_at ? 'merged' : data.state === 'open' ? (data.draft ? 'draft' : 'open') : 'closed', title: data.title ?? '', checked: now.toISOString() };
    } catch (err) {
      console.warn(`warning: ${e.url}: ${err.message}`);
      if (previous[e.url]) prs[e.url] = previous[e.url];
    }
  }

  return { generated: now.toISOString(), prs };
}

async function main() {
  const { values } = parseArgs({ options: { detections: { type: 'string', default: 'detections' }, fuzzing: { type: 'string' }, out: { type: 'string', default: 'upstream-state.json' } } });
  const files = [[join(resolve(values.detections), 'upstream.yml'), 'rule'], ...(values.fuzzing ? [[resolve(values.fuzzing), 'url']] : [])];
  let previous = {};

  try {
    previous = JSON.parse(readFileSync(values.out, 'utf8')).prs ?? {};
  } catch {
    previous = {};
  }

  const list = [];

  for (const [file, key] of files) {
    if (!existsSync(file)) {
      console.warn(`warning: ${file} not found; its pull requests are not checked`);
      continue;
    }

    try {
      list.push(...entries(parse(readFileSync(file, 'utf8')), key));
    } catch (e) {
      console.warn(`warning: ${file}: ${e.message.split('\n')[0]}; upstream state not updated`);

      return;
    }
  }

  const state = await fetchStates(createGitHub(), list, previous);

  writeFileSync(values.out, `${JSON.stringify(state, null, 1)}\n`);
  console.log(`checked ${Object.keys(state.prs).length} pull requests into ${values.out}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();

#!/usr/bin/env node
// CI history for the rule pages: the last 30 completed runs of the
// detections workflow on main of visiutrgv/visi-detections, each with the
// per-rule results its test tools published as "visi-results <engine> n/m"
// notice annotations (tools/ci_results.py in that repo).
//
//   node tools/history.mjs [--out history.json] [--repo visiutrgv/visi-detections] [--branch main] [--runs 30]
//
// Writes [{run_id, sha, date, url, conclusion, results: [{engine, rule, case, file, result, ...}]}],
// newest first. Runs already in the output file are reused (annotations of a
// finished run don't change), which keeps unauthenticated use under GitHub's
// 60 requests an hour. On an API failure it keeps the old file and exits 0,
// so the site still builds and says what it has.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { createGitHub } from './github.mjs';

/**
 * Rebuild the published results from a job's annotations, as VISI Ocelot does.
 * One job may publish more than once (the harness check, then the real rules), each time as parts 1/n to n/n.
 * GitHub lists a job's annotations newest first, so the last part comes before the first: the list is read from
 * its end, and from its start only if that gives more. A publish with a part missing, or that does not parse,
 * is skipped, not guessed at.
 */
export function resultsFromAnnotations(annotations) {
  const parts = [];

  for (const a of annotations ?? []) {
    const m = /^visi-results (\S+) (\d+)\/(\d+)$/.exec(a?.title ?? '');

    if (m && a.annotation_level === 'notice') parts.push({ engine: m[1], n: Number(m[2]), total: Number(m[3]), text: a.message ?? '' });
  }

  const given = publishes(parts);
  const reversed = publishes(parts.toReversed());

  if (given.length !== reversed.length) return (given.length > reversed.length ? given : reversed).flat();

  // As many either way: where they differ, a part is missing and one of them joined two publishes. Keep what both found.
  const both = new Set(given.map((p) => JSON.stringify(p)));

  return reversed.filter((p) => both.has(JSON.stringify(p))).flat();
}

/** The results of each whole publish in a list of parts, whose parts must follow each other from 1 to n. */
function publishes(parts) {
  const found = [];
  const open = new Map();

  for (const { engine, n, total, text } of parts) {
    const before = n === 1 ? { n: 0, total, text: '' } : open.get(engine);

    open.delete(engine);
    if (before?.n !== n - 1 || before.total !== total) continue;
    if (n < total) {
      open.set(engine, { n, total, text: before.text + text });
      continue;
    }

    try {
      const data = JSON.parse(before.text + text);

      found.push((data.results ?? []).filter((r) => r && typeof r === 'object').map((r) => ({ engine: data.engine || engine, ...r })));
    } catch {
      // Cut short or damaged: skipped.
    }
  }

  return found;
}

/** Fetch the history through a client with get() and all(); `previous` runs are reused by run_id. */
export async function fetchHistory(gh, { repo = 'visiutrgv/visi-detections', workflow = 'detections.yml', branch = 'main', runs = 30, previous = [] } = {}) {
  const data = await gh.get(`/repos/${repo}/actions/workflows/${workflow}/runs?branch=${encodeURIComponent(branch)}&status=completed&per_page=${runs}`);
  const known = new Map((previous ?? []).map((r) => [r.run_id, r]));
  const out = [];

  for (const run of (data?.workflow_runs ?? []).slice(0, runs)) {
    if (known.has(run.id)) {
      out.push(known.get(run.id));
      continue;
    }

    const jobs = await gh.all(`/repos/${repo}/actions/runs/${run.id}/jobs?filter=latest`, { key: 'jobs' });
    const results = [];

    for (const job of jobs) {
      // A job's id is also its check run's id.
      const annotations = await gh.all(`/repos/${repo}/check-runs/${job.id}/annotations`);

      results.push(...resultsFromAnnotations(annotations));
    }

    out.push({
      run_id: run.id,
      sha: run.head_sha,
      date: run.run_started_at ?? run.created_at,
      url: run.html_url,
      conclusion: run.conclusion,
      results,
    });
  }

  return out;
}

async function main() {
  const { values } = parseArgs({
    options: {
      out: { type: 'string', default: 'history.json' },
      repo: { type: 'string', default: 'visiutrgv/visi-detections' },
      runs: { type: 'string', default: '30' },
      branch: { type: 'string', default: 'main' },
    },
  });
  const out = resolve(values.out);
  let previous = [];

  if (existsSync(out)) {
    try {
      previous = JSON.parse(readFileSync(out, 'utf8'));
    } catch {
      previous = [];
    }
  }

  try {
    const history = await fetchHistory(createGitHub(), { repo: values.repo, branch: values.branch, runs: Number(values.runs) || 30, previous });

    writeFileSync(out, `${JSON.stringify(history, null, 1)}\n`);
    console.log(`wrote ${history.length} runs to ${values.out}`);
  } catch (e) {
    console.warn(`warning: CI history not updated: ${e.message}`);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();

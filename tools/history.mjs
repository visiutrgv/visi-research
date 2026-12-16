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
 * Rebuild the published results from annotations, as VISI TIP does: chunks of
 * one publish are concatenated in order (1/n .. n/n) and parsed as JSON. One
 * job may publish more than once (the harness check, then the real rules).
 * A publish that does not parse is skipped, not guessed at.
 */
export function resultsFromAnnotations(annotations) {
  const parts = new Map();

  for (const a of annotations ?? []) {
    const m = /^visi-results (\S+) (\d+)\/(\d+)$/.exec(a?.title ?? '');

    if (!m || a.annotation_level !== 'notice') continue;

    const [, engine, n, total] = m;
    const entry = parts.get(engine) ?? [];

    entry.push({ n: Number(n), total: Number(total), text: a.message ?? '' });
    parts.set(engine, entry);
  }

  const out = [];

  for (const [engine, chunks] of parts) {
    let buffer = '';
    let expect = 1;

    for (const chunk of chunks) {
      if (chunk.n === 1) {
        buffer = '';
        expect = 1;
      }

      if (chunk.n !== expect) {
        buffer = '';
        expect = 1;
        continue;
      }

      buffer += chunk.text;
      expect++;

      if (chunk.n === chunk.total) {
        try {
          const data = JSON.parse(buffer);

          for (const r of data.results ?? []) if (r && typeof r === 'object') out.push({ engine: data.engine || engine, ...r });
        } catch {
          // A truncated publish is skipped.
        }

        buffer = '';
        expect = 1;
      }
    }
  }

  return out;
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

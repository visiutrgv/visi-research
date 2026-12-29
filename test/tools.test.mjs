import assert from 'node:assert/strict';
import { test } from 'node:test';

import { fetchHistory, resultsFromAnnotations } from '../tools/history.mjs';
import { entries, fetchStates, parsePrUrl } from '../tools/upstream.mjs';

const publish = (engine, results, size = 40) => {
  const data = JSON.stringify({ engine, results });
  const parts = [];

  for (let i = 0; i < data.length; i += size) parts.push(data.slice(i, i + size));

  return parts.map((message, i) => ({ title: `visi-results ${engine} ${i + 1}/${parts.length}`, annotation_level: 'notice', message }));
};

const r1 = { rule: 'a', case: 'true positive', file: 'tp.log', result: 'pass', observed: 3, threshold: '>= 1' };
const r2 = { rule: 'a', case: 'baseline', file: 'baseline/manifest.yml', result: 'fail', observed: 2, threshold: '<= 0' };

test('reassembles chunked results, across two publishes in one job', () => {
  const annotations = [...publish('sigma', [r1]), { title: 'other', annotation_level: 'notice', message: 'x' }, ...publish('sigma', [r2])];

  assert.deepEqual(resultsFromAnnotations(annotations), [{ engine: 'sigma', ...r1 }, { engine: 'sigma', ...r2 }]);
});

test('skips a publish with a missing chunk and ignores warnings', () => {
  const parts = publish('sigma', [r1]);
  const broken = [parts[0], ...parts.slice(2)];
  const warning = publish('sigma', [r2]).map((a) => ({ ...a, annotation_level: 'warning' }));

  assert.deepEqual(resultsFromAnnotations([...broken, ...warning, ...publish('sigma', [r2])]), [{ engine: 'sigma', ...r2 }]);
});

test('the parts of a publish are read from either end of the list', () => {
  const part = (n, total, text) => ({ title: `visi-results sigma ${n}/${total}`, annotation_level: 'notice', message: text });
  const cut = (rule, total) => {
    const text = JSON.stringify({ engine: 'sigma', results: [{ rule, result: 'pass' }] });
    const size = Math.ceil(text.length / total);

    return Array.from({ length: total }, (_, i) => part(i + 1, total, text.slice(i * size, (i + 1) * size)));
  };
  const rules = (list) => resultsFromAnnotations(list).map((r) => r.rule).sort();
  // What GitHub returned for a real job: the rules' last part, their first part, then the harness check before them.
  const job = [...cut('harness', 1), ...cut('real', 2)];

  assert.deepEqual(rules(job), ['harness', 'real']);
  assert.deepEqual(rules(job.toReversed()), ['harness', 'real']);
  // Eleven parts, and two publishes of the same length.
  assert.deepEqual(rules(cut('long', 11).toReversed()), ['long']);
  assert.deepEqual(rules([...cut('one', 3), ...cut('two', 3)].toReversed()), ['one', 'two']);
  // A publish with a part missing is left out, and the next one is still read.
  assert.deepEqual(rules([...cut('gone', 3).slice(0, 2), ...cut('two', 3)]), ['two']);
  assert.deepEqual(rules([...cut('one', 3), ...cut('gone', 3).slice(0, 2)].toReversed()), ['one']);
  assert.deepEqual(rules(cut('gone', 3).slice(1)), []);
  assert.deepEqual(rules([...cut('gone', 3).slice(1), ...cut('two', 3)]), ['two']);
  // Two parts each and one of them lost: never the rule of one publish with the result of another.
  const two = (rule, file, result) => {
    const text = JSON.stringify({ engine: 'sigma', results: [{ rule, case: 'benign', file, result }] });

    return [part(1, 2, text.slice(0, 60)), part(2, 2, text.slice(60))];
  };
  const [a1, a2] = two('A', 'datasets/one.log', 'pass');
  const [b1, b2] = two('B', 'datasets/two.log', 'fail');

  for (const list of [[a2, b1, b2], [a1, a2, b1]]) {
    for (const l of [list, list.toReversed()]) {
      for (const r of resultsFromAnnotations([...l, ...cut('harness', 1)])) assert.ok(r.rule === 'harness' || (r.rule === 'B') === (r.result === 'fail'), JSON.stringify(r));
    }
  }
  assert.deepEqual(rules([part(0, 1, '{"results":[{"rule":"zero"}]}'), part(3, 2, '{}')]), []);
});

test('fetchHistory reads runs, jobs and annotations, and reuses known runs', async () => {
  const calls = [];
  const gh = {
    async get(path) {
      calls.push(path);
      assert.match(path, /\/actions\/workflows\/detections\.yml\/runs\?branch=main&status=completed&per_page=30$/);

      return {
        workflow_runs: [
          { id: 2, head_sha: 'b'.repeat(40), run_started_at: '2026-12-16T00:00:00Z', html_url: 'https://github.com/x/y/actions/runs/2', conclusion: 'failure' },
          { id: 1, head_sha: 'a'.repeat(40), run_started_at: '2026-12-15T00:00:00Z', html_url: 'https://github.com/x/y/actions/runs/1', conclusion: 'success' },
        ],
      };
    },
    async all(path) {
      calls.push(path);
      if (path.includes('/runs/2/jobs')) return [{ id: 20 }, { id: 21 }];
      if (path.includes('/check-runs/20/')) return publish('sigma', [r1]);
      if (path.includes('/check-runs/21/')) return [];

      throw new Error(`unexpected ${path}`);
    },
  };
  const previous = [{ run_id: 1, sha: 'a'.repeat(40), date: '2026-12-15T00:00:00Z', url: 'u', results: [] }];
  const history = await fetchHistory(gh, { previous });

  assert.equal(history.length, 2);
  assert.deepEqual(history[0], { run_id: 2, sha: 'b'.repeat(40), date: '2026-12-16T00:00:00Z', url: 'https://github.com/x/y/actions/runs/2', conclusion: 'failure', results: [{ engine: 'sigma', ...r1 }] });
  assert.equal(history[1], previous[0]);
  assert.ok(!calls.some((c) => c.includes('/runs/1/')), 'a known run was fetched again');
});

test('upstream: PR URLs, entries and states', async () => {
  assert.deepEqual(parsePrUrl('https://github.com/SigmaHQ/sigma/pull/5432'), { owner: 'SigmaHQ', repo: 'sigma', number: 5432 });
  assert.equal(parsePrUrl('https://example.org/pull/1'), null);
  assert.equal(parsePrUrl(null), null);
  assert.equal(entries([{ rule: 'a' }, { target: 'x' }, null]).length, 1);
  assert.equal(entries([{ url: 'a' }, { rule: 'x' }], 'url').length, 1);

  const gh = {
    async get(path) {
      if (path.endsWith('/pulls/1')) return { state: 'closed', merged_at: '2026-12-01T00:00:00Z', title: 'one' };
      if (path.endsWith('/pulls/2')) return { state: 'open', draft: false, title: 'two' };
      throw new Error('404');
    },
  };
  const list = [
    { rule: 'a', url: 'https://github.com/SigmaHQ/sigma/pull/1' },
    { rule: 'a', url: 'https://github.com/splunk/security_content/pull/2' },
    { rule: 'b', url: 'https://github.com/x/y/pull/3' },
    { rule: 'c', url: null },
  ];
  const previous = { 'https://github.com/x/y/pull/3': { state: 'open', checked: 'earlier' } };
  const now = new Date('2026-12-16T00:00:00Z');
  const state = await fetchStates(gh, list, previous, now);

  assert.equal(state.prs['https://github.com/SigmaHQ/sigma/pull/1'].state, 'merged');
  assert.equal(state.prs['https://github.com/splunk/security_content/pull/2'].state, 'open');
  assert.deepEqual(state.prs['https://github.com/x/y/pull/3'], previous['https://github.com/x/y/pull/3']);
  assert.equal(Object.keys(state.prs).length, 3);
});

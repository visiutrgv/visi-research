import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';

import { GH_ICONS, ghIcon } from '../src/github-icons.mjs';
import { prPill } from '../src/layout.mjs';
import { createGitHub } from '../tools/github.mjs';
import { excerpt, fetchPreviews, linksIn, parseLink, toPreview } from '../tools/previews.mjs';

test('pull requests, issues and commits are recognized; other GitHub links are not', () => {
  assert.deepEqual(parseLink('https://github.com/SigmaHQ/sigma/pull/12/files#diff-1'), { key: 'SigmaHQ/sigma/pull/12', kind: 'pull', repo: 'SigmaHQ/sigma', id: '12' });
  assert.equal(parseLink('https://github.com/x/y.z/issues/3').key, 'x/y.z/issues/3');
  assert.equal(parseLink(`https://github.com/x/y/commit/${'a'.repeat(40)}`).kind, 'commit');
  for (const no of ['https://github.com/x/y', 'https://github.com/x/y/issues/new?title=a', 'https://github.com/x/y/pulls', 'https://github.com/x/y/commit/main', 'https://github.com.evil.example/x/y/pull/1', 'http://github.com/x/y/pull/1', null]) assert.equal(parseLink(no), null, String(no));
});

test('the page script reads links the same way as the tool', () => {
  const pattern = (file) => /const LINK = (.+);|var LINK = (.+);/.exec(readFileSync(new URL(file, import.meta.url), 'utf8')).slice(1).find(Boolean);

  assert.equal(pattern('../public/site.js'), pattern('../tools/previews.mjs'));
});

test('links are collected once each', () => {
  const links = linksIn('<a href="https://github.com/x/y/pull/1">a</a><a class="b" href="https://github.com/x/y/pull/1?a=1&amp;b=2">b</a><a href="/x">c</a><a href="https://github.com/x/y/issues/new?title=a">d</a>');

  assert.deepEqual([...links.keys()], ['x/y/pull/1']);
});

test('an excerpt is plain words, without template parts or addresses', () => {
  const md = '<!-- Thanks for the PR! -->\r\n### Summary\r\n\r\nAdds a **rule** for `vmware -v`, see [the docs](https://x.example).\n- [x] I read the guide\n![shot](https://x.example/a.png)\n```yaml\ntitle: secret\n```\n| a | b |\n* first point\n\nCo-authored-by: Sam <sam@example.org>\nask me@example.org';

  assert.equal(excerpt(md), 'Adds a rule for vmware -v, see the docs. first point ask');
  assert.equal(excerpt('*Issue*: `cat /home/<user>/.x`<br>and <b>more</b>'), 'Issue: cat /home/<user>/.x and more');
  assert.equal(excerpt(null), '');

  const long = excerpt('word '.repeat(200));

  assert.ok(long.length <= 260 && long.endsWith('word…'));
});

test('what a card shows for each kind and state', () => {
  const pr = parseLink('https://github.com/x/y/pull/1');
  const d = { title: 'T', body: 'B', state: 'closed', merged_at: '2026-12-02T00:00:00Z', created_at: '2026-12-01T00:00:00Z', user: { login: 'sam' }, additions: 3, deletions: 0, changed_files: 2, comments: 4 };

  assert.deepEqual(toPreview(pr, d), { kind: 'pull', repo: 'x/y', id: '1', title: 'T', text: 'B', author: 'sam', date: d.created_at, comments: 4, state: 'merged', ended: d.merged_at, added: 3, removed: 0, files: 2 });
  assert.equal(toPreview(pr, { ...d, merged_at: null }).state, 'closed');
  assert.equal(toPreview(pr, { ...d, merged_at: null, state: 'open' }).state, 'open');
  assert.equal(toPreview(pr, { ...d, merged_at: null, state: 'open', draft: true }).state, 'draft');

  const issue = parseLink('https://github.com/x/y/issues/2');

  assert.equal(toPreview(issue, { state: 'open' }).state, 'issue-open');
  assert.equal(toPreview(issue, { state: 'closed' }).state, 'issue-closed');
  assert.equal(toPreview(issue, { state: 'closed', pull_request: { merged_at: 'x' } }).state, 'merged');

  const c = toPreview(parseLink(`https://github.com/x/y/commit/${'ab'.repeat(20)}`), { commit: { message: 'Fix it\n\nWhy.\n\nCo-Authored-By: A <a@example.org>', author: { name: 'Sam', email: 'sam@example.org', date: '2026-12-01T00:00:00Z' } }, author: null, stats: { additions: 1, deletions: 2 }, files: [{}] });

  assert.deepEqual([c.id, c.title, c.text, c.author, c.added, c.removed, c.files], ['abababa', 'Fix it', 'Why.', 'Sam', 1, 2, 1]);
  assert.doesNotMatch(JSON.stringify(c), /@/);

  const merge = toPreview(parseLink(`https://github.com/x/y/commit/${'ab'.repeat(20)}`), { commit: { message: 'Merge pull request #60 from x/y\n\nPublish the events' } });

  assert.deepEqual([merge.title, merge.text], ['Publish the events', '']);
  for (const s of ['merged', 'open', 'closed', 'draft', 'issue-open', 'issue-closed', 'commit']) assert.ok(GH_ICONS[s], s);
});

test('private repositories get no preview, and a failed read keeps the last answer', async () => {
  const gh = {
    async get(path) {
      if (path === '/repos/x/open') return { private: false };
      if (path === '/repos/x/closed') return { private: true };
      if (path === '/repos/x/open/pulls/1') return { title: 'one', state: 'open' };
      throw new Error('returned 500');
    },
  };
  const links = linksIn('<a href="https://github.com/x/open/pull/1">1</a><a href="https://github.com/x/open/pull/2">2</a><a href="https://github.com/x/open/pull/3">3</a><a href="https://github.com/x/closed/pull/1">4</a>');
  const items = await fetchPreviews(gh, links, { 'x/open/pull/2': { title: 'old' }, 'x/closed/pull/1': { title: 'private' } });

  assert.deepEqual(Object.keys(items), ['x/open/pull/1', 'x/open/pull/2']);
  assert.equal(items['x/open/pull/2'].title, 'old');
});

test('what GitHub says is gone is dropped, and its answer is asked for once per repository', async () => {
  const calls = [];
  const fail = (status) => ({ async get(path) { calls.push(path); throw Object.assign(new Error(`returned ${status}`), { status }); } });
  const links = linksIn('<a href="https://github.com/x/y/pull/1">1</a><a href="https://github.com/x/y/pull/2">2</a>');
  const previous = { 'x/y/pull/1': { title: 'was public' }, 'x/y/pull/2': { title: 'was public' } };

  for (const s of [404, 410, 451]) assert.deepEqual(await fetchPreviews(fail(s), links, previous), {}, String(s));
  calls.length = 0;
  for (const s of [500, 429, 403, undefined]) assert.deepEqual(await fetchPreviews(fail(s), links, previous), previous, String(s));
  assert.equal(calls.length, 4);

  const client = createGitHub({ token: '', fetchImpl: async () => ({ ok: false, status: 404, headers: new Headers() }) });

  assert.deepEqual(await fetchPreviews(client, links, previous), {}, 'the real client passes the status on');
});

test('a slow GitHub does not hold the build up', async () => {
  let t = 0;
  let calls = 0;
  const gh = { async get(path) { calls++; t += 50_000; return path === '/repos/x/y' ? { private: false } : { title: 'new', state: 'open' }; } };
  const links = linksIn([1, 2, 3, 4, 5].map((n) => `<a href="https://github.com/x/y/pull/${n}">1</a>`).join(''));
  const items = await fetchPreviews(gh, links, { 'x/y/pull/5': { title: 'old' } }, { now: () => t });

  assert.equal(calls, 3);
  assert.equal(items['x/y/pull/5'].title, 'old');

  const start = performance.now();

  for (const s of ['[', 'a', 'A-', '<', '*', '`a']) excerpt(s.repeat(65_536 / s.length));
  assert.ok(performance.now() - start < 2000);
});

test('no email address reaches a card', () => {
  const c = parseLink(`https://github.com/x/y/commit/${'ab'.repeat(20)}`);
  const p = (message, name = 'Sam') => toPreview(c, { commit: { message, author: { name } } });

  assert.deepEqual([p('Thanks sam@example.org', 'sam@example.org').title, p('x', 'sam@example.org').author], ['Thanks', '']);
  assert.equal(p('Merge pull request #60 from x/y\n\nCo-authored-by: Sam <sam@example.org>').title, 'Merge pull request #60 from x/y');
  assert.equal(p('Bump lodash@4.17.21').title, 'Bump lodash@4.17.21');
});

test('a pill has an icon only for a state GitHub has one for', () => {
  assert.match(String(prPill('merged')), /data-tone="ok"><svg class="gh-icon"/);
  assert.equal(String(prPill('not opened')), '<span class="pill" data-tone="off">not opened</span>');
  assert.equal(String(prPill(null)), '<span class="pill" data-tone="off">unknown</span>');
  assert.equal(String(ghIcon('constructor')), '');
});

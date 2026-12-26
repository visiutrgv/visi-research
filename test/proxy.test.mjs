import { afterEach, beforeEach, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../proxy/worker.js';

describe('proxy/worker.js', () => {
  const real = globalThis.fetch;
  let calls;

  beforeEach(() => {
    calls = [];
    globalThis.fetch = async (input, init) => {
      const req = input instanceof Request ? input : new Request(input, { method: init?.method });

      calls.push({ url: req.url, method: req.method, headers: req.headers, redirect: req.redirect, body: await req.text(), cf: init?.cf, cache: init?.cache });

      return new Response('ok', { status: 200, headers: { 'content-type': 'text/html', 'cache-control': 'no-store' } });
    };
  });
  afterEach(() => { globalThis.fetch = real; });

  test('lookalike pages go to the hub at the same path, query kept, never cached', async () => {
    const res = await worker.fetch(new Request('https://visiutrgv.org/research/lookalikes/manage?id=1&t=2', { headers: { 'cf-connecting-ip': '192.0.2.7', 'x-real-ip': '10.0.0.1', 'x-forwarded-for': '10.0.0.2', cookie: 'a=b' } }));

    assert.equal(calls[0].url, 'https://hub.visiutrgv.org/research/lookalikes/manage?id=1&t=2');
    assert.equal(calls[0].headers.get('x-real-ip'), '192.0.2.7', 'the visitor, not what the visitor claims');
    assert.equal(calls[0].headers.get('x-forwarded-for'), null);
    assert.equal(calls[0].headers.get('cookie'), null);
    assert.equal(calls[0].redirect, 'manual');
    assert.equal(calls[0].cache, 'no-store');
    assert.equal(calls[0].cf, undefined, 'any cacheTtl, even 0, would store the page');
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });

  test('forms are passed on whole; the rest of the site still takes no posts', async () => {
    const post = (path) => worker.fetch(new Request(`https://visiutrgv.org${path}`, { method: 'POST', body: new URLSearchParams({ email: 'a@example.org' }) }));

    assert.equal((await post('/research/lookalikes/')).status, 200);
    assert.deepEqual([calls[0].method, calls[0].body, calls[0].headers.get('content-type')], ['POST', 'email=a%40example.org', 'application/x-www-form-urlencoded;charset=UTF-8']);
    assert.equal((await post('/research/reports/')).status, 405);
    assert.equal((await post('/research/lookalikesx')).status, 405);
    assert.equal(calls.length, 1);
  });

  test('every other page still comes from GitHub Pages, cached', async () => {
    await worker.fetch(new Request('https://visiutrgv.org/research/lapin/'));
    assert.equal(calls[0].url, 'https://visiutrgv.github.io/visi-research/lapin/');
    assert.equal(calls[0].cf.cacheEverything, true);
  });
});

import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

import { icon } from '../src/layout.mjs';

const SRC = new URL('../src/', import.meta.url);
const code = readdirSync(SRC).filter((f) => f.endsWith('.mjs')).map((f) => readFileSync(new URL(f, SRC), 'utf8')).join('\n');

test('every icon a page names is drawn, and every drawing is used', () => {
  const named = new Set([...code.matchAll(/icon\('([a-z]+)'|icon: '([a-z]+)'|: '(clock)', text/g)].map((m) => m[1] ?? m[2] ?? m[3]));


  // The arrow is the default, and a rule's status names its own icon.
  for (const name of ['arrow', 'pass', 'fail']) named.add(name);

  for (const name of named) assert.doesNotMatch(String(icon(name)), /undefined/, name);

  const drawn = [...code.match(/const PATHS = \{([\s\S]*?)\n\};/)[1].matchAll(/^ {2}([a-z]+):/gm)].map((m) => m[1]);
  assert.deepEqual(drawn.filter((name) => !named.has(name) && !['linkedin', 'instagram', 'rss'].includes(name)), []);
});

test('the page clips sideways overflow, so the header stays put while the menu or search locks scrolling', () => {
  const css = readFileSync(new URL('../public/site.css', import.meta.url), 'utf8');
  const body = css.match(/^body \{([^}]*)\}/m)[1];

  assert.match(body, /overflow-x: clip;/);
  assert.match(css, /^\.topbar \{[^}]*position: sticky/m);
});

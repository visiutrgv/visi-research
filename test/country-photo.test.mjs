import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { sectorSlug } from '../src/intel.mjs';
import { cleanPhoto, heroPhoto, photoMap } from '../src/photos.mjs';
import { pickPhoto, toEntry } from '../tools/data/unsplash.mjs';

const apiPhoto = (over = {}) => ({
  id: 'abc123XYZ',
  width: 6000,
  height: 4000,
  premium: false,
  plus: false,
  color: '#a0c0e0',
  alt_description: 'blue houses on a hillside',
  description: null,
  urls: { raw: 'https://images.unsplash.com/photo-1?ixid=M3x&ixlib=rb-4.0.3' },
  links: { html: 'https://unsplash.com/photos/abc123XYZ', download_location: 'https://api.unsplash.com/photos/abc123XYZ/download?ixid=M3x' },
  user: { name: 'Sam <Doe>', links: { html: 'https://unsplash.com/@samdoe' } },
  ...over,
});

test('pickPhoto skips paid, portrait and people photos', () => {
  const results = [
    apiPhoto({ id: 'paid1', premium: true }),
    apiPhoto({ id: 'plus1', plus: true }),
    apiPhoto({ id: 'tall1', width: 3000, height: 4000 }),
    apiPhoto({ id: 'ppl1', alt_description: 'a woman walking in a market' }),
    apiPhoto({ id: 'good1' }),
  ];

  assert.equal(pickPhoto(results).id, 'good1');
  assert.equal(pickPhoto([apiPhoto({ premium: true })]), null);
  assert.equal(pickPhoto(undefined), null);
});

test('cleanPhoto only accepts Unsplash hosts over https', () => {
  const ok = toEntry('MA', apiPhoto());

  assert.equal(ok.iso2, 'MA');
  assert.equal(ok.author, 'Sam <Doe>');
  assert.equal(cleanPhoto({ ...ok, image: 'https://evil.example/photo.jpg' }), null);
  assert.equal(cleanPhoto({ ...ok, image: 'http://images.unsplash.com/photo-1' }), null);
  assert.equal(cleanPhoto({ ...ok, authorUrl: 'javascript:alert(1)' }), null);
  assert.equal(cleanPhoto({ ...ok, iso2: 'Morocco' }), null);
  assert.equal(cleanPhoto({ ...ok, color: 'red;background:url(x)' }).color, null);

  const warnings = [];
  const map = photoMap({ photos: [ok, { iso2: 'XX', image: 'nope' }] }, warnings);

  assert.deepEqual([...map.keys()], ['MA']);
  assert.equal(warnings.length, 1);
});

test('heroPhoto hotlinks the image and credits the photographer and Unsplash', () => {
  const out = String(heroPhoto(toEntry('MA', apiPhoto()), 'Morocco'));

  assert.match(out, /<img src="https:\/\/images\.unsplash\.com\/photo-1\?ixid=M3x&amp;ixlib=rb-4\.0\.3&amp;w=1280&amp;h=720&amp;fit=crop/);
  assert.match(out, /alt="Blue houses on a hillside"/);
  assert.match(out, /Photo by <a href="https:\/\/unsplash\.com\/@samdoe\?utm_source=visi_research&amp;utm_medium=referral" rel="noopener">Sam &lt;Doe&gt;<\/a> on <a href="https:\/\/unsplash\.com\/\?utm_source=visi_research&amp;utm_medium=referral"/);
  assert.match(out, /style="background:#a0c0e0"/);
});

test('sectors have photos too, keyed by their page address', () => {
  const e = toEntry('road-transport', apiPhoto(), 'sector');

  assert.equal(e.sector, 'road-transport');
  assert.equal('iso2' in e, false);
  assert.equal(toEntry('Road transport', apiPhoto(), 'sector'), null);

  const read = (f) => JSON.parse(readFileSync(new URL(`../data/intel/${f}`, import.meta.url), 'utf8'));
  const warnings = [];
  const map = photoMap(read('sector-photos.json'), warnings, 'sector');
  const slugs = new Set(read('targeting.json').sectors.map((s) => sectorSlug(s.name)));

  assert.deepEqual(warnings, []);
  assert.ok(map.size >= 28);
  assert.equal(new Set([...map.values()].map((p) => p.id)).size, map.size, 'no photo is used twice');
  for (const p of map.values()) assert.ok(p.alt, `${p.sector} has a description`);
  assert.ok([...map.keys()].filter((k) => slugs.has(k)).length >= 20, 'the photos are for sectors that have a page');
});

#!/usr/bin/env node
// Country and sector hero photos from the official Unsplash API ->
// data/intel/photos.json and data/intel/sector-photos.json.
//
//   node tools/data/unsplash.mjs                 fill in countries that have no photo yet
//   node tools/data/unsplash.mjs --pick MA=<id>  use this Unsplash photo id for a country (repeatable)
//   node tools/data/unsplash.mjs --redo MA       search again for a country (repeatable)
//   node tools/data/unsplash.mjs --list          print which countries have no photo
//   node tools/data/unsplash.mjs --sectors ...   the same for sectors, e.g. --pick finance=<id>
//
// The access key is read from UNSPLASH_ACCESS_KEY, or from the file named by
// UNSPLASH_ACCESS_KEY_FILE (default ~/.config/visi/unsplash_access_key). It is
// never printed. A demo-level key allows 50 requests an hour and each photo
// costs two (search, then the download ping the API guidelines ask for), so a
// run stops when the hourly allowance is spent and the next run carries on.
//
// Search is landscape-only with Unsplash's strict content filter, skips paid
// (Unsplash+) photos, and prefers photos whose descriptions mention no people.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

import { sectorSlug } from '../../src/intel.mjs';
import { cleanPhoto } from '../../src/photos.mjs';
import { DATA_DIR, isMain } from './lib.mjs';

const API = 'https://api.unsplash.com';

// Search words for countries whose English name searches poorly.
const QUERY = {
  GS: 'South Georgia island',
  HK: 'Hong Kong skyline',
  SG: 'Singapore skyline',
  SM: 'San Marino',
  BS: 'Bahamas beach',
  GE: 'Georgia Tbilisi',
  CU: 'Cuba Havana',
  KR: 'Seoul Gyeongbokgung palace',
  KP: 'Pyongyang',
  TW: 'Taiwan Taipei',
  // Plain-name searches picked a flag, an Arizona desert, or photos with no sense of place.
  US: 'Golden Gate Bridge San Francisco',
  MX: 'Mexico City Palacio de Bellas Artes',
  UY: 'Montevideo Rambla',
  PS: 'Bethlehem old city',
  TJ: 'Tajikistan Pamir mountains',
  BO: 'Bolivia Salar de Uyuni',
};

// Search words that show what a sector does; its name alone finds stock-photo cliches.
const SECTOR_QUERY = {
  'aerospace': 'rocket launch',
  'agriculture-and-agribusiness': 'tractor field harvest',
  'construction': 'construction site cranes',
  'consulting': 'modern office meeting room',
  'culture-and-entertainment': 'theater stage seats',
  'defense': 'fighter jet',
  'diplomacy': 'united nations flags',
  'education': 'empty lecture hall university',
  'energy': 'high voltage power lines',
  'finance': 'financial district skyline',
  'government': 'us capitol building',
  'healthcare': 'hospital corridor',
  'hospitality': 'hotel lobby',
  'legal-consulting': 'courthouse columns',
  'logistics': 'container port shipping',
  'manufacturing': 'factory assembly line robots',
  'media': 'television studio broadcast camera',
  'military': 'military base armored vehicle',
  'ngo': 'food bank donation boxes',
  'pharmaceutical': 'pharmaceutical pills production',
  'research': 'laboratory microscope',
  'retail': 'supermarket aisle',
  'road-transport': 'trucks highway',
  'semiconductor': 'silicon wafer chip',
  'technology': 'server racks',
  'telecommunications': 'cell tower antenna',
  'transportation': 'train station rail tracks',
  'water': 'water treatment plant',
};

const PEOPLE = /\b(person|people|man|men|woman|women|girl|girls|boy|boys|child|children|kid|kids|baby|crowd|portrait|face|selfie|couple|family|student|students|tourist|tourists|wearing)\b/i;

const words = (p) => [p.alt_description, p.description].filter(Boolean).join(' ');

/** Search results -> the photo to use, or null. Pure. */
export function pickPhoto(results) {
  const usable = (results ?? []).filter((p) => p && !p.premium && !p.plus && p.urls?.raw && p.links?.html && p.user?.links?.html && p.width > p.height);

  return usable.find((p) => !PEOPLE.test(words(p))) ?? null;
}

/** API photo -> an entry of the photo file. Pure. */
export function toEntry(id, p, key = 'iso2') {
  return cleanPhoto({
    [key]: id,
    id: p.id,
    image: p.urls.raw,
    page: p.links.html,
    author: p.user.name,
    authorUrl: p.user.links.html,
    alt: p.alt_description ?? p.description ?? '',
    color: p.color,
  }, key);
}

function accessKey() {
  if (process.env.UNSPLASH_ACCESS_KEY) return process.env.UNSPLASH_ACCESS_KEY.trim();
  const file = process.env.UNSPLASH_ACCESS_KEY_FILE ?? join(homedir(), '.config', 'visi', 'unsplash_access_key');

  if (existsSync(file)) return readFileSync(file, 'utf8').trim();
  throw new Error(`no Unsplash access key: set UNSPLASH_ACCESS_KEY or put it in ${file}`);
}

class OutOfRequests extends Error {}

function client(key) {
  let remaining = Infinity;

  return async function get(path) {
    if (remaining < 1) throw new OutOfRequests();
    const res = await fetch(path.startsWith('https://') ? path : `${API}${path}`, { headers: { Authorization: `Client-ID ${key}`, 'Accept-Version': 'v1' } });
    const left = Number(res.headers.get('x-ratelimit-remaining'));

    if (Number.isFinite(left)) remaining = left;
    if (res.status === 403 && remaining < 1) throw new OutOfRequests();
    if (!res.ok) throw new Error(`Unsplash ${new URL(res.url).pathname}: ${res.status} ${res.statusText}`);

    return res.json();
  };
}

/** Every country a build makes a page for: targeted countries plus actor origins. */
function countryList() {
  const targeting = JSON.parse(readFileSync(join(DATA_DIR, 'intel', 'targeting.json'), 'utf8'));
  const actors = JSON.parse(readFileSync(join(DATA_DIR, 'intel', 'actors.json'), 'utf8'));
  const names = new Map();
  const region = new Intl.DisplayNames(['en'], { type: 'region' });

  for (const c of targeting.countries ?? []) if (/^[A-Z]{2}$/.test(c?.iso2 ?? '')) names.set(c.iso2, region.of(c.iso2) ?? c.name);
  for (const a of actors) if (/^[A-Z]{2}$/.test(a?.origin?.iso2 ?? '') && !names.has(a.origin.iso2)) names.set(a.origin.iso2, region.of(a.origin.iso2) ?? a.origin.country);

  return names;
}

/** Every sector a build makes a page for, by slug. */
function sectorList() {
  const targeting = JSON.parse(readFileSync(join(DATA_DIR, 'intel', 'targeting.json'), 'utf8'));

  return new Map((targeting.sectors ?? []).map((s) => [sectorSlug(s?.name), s?.name]).filter(([slug]) => slug));
}

const COUNTRIES = { key: 'iso2', file: 'photos.json', noun: 'countries', one: 'country', id: /^[A-Z]{2}$/, query: QUERY, list: countryList };
const SECTORS = { key: 'sector', file: 'sector-photos.json', noun: 'sectors', one: 'sector', id: /^[a-z0-9]+(-[a-z0-9]+)*$/, query: SECTOR_QUERY, list: sectorList };

function readPhotos({ key, file }) {
  const path = join(DATA_DIR, 'intel', file);
  const raw = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {};

  return new Map((raw.photos ?? []).map((p) => [p[key], p]));
}

function writePhotos({ key, file }, map) {
  const photos = [...map.values()].sort((a, b) => a[key].localeCompare(b[key]));

  writeFileSync(join(DATA_DIR, 'intel', file), `${JSON.stringify({ source: 'Unsplash API (tools/data/unsplash.mjs)', photos }, null, 2)}\n`);
}

function args(argv) {
  const kind = argv.includes('--sectors') ? SECTORS : COUNTRIES;
  const out = { kind, pick: new Map(), redo: new Set(), list: false };

  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--sectors') continue;
    if (argv[i] === '--list') out.list = true;
    else if (argv[i] === '--pick') {
      const [id, photo] = String(argv[++i] ?? '').split(/=(.*)/s);

      if (!kind.id.test(id ?? '') || !/^[\w-]{6,}$/.test(photo ?? '')) throw new Error('--pick wants a country code or sector and a photo id, e.g. --pick MA=abc123XYZ');
      out.pick.set(id, photo);
    } else if (argv[i] === '--redo') {
      const id = String(argv[++i] ?? '');

      if (!kind.id.test(id)) throw new Error('--redo wants a country code or a sector');
      out.redo.add(id);
    } else throw new Error(`unknown option ${argv[i]}`);
  }

  return out;
}

async function main() {
  const opt = args(process.argv.slice(2));
  const { kind } = opt;
  const all = kind.list();
  const photos = readPhotos(kind);

  for (const id of opt.redo) photos.delete(id);
  const todo = [...all.keys()].filter((id) => opt.pick.has(id) || !photos.has(id));

  if (opt.list) {
    console.log(todo.length ? `no photo: ${todo.join(' ')}` : `every ${kind.one} has a photo`);

    return;
  }

  const get = client(accessKey());
  const misses = [];
  let done = 0;

  try {
    for (const id of todo) {
      const name = all.get(id);
      let p;

      if (opt.pick.has(id)) {
        p = await get(`/photos/${encodeURIComponent(opt.pick.get(id))}`);
        if (p.premium || p.plus) throw new Error(`${id}: photo ${p.id} is an Unsplash+ photo`);
      } else {
        const q = new URLSearchParams({ query: kind.query[id] ?? name, orientation: 'landscape', content_filter: 'high', per_page: '30' });

        p = pickPhoto((await get(`/search/photos?${q}`)).results);
      }

      const entry = p && toEntry(id, p, kind.key);

      if (!entry) {
        misses.push(id);
        continue;
      }
      // Unsplash API guidelines: ping download_location when a photo is put to use.
      await get(p.links.download_location);
      photos.set(id, entry);
      writePhotos(kind, photos);
      done++;
      console.log(`${id} ${name}: ${entry.alt || '(no description)'} by ${entry.author}`);
    }
  } catch (err) {
    if (!(err instanceof OutOfRequests)) throw err;
    console.log('Unsplash hourly request allowance used up; run again in an hour to carry on.');
  }

  writePhotos(kind, photos);
  const left = [...all.keys()].filter((id) => !photos.has(id));

  console.log(`${done} added, ${photos.size} of ${all.size} ${kind.noun} have a photo${misses.length ? `; nothing usable found for ${misses.join(' ')} (try --pick)` : ''}${left.length ? `; still to do: ${left.length}` : ''}`);
}

if (isMain(import.meta)) {
  main().catch((err) => {
    console.error(err.message);
    process.exitCode = 1;
  });
}

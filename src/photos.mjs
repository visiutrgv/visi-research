// Country and sector hero photos from Unsplash (data/intel/photos.json and
// sector-photos.json).
//
// Each entry is written by tools/data/unsplash.mjs through the official
// Unsplash API. API guidelines ask for the image to be hotlinked from
// images.unsplash.com and for a "Photo by <name> on Unsplash" credit that links
// to the photographer and to Unsplash, so the page does exactly that.

import { html } from './html.mjs';

export const UTM = 'utm_source=visi_research&utm_medium=referral';

// What a photo can belong to: the entry's key and what a good value looks like.
const KEYS = { iso2: /^[A-Z]{2}$/, sector: /^[a-z0-9]+(-[a-z0-9]+)*$/ };
const has = (p, key) => typeof p?.[key] === 'string' && KEYS[key].test(p[key]);

function httpsUrl(v, host) {
  try {
    const u = new URL(String(v));

    return u.protocol === 'https:' && u.hostname === host ? u : null;
  } catch {
    return null;
  }
}

/** One entry (for a country's `iso2` or a `sector` slug) -> a clean photo, or null if anything is off. Pure. */
export function cleanPhoto(p, key = 'iso2') {
  if (!has(p, key)) return null;
  const image = httpsUrl(p.image, 'images.unsplash.com');
  const page = httpsUrl(p.page, 'unsplash.com');
  const authorUrl = httpsUrl(p.authorUrl, 'unsplash.com');
  const author = typeof p.author === 'string' ? p.author.trim().slice(0, 80) : '';

  if (!image || !page || !authorUrl || !author) return null;

  return {
    [key]: p[key],
    id: String(p.id ?? ''),
    image: image.href,
    page: page.href,
    author,
    authorUrl: authorUrl.href,
    alt: typeof p.alt === 'string' ? p.alt.trim().slice(0, 200) : '',
    color: typeof p.color === 'string' && /^#[0-9a-f]{6}$/i.test(p.color) ? p.color : null,
  };
}

/** A photo file -> Map of its key (iso2 or sector slug) -> photo. Bad entries are reported and skipped. */
export function photoMap(raw, warnings = [], key = 'iso2') {
  const out = new Map();
  const items = Array.isArray(raw?.photos) ? raw.photos : [];

  for (const p of items) {
    const c = cleanPhoto(p, key);

    if (!c) {
      warnings.push(`intel/${key === 'iso2' ? '' : `${key}-`}photos.json: entry ${JSON.stringify(String(p?.[key] ?? '')).slice(0, 20)} is not a valid Unsplash photo, skipped`);
      continue;
    }
    out.set(c[key], c);
  }

  return out;
}

const withParams = (href, params) => {
  const u = new URL(href);

  for (const [k, v] of Object.entries(params)) u.searchParams.set(k, String(v));

  return u.href;
};

const withUtm = (href) => `${href}${href.includes('?') ? '&' : '?'}${UTM}`;

/** Hero photo with its credit line, sized for the 16:9 hero box. */
export function heroPhoto(p, name) {
  const src = (w) => withParams(p.image, { w, h: Math.round((w * 9) / 16), fit: 'crop', auto: 'format', q: 75 });
  const alt = p.alt ? `${p.alt[0].toUpperCase()}${p.alt.slice(1)}` : `A photo for ${name}`;

  return html`<figure class="hero-photo"><div class="hero-art"${p.color ? html` style="background:${p.color}"` : ''}><img src="${src(1280)}" srcset="${src(640)} 640w, ${src(1280)} 1280w, ${src(1920)} 1920w" sizes="(max-width: 900px) 100vw, 640px" alt="${alt}" width="1280" height="720" decoding="async"></div><figcaption class="photo-credit">Photo by <a href="${withUtm(p.authorUrl)}" rel="noopener">${p.author}</a> on <a href="${withUtm('https://unsplash.com/')}" rel="noopener">Unsplash</a></figcaption></figure>`;
}

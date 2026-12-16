// The world map: a small TopoJSON decoder, the Equal Earth projection and an
// inline SVG with one path per country. Only numbers from the topology reach
// the path data; country names and counts are escaped through html``.

import { html, num, plural } from './html.mjs';
import { featureIso2 } from './iso-numeric.mjs';

export const MAP_W = 960;
export const MAP_H = 470;

/**
 * Features of one object of a TopoJSON topology:
 * [{ id, name, polygons: [[ring, ...], ...] }], each ring a list of [lon, lat].
 */
export function topoFeatures(topo, object = 'countries') {
  const tf = topo?.transform;
  const [sx, sy] = tf?.scale ?? [1, 1];
  const [tx, ty] = tf?.translate ?? [0, 0];
  // Quantized arcs are delta-encoded; decode each into absolute lon/lat.
  const arcs = (topo?.arcs ?? []).map((arc) => {
    let x = 0;
    let y = 0;

    return arc.map(([dx, dy]) => {
      if (tf) {
        x += dx;
        y += dy;

        return [x * sx + tx, y * sy + ty];
      }

      return [dx, dy];
    });
  });
  const arcPoints = (i) => (i >= 0 ? arcs[i] : [...arcs[~i]].reverse()) ?? [];
  const ring = (indexes) => {
    const out = [];

    for (const i of indexes) {
      const pts = arcPoints(i);

      // Each arc after the first starts where the previous one ended.
      out.push(...(out.length ? pts.slice(1) : pts));
    }

    return out;
  };
  const geoms = topo?.objects?.[object]?.geometries ?? [];

  return geoms.map((g) => {
    const polys = g.type === 'Polygon' ? [g.arcs] : g.type === 'MultiPolygon' ? g.arcs : [];

    return { id: g.id ?? null, name: g.properties?.name ?? null, polygons: polys.map((p) => p.map(ring)) };
  });
}

// Equal Earth (Šavrič, Patterson and Jenny, 2018).
const A1 = 1.340264;
const A2 = -0.081106;
const A3 = 0.000893;
const A4 = 0.003796;
const M = Math.sqrt(3) / 2;
// Half the width of the projected world (lon 180, lat 0) fills half the viewBox.
const SCALE = MAP_W / 2 / (Math.PI / (M * A1));

/** [lon, lat] in degrees -> [x, y] in the 960 x 470 viewBox (y down, 0,0 at the center). */
export function equalEarth([lon, lat]) {
  const l = (lon * Math.PI) / 180;
  const p = (lat * Math.PI) / 180;
  const t = Math.asin(M * Math.sin(p));
  const t2 = t * t;
  const t6 = t2 * t2 * t2;
  const x = (l * Math.cos(t)) / (M * (A1 + 3 * A2 * t2 + t6 * (7 * A3 + 9 * A4 * t2)));
  const y = t * (A1 + A2 * t2 + t6 * (A3 + A4 * t2));

  return [MAP_W / 2 + x * SCALE, MAP_H / 2 - y * SCALE];
}

/**
 * SVG path data for a feature: absolute start, then relative steps, on a grid of
 * 1/10^digits px. Points closer than `skip` px to the last kept one are dropped.
 */
export function pathData(polygons, { digits = 1, skip = 0 } = {}) {
  const k = 10 ** digits;
  // "0.5" -> ".5", "-0.5" -> "-.5": a few KB less over the whole map.
  const fmt = (v) => String(v / k).replace(/^(-?)0\./, '$1.');
  const pair = (a, b) => {
    const fb = fmt(b);

    return `${fmt(a)}${fb.startsWith('-') ? '' : ' '}${fb}`;
  };
  let d = '';

  for (const poly of polygons) {
    for (const ringPts of poly.flatMap(wrapRing)) {
      let px = null;
      let py = null;
      let n = 0;
      let part = '';

      for (const pt of ringPts) {
        const [x, y] = equalEarth(pt);
        const qx = Math.round(x * k);
        const qy = Math.round(y * k);

        if (px === null) {
          part = `M${pair(qx, qy)}`;
        } else {
          const dx = qx - px;
          const dy = qy - py;

          if (dx === 0 && dy === 0) continue;
          if (skip && Math.hypot(dx, dy) / k < skip) continue;
          part += `l${pair(dx, dy)}`;
        }
        px = qx;
        py = qy;
        n++;
      }
      if (n >= 3) d += `${part}z`;
    }
  }

  return d;
}

/**
 * A few rings (Fiji, Chukotka) cross the antimeridian and would draw a line across the
 * map. Make their longitudes continuous, then draw a second copy shifted by 360 degrees;
 * the SVG viewport clips whatever falls outside it.
 */
export function wrapRing(ring) {
  if (!ring.length) return [];

  let prev = ring[0][0];
  let shifted = false;
  const out = ring.map(([lon, lat], i) => {
    let l = lon;

    if (i) {
      while (l - prev > 180) l -= 360;
      while (l - prev < -180) l += 360;
    }
    if (l !== lon) shifted = true;
    prev = l;

    return [l, lat];
  });

  if (!shifted) return [ring];

  const max = Math.max(...out.map((p) => p[0]));
  const min = Math.min(...out.map((p) => p[0]));
  const copies = [out];

  if (max > 180) copies.push(out.map(([l, lat]) => [l - 360, lat]));
  if (min < -180) copies.push(out.map(([l, lat]) => [l + 360, lat]));

  return copies;
}

/** The decoded countries with their ISO2 code, Antarctica dropped. */
export function mapCountries(topo) {
  return topoFeatures(topo)
    .map((f) => ({ ...f, iso2: featureIso2(f.id, f.name) }))
    .filter((f) => f.iso2 !== 'AQ' && String(f.id) !== '010');
}

const MAX_SVG = 120 * 1024;

/** Path data for every country, coarser if the SVG would pass its size budget. */
function countryPaths(topo) {
  const countries = mapCountries(topo);
  const tries = [{ digits: 1 }, { digits: 0 }, { digits: 0, skip: 0.5 }, { digits: 0, skip: 1 }];

  for (const opt of tries) {
    const out = countries.map((c) => ({ ...c, d: pathData(c.polygons, opt) }));
    const size = out.reduce((a, c) => a + c.d.length + 90, 0);

    if (size <= MAX_SVG - 20 * 1024 || opt === tries.at(-1)) return out;
  }

  return [];
}

const pathCache = new WeakMap();

/**
 * The inline world map. data: { countries: Map iso2 -> { name, reports, actors, origin, href },
 * targeted: heatBuckets result, origin: heatBuckets result }.
 */
export function worldMap(topo, { countries, targeted, origin, describedBy = null, caption = null, id = 'world-map' }) {
  if (!topo) return '';
  if (!pathCache.has(topo)) pathCache.set(topo, countryPaths(topo));

  const paths = pathCache.get(topo).map((c) => {
    if (!c.d) return '';

    const info = c.iso2 ? countries.get(c.iso2) : null;

    if (!info) return html`<path d="${c.d}" aria-hidden="true"/>`;

    const ht = targeted.level(c.iso2);
    const ho = origin.level(c.iso2);
    const label = `${info.name}: ${plural(info.reports, 'report')}, ${plural(info.actors, 'actor')}${info.origin ? `, ${plural(info.origin, 'actor')} attributed here` : ''}`;

    // Out of the tab order: the country table is the keyboard and screen-reader route.
    return html`<a href="${info.href}" aria-label="${label}" tabindex="-1"><path d="${c.d}" data-ht="${ht}" data-ho="${ho}"><title>${info.name}: ${plural(info.reports, 'report')}</title></path></a>`;
  });

  return html`<figure class="world-map heatmap" id="${id}" data-metric="targeted">
<svg viewBox="0 0 ${MAP_W} ${MAP_H}" role="group" aria-labelledby="map-title"${describedBy ? html` aria-describedby="${describedBy}"` : ''}><title id="map-title">World map of countries in VISI evidence</title>${paths}</svg>
${legend('targeted', 'Reports naming the country as a target', targeted.legend)}${legend('origin', 'Actors with this attributed origin', origin.legend)}
${caption ? html`<figcaption class="note">${caption}</figcaption>` : ''}
</figure>`;
}

function legend(metric, title, ranges) {
  const items = ranges.map((r, i) => (r ? html`<li><span class="heat-swatch" data-h="${i + 1}" aria-hidden="true"></span>${r[0] === r[1] ? num(r[0]) : `${num(r[0])} to ${num(r[1])}`}</li>` : ''));

  return html`<div class="heat-legend-row" data-for="${metric}"><span class="m-sub">${title}</span><ol class="heat-legend">${items}</ol></div>`;
}

/** Shoelace area of a projected ring (absolute value, px squared). */
function ringArea(pts) {
  let a = 0;

  for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) a += (pts[j][0] + pts[i][0]) * (pts[j][1] - pts[i][1]);

  return Math.abs(a / 2);
}

const shapeCache = new WeakMap();

/**
 * One country's outline as a small inline SVG, framed on its main landmass: far-off
 * islands and territories (French Guiana for France, Hawaii for the United States)
 * are left out so the country fills the frame. '' when the topology lacks the country
 * (very small states are not in the 110m map).
 */
export function countryShape(topo, iso2, { name = iso2 } = {}) {
  if (!topo || !/^[A-Z]{2}$/.test(String(iso2))) return '';
  if (!shapeCache.has(topo)) shapeCache.set(topo, new Map(mapCountries(topo).map((c) => [c.iso2, c])));

  const feature = shapeCache.get(topo).get(iso2);

  if (!feature) return '';

  // Project each polygon's outer ring once, its longitudes made continuous (Chukotka stays with Russia).
  const polys = feature.polygons
    .map((poly) => {
      const rings = poly.map((ring) => wrapRing(ring)[0].map(equalEarth));
      const outer = rings[0] ?? [];
      const xs = outer.map((p) => p[0]);
      const ys = outer.map((p) => p[1]);

      return { rings, area: ringArea(outer), box: [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)] };
    })
    .filter((p) => p.rings[0]?.length >= 3);

  if (!polys.length) return '';

  const main = polys.reduce((a, b) => (b.area > a.area ? b : a));
  const [mx0, my0, mx1, my1] = main.box;
  const reach = Math.max(0.35 * Math.max(mx1 - mx0, my1 - my0), 8);
  // Keep polygons near the main landmass (within about a third of its size).
  const kept = polys.filter((p) => p === main || (p.box[2] >= mx0 - reach && p.box[0] <= mx1 + reach && p.box[3] >= my0 - reach && p.box[1] <= my1 + reach));
  const x0 = Math.min(...kept.map((p) => p.box[0]));
  const y0 = Math.min(...kept.map((p) => p.box[1]));
  const x1 = Math.max(...kept.map((p) => p.box[2]));
  const y1 = Math.max(...kept.map((p) => p.box[3]));
  const w = x1 - x0;
  const h = y1 - y0;
  // Fit the 16:9 hero frame with a margin.
  const pad = Math.max(w, h) * 0.12;
  let vw = w + 2 * pad;
  let vh = h + 2 * pad;

  if (vw / vh < 16 / 9) vw = (vh * 16) / 9;
  else vh = (vw * 9) / 16;

  const vx = x0 + w / 2 - vw / 2;
  const vy = y0 + h / 2 - vh / 2;
  const k = 1000 / vw; // path data in a 1000-wide frame keeps precision without long numbers
  const fmt = (v) => String(Math.round(v * 10) / 10);
  const d = kept
    .flatMap((p) => p.rings)
    .map((ring) => `M${ring.map(([x, y]) => `${fmt((x - vx) * k)} ${fmt((y - vy) * k)}`).join('L')}Z`)
    .join('');

  return html`<svg class="country-shape" viewBox="0 0 1000 ${fmt(vh * k)}" role="img" aria-label="Outline of ${name}"><path d="${d}"/></svg>`;
}

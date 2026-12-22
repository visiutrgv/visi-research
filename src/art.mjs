// Abstract card art, drawn here so the site needs no photos: one style per
// kind of post, varied by a seed (the post's slug or date) so neighbouring
// cards differ. Every value in the SVG is a number or a constant from this
// file; nothing from the data reaches it.

import { raw } from './html.mjs';

const VARIANTS = {
  detection: [['#ff9d5c', '#4aa785', '#1d2420'], ['#ff9d5c', '#59a8d4', '#1b2127'], ['#ffc555', '#cc4317', '#261c17']],
  digest: [['#8a8cd9', '#59a8d4', '#1f1f27'], ['#59a8d4', '#8a8cd9', '#1b2127'], ['#ff9d5c', '#8a8cd9', '#2a1d16']],
};
const PALETTE = {
  detection: ['#ff9d5c', '#4aa785', '#1d2420'],
  digest: ['#8a8cd9', '#59a8d4', '#1f1f27'],
  weekly: ['#cc4317', '#ff9d5c', '#2a1d16'],
  report: ['#ff9d5c', '#ffc555', '#2a1d16'],
  baseline: ['#59a8d4', '#4aa785', '#1b2127'],
  replay: ['#ff9d5c', '#59a8d4', '#1d2420'],
  methodology: ['#ffc555', '#8a8cd9', '#272727'],
  intel: ['#8a8cd9', '#59a8d4', '#241c18'],
  fuzzing: ['#ff9d5c', '#ffc555', '#1d2420'],
};

function seedOf(s) {
  let h = 2166136261;

  for (const c of String(s)) h = Math.imul(h ^ c.charCodeAt(0), 16777619);

  return h >>> 0;
}

function rng(seed) {
  let a = seed;

  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);

    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

let uid = 0;
const f = (n) => Math.round(n * 10) / 10;

/** An SVG that fills its box (slice), for a card or a hero. */
export function art(kind, seed = '') {
  const k = PALETTE[kind] ? kind : 'intel';
  const r = rng(seedOf(`${k}:${seed}`));
  const [a, b, deep] = VARIANTS[k] ? VARIANTS[k][seedOf(seed) % VARIANTS[k].length] : PALETTE[k];
  const id = `g${(++uid).toString(36)}`;
  const W = 400;
  const H = 300;
  const parts = [];

  // Base: deep tone with two soft glows.
  const gx = f(60 + r() * 280);
  const gy = f(40 + r() * 200);

  parts.push(`<defs><radialGradient id="${id}a" cx="${f(gx / W)}" cy="${f(gy / H)}" r="0.75"><stop offset="0" stop-color="${a}" stop-opacity="0.28"/><stop offset="1" stop-color="${a}" stop-opacity="0"/></radialGradient><radialGradient id="${id}b" cx="${f(1 - gx / W)}" cy="${f(1 - gy / H)}" r="0.7"><stop offset="0" stop-color="${b}" stop-opacity="0.24"/><stop offset="1" stop-color="${b}" stop-opacity="0"/></radialGradient><linearGradient id="${id}c" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${a}"/><stop offset="1" stop-color="${b}"/></linearGradient><pattern id="${id}d" width="20" height="20" patternUnits="userSpaceOnUse"><path d="M20 0H0V20" fill="none" stroke="#fff" stroke-opacity="0.07" stroke-width="1"/></pattern></defs>`);
  parts.push(`<rect width="${W}" height="${H}" fill="#1c1c1c"/><rect width="${W}" height="${H}" fill="${deep}"/><rect width="${W}" height="${H}" fill="url(#${id}a)"/><rect width="${W}" height="${H}" fill="url(#${id}b)"/><rect width="${W}" height="${H}" fill="url(#${id}d)"/>`);
  const vignette = `<linearGradient id="${id}v" x1="0" y1="0" x2="0" y2="1"><stop offset="0.35" stop-color="#1c1c1c" stop-opacity="0"/><stop offset="1" stop-color="#1c1c1c" stop-opacity="0.55"/></linearGradient>`;

  if (k === 'detection' || k === 'replay') {
    // A field of log cells, a few of them lit: matches in a stream of events.
    const cols = 20;
    const rows = 15;

    for (let y = 0; y < rows; y++) {
      for (let x = 0; x < cols; x++) {
        const v = r();

        if (v < 0.55) continue;

        const lit = v > 0.965;

        parts.push(`<rect x="${x * 20 + 3}" y="${y * 20 + 3}" width="14" height="14" rx="2" fill="${lit ? a : '#fff'}" fill-opacity="${lit ? 0.95 : f(0.03 + r() * 0.08)}"/>`);
      }
    }
    const sy = f(40 + r() * 220);

    parts.push(`<rect x="0" y="${sy}" width="${W}" height="2" fill="${a}" fill-opacity="0.8"/><rect x="0" y="${f(sy - 40)}" width="${W}" height="40" fill="url(#${id}c)" fill-opacity="0.08"/>`);
  } else if (k === 'digest' || k === 'intel') {
    // Indicators as a network: points and the links between near ones.
    const pts = Array.from({ length: 26 }, () => [f(r() * W), f(r() * H)]);

    for (let i = 0; i < pts.length; i++) {
      for (let j = i + 1; j < pts.length; j++) {
        const d = Math.hypot(pts[i][0] - pts[j][0], pts[i][1] - pts[j][1]);

        if (d < 95) parts.push(`<line x1="${pts[i][0]}" y1="${pts[i][1]}" x2="${pts[j][0]}" y2="${pts[j][1]}" stroke="url(#${id}c)" stroke-opacity="${f(0.7 - d / 160)}" stroke-width="1"/>`);
      }
    }
    for (const [x, y] of pts) {
      const big = r() > 0.8;

      parts.push(`<circle cx="${x}" cy="${y}" r="${big ? 4.5 : 2.2}" fill="${big ? a : '#fff'}" fill-opacity="${big ? 1 : 0.7}"/>`);
      if (big) parts.push(`<circle cx="${x}" cy="${y}" r="12" fill="none" stroke="${a}" stroke-opacity="0.5"/>`);
    }
  } else if (k === 'weekly') {
    // A week as bars.
    const n = 7;
    const bw = 34;
    const gap = 16;
    const x0 = (W - (n * bw + (n - 1) * gap)) / 2;

    for (let i = 0; i < n; i++) {
      const h = f(50 + r() * 170);

      parts.push(`<rect x="${f(x0 + i * (bw + gap))}" y="${f(H - 40 - h)}" width="${bw}" height="${h}" rx="4" fill="url(#${id}c)" fill-opacity="${f(0.25 + r() * 0.4)}"/>`);
    }
    parts.push(`<rect x="30" y="${H - 38}" width="${W - 60}" height="1" fill="#fff" fill-opacity="0.35"/>`);
    let d = `M30 ${f(120 + r() * 60)}`;

    for (let x = 70; x <= W - 30; x += 40) d += ` L${x} ${f(60 + r() * 140)}`;
    parts.push(`<path d="${d}" fill="none" stroke="#fff" stroke-opacity="0.55" stroke-width="1.5" stroke-linejoin="round"/>`);
  } else if (k === 'report') {
    // Rings around a point of interest.
    const cx = f(120 + r() * 160);
    const cy = f(80 + r() * 140);

    for (let i = 1; i <= 9; i++) {
      const rad = i * 26;
      const start = r() * Math.PI * 2;
      const sweep = Math.PI * (0.6 + r() * 1.2);
      const x1 = f(cx + rad * Math.cos(start));
      const y1 = f(cy + rad * Math.sin(start));
      const x2 = f(cx + rad * Math.cos(start + sweep));
      const y2 = f(cy + rad * Math.sin(start + sweep));

      parts.push(`<circle cx="${cx}" cy="${cy}" r="${rad}" fill="none" stroke="#fff" stroke-opacity="0.08"/>`);
      parts.push(`<path d="M${x1} ${y1} A${rad} ${rad} 0 ${sweep > Math.PI ? 1 : 0} 1 ${x2} ${y2}" fill="none" stroke="url(#${id}c)" stroke-width="${f(1.5 + r() * 3)}" stroke-linecap="round"/>`);
    }
    parts.push(`<circle cx="${cx}" cy="${cy}" r="6" fill="${a}"/>`);
  } else if (k === 'baseline') {
    // Ordinary activity: calm, stacked waves.
    for (let i = 0; i < 14; i++) {
      const y = 30 + i * 18;
      const amp = 4 + r() * 16;
      const ph = r() * 6;
      let d = `M0 ${f(y)}`;

      for (let x = 10; x <= W; x += 10) d += ` L${x} ${f(y + amp * Math.sin(x / 38 + ph))}`;
      parts.push(`<path d="${d}" fill="none" stroke="${i % 3 ? '#fff' : a}" stroke-opacity="${i % 3 ? 0.18 : 0.75}" stroke-width="${i % 3 ? 1 : 1.6}"/>`);
    }
  } else if (k === 'fuzzing') {
    // Bytes on the left, a few of them changed; paths through a program on the right, some ending in a crash.
    for (let y = 0; y < 11; y++) {
      for (let x = 0; x < 6; x++) {
        const lit = r() > 0.88;

        parts.push(`<rect x="${24 + x * 18}" y="${42 + y * 20}" width="13" height="13" rx="2" fill="${lit ? a : '#fff'}" fill-opacity="${lit ? 0.95 : f(0.1 + r() * 0.14)}"/>`);
      }
    }
    const grow = (x, y, depth, spread) => {
      if (depth === 4) {
        const hit = r() > 0.8;

        parts.push(`<circle cx="${f(x)}" cy="${f(y)}" r="${hit ? 5 : 2.2}" fill="${hit ? a : '#fff'}" fill-opacity="${hit ? 1 : 0.6}"/>`);
        if (hit) parts.push(`<circle cx="${f(x)}" cy="${f(y)}" r="11" fill="none" stroke="${a}" stroke-opacity="0.5"/>`);

        return;
      }
      for (const side of [-1, 1]) {
        const nx = x + 48 + r() * 10;
        const ny = y + side * spread * (0.85 + r() * 0.3);

        parts.push(`<path d="M${f(x)} ${f(y)} C${f(x + 26)} ${f(y)} ${f(nx - 26)} ${f(ny)} ${f(nx)} ${f(ny)}" fill="none" stroke="url(#${id}c)" stroke-opacity="${f(0.9 - depth * 0.15)}" stroke-width="${f(2 - depth * 0.3)}"/>`);
        grow(nx, ny, depth + 1, spread / 2);
      }
    };

    grow(148, 150, 0, 44);
  } else {
    // Methodology: diagonal hatching with a highlighted band.
    for (let x = -H; x < W; x += 14) parts.push(`<line x1="${x}" y1="${H}" x2="${x + H}" y2="0" stroke="#fff" stroke-opacity="${f(0.05 + r() * 0.12)}"/>`);
    const bx = f(r() * 200);

    parts.push(`<rect x="${bx}" y="0" width="${f(60 + r() * 80)}" height="${H}" fill="url(#${id}c)" fill-opacity="0.35"/>`);
  }

  parts.push(`<defs>${vignette}</defs><rect width="${W}" height="${H}" fill="url(#${id}v)"/>`);

  return raw(`<svg class="art-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid slice" aria-hidden="true" focusable="false">${parts.join('')}</svg>`);
}

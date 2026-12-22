// The Fuzzing lab page's graphics: small drawings for each step and the bar chart of fuzzing
// hours. Drawings take their colours from site.css (.dg-*), and are decoration: the text beside
// each one says the same thing, so they are hidden from screen readers.

import { apDay } from './score.mjs';
import { html, num, raw } from './html.mjs';

const cell = (x, y, cls = 'dg-fill', size = 12) => `<rect class="${cls}" x="${x}" y="${y}" width="${size}" height="${size}" rx="2"/>`;
const row = (x, y, n, lit = []) => Array.from({ length: n }, (_, i) => cell(x + i * 16, y, lit.includes(i) ? 'dg-lit' : 'dg-fill')).join('');
const arrow = (x1, x2, y) => `<path class="dg-line" d="M${x1} ${y}H${x2}M${x2 - 6} ${y - 5}l6 5-6 5"/>`;
const box = (x, y, w, h, cls = 'dg-box') => `<rect class="${cls}" x="${x}" y="${y}" width="${w}" height="${h}" rx="6"/>`;
const burst = (x, y) => `<path class="dg-hot" d="M${x} ${y - 16}v8M${x} ${y + 8}v8M${x - 16} ${y}h8M${x + 8} ${y}h8M${x - 11} ${y - 11}l5 5M${x + 6} ${y + 6}l5 5M${x + 11} ${y - 11}l-5 5M${x - 6} ${y + 6}l-5 5"/><circle class="dg-lit" cx="${x}" cy="${y}" r="4"/>`;
const check = (x, y) => `<path class="dg-hot" d="M${x - 8} ${y}l6 6 11-13"/>`;

const STEPS = {
  // Many projects, one picked.
  choose: [0, 1, 2, 3, 4].map((i) => [0, 1].map((j) => box(24 + i * 40, 16 + j * 36, 30, 26, i === 2 && j === 0 ? 'dg-box dg-pick' : 'dg-box')).join('')).join(''),
  // A small program in front of the project's code.
  target: `${box(20, 16, 84, 64, 'dg-box dg-pick')}<path class="dg-line" d="M34 32h34M42 44h46M42 56h28M34 68h16"/>${arrow(112, 136, 48)}${box(146, 16, 74, 64)}<path class="dg-line" d="M160 32h46M160 44h30M160 56h40M160 68h22"/>`,
  // Changed bytes going in, paths through the program, one ending in a crash.
  fuzz: `${row(16, 24, 5, [1])}${row(16, 42, 5, [3])}${row(16, 60, 5, [0, 4])}${arrow(100, 122, 48)}<path class="dg-line" d="M132 48h14l18-24h22M146 48h40M146 48l18 24h20"/><circle class="dg-fill" cx="190" cy="24" r="4"/><circle class="dg-fill" cx="190" cy="48" r="4"/>${burst(204, 72)}`,
  // The crashing input, shrunk to what matters.
  reproduce: `${row(16, 24, 6, [2])}${row(16, 42, 6, [3])}${row(16, 60, 6)}${arrow(118, 142, 48)}${row(154, 42, 2, [0, 1])}${burst(210, 48)}`,
  // One crash, two answers: the project or our own test program.
  triage: `${burst(40, 48)}<path class="dg-line" d="M66 48h24l22-22h28M90 48l22 22h28"/>${box(146, 12, 74, 28, 'dg-box dg-pick')}${box(146, 56, 74, 28)}<path class="dg-line" d="M160 26h46M160 70h26"/>`,
  // The same input against the fixed build: no crash.
  fix: `${row(16, 42, 2, [0, 1])}${arrow(54, 80, 48)}${box(92, 16, 68, 64, 'dg-box dg-pick')}<path class="dg-line" d="M106 32h30M106 44h40M106 56h24M106 68h34"/>${arrow(168, 192, 48)}${check(208, 48)}`,
};

/** The drawing for one step of "How it works". */
export const stepArt = (name) => raw(`<svg class="step-art" viewBox="0 0 240 96" aria-hidden="true" focusable="false">${STEPS[name]}</svg>`);

/** The next round number to draw the axis up to, and its step. */
function axis(peak) {
  const max = Math.max(peak, 1); // all zeros still need a scale
  const step = [10, 20, 25, 50, 100, 200, 250, 500, 1000].find((s) => max / s <= 4) ?? Math.ceil(max / 4);

  return { step, top: Math.ceil(max / step) * step };
}

/**
 * A bar a day, with its numbers in a table underneath. days: [['YYYY-MM-DD', hours], ...], oldest
 * first and without gaps. site.js adds the readout on hover, touch and arrow keys.
 */
export function dailyChart(days, { title, caption }) {
  const peak = Math.max(...days.map(([, v]) => v));
  const { step, top } = axis(peak);
  const ticks = Array.from({ length: top / step + 1 }, (_, i) => i * step);
  const last = days.length - 1;
  // One label, on the latest of equal busiest days.
  const peakAt = peak > 0 ? days.findLastIndex(([, v]) => v === peak) : -1;
  // A date label every week, counted back from the last day.
  const labelled = (i) => (last - i) % 7 === 0;
  const hours = (v) => `${num(Math.round(v))} hours`;

  return html`<figure class="chart${days.length > 42 ? ' chart-long' : ''}" data-chart>
<figcaption><h3 class="sub-head">${title}</h3><p class="note">${caption}</p></figcaption>
<div class="chart-plot" role="img" aria-label="${title}: ${days.length} days, from ${apDay(days[0][0])} to ${apDay(days[last][0])}. The busiest had ${hours(peak)}. Every day is in the table below.">
${ticks.map((t) => html`<span class="chart-grid" style="bottom:${(t / top) * 100}%"><span>${num(t)}</span></span>`)}
<div class="chart-bars">${days.map(([d, v], i) => html`<span class="chart-day" data-day="${apDay(d)}" data-value="${hours(v)}"><span class="chart-bar" style="height:${((v / top) * 100).toFixed(1)}%">${i === peakAt ? html`<span class="chart-peak">${num(Math.round(v))}</span>` : ''}</span>${labelled(i) ? html`<span class="chart-tick${(last - i) % 14 ? ' chart-tick-odd' : ''}">${apDay(d)}</span>` : ''}</span>`)}</div>
</div>
<details class="chart-data"><summary>Show the numbers</summary><div class="table-wrap"><table class="machines"><thead><tr><th scope="col">Day</th><th scope="col">Hours</th></tr></thead><tbody data-all-rows>${days.map(([d, v]) => html`<tr><th scope="row">${apDay(d)}</th><td>${num(Math.round(v))}</td></tr>`)}</tbody></table></div></details>
</figure>`;
}

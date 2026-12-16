import { esc, html, raw } from './html.mjs';

export const REPO = 'https://github.com/visiutrgv/visi-detections';
export const SITE_REPO = 'https://github.com/visiutrgv/visi-research';
export const ISSUES = `${REPO}/issues`;
export const IMAGE = 'ghcr.io/visiutrgv/visi-replay';

const NAV = [
  { href: '/detections/', label: 'Detections' },
  { href: '/baseline/', label: 'Baseline' },
  { href: '/replay/', label: 'Rerun it' },
  { href: '/methodology/', label: 'Methodology' },
];

const ICON = {
  sun: 'M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4',
  moon: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z',
  monitor: 'M2 4h20v13H2zM8 21h8M12 17v4',
};

const svg = (name, size = 15) =>
  raw(`<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${ICON[name]}"/></svg>`);

// The house theme switch. Hidden until site.js wires it to theme.js, so a
// page without script never shows buttons that do nothing.
const themeSwitch = html`<div class="theme-switch" role="radiogroup" aria-label="Theme" hidden>${[
  ['system', 'System', 'monitor'],
  ['light', 'Light', 'sun'],
  ['dark', 'Dark', 'moon'],
].map(([value, label, icon]) => html`<button type="button" role="radio" aria-checked="false" data-value="${value}" title="${label}">${svg(icon)}<span class="visually-hidden">${label}</span></button>`)}</div>`;

/** The page frame: top bar with the four sections, the page, the footer. */
export function layout({ title, current = null, body, description = null, assets }) {
  const nav = NAV.map(
    ({ href, label }) => html`<a href="${href}"${current && current.startsWith(href) ? raw(' aria-current="page"') : ''}>${label}</a>`,
  );
  const fullTitle = title ? `${title} | VISI Research` : 'VISI Research: detections with receipts';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(fullTitle)}</title>
${description ? `<meta name="description" content="${esc(description)}">\n` : ''}<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" type="image/png" href="/img/visi-mark.png">
<script src="${esc(assets.theme)}"></script>
<link rel="stylesheet" href="${esc(assets.css)}">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="topbar">
  <a class="brand" href="/"><img src="/img/visi-mark.png" alt="" width="30" height="30"><span><span class="brand-kicker">VISI</span> Research</span></a>
  <nav class="topnav" aria-label="Sections">${html`${nav}`}</nav>
  ${themeSwitch}
</header>
<main id="main" tabindex="-1">
${body}
</main>
<footer class="site-foot">
  <div class="foot-org"><img src="/img/visi-mark.png" alt="" width="22" height="22"><span>VISI, a Texas nonprofit</span></div>
  <nav class="foot-links" aria-label="Source and feedback">
    <a href="${REPO}">Rules and data</a>
    <a href="${SITE_REPO}">Site source</a>
    <a href="/license/">License</a>
    <a href="${ISSUES}">Report a problem</a>
  </nav>
</footer>
<script src="${esc(assets.js)}" defer></script>
</body>
</html>
`;
}

/** Page title block: a large heading over a muted line, with an optional aside. */
export function pageHead(title, subtitle = null, aside = null) {
  return html`<header class="page-head"><div><h1>${title}</h1>${subtitle ? html`<p class="muted">${subtitle}</p>` : ''}</div>${aside ?? ''}</header>`;
}

/** A flat section on the canvas: heading, then content. */
export function panel(title, body, { id = null, aside = null, cls = '' } = {}) {
  return html`<section class="panel${cls ? ` ${cls}` : ''}"${id ? html` id="${id}"` : ''}><h2 class="section-head">${title}${aside ? html`<span class="count">${aside}</span>` : ''}</h2>${body}</section>`;
}

/** A stat tile: label, value and a quiet line under it. */
export function tile(label, value, sub = null) {
  return html`<div class="tile"><div class="tile-label">${label}</div><div class="tile-value">${value}</div>${sub ? html`<div class="tile-sub">${sub}</div>` : ''}</div>`;
}

const TONE = { pass: 'ok', passed: 'ok', merged: 'ok', fail: 'bad', failed: 'bad', closed: 'off', open: 'wait', draft: 'wait', 'not opened': 'off', skip: 'off' };

/** A status pill: green pass, red fail, amber open, grey for the rest. */
export function pill(status, label = null) {
  const s = status ?? 'not run yet';

  return html`<span class="pill" data-tone="${TONE[s] ?? 'off'}">${label ?? s}</span>`;
}

let copyId = 0;

/** A <pre> block with a copy button (site.js shows the button). */
export function codeBlock(text, { label = 'Copy', lang = '' } = {}) {
  const id = `code-${++copyId}`;

  return html`<div class="code"><pre id="${id}"${lang ? html` data-lang="${lang}"` : ''}><code>${text}</code></pre><button type="button" class="button quiet copy" data-copy="${id}" hidden>${label}</button></div>`;
}

export function resetIds() {
  copyId = 0;
}

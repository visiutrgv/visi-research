import { ghIcon } from './github-icons.mjs';
import { esc, html, raw } from './html.mjs';

export const REPO = 'https://github.com/visiutrgv/visi-detections';
export const SITE_REPO = 'https://github.com/visiutrgv/visi-research';
export const ISSUES = `${REPO}/issues`;
export const IMAGE = 'ghcr.io/visiutrgv/visi-replay';
export const MAIN = 'https://visiutrgv.org';
export const ORIGIN = MAIN;
export const HUB = 'https://hub.visiutrgv.org';
export const WIKI = 'https://wiki.visiutrgv.org/';
export const FEED = `${MAIN}/threat-intelligence/feed.xml`;
export const LINKEDIN = 'https://www.linkedin.com/company/vaquero-information-security-initiative';
export const INSTAGRAM = 'https://www.instagram.com/visiutrgv/';
// Turnstile site key for visiutrgv.org (public by design, as in the main site's _config.yml).
export const TURNSTILE_SITEKEY = '0x4AAAAAAGEpYMliJySXf9Ih';

// The two renamed sections: their paths and labels, used everywhere a page links to them.
// They used to be /threat-intelligence/ ("Threat Intelligence") and /intel/ ("Intel");
// the build leaves a redirect stub at every old address (see MOVED).
export const REPORTS = '/reports/';
export const REPORTS_LABEL = 'Reports and feeds';
export const LIBRARY = '/library/';
export const LIBRARY_LABEL = 'Threat library';
// The malware sandbox: weekly numbers and one page per detonated sample at
// /sandbox/<sample id>/ (see src/sandbox.mjs). Until 2026-12 a section of Reports and feeds.
export const SANDBOX = '/sandbox/';
export const SANDBOX_LABEL = 'Malware sandbox';
// VISI Lapin, the fuzzing lab: a page about it, not the lab itself (see src/lapin.mjs).
export const LAPIN = '/lapin/';
export const LAPIN_LABEL = 'Fuzzing lab';
// Lookalike domain alerts: sign-up and settings need a server, so the hub answers these pages in
// this site's look, and proxy/worker.js passes the path on to it. The build has no page here.
// (visi-dashboard news/src/lookalikeframe.mjs, which repeats the list of sections below.)
export const LOOKALIKES = '/lookalikes/';

/** Old site-relative folder -> the folder it moved to, for the build's redirect stubs. */
export const MOVED = [
  { from: 'threat-intelligence/', to: 'reports/', label: REPORTS_LABEL },
  { from: 'intel/', to: 'library/', label: LIBRARY_LABEL },
];

/** The sections, shown as the category strip under a section's hero and in the mobile menu. */
export const SECTIONS = [
  { href: '/detections/', label: 'Detections' },
  { href: REPORTS, label: REPORTS_LABEL },
  { href: LIBRARY, label: LIBRARY_LABEL },
  { href: SANDBOX, label: SANDBOX_LABEL },
  { href: LAPIN, label: LAPIN_LABEL },
  { href: LOOKALIKES, label: 'Lookalike alerts' },
  { href: '/methodology/', label: 'How we test' },
];

/** The pages under "How we test", shown as tabs at the top of each. */
export const HOW_WE_TEST = [
  { href: '/methodology/', label: 'Method' },
  { href: '/baseline/', label: 'Benign baseline' },
  { href: '/replay/', label: 'Rerun it' },
];

// The Threat library stays out of the shared navigation until a build loads its data. (Weekly and
// highlighted reports live under Reports and feeds, so the strip does not list them.)
// The sandbox likewise until a build has its weekly numbers or sample reports.
let hasIntel = false;
let hasSandbox = false;

/** Called by the build before rendering: whether the threat library's and the sandbox's data were loaded. */
export function configureSections({ intel = false, sandbox = false } = {}) {
  hasIntel = Boolean(intel);
  hasSandbox = Boolean(sandbox);
}

/** The sections shown in the strip and the menu. */
export const sectionList = () => SECTIONS.filter((s) => (hasIntel || s.href !== LIBRARY) && (hasSandbox || s.href !== SANDBOX));

/**
 * The top bar's links, the same as the main site's (dsuyu1/visi jekyll/_data/navigation.yml):
 * change both together. (It still calls Reports and feeds "Threat Intelligence".) The hub keeps a third copy for the lookalike pages
 * (visi-dashboard news/src/lookalikeframe.mjs).
 */
export const LOGIN = `${HUB}/auth/login`;
export const NAV = [
  { href: `${MAIN}/about/`, label: 'About' },
  { href: `${MAIN}/events/`, label: 'Events' },
  {
    href: `${MAIN}/resources/`,
    label: 'Resources',
    children: [
      { href: `${MAIN}/blog/`, label: 'Blog', icon: 'pencil', hue: 'violet', text: 'Workshop write-ups, lab notes and research from members.' },
      { href: REPORTS, label: REPORTS_LABEL, icon: 'file', hue: 'pink', text: 'Daily IoC digests and reports, free to share.' },
      { href: `${MAIN}/newsletter/`, label: 'VISI Daily', icon: 'mail', hue: 'blue', text: "The day's top security stories by email, every morning." },
      { href: WIKI, label: 'VISI Wiki', icon: 'book', hue: 'lime', text: "How VISI's services work, workshops and reference pages." },
    ],
  },
  { href: '/', label: 'Research' },
  { href: `${MAIN}/partners/`, label: 'Partners' },
];

/** The top bar's links. Research is always marked: every page here is part of it. */
function topLinks(current) {
  return NAV.map((item) => {
    if (!item.children) return html`<a${item.href === '/' ? raw(` aria-current="${current === '/' ? 'page' : 'true'}"`) : ''} href="${item.href}">${item.label}</a>\n`;

    const id = `nav-menu-${item.label.toLowerCase()}`;

    return html`<div class="nav-menu" data-nav-menu><button class="nav-trigger" type="button" aria-expanded="false" aria-controls="${id}">${item.label}${icon('chevron', 14)}</button>
<div class="nav-panel" id="${id}" hidden><ul>${item.children.map(
      (child) => html`<li><a${current === child.href ? raw(' aria-current="page"') : ''} href="${child.href}"><span class="nav-panel-icon" data-hue="${child.hue}">${icon(child.icon, 18)}</span><span class="nav-panel-copy"><strong>${child.label}</strong><small>${child.text}</small></span></a></li>`,
    )}</ul><a class="nav-panel-all" href="${item.href}"><span>All ${item.label.toLowerCase()}</span>${arrowBox()}</a></div></div>\n`;
  });
}

/** The main site's links in the phone menu, under this site's sections (so not the ones that lead back here). */
function menuLinks() {
  const site = NAV.flatMap((item) => [item, ...(item.children ?? [])]).filter((item) => !item.href.startsWith('/'));
  const account = [
    { href: `${MAIN}/join/`, label: 'Join VISI' },
    { href: `${MAIN}/support/`, label: 'Contact' },
    { href: LOGIN, label: 'Login' },
    { href: `${HUB}/`, label: 'VISI Hub' },
  ];

  return [{ href: `${MAIN}/`, label: 'VISI home' }, ...site, ...account].map(({ href, label }) => html`<a class="menu-link" href="${href}">${label}</a>`);
}

/** Tabs for the pages of one section: [{ href, label }], the current one marked. */
export function subNav(items, current, label) {
  return html`<nav class="subnav" aria-label="${label}">${items.map(
    ({ href, label: text }) => html`<a class="subnav-link"${current === href ? raw(' aria-current="page"') : ''} href="${href}">${text}</a>`,
  )}</nav>`;
}

const PATHS = {
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  rss: '<path d="M5 11a8 8 0 0 1 8 8M5 5a14 14 0 0 1 14 14"/><circle cx="6" cy="18" r="1.6" fill="currentColor" stroke="none"/>',
  linkedin: '<rect x="4.5" y="9.5" width="3" height="10" rx=".5" fill="currentColor" stroke="none"/><circle cx="6" cy="5.8" r="1.8" fill="currentColor" stroke="none"/><path d="M11 19.5v-10M11 13.5c0-2.5 1.6-4.2 3.8-4.2s3.7 1.5 3.7 4.2v6" stroke-width="3" stroke-linecap="butt"/>',
  instagram: '<rect x="3.5" y="3.5" width="17" height="17" rx="5"/><circle cx="12" cy="12" r="4"/><circle cx="17.3" cy="6.7" r="1.1" fill="currentColor" stroke="none"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  close: '<path d="M6 6l12 12M18 6L6 18"/>',
  expand: '<path d="M14 4h6v6M20 4l-7 7M10 20H4v-6M4 20l7-7"/>',
  collapse: '<path d="M19 11h-6V5M13 11l7-7M5 13h6v6M11 13l-7 7"/>',
  calendar: '<rect x="4" y="5" width="16" height="15" rx="2"/><path d="M4 10h16M9 3v4M15 3v4"/>',
  clock: '<circle cx="12" cy="12" r="8"/><path d="M12 8v4l3 2"/>',
  person: '<circle cx="12" cy="8" r="3.5"/><path d="M5 20c1-4 4-5.5 7-5.5s6 1.5 7 5.5"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4 4"/>',
  download: '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
  mail: '<rect x="3.5" y="5.5" width="17" height="13" rx="2"/><path d="M4 7l8 6 8-6"/>',
  shield: '<path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/>',
  fingerprint: '<g transform="translate(1.44 1.44) scale(.88)"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .13-5.35 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/></g>',
  chevron: '<path d="m6 9 6 6 6-6"/>',
  pencil: '<path d="M4 20h4L19 9a2.83 2.83 0 0 0-4-4L4 16v4Z"/><path d="m13.5 6.5 4 4"/><path d="M12 20h8"/>',
  book: '<path d="M12 6.5C10 5 7 4.5 3.5 4.5v13C7 17.5 10 18 12 19.5c2-1.5 5-2 8.5-2v-13C17 4.5 14 5 12 6.5Z"/><path d="M12 6.5v13"/>',
  file: '<path d="M6 3h8l5 5v13H6z"/><path d="M14 3v5h5M9.5 13h6M9.5 17h6"/>',
  table: '<rect x="3.5" y="5" width="17" height="14" rx="2"/><path d="M3.5 10h17M3.5 14.5h17M9.5 5v14"/>',
  gauge: '<path d="M5.3 18.5a9 9 0 1 1 13.4 0"/><path d="M12 13l4-4.5"/><circle cx="12" cy="13" r="1"/>',
  plug: '<path d="M9 3v5M15 3v5M6 8h12v3.5a6 6 0 0 1-12 0zM12 17.5V21"/>',
  mask: '<path d="M18 11c-1.5 0-2.5.5-3 2"/><path d="M4 6a2 2 0 0 0-2 2v4a5 5 0 0 0 5 5 8 8 0 0 1 5 2 8 8 0 0 1 5-2 5 5 0 0 0 5-5V8a2 2 0 0 0-2-2h-3a8 8 0 0 0-5 2 8 8 0 0 0-5-2z"/><path d="M6 11c1.5 0 2.5.5 3 2"/>',
  pass: '<circle cx="12" cy="12" r="8"/><path d="M8.5 12.2l2.4 2.4 4.6-4.9"/>',
  fail: '<circle cx="12" cy="12" r="8"/><path d="M9.3 9.3l5.4 5.4M14.7 9.3l-5.4 5.4"/>',
  alert: '<path d="M12 4 3 20h18z"/><path d="M12 10v4.5M12 17.2v.01"/>',
  monitor: '<rect x="3" y="4.5" width="18" height="12" rx="2"/><path d="M8.5 20.5h7M12 16.5v4"/>',
  bug: '<rect x="7" y="7" width="10" height="13" rx="5"/><path d="M9 7.5V6a3 3 0 0 1 6 0v1.5M12 11v9M3 13h4M17 13h4M4 7.5l3 2M20 7.5l-3 2M4 19.5l3-2M20 19.5l-3-2"/>',
  list: '<path d="M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01"/>',
};

/** An inline icon (24-unit grid, stroked). */
export const icon = (name, size = 16) =>
  raw(`<svg class="icon" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${PATHS[name]}</svg>`);

// Names that are VISI itself, not a member, so no profile is looked up for them.
const NOT_PEOPLE = new Set(['visi', 'visi research', 'vaquero information security initiative']);

/**
 * A person's name. Hovering, focusing or tapping it shows their VISI member card
 * (site.js, from the hub's public author endpoint); a name with no public profile
 * stays plain text. who: a name, or { username, name }.
 */
export function person(who) {
  const name = typeof who === 'string' ? who : (who?.name ?? who?.username ?? '');
  const key = typeof who === 'object' && who?.username ? who.username : name;

  if (!name) return '';
  if (NOT_PEOPLE.has(name.trim().toLowerCase())) return html`<span class="person-name">${name}</span>`;

  return html`<span class="person-name person" data-author="${key}" data-hub="${HUB}" tabindex="0">${name}</span>`;
}

/** Several people: "A", "A and B", "A, B and C". */
export function people(list) {
  const items = (list ?? []).filter((w) => w && (typeof w === 'string' ? w : w.name || w.username));

  return html`${items.map((w, i) => html`${i === 0 ? '' : i === items.length - 1 ? ' and ' : ', '}${person(w)}`)}`;
}

/** The small square arrow next to a strip label, and the larger accent one on cards. */
export const arrowBox = (cls = 'arrow-sq') => html`<span class="${cls}" aria-hidden="true">${icon('arrow', cls === 'arrow-sq' ? 14 : 18)}</span>`;

const wordmark = () =>
  raw('<span class="wordmark"><img src="/img/visi-mark.png" alt="" width="34" height="34"><span class="wm-text"><span class="wm-visi">VISI</span><span class="wm-research">research</span></span></span>');

const SOCIAL = [
  [LINKEDIN, 'VISI on LinkedIn', 'linkedin'],
  [INSTAGRAM, 'VISI on Instagram', 'instagram'],
  [FEED, 'RSS feed', 'rss'],
];

const socialLinks = (cls) => html`${SOCIAL.map(([href, label, name]) => html`<a class="${cls}" href="${href}" aria-label="${label}" title="${label}">${icon(name, 16)}</a>`)}`;

/** The category strip: a bordered cell per section, label underlined, a small arrow square. */
export function categoryStrip(current = null) {
  return html`<nav class="strip-wrap" aria-label="Sections"><ul class="strip">${sectionList().map(
    ({ href, label }) => html`<li class="strip-item"><a class="strip-link"${current === href ? raw(' aria-current="page"') : ''} href="${href}"><span class="strip-label">${label}</span>${arrowBox()}</a></li>`,
  )}</ul></nav>`;
}

/**
 * A section hero: large headline left, blurb and buttons right, then the strip.
 * actions: [{ href, label, kind: 'pill'|'ghost'|'rss', icon }]
 */
export function pageHero({ title, blurb = null, actions = [], strip = true, current = null, kicker = null, compact = false }) {
  const buttons = actions.map((a) =>
    a.kind === 'rss'
      ? html`<a class="btn-sq" href="${a.href}" aria-label="${a.label}" title="${a.label}">${icon('rss', 16)}</a>`
      : html`<a class="btn ${a.kind === 'ghost' ? 'btn-ghost' : 'btn-white'}" href="${a.href}"><span class="btn-label">${a.label}</span>${icon(a.icon ?? 'arrow', 14)}</a>`,
  );

  return html`<section class="hero${compact ? ' hero-compact' : ''}">
<div class="container hero-grid">
<div class="hero-title">${kicker ? html`<p class="kicker">${kicker}</p>` : ''}<h1>${title}</h1></div>
<div class="hero-side">${blurb ? html`<p class="hero-blurb">${blurb}</p>` : ''}${buttons.length ? html`<div class="btn-row">${buttons}</div>` : ''}</div>
</div>
${strip ? html`<div class="container">${categoryStrip(current)}</div>` : ''}
</section>`;
}

/** Breadcrumb: Research home / ... / current. items: [[href, label], ..., [null, label]]. */
export function crumbs(items) {
  return html`<nav class="crumbs" aria-label="Breadcrumb"><a href="/">Research home</a>${items.map(([href, label]) =>
    href ? html`<span aria-hidden="true">/</span><a href="${href}">${label}</a>` : html`<span aria-hidden="true">/</span><span aria-current="page">${label}</span>`,
  )}</nav>`;
}

/** A small-caps meta line: { label, tone, hue } chips and { icon, text } items. */
export function metaLine(items) {
  return html`<div class="meta">${items.filter(Boolean).map((m) =>
    m.label ? html`<span class="label"${m.tone ? html` data-tone="${m.tone}"` : ''}${m.hue ? html` data-hue="${m.hue}"` : ''}>${m.label}</span>` : html`<span class="meta-item">${m.icon ? icon(m.icon, 14) : ''}<span>${m.text}</span></span>`,
  )}</div>`;
}

/** An article hero: breadcrumb, meta, big title and lede on the left, art or an aside on the right. */
export function articleHero({ trail, meta = [], title, lede = null, byline = null, media = null, aside = null, after = null }) {
  return html`<section class="article-hero">
<div class="container">
<div class="article-hero-top">${crumbs(trail)}${aside ?? ''}</div>
<div class="article-hero-body${media ? '' : ' no-media'}">
<div class="article-hero-copy">${metaLine(meta)}<h1>${title}</h1>${lede ? html`<p class="lede">${lede}</p>` : ''}${byline ? html`<p class="byline">${byline}</p>` : ''}${after ?? ''}</div>
${media ? html`<div class="article-hero-media">${media}</div>` : ''}
</div>
</div>
</section>`;
}

/** The body sheet under a hero (rounded top, hairline border). */
export const sheet = (body, cls = '') => html`<section class="sheet${cls ? ` ${cls}` : ''}"><div class="container">${body}</div></section>`;

/** Page title block inside a sheet: a heading over a muted line, with an optional aside. */
export function pageHead(title, subtitle = null, aside = null) {
  return html`<header class="page-head"><div><h1>${title}</h1>${subtitle ? html`<p class="muted">${subtitle}</p>` : ''}</div>${aside ?? ''}</header>`;
}

/** A flat section: heading, then content. */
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

/** A pull request's state, with GitHub's icon for it. */
export function prPill(state, label = null) {
  const s = state ?? 'unknown';

  return html`<span class="pill" data-tone="${TONE[s] ?? 'off'}">${ghIcon(s)}${label ?? s}</span>`;
}

let copyId = 0;

/** A <pre> block with a copy button (site.js shows the button). */
export function codeBlock(text, { label = 'Copy', lang = '', tall = false } = {}) {
  const id = `code-${++copyId}`;

  return html`<div class="code${tall ? ' code-tall' : ''}"><pre id="${id}"${lang ? html` data-lang="${lang}"` : ''}><code>${text}</code></pre><button type="button" class="btn btn-small copy" data-copy="${id}" hidden>${label}</button></div>`;
}

export function resetIds() {
  copyId = 0;
}

/** The sign-up choices: value sent to the hub, name, and when it arrives. */
export const LISTS = [
  { value: 'ioc', key: 'daily', name: 'The daily IoC digest', cadence: 'Every morning, about 8:00 Central' },
  { value: 'weekly', key: 'weekly', name: 'The weekly threat report', cadence: 'Monday mornings' },
];

/**
 * The email sign-up, the same everywhere on the site. It posts to the hub like the
 * main site's threat intelligence form; site.js preselects a list from ?list=weekly
 * or ?list=daily and, after sending, keeps a "check your inbox" note in its place.
 */
export function subscribeForm({ compact = false } = {}) {
  return html`<form class="nl-form${compact ? ' nl-compact' : ' nl-full'}" action="${HUB}/newsletter/subscribe" method="post" data-nl-form>
<p class="form-status" data-nl-status role="status" hidden></p>
<fieldset class="nl-lists"><legend>Send me</legend>${LISTS.map(
    (l) => html`<label class="nl-pick"><input type="checkbox" name="list" value="${l.value}" data-list="${l.key}" checked><span class="nl-pick-text">${l.name}<small>${l.cadence}</small></span></label>`,
  )}</fieldset>
<div class="nl-row"><label class="nl-email"><span class="visually-hidden">Email</span><input name="email" type="email" autocomplete="email" maxlength="254" required placeholder="you@example.org"></label><button class="btn btn-accent" type="submit"><span class="btn-label">Subscribe</span></button></div>
<div class="hp" aria-hidden="true"><label>Leave this empty<input name="website" tabindex="-1" autocomplete="off"></label></div>
<div class="cf-turnstile" data-sitekey="${TURNSTILE_SITEKEY}" data-action="newsletter-ioc" data-theme="dark"${compact ? raw(' data-appearance="interaction-only"') : ''}></div>
</form>`;
}

/** Where every "Subscribe" link goes: the one form on the Reports and feeds page. list: 'weekly' or 'daily' to preselect it. */
export const subscribeHref = (list = null) => `${REPORTS}${list ? `?list=${list}` : ''}#subscribe`;

/**
 * The page frame. recent: [{ href, title, meta }] for the footer.
 * url: the page's public URL, for canonical and Open Graph.
 */
export function layout({ title, current = null, body, description = null, assets, recent = [], url = null, year = new Date().getUTCFullYear(), extraJs = [], noindex = false }) {
  const fullTitle = title ? `${title} | VISI Research` : 'VISI Research: threat research and detections';
  const desc = description ?? 'Detection rules with their test evidence, daily indicators of compromise and weekly threat reports from VISI, a Texas nonprofit.';
  const menu = sectionList().map(({ href, label }) => html`<a class="menu-link"${current === href ? raw(' aria-current="page"') : ''} href="${href}">${label}</a>`);

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(fullTitle)}</title>
<meta name="description" content="${esc(desc)}">
<meta name="theme-color" content="#1c1c1c">
${noindex ? '<meta name="robots" content="noindex">\n' : ''}${url ? `<link rel="canonical" href="${esc(url)}">\n<meta property="og:url" content="${esc(url)}">\n` : ''}<meta property="og:type" content="website">
<meta property="og:site_name" content="VISI Research">
<meta property="og:title" content="${esc(title ?? 'VISI Research')}">
<meta property="og:description" content="${esc(desc)}">
<meta property="og:image" content="${ORIGIN}${esc(assets.base ?? '/')}img/visi-mark.png">
<meta name="twitter:card" content="summary">
<link rel="icon" href="/favicon.ico" sizes="any">
<link rel="icon" type="image/png" href="/img/visi-mark.png">
<link rel="alternate" type="application/rss+xml" title="VISI threat intelligence" href="${FEED}">
<link rel="preload" href="/fonts/plus-jakarta-sans-latin-wght-normal.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${esc(assets.css)}">
${assets.search ? `<link rel="stylesheet" href="${esc(assets.search.css)}">\n` : ''}</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="topbar">
<div class="container topbar-inner">
<a class="brand" href="/" aria-label="VISI Research home">${wordmark()}</a>
<nav class="toplinks" aria-label="Main navigation">
${html`${topLinks(current)}`}</nav>
<div class="topsocial">${socialLinks('sq-link')}</div>
<div class="topactions">
<a class="btn btn-ghost btn-compact" href="${LOGIN}"><span class="btn-label">Login</span></a>
<a class="btn btn-white btn-compact" href="${MAIN}/support/"><span class="btn-label">Contact</span>${icon('arrow', 14)}</a>
</div>
<details class="menu">
<summary class="menu-toggle" aria-label="Menu">${icon('menu', 18)}${icon('close', 18)}</summary>
<div class="menu-panel">
<nav aria-label="Sections">${html`${menu}`}</nav>
<nav class="menu-ext" aria-label="VISI">${html`${menuLinks()}`}</nav>
<div class="menu-social">${socialLinks('sq-link')}</div>
</div>
</details>
</div>
</header>
<main id="main" tabindex="-1">
${body}
</main>
<footer class="site-foot">
<div class="container">
<div class="foot-cols">
<div class="foot-about">
<a class="brand" href="/" aria-label="VISI Research home">${wordmark()}</a>
<p>VISI is a student-led cybersecurity nonprofit in Texas. VISI Research publishes the detection rules we write, the recorded lab emulations and benign activity we test them against, and the daily and weekly threat intelligence our analysts review. Everything here is free to use and share, and every result comes with the data to check it.</p>
</div>
<div class="foot-recent">
<h2>Recent Posts</h2>
${recent.length ? html`<ul>${recent.map((r) => html`<li><a href="${r.href}">${r.title}</a>${r.meta ? metaLine(r.meta) : ''}</li>`)}</ul>` : html`<p class="muted">Nothing published yet.</p>`}
</div>
<div class="foot-subscribe" id="stay-in-the-loop">
<h2>Stay in the Loop</h2>
<p>The daily IoC digest and the weekly threat report, by email. Free, TLP:CLEAR.</p>
${subscribeForm({ compact: true })}
<p class="legal">We email you a link to confirm; nothing is sent until you click it. See our <a href="${MAIN}/privacy/">Privacy Notice</a> for how we use your address.</p>
</div>
</div>
<div class="foot-bottom">
<div class="foot-legal"><span>&copy;${year} VISI, a Texas nonprofit</span><a href="${MAIN}/">VISI home</a><a href="/license/">License</a><a href="${REPO}">Rules and data</a><a href="${SITE_REPO}">Site source</a><a href="${WIKI}">VISI Wiki</a><a href="${ISSUES}">Report a problem</a><a href="${MAIN}/privacy/">Privacy</a></div>
<div class="foot-social">${socialLinks('sq-link sq-lg')}</div>
</div>
</div>
</footer>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<script src="${esc(assets.js)}" defer></script>
${assets.search ? `<script src="${esc(assets.search.js)}" data-index="${esc(assets.search.index)}" data-gsap="${esc(assets.search.gsap)}" data-results="search/" defer></script>\n` : ''}${extraJs.map((name) => assets.extra?.[name]).filter(Boolean).map((src) => `<script src="${esc(src)}" defer></script>\n`).join('')}</body>
</html>
`;
}

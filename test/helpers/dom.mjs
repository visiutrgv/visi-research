// A small DOM for running the ES5 page scripts (public/intel.js, site.js block 9)
// under node:test, with no dependency. It parses the build's own well-formed HTML
// and supports what those scripts use: tag/class/attribute selectors with the
// descendant combinator, attributes, dataset, hidden, value, forms, selects,
// <details open>, text content and bubbling events. Not a general DOM.
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);
const RAW = new Set(['script', 'style']);

const decode = (s) =>
  s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos|nbsp);/gi, (m, e) => {
    const k = e.toLowerCase();
    if (k[0] === '#') return String.fromCodePoint(k[1] === 'x' ? parseInt(k.slice(2), 16) : parseInt(k.slice(1), 10));
    return { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' }[k];
  });

class Node {
  constructor(doc) {
    this.ownerDocument = doc;
    this.parentNode = null;
    this.childNodes = [];
  }
  get firstChild() { return this.childNodes[0] ?? null; }
  get nextSibling() {
    const p = this.parentNode;
    return p ? p.childNodes[p.childNodes.indexOf(this) + 1] ?? null : null;
  }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(''); }
  set textContent(v) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    if (v !== '' && v !== null && v !== undefined) this.appendChild(this.ownerDocument.createTextNode(String(v)));
  }
  appendChild(n) { return this.insertBefore(n, null); }
  insertBefore(n, ref) {
    if (n.parentNode) n.parentNode.removeChild(n);
    const i = ref ? this.childNodes.indexOf(ref) : -1;
    if (i < 0) this.childNodes.push(n); else this.childNodes.splice(i, 0, n);
    n.parentNode = this;
    return n;
  }
  removeChild(n) {
    const i = this.childNodes.indexOf(n);
    if (i >= 0) this.childNodes.splice(i, 1);
    n.parentNode = null;
    return n;
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  get children() { return this.childNodes.filter((c) => c instanceof Element); }
  get firstElementChild() { return this.children[0] ?? null; }
  *descendants() {
    for (const c of this.childNodes) {
      if (c instanceof Element) {
        yield c;
        yield* c.descendants();
      }
    }
  }
  querySelectorAll(sel) {
    const chain = parseSelector(sel);
    return [...this.descendants()].filter((e) => matchesChain(e, chain, this));
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] ?? null; }
  addEventListener(type, fn) {
    this.listeners ??= {};
    (this.listeners[type] ??= []).push(fn);
  }
  /** Fires an event here and bubbles it up to the document. */
  dispatch(type, init = {}) {
    const event = { type, target: this, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...init };
    for (let n = this; n; n = n.parentNode) {
      for (const fn of n.listeners?.[type] ?? []) fn.call(n, event);
    }
    return event;
  }
}

class Text extends Node {
  constructor(doc, text) {
    super(doc);
    this.data = text;
  }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
}

class Element extends Node {
  constructor(doc, tag) {
    super(doc);
    this.localName = tag.toLowerCase();
    this.attrs = new Map();
  }
  get tagName() { return this.localName.toUpperCase(); }
  getAttribute(n) { return this.attrs.has(n) ? this.attrs.get(n) : null; }
  setAttribute(n, v) { this.attrs.set(n, String(v)); }
  removeAttribute(n) { this.attrs.delete(n); }
  hasAttribute(n) { return this.attrs.has(n); }
  get className() { return this.getAttribute('class') ?? ''; }
  set className(v) { this.setAttribute('class', v); }
  get classList() {
    const all = () => this.className.split(/\s+/).filter(Boolean);
    return {
      contains: (c) => all().includes(c),
      add: (c) => { this.className = [...new Set([...all(), c])].join(' '); },
      remove: (c) => { this.className = all().filter((x) => x !== c).join(' '); },
    };
  }
  get style() { return (this._style ??= {}); }
  get id() { return this.getAttribute('id') ?? ''; }
  get name() { return this.getAttribute('name') ?? ''; }
  get hidden() { return this.hasAttribute('hidden'); }
  set hidden(v) { if (v) this.setAttribute('hidden', ''); else this.removeAttribute('hidden'); }
  get open() { return this.hasAttribute('open'); }
  set open(v) { if (v) this.setAttribute('open', ''); else this.removeAttribute('open'); }
  get href() { return this.getAttribute('href') ?? ''; }
  set href(v) { this.setAttribute('href', v); }
  get download() { return this.getAttribute('download') ?? ''; }
  set download(v) { this.setAttribute('download', v); }
  get dataset() {
    const o = {};
    for (const [k, v] of this.attrs) if (k.startsWith('data-')) o[k.slice(5).replace(/-([a-z])/g, (m, c) => c.toUpperCase())] = v;
    return o;
  }
  get options() { return this.localName === 'select' ? this.querySelectorAll('option') : undefined; }
  get value() {
    if (this.localName === 'select') {
      const opts = this.options;
      const sel = opts.find((o) => o.hasAttribute('selected')) ?? opts[0];
      return sel ? sel.value : '';
    }
    if (this.localName === 'option') return this.getAttribute('value') ?? this.textContent;
    return this._value ?? this.getAttribute('value') ?? '';
  }
  set value(v) {
    if (this.localName === 'select') {
      for (const o of this.options) o.removeAttribute('selected');
      const hit = this.options.find((o) => o.value === String(v));
      if (hit) hit.setAttribute('selected', '');
      return;
    }
    this._value = String(v);
  }
  get elements() {
    const list = this.querySelectorAll('input, select, textarea, button');
    for (const e of list) if (e.name && !(list[e.name] instanceof Element)) list[e.name] = e;
    return list;
  }
  closest(sel) {
    const chain = parseSelector(sel);
    for (let n = this; n instanceof Element; n = n.parentNode) if (matchesChain(n, chain, null)) return n;
    return null;
  }
  matches(sel) { return matchesChain(this, parseSelector(sel), null); }
  click() { this.dispatch('click'); }
  focus() { this.ownerDocument.activeElement = this; }
}

// "a b.c[d='e'], f" -> [[compound, compound], [compound]]; compound: { tag, classes, attrs }.
function parseSelector(sel) {
  return sel.split(',').map((part) =>
    part.trim().split(/\s+/).map((tok) => {
      const c = { tag: null, classes: [], attrs: [] };
      const re = /^([a-z][a-z0-9]*)|\.([\w-]+)|#([\w-]+)|\[([\w-]+)(?:="([^"]*)")?\]/gy;
      let m;
      while (re.lastIndex < tok.length && (m = re.exec(tok))) {
        if (m[1]) c.tag = m[1];
        else if (m[2]) c.classes.push(m[2]);
        else if (m[3]) c.attrs.push(['id', m[3]]);
        else c.attrs.push([m[4], m[5]]);
      }
      if (re.lastIndex !== tok.length) throw new Error(`selector not supported: ${sel}`);
      return c;
    }),
  );
}

const matchOne = (e, c) =>
  (!c.tag || e.localName === c.tag) &&
  c.classes.every((k) => e.className.split(/\s+/).includes(k)) &&
  c.attrs.every(([n, v]) => e.hasAttribute(n) && (v === undefined || e.getAttribute(n) === v));

function matchesChain(e, chains, root) {
  return chains.some((chain) => {
    if (!matchOne(e, chain.at(-1))) return false;
    let n = e.parentNode;
    for (let i = chain.length - 2; i >= 0; i--) {
      while (n && n !== root && !(n instanceof Element && matchOne(n, chain[i]))) n = n.parentNode;
      if (!n || n === root) return false;
      n = n.parentNode;
    }
    return true;
  });
}

class Document extends Node {
  constructor() {
    super(null);
    this.ownerDocument = this;
    this.activeElement = null;
  }
  createElement(tag) { return new Element(this, tag); }
  createTextNode(text) { return new Text(this, text); }
  getElementById(id) { return [...this.descendants()].find((e) => e.getAttribute('id') === id) ?? null; }
  get body() { return this.querySelector('body') ?? this; }
  get documentElement() { return this.querySelector('html') ?? this; }
}

/** Parses HTML as the build writes it into a Document. */
export function parseHtml(html) {
  const doc = new Document();
  const stack = [doc];
  const top = () => stack.at(-1);
  const re = /<!--[\s\S]*?-->|<![^>]*>|<\/([a-zA-Z][\w-]*)\s*>|<([a-zA-Z][\w-]*)((?:\s+[^\s"'>/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'>]+))?)*)\s*(\/?)>|([^<]+)|</g;
  let m;

  while ((m = re.exec(html))) {
    if (m[1]) {
      const tag = m[1].toLowerCase();
      const at = stack.findLastIndex((n) => n.localName === tag);
      if (at > 0) stack.length = at;
    } else if (m[2]) {
      const el = doc.createElement(m[2]);
      for (const a of m[3].matchAll(/([^\s"'>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g)) el.setAttribute(a[1].toLowerCase(), decode(a[2] ?? a[3] ?? a[4] ?? ''));
      top().appendChild(el);
      if (RAW.has(el.localName)) {
        const end = html.indexOf(`</${el.localName}`, re.lastIndex);
        el.appendChild(doc.createTextNode(html.slice(re.lastIndex, end < 0 ? html.length : end)));
        re.lastIndex = end < 0 ? html.length : html.indexOf('>', end) + 1;
      } else if (!m[4] && !VOID.has(el.localName)) {
        stack.push(el);
      }
    } else if (m[5]) {
      top().appendChild(doc.createTextNode(decode(m[5])));
    } else if (m[0] === '<') {
      top().appendChild(doc.createTextNode('<'));
    }
  }

  return doc;
}

/**
 * A browser-ish global for a page: { window, document, location, history, run(file) }.
 * fetch: (url) => Promise of a Response-like { ok, json() }.
 */
export function page(html, { url = 'https://example.test/', fetch = null, clipboard = false } = {}) {
  const document = parseHtml(html);
  const u = new URL(url);
  const location = {
    get href() { return `${u.origin}${this.pathname}${this.search}${this.hash}`; },
    pathname: u.pathname,
    search: u.search,
    hash: u.hash,
  };
  const history = {
    urls: [],
    replaceState(state, title, next) {
      const n = new URL(next, location.href);
      location.pathname = n.pathname;
      location.search = n.search;
      location.hash = n.hash;
      this.urls.push(next);
    },
  };
  const blobs = [];
  const window = {
    document,
    location,
    history,
    fetch,
    navigator: clipboard ? { clipboard: { writeText: async () => {} } } : {},
    URLSearchParams,
    URL: Object.assign(function (...a) { return new URL(...a); }, { createObjectURL: (b) => { blobs.push(b); return `blob:${blobs.length}`; }, revokeObjectURL() {} }),
    Blob: class { constructor(parts, opts) { this.text = parts.join(''); this.type = opts?.type; } },
    Intl,
    Promise,
    setTimeout: () => 0,
    clearTimeout() {},
    addEventListener() {},
    console,
  };
  window.window = window;
  window.self = window;
  window.globalThis = window;
  const context = vm.createContext(window);

  return {
    window,
    document,
    location,
    history,
    blobs,
    $: (sel) => document.querySelector(sel),
    $$: (sel) => document.querySelectorAll(sel),
    /** Runs a script file (or source text) in the page. */
    run(file, source = null) { vm.runInContext(source ?? readFileSync(file, 'utf8'), context, { filename: String(file) }); },
  };
}

/** Settles pending promise callbacks (several turns, for chained then()s). */
export async function flush(times = 10) {
  for (let i = 0; i < times; i++) await new Promise((r) => setImmediate(r));
}

/** A fetch stub serving { path suffix: JSON value }; held paths wait until release(path). */
export function fakeFetch(files, { hold = [] } = {}) {
  const waiting = new Map();
  const calls = [];
  const fetch = (url) => {
    calls.push(String(url));
    const key = Object.keys(files).find((k) => String(url).split('?')[0].endsWith(k));
    const respond = () => (key ? { ok: true, json: async () => files[key] } : { ok: false, json: async () => null });
    if (key && hold.includes(key)) return new Promise((resolve) => waiting.set(key, () => resolve(respond())));
    return Promise.resolve(respond());
  };

  return { fetch, calls, release: (key) => { waiting.get(key)?.(); waiting.delete(key); } };
}

// Just enough Sigma to mark, in a recorded event, the text a rule matched.
//
// The site does not decide whether a rule fires: Zircolite does that in CI,
// and the evidence files hold the events it matched. This module re-evaluates
// the rule's detection block on those events only to find which selections
// carried the match and which substrings to wrap in <mark>. Anything it does
// not understand (base64 modifiers, cidr, aggregations) is simply not marked.

import { esc } from './html.mjs';

const META_KEYS = new Set(['condition', 'timeframe']);

/** Split "CommandLine|contains|all" into the field and its modifiers. */
function splitKey(key) {
  const [field, ...mods] = String(key).split('|');

  return { field, mods: mods.map((m) => m.toLowerCase()) };
}

const list = (v) => (Array.isArray(v) ? v : [v]);

/**
 * The detection block as data: for each identifier, the groups of field
 * tests (a list of maps is an OR of groups; the tests inside one map are
 * ANDed), plus the ordered list of field names the rule looks at.
 */
export function parseDetection(detection) {
  const selections = new Map();
  const fields = [];
  const seen = new Set();

  if (!detection || typeof detection !== 'object') return { selections, fields, condition: '' };

  for (const [id, body] of Object.entries(detection)) {
    if (META_KEYS.has(id)) continue;

    const groups = [];
    const items = Array.isArray(body) ? body : [body];
    const keywords = [];

    for (const item of items) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const tests = Object.entries(item).map(([key, values]) => {
          const { field, mods } = splitKey(key);

          if (!seen.has(field.toLowerCase())) {
            seen.add(field.toLowerCase());
            fields.push(field);
          }

          return { field, mods, values: list(values) };
        });

        groups.push(tests);
      } else if (item !== null && item !== undefined) {
        keywords.push(item);
      }
    }

    if (keywords.length) groups.push([{ field: null, mods: ['contains'], values: keywords }]);
    selections.set(id, groups);
  }

  const cond = detection.condition;
  const condition = Array.isArray(cond) ? cond.map((c) => `(${c})`).join(' or ') : String(cond ?? '');

  return { selections, fields, condition };
}

/** Sigma wildcards (* and ?, with \ escapes) to a regular-expression source. */
function wildcardSource(value) {
  let out = '';
  const s = String(value);

  for (let i = 0; i < s.length; i++) {
    const c = s[i];

    if (c === '\\' && (s[i + 1] === '*' || s[i + 1] === '?' || s[i + 1] === '\\')) {
      out += `\\${s[i + 1]}`;
      i++;
    } else if (c === '*') {
      out += '.*?';
    } else if (c === '?') {
      out += '.';
    } else {
      out += c.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&');
    }
  }

  return out;
}

/** Python-flavoured Sigma regex to a JS RegExp, or null if it won't compile. */
function pyRegex(pattern, flags) {
  let src = String(pattern);
  let f = flags;
  const inline = /^\(\?([ims]+)\)/.exec(src);

  if (inline) {
    src = src.slice(inline[0].length);
    for (const ch of inline[1]) if (!f.includes(ch)) f += ch;
  }

  // \A and \Z are Python's start and end of the text. Escapes are read in pairs: in \\AppData the A follows an
  // escaped backslash and is only a letter.
  src = src.replace(/\(\?P<(\w+)>/g, '(?<$1>').replace(/\\([\s\S])/g, (pair, c) => ({ A: '^', Z: '$' })[c] ?? pair);

  try {
    return new RegExp(src, f);
  } catch {
    return null;
  }
}

const UNSUPPORTED = ['base64', 'base64offset', 'utf16', 'utf16le', 'utf16be', 'wide', 'cidr', 'fieldref', 'expand'];

/** Where `value` matches `text` under the modifiers: a list of [start, end) ranges, or null for no match. */
export function matchValue(mods, value, text) {
  if (mods.some((m) => UNSUPPORTED.includes(m))) return null;

  if (mods.includes('exists')) {
    const want = value === true || String(value).toLowerCase() === 'true';

    return (text !== undefined) === want ? [] : null;
  }

  if (value === null) return text === undefined || text === '' ? [] : null;
  if (text === undefined) return null;

  const s = String(text);

  for (const op of ['lt', 'lte', 'gt', 'gte']) {
    if (mods.includes(op)) {
      const a = Number(s);
      const b = Number(value);

      if (!Number.isFinite(a) || !Number.isFinite(b)) return null;

      const ok = { lt: a < b, lte: a <= b, gt: a > b, gte: a >= b }[op];

      return ok ? [] : null;
    }
  }

  let re;

  if (mods.includes('re')) {
    re = pyRegex(value, `g${mods.includes('i') ? 'i' : ''}${mods.includes('m') ? 'm' : ''}${mods.includes('s') ? 's' : ''}`);
  } else {
    const variants = [String(value)];

    // windash: a leading dash also matches /, en dash, em dash and horizontal bar.
    if (mods.includes('windash')) {
      for (const alt of ['/', '–', '—', '―']) variants.push(String(value).replace(/(^|\s)-/g, `$1${alt}`));
    }

    const body = variants.map(wildcardSource).join('|');
    const flags = mods.includes('cased') ? 'g' : 'gi';

    if (mods.includes('contains')) re = new RegExp(`(?:${body})`, flags);
    else if (mods.includes('startswith')) re = new RegExp(`^(?:${body})`, flags);
    else if (mods.includes('endswith')) re = new RegExp(`(?:${body})$`, flags);
    else re = new RegExp(`^(?:${body})$`, flags);
  }

  if (!re) return null;

  const ranges = [];

  for (const m of s.matchAll(re)) {
    if (m[0].length) ranges.push([m.index, m.index + m[0].length]);
  }

  if (ranges.length) return ranges;

  // A match of zero length (for example the regex "^") still counts as a match.
  re.lastIndex = 0;

  return re.test(s) ? [] : null;
}

/** The value of a field in a flat event, matching the name loosely (case, a dotted prefix). */
export function getField(event, field) {
  if (!event || typeof event !== 'object') return undefined;
  if (Object.hasOwn(event, field)) return valueOf(event[field]);

  const lower = field.toLowerCase();

  for (const [k, v] of Object.entries(event)) {
    const kl = k.toLowerCase();

    if (kl === lower || kl.endsWith(`.${lower}`) || kl.endsWith(`_${lower}`)) return valueOf(v);
  }

  return undefined;
}

const valueOf = (v) => (v === null || v === undefined ? undefined : typeof v === 'object' ? JSON.stringify(v) : String(v));

/** One field test against an event: { ok, marks: [[field, ranges]] }. */
function evalTest(test, event) {
  const all = test.mods.includes('all');
  const fieldNames = test.field === null ? Object.keys(event ?? {}) : [test.field];
  const marks = [];
  let hits = 0;

  for (const value of test.values) {
    let hit = false;

    for (const name of fieldNames) {
      const ranges = matchValue(test.mods, value, getField(event, name));

      if (ranges) {
        hit = true;
        if (ranges.length) marks.push([name, ranges]);
      }
    }

    if (hit) hits++;
  }

  const ok = all ? hits === test.values.length && test.values.length > 0 : hits > 0;

  return { ok, marks: ok ? marks : [] };
}

/** One identifier: OR over its groups, AND over the tests in a group. */
function evalSelection(groups, event) {
  const marks = [];
  let ok = false;

  for (const tests of groups) {
    const results = tests.map((t) => evalTest(t, event));

    if (results.every((r) => r.ok)) {
      ok = true;
      for (const r of results) marks.push(...r.marks);
    }
  }

  return { ok, marks };
}

function tokenize(condition) {
  // An aggregation ("| count() by x > 5") is not evaluated; the part before it is.
  const base = String(condition).split('|')[0];

  return base.match(/\(|\)|[^\s()]+/g) ?? [];
}

/**
 * Evaluate the condition and return which identifiers carried a true result:
 * { value, support: Set }. An OR keeps every true branch; a NOT contributes
 * nothing to mark.
 */
export function evaluate(parsed, event) {
  const cache = new Map();
  const sel = (id) => {
    if (!cache.has(id)) cache.set(id, parsed.selections.has(id) ? evalSelection(parsed.selections.get(id), event) : { ok: false, marks: [] });

    return cache.get(id);
  };
  const tokens = tokenize(parsed.condition);
  let i = 0;
  const peek = () => tokens[i]?.toLowerCase();
  const ids = [...parsed.selections.keys()];
  const expand = (pattern) => {
    if (pattern === 'them') return ids.filter((id) => !id.startsWith('_'));

    const re = new RegExp(`^${pattern.split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`);

    return ids.filter((id) => re.test(id));
  };
  const leaf = (id) => {
    const r = sel(id);

    return { value: r.ok, support: r.ok ? new Set([id]) : new Set() };
  };
  const any = (nodes) => {
    const support = new Set();
    let value = false;

    for (const n of nodes) if (n.value) {
      value = true;
      for (const s of n.support) support.add(s);
    }

    return { value, support };
  };
  const every = (nodes) => {
    if (!nodes.length || !nodes.every((n) => n.value)) return { value: false, support: new Set() };

    const support = new Set();

    for (const n of nodes) for (const s of n.support) support.add(s);

    return { value: true, support };
  };

  function primary() {
    const t = tokens[i];

    if (t === undefined) return { value: false, support: new Set() };
    if (t === '(') {
      i++;
      const r = orExpr();

      if (tokens[i] === ')') i++;

      return r;
    }

    const low = t.toLowerCase();

    if ((low === '1' || low === 'any' || low === 'all') && tokens[i + 1]?.toLowerCase() === 'of') {
      const pattern = tokens[i + 2] ?? '';

      i += 3;
      const nodes = expand(pattern).map(leaf);

      return low === 'all' ? every(nodes) : any(nodes);
    }

    i++;

    return leaf(t);
  }

  function notExpr() {
    if (peek() === 'not') {
      i++;
      const r = notExpr();

      return { value: !r.value, support: new Set() };
    }

    return primary();
  }

  function andExpr() {
    const nodes = [notExpr()];

    while (peek() === 'and') {
      i++;
      nodes.push(notExpr());
    }

    return nodes.length === 1 ? nodes[0] : every(nodes);
  }

  function orExpr() {
    const nodes = [andExpr()];

    while (peek() === 'or') {
      i++;
      nodes.push(andExpr());
    }

    return nodes.length === 1 ? nodes[0] : any(nodes);
  }

  const result = tokens.length ? orExpr() : { value: false, support: new Set() };

  return { ...result, selection: sel };
}

/**
 * For one matched event: whether the condition holds here, and per field
 * (lower-cased name) the ranges to mark, taken only from the selections that
 * carried the match.
 */
export function highlight(parsed, event) {
  const r = evaluate(parsed, event);
  const marks = new Map();

  if (r.value) {
    for (const id of r.support) {
      for (const [field, ranges] of r.selection(id).marks) {
        const key = field.toLowerCase();

        marks.set(key, [...(marks.get(key) ?? []), ...ranges]);
      }
    }
  }

  return { matched: r.value, support: [...r.support], marks };
}

/** Merge overlapping ranges, sorted. */
export function mergeRanges(ranges) {
  const sorted = [...ranges].filter(([a, b]) => b > a).sort((x, y) => x[0] - y[0] || x[1] - y[1]);
  const out = [];

  for (const [a, b] of sorted) {
    const last = out.at(-1);

    if (last && a <= last[1]) last[1] = Math.max(last[1], b);
    else out.push([a, b]);
  }

  return out;
}

/** The text, escaped, with the ranges wrapped in <mark>. Returns an HTML string. */
export function markText(text, ranges = []) {
  const s = String(text ?? '');
  let out = '';
  let at = 0;

  for (const [a, b] of mergeRanges(ranges)) {
    out += esc(s.slice(at, a)) + '<mark>' + esc(s.slice(a, b)) + '</mark>';
    at = b;
  }

  return out + esc(s.slice(at));
}

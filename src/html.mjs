// Escaping and the html`` tagged template, the same idea as VISI Ocelot's
// html.mjs. Rule text, recorded events and every other input are untrusted:
// interpolated values are escaped unless the caller wraps them in raw().

export function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

class Raw {
  constructor(s) {
    this.s = s;
  }

  toString() {
    return this.s;
  }
}

export const raw = (s) => new Raw(String(s));

function render(v) {
  if (v instanceof Raw) return v.s;
  if (Array.isArray(v)) return v.map(render).join('');
  if (v === null || v === undefined || v === false) return '';

  return esc(v);
}

/** Tagged template: interpolations are escaped unless wrapped in raw(). */
export function html(strings, ...values) {
  let out = strings[0];

  values.forEach((v, i) => {
    out += render(v) + strings[i + 1];
  });

  return raw(out);
}

/** Only https links from data files become hrefs; anything else is dropped. */
export function safeUrl(value) {
  const s = String(value ?? '').trim();

  return /^https:\/\/[^\s"'<>]+$/i.test(s) ? s : null;
}

const df = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', month: 'short', day: 'numeric', year: 'numeric' });
const dtf = new Intl.DateTimeFormat('en-US', {
  timeZone: 'UTC',
  month: 'short',
  day: 'numeric',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  hourCycle: 'h23',
});

/** "Dec 15, 2026", or '' for anything that is not a date. */
export function day(value) {
  if (!value) return '';

  const d = value instanceof Date ? value : new Date(String(value).length === 10 ? `${value}T00:00:00Z` : value);

  return Number.isNaN(d.getTime()) ? '' : df.format(d);
}

/** "Dec 15, 2026, 22:48 UTC". */
export function when(value) {
  if (!value) return '';

  const d = value instanceof Date ? value : new Date(value);

  return Number.isNaN(d.getTime()) ? '' : `${dtf.format(d)} UTC`;
}

/** 1234567 -> "1,234,567". */
export const num = (n) => (Number.isFinite(Number(n)) ? Number(n).toLocaleString('en-US') : '');

/** "1 event", "2 events". */
export const plural = (n, one, many = `${one}s`) => `${num(n)} ${Number(n) === 1 ? one : many}`;

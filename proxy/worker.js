// Serves visiutrgv.org/research/* from the GitHub Pages build of visiutrgv/visi-research.
// Route: visiutrgv.org/research* (zone visiutrgv.org). Everything else on the domain is untouched.
const ORIGIN = 'https://visiutrgv.github.io/visi-research';
const HUB = 'https://hub.visiutrgv.org';

/**
 * Where an upstream redirect should send the visitor, on visiutrgv.org.
 * - github.io/visi-research/x  -> /research/x (Pages adding a folder slash)
 * - research.visiutrgv.org/x   -> /research/x (a custom domain still set on the
 *   Pages site; without this every request would 301 to /research/ forever)
 * - anything else              -> /research/
 */
export function researchLocation(loc) {
  let u;

  try {
    u = new URL(loc, `${ORIGIN}/`);
  } catch {
    return '/research/';
  }

  const tail = u.pathname + u.search;

  if (u.hostname === 'visiutrgv.github.io' && (u.pathname === '/visi-research' || u.pathname.startsWith('/visi-research/'))) return `/research${tail.slice('/visi-research'.length) || '/'}`.replace(/^\/research(?=\?|$)/, '/research/');
  if (u.hostname === 'research.visiutrgv.org') return `/research${tail}`;

  return '/research/';
}

/**
 * Lookalike alerts have a sign-up form and settings, which a static site can't answer, so the
 * hub does, at the same path. Forms and one-click unsubscribes are posts; nothing is cached,
 * because the links in our emails open somebody's settings.
 */
function toHub(request, url) {
  const headers = new Headers(request.headers);
  const ip = request.headers.get('cf-connecting-ip');

  headers.delete('cookie');
  headers.delete('x-forwarded-for');
  // On our own zone Cloudflare gives the hub this as the visitor's address; it limits sign-ups by it.
  if (ip) headers.set('x-real-ip', ip);
  else headers.delete('x-real-ip');

  return fetch(new Request(new Request(HUB + url.pathname + url.search, request), { headers, redirect: 'manual' }), { cf: { cacheTtl: 0 } });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    // The site's first home; old links keep working.
    if (url.hostname === 'research.visiutrgv.org') return Response.redirect(`https://visiutrgv.org/research${url.pathname}${url.search}`, 301);

    if (url.pathname === '/research') return Response.redirect(`${url.origin}/research/${url.search}`, 301);
    if (!url.pathname.startsWith('/research/')) return fetch(request);
    if (/^\/research\/lookalikes(?:\/|$)/.test(url.pathname)) return toHub(request, url);
    if (request.method !== 'GET' && request.method !== 'HEAD') return new Response('Method not allowed', { status: 405, headers: { allow: 'GET, HEAD' } });

    const upstream = new URL(ORIGIN + url.pathname.slice('/research'.length) + url.search);
    let res = await fetch(upstream, { method: request.method, redirect: 'manual', cf: { cacheTtl: 300, cacheEverything: true } });

    // GitHub Pages redirects folders to add a slash; keep the visitor on visiutrgv.org.
    if (res.status >= 300 && res.status < 400) {
      const location = researchLocation(res.headers.get('location') || '');

      // Pages sending us back to the page we asked for means its custom domain is
      // still set (repo Settings > Pages); say so rather than redirect forever.
      if (location === url.pathname + url.search) return new Response('VISI Research is being moved; try again in a few minutes.', { status: 503, headers: { 'retry-after': '300', 'content-type': 'text/plain; charset=utf-8' } });

      return new Response(null, { status: res.status, headers: { location } });
    }

    if (res.status === 404) {
      const nf = await fetch(`${ORIGIN}/404.html`);
      res = new Response(nf.body, { status: 404, headers: nf.headers });
    }

    const headers = new Headers(res.headers);
    for (const h of ['x-github-request-id', 'x-fastly-request-id', 'x-served-by', 'x-cache', 'x-cache-hits', 'x-timer', 'via', 'access-control-allow-origin']) headers.delete(h);
    headers.set('x-content-type-options', 'nosniff');
    headers.set('referrer-policy', 'strict-origin-when-cross-origin');
    if ((headers.get('content-type') || '').includes('text/html')) headers.set('cache-control', 'public, max-age=300');

    return new Response(res.body, { status: res.status, headers });
  },
};

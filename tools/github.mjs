// A small read-only GitHub REST client for the history and upstream tools.
// GITHUB_TOKEN is optional: without it GitHub allows 60 requests an hour.

const API = 'https://api.github.com';

export function createGitHub({ token = process.env.GITHUB_TOKEN ?? '', fetchImpl = fetch } = {}) {
  async function get(path) {
    const response = await fetchImpl(path.startsWith('https://') ? path : `${API}${path}`, {
      headers: {
        Accept: 'application/vnd.github+json',
        'User-Agent': 'visi-research-build',
        'X-GitHub-Api-Version': '2022-11-28',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      signal: AbortSignal.timeout(30_000),
    });

    if (!response.ok) {
      const left = response.headers?.get?.('x-ratelimit-remaining');

      throw Object.assign(new Error(`GitHub ${path} returned ${response.status}${left === '0' ? ' (rate limit reached; set GITHUB_TOKEN)' : ''}`), { status: response.status });
    }

    return response.json();
  }

  /** All pages of a list endpoint (per_page=100), up to `max` items. */
  async function all(path, { key = null, max = 1000 } = {}) {
    const out = [];

    for (let page = 1; out.length < max; page++) {
      const sep = path.includes('?') ? '&' : '?';
      const data = await get(`${path}${sep}per_page=100&page=${page}`);
      const items = key ? (data?.[key] ?? []) : data;

      if (!Array.isArray(items) || !items.length) break;
      out.push(...items);
      if (items.length < 100) break;
    }

    return out.slice(0, max);
  }

  return { get, all };
}

#!/usr/bin/env node
// Serves a built site for a local look: node tools/serve.mjs [dist] [port] [base].
// With a base (for a build made with --base /research/), the site answers under
// that path, as it does behind the visiutrgv.org proxy, and / redirects there.
// Development only; GitHub Pages and the proxy serve the real site.

import { createReadStream, existsSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, normalize, resolve, sep } from 'node:path';

const root = resolve(process.argv[2] ?? 'dist');
const port = Number(process.argv[3] ?? process.env.PORT ?? 4321);
const parts = String(process.argv[4] ?? process.env.BASE ?? '/').split('/').filter(Boolean);
const base = parts.length ? `/${parts.join('/')}/` : '/';
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.json': 'application/json',
};

createServer((req, res) => {
  let path;

  try {
    path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  } catch {
    path = '/';
  }

  if (base !== '/') {
    if (path === '/' || path === base.slice(0, -1)) {
      res.writeHead(301, { location: base }).end();

      return;
    }
    path = path.startsWith(base) ? path.slice(base.length - 1) : '/__outside_base__';
  }

  let file = normalize(join(root, path));

  if (file !== root && !file.startsWith(root + sep)) file = join(root, '404.html');
  if (existsSync(file) && statSync(file).isDirectory()) file = join(file, 'index.html');

  const found = existsSync(file);

  if (!found) file = join(root, '404.html');

  res.writeHead(found ? 200 : 404, { 'Content-Type': TYPES[extname(file)] ?? 'application/octet-stream' });
  createReadStream(file).pipe(res);
}).listen(port, '127.0.0.1', () => console.log(`serving ${root} on http://127.0.0.1:${port}${base}`));

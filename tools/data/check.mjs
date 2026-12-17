#!/usr/bin/env node
// Weekly upstream check for the pinned public sources, for a CI job that opens a bump PR.
//
//   node tools/data/check.mjs          print one JSON line per source; exit 1 if any source check failed
//   node tools/data/check.mjs --bump   also re-pin ATT&CK / MISP Galaxy in sources.json when newer
//
// In GitHub Actions it sets the step outputs newer=true|false (any source newer) and
// error=true|false (a source could not be checked), so CI notices upstream outages.

import { execFileSync } from 'node:child_process';
import { appendFileSync } from 'node:fs';
import { join } from 'node:path';

import { TOOLS_DIR, flags } from './lib.mjs';

const opts = flags();
let any = false;
let failed = 0;

for (const tool of ['attack.mjs', 'misp_galaxy.mjs', 'kev.mjs']) {
  const args = [join(TOOLS_DIR, tool), opts.bump && tool !== 'kev.mjs' ? '--bump' : '--check'];
  const env = { ...process.env, GITHUB_OUTPUT: '' };

  try {
    const out = execFileSync(process.execPath, args, { encoding: 'utf8', env });

    process.stdout.write(out);
    if (/"newer":true/.test(out)) any = true;
  } catch (err) {
    failed++;
    console.error(`error: ${tool}: ${err.stderr || err.message}`);
  }
}
if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `newer=${any}\nerror=${failed > 0}\n`);
if (failed) process.exitCode = 1;

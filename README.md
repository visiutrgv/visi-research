# visi-research

The source of [research.visiutrgv.org](https://research.visiutrgv.org): a public
page for every rule in [visi-detections](https://github.com/visiutrgv/visi-detections),
with its receipts. Each page shows the Sigma rule and its Splunk and SentinelOne
versions, the recorded attack events it matched (with the matching text marked),
its benign tests, its result on the shared benign baseline with the baseline's
size stated, its CI history, ATT&CK technique, author, upstream status, and one
command to rerun it yourself.

VISI is an independent Texas nonprofit.

## How content flows

```
visi-detections (main)
  sigma/, datasets/, content/, sentinelone/, baseline/manifest.yml, upstream.yml
        |
        |  tools/sigma_test.py --evidence evidence      (Zircolite, pinned commit)
        v
  evidence/summary.json + evidence/<rule>.json
        |
        |  tools/history.mjs   -> history.json          (last 30 CI runs on main, from
        |                                                "visi-results sigma k/n" annotations)
        |  tools/upstream.mjs  -> upstream-state.json   (open, merged or closed, per PR in upstream.yml)
        v
  build.mjs -> dist/  -> GitHub Pages
```

[.github/workflows/site.yml](.github/workflows/site.yml) does all of this on every
push to main, every six hours and on demand. It runs the replay itself instead of
trusting a stored result, so the site shows what anyone gets from the same data.
A failing rule still publishes, with its red result.

The build never guesses. If the evidence, history or upstream state is missing,
the pages say "not run yet", "no CI runs recorded yet" or "baseline not collected
yet".

## Build it locally

Node 24 or later. The only dependency is [yaml](https://www.npmjs.com/package/yaml).

```sh
npm ci
git clone https://github.com/visiutrgv/visi-detections.git ../visi-detections

# Pages from the rules alone (every result shows as "not run yet"):
node build.mjs --detections ../visi-detections --out dist

# With hand-made evidence for the current rules (see test/fixtures/README.md):
node build.mjs --detections ../visi-detections --evidence test/fixtures/evidence-real --out dist

# With real evidence, CI history and upstream state:
(cd ../visi-detections && python tools/sigma_test.py --zircolite /path/to/zircolite.py --evidence "$PWD/../visi-research/evidence")
node tools/history.mjs --out history.json          # GITHUB_TOKEN optional; 60 requests an hour without it
node tools/upstream.mjs --detections ../visi-detections --out upstream-state.json
node build.mjs --detections ../visi-detections --evidence evidence --history history.json --upstream-state upstream-state.json --out dist

node tools/serve.mjs dist 4321                     # then open http://127.0.0.1:4321/
npm test
```

`--out` is emptied before each build. The build only empties a folder that is
missing, empty, or holds the `.visi-research-build` marker it writes. It refuses
a folder that holds a repository or any of the `--evidence`, `--history` or
`--upstream-state` inputs.

## Layout

| Path | What it is |
|---|---|
| `build.mjs` | The build: reads the inputs, writes every page into `--out`. |
| `src/load.mjs` | Reads the detections checkout, evidence, history and upstream state. Anything missing or broken becomes a warning. |
| `src/sigma.mjs` | Just enough Sigma to mark matched text: field modifiers, the condition, and which selections carried a match. Zircolite decides what matches; this only marks. |
| `src/pages.mjs`, `src/layout.mjs` | The pages and the frame. |
| `src/html.mjs` | The auto-escaping `html` tagged template. All rule text and events are untrusted input; only `https://` links become hrefs. |
| `tools/history.mjs`, `tools/upstream.mjs` | Fetch CI history and upstream PR state from the GitHub API. |
| `tools/serve.mjs` | A local static server for looking at `dist/`. |
| `public/` | Copied as is: `site.css` (the house Snow stylesheet), `theme.js` (the shared VISI theme switch), `site.js` (copy buttons and the theme switch), the Inter font, favicon, logo and `CNAME`. |
| `test/` | `node --test` suites and fixtures, including a hostile rule tree. |

## License

The rules, tools and data shown on the site come from visi-detections and are
Apache-2.0, as that repository says. Inter is under the SIL Open Font License
(`public/fonts/OFL.txt`).

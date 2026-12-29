# visi-research

The source of [visiutrgv.org/research](https://visiutrgv.org/research/): VISI's
threat research. It has a public page for every rule in
[visi-detections](https://github.com/visiutrgv/visi-detections), with its receipts,
and VISI's threat intelligence: the daily IoC digests, the weekly threat reports and
the highlighted reports, read from the main site's data in
[dsuyu1/visi](https://github.com/dsuyu1/visi). Each page shows the Sigma rule and its Splunk and SentinelOne
versions, the recorded attack events it matched (with the matching text marked),
its benign tests, its result on the shared benign baseline with the baseline's
size stated, its CI history, ATT&CK technique, owners and author, upstream status, and one
command to rerun it yourself.

VISI is an independent Texas nonprofit.

The site is dark only and laid out like a threat research blog. Its sections are Detections, Threat Intelligence (daily digests, weekly and highlighted reports, each with its own page), Intel, and How we test (method, benign baseline, rerunning the tests). It has a thin top bar, a
large hero with a category strip, a "Latest from VISI" row, a bordered grid of posts and a
footer with recent posts and the email sign-up. Card art is drawn by the build
(`src/art.mjs`). Country and sector pages carry an Unsplash photo with its credit
(`tools/data/unsplash.mjs`, with `--sectors` for sectors; `--list` names the ones without).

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
        |  tools/upstream.mjs  -> upstream-state.json   (open, merged or closed, per PR in upstream.yml and this repo's fuzzing-upstream.yml)
        v
  build.mjs --ti <dsuyu1/visi checkout> --base /research/ -> dist/ -> GitHub Pages
        -> proxy/worker.js serves it at visiutrgv.org/research/

dsuyu1/visi (main): jekyll/_data/ioc_digests.json, weekly_reports.json,
                    jekyll/assets/threat-intel/*.email.json (each digest's recommended
                    actions and highlighted indicators),
                    jekyll/_posts/* tagged highlighted-report
```

Rule owners come from `owners.json` at the root of visi-detections, written by VISI
Ocelot: `{"<rule file stem>": [{"username": "damian", "name": "Damian Villarreal"}]}`.
Only the username and name are read. A rule with no entry, or a checkout without the
file, is listed with its Sigma author labelled "Author" (never "Owner"), and its rule
page shows VISI as the owner. The file is read from the visi-detections checkout the
build uses, so while the repository variable `DETECTIONS_REF` points the build at
another branch, owners only show if that branch has the file (Ocelot writes it to `main`);
otherwise the pages quietly fall back as above. Every person's name on the site (owners,
Sigma authors, the people who prepared a digest or wrote a report) opens their VISI
member card on hover, focus or tap, fetched in the browser from the hub's public
author endpoint (`https://hub.visiutrgv.org/api/public/authors/<username or name>`,
which allows `https://visiutrgv.org`). A name without a public profile, or one the hub
won't answer for (a local preview on another origin), stays plain text.

AI-drafted rules are disclosed. A Sigma file may carry `x_visi_ai_drafted: true`,
`x_visi_drafted_by: "<model id>"` and `x_visi_approved_by: "<hub username>"`. Such a
rule gets an "AI-drafted" label in the detections list and its page header, and a
"Drafted" fact on its rule page: "Drafted by AI (<model>), tested on the VISI range and
approved by <approver>", where the approver's name comes from `owners.json` (else the
username) and opens their member card. The detections page also links the weekly
detections pack, the `pack-*` releases of visi-detections.

The digests' and reports' files (PDF, CSV, STIX, ZIP) stay on visiutrgv.org; the
pages link them there with absolute `https://visiutrgv.org/assets/...` URLs.
Highlighted reports are rendered here from their Markdown (with
[marked](https://www.npmjs.com/package/marked)); raw HTML in a post is shown as
text, and only `https`, `http`, `mailto`, anchor and main-site links are kept.

[.github/workflows/site.yml](.github/workflows/site.yml) does all of this on every
push to main, every hour and on demand. It runs the replay itself instead of
trusting a stored result, so the site shows what anyone gets from the same data.
A failing rule still publishes, with its red result.

The build never guesses. If the evidence, history or upstream state is missing,
the pages say "not run yet", "no CI runs recorded yet" or "baseline not collected
yet". Without `--ti` the Reports and feeds page says the data was not loaded.

## Build it locally

Node 24 or later. The dependencies are [yaml](https://www.npmjs.com/package/yaml),
[marked](https://www.npmjs.com/package/marked) and
[gsap](https://www.npmjs.com/package/gsap).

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
node tools/upstream.mjs --detections ../visi-detections --fuzzing fuzzing-upstream.yml --out upstream-state.json
node build.mjs --detections ../visi-detections --evidence evidence --history history.json --upstream-state upstream-state.json --fuzzing fuzzing-upstream.yml --out dist

# As it is served, with threat intelligence, under /research/:
git clone --depth 1 https://github.com/dsuyu1/visi.git ../visi
node build.mjs --detections ../visi-detections --evidence evidence --ti ../visi --base /research/ --out dist
node tools/serve.mjs dist 4321 /research/          # then open http://127.0.0.1:4321/research/
# (Git Bash on Windows rewrites "/research/"; prefix the command with MSYS_NO_PATHCONV=1.)
npm test
```

`--out` is emptied before each build. The build only empties a folder that is
missing, empty, or holds the `.visi-research-build` marker it writes. It refuses
a folder that holds a repository or any of the `--evidence`, `--history`,
`--upstream-state` or `--ti` inputs.

## Routes

| Path | Section | Built from |
|---|---|---|
| `/` | Home | everything |
| `/detections/`, `/detections/<rule>/` | Detections | `--detections`, `--evidence` |
| `/reports/`, `/reports/<slug>/` | Reports and feeds: the daily digests, weekly reports, highlighted reports, feeds and the email sign-up (`#subscribe`, `#weekly-reports`, `#highlighted-reports`, `#feeds`, `#score`, `#archive`) | `--ti` |
| `/library/` and `/library/actors/`, `countries/`, `sectors/`, `attack/`, `kev/`, `query/` | Threat library: actors, targeting, ATT&CK, KEV and the query console | `--intel` (left out, with its menu item, without it) |
| `/library/data/*.json` | The slim JSON the library pages and their scripts read | `--intel` |
| `/sandbox/`, `/sandbox/<sha256>/` | Malware sandbox: totals, every sample, and one report per sample with four tabs (Detection, Details, Relations, Behavior; plain sections without JavaScript) with pictures of the screen, and its `indicators.csv` and `indicators.json` | `--ti` (`_data/sandbox_weekly.json`, `_data/sandbox_samples.json`, `_data/sandbox_screens/`; the exporter is `platform/sandbox/public/` in visi-dashboard), `--detections` for the rules that fired |
| `/lapin/` | Fuzzing lab: what VISI Lapin is, how it reports bugs, how to take part, and the fixes from fuzzing that other projects accepted | `--upstream-state`, `--fuzzing` (`fuzzing-upstream.yml`: public fixes for ordinary bugs, shown once merged), `--ti` (`_data/lapin_public.json`: totals and published findings; without it, the dated snapshot in `src/lapin.mjs`) |
| `/baseline/`, `/replay/`, `/methodology/`, `/license/` | Benign baseline, Rerun it, Methodology, License | `--detections` |
| `/search/` | Every match for a search, with filters by kind. The query stays after the `#`, so it is never sent; not indexed | all |
| `/search.json`, `/vendor/gsap.min.js` | The site search's index (`src/search.mjs`; the search also reads the main site's `/search.json`) and [GSAP](https://gsap.com), which moves the search bubble; `search.js` loads the index the first time someone uses the search, and GSAP once the page is idle (not with Save-Data or reduced motion) | all |
| `/sitemap.xml` | Every page above (not the search page, the 404 page or the redirect stubs). Nothing points crawlers at it: a `robots.txt` only counts at the host root, which is the main site, so submit `https://visiutrgv.org/research/sitemap.xml` in Search Console or add a `Sitemap:` line to the main site's `robots.txt` | |

The two middle sections used to be `/threat-intelligence/` ("Threat Intelligence") and
`/intel/` ("Intel"). For every page written under `/reports/` or `/library/`, the build
also writes a stub at the old path: `noindex`, a canonical link to the new address, a
script that moves the reader there with the `?query` and `#hash` kept (so
`?actor=`, `?list=weekly#subscribe` and other anchors still work), a meta refresh for
readers without JavaScript, and a visible link. The stubs are not counted as pages and
are not in the sitemap; the old `/intel/data/*.json` files have none. Links to the main
site's own `visiutrgv.org/threat-intelligence/` (its page and RSS feed) are a different
site and are unchanged.

`--base /research/` puts every root-absolute `href`, `src` and `action` in the
pages, and every `url("/...")` in the stylesheet, under that path. Canonical and
Open Graph URLs are `https://visiutrgv.org/research/...`.

## Layout

| Path | What it is |
|---|---|
| `build.mjs` | The build: reads the inputs, writes every page into `--out`. |
| `src/load.mjs` | Reads the detections checkout, evidence, history and upstream state. Anything missing or broken becomes a warning. |
| `src/ti.mjs` | Reads the threat intelligence from a dsuyu1/visi checkout and renders highlighted reports from Markdown. |
| `src/art.mjs` | The abstract card art, one style per kind of post. |
| `src/sigma.mjs` | Just enough Sigma to mark matched text: field modifiers, the condition, and which selections carried a match. Zircolite decides what matches; this only marks. |
| `src/pages.mjs`, `src/layout.mjs` | The pages and the frame. |
| `src/html.mjs` | The auto-escaping `html` tagged template. All rule text and events are untrusted input; only `https://` links become hrefs. |
| `tools/history.mjs`, `tools/upstream.mjs` | Fetch CI history and upstream PR state from the GitHub API. |
| `tools/previews.mjs` | After the build: finds every link to a GitHub pull request, issue or commit in the pages and writes `github.json`, which the preview cards read. |
| `tools/serve.mjs` | A local static server for looking at `dist/`. |
| `public/` | Copied as is: `site.css` (the dark stylesheet), `site.js` (copy buttons, post filters, archive and detection search, the sign-up), `search.js` and `search.css` (the search bubble on every page and the results page; the main site loads both from here, and the Hub has copies: `portal/public/` in visi-dashboard), the Plus Jakarta Sans font, favicon and logo. |
| `proxy/worker.js`, `proxy/wrangler.toml` | The Cloudflare Worker (not deployed yet, see "Going live") that serves the GitHub Pages build at visiutrgv.org/research/ and redirects research.visiutrgv.org there. |
| `test/` | `node --test` suites and fixtures, including a hostile rule tree. |

## Going live

The move from research.visiutrgv.org to visiutrgv.org/research/ needs these,
in this order. Until then visiutrgv.org/research/ answers 404.

1. Clear the GitHub Pages custom domain (repo Settings > Pages, or
   `gh api -X PUT repos/visiutrgv/visi-research/pages -F cname=`). Deleting
   `public/CNAME` does nothing for an Actions deploy. While it is set,
   `visiutrgv.github.io/visi-research/` redirects to research.visiutrgv.org and
   the Worker answers 503 instead of looping.
2. Make sure the `research` DNS record in the visiutrgv.org zone is proxied
   (orange cloud), so the Worker's `research.visiutrgv.org/*` route runs and old
   links redirect to visiutrgv.org/research/.
3. Deploy the Worker: `cd proxy && npx wrangler deploy` (routes in
   `wrangler.toml`).
4. Check: `curl -sI https://visiutrgv.org/research/` is 200, and
   `curl -sI https://research.visiutrgv.org/detections/` is a 301 to
   `https://visiutrgv.org/research/detections/`.

The email sign-up is one form, used on the Reports and feeds page and in the
footer. It posts to the hub exactly as the main site's threat intelligence form
does. Each choice shows when it arrives, and `?list=weekly` (or `?list=daily`)
preselects one, so a weekly report can link to
`https://visiutrgv.org/research/reports/?list=weekly#subscribe`.
With JavaScript, `site.js` sends the form in the background and leaves a "Check
your inbox to confirm" note in its place for three days, on every page. The hub's
answer is a cross-origin redirect the page can't read, so the note can't tell a
mistyped address from a good one; it says what to do if no email comes. Without
JavaScript the form posts normally and the hub decides where people land
(today `visiutrgv.org/threat-intelligence/`); a `?m=` result shows on any
research page the hub sends them to.

## License

The rules, tools and data shown on the site come from visi-detections and are
Apache-2.0, as that repository says. Threat intelligence is published by VISI as
TLP:CLEAR. Plus Jakarta Sans is under the SIL Open Font License
(`public/fonts/OFL.txt`).

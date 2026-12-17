# data/

Public data for the VISI Research Threat library (visiutrgv.org/research/library/).
The site build reads this folder through `node build.mjs --intel data` (the Threat library pages and `library/data/*.json`).
Everything here is published on a public site, so it is TLP:CLEAR only and
carries no raw malware, credentials, e-mail addresses, private IPs or images.
Third-party report text is not copied: titles, vendor names, dates, URLs and at
most a one-sentence excerpt under 25 words.

Generated files are rebuilt from scratch on every run; nothing is edited by hand. The only
hand-kept input is `tools/data/names-review.json` (which actor and malware names may be published).
`python tools/data/publish_gate.py data` checks every folder against these rules before publishing.

| Folder | Built by | Source | Version / pin | License / terms | Refresh |
| --- | --- | --- | --- | --- | --- |
| `attack/` | `tools/data/attack.mjs` | MITRE ATT&CK Enterprise STIX 2.1, [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data) | 20.1 (tag `v20.1`), sha256 pinned in `tools/data/sources.json` | [ATT&CK Terms of Use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/); attribution in `attack/meta.json`, show it wherever ATT&CK text appears | Weekly check; ATT&CK releases about twice a year |
| `misp/` | `tools/data/misp_galaxy.mjs` | MISP Galaxy `clusters/threat-actor.json`, [MISP/misp-galaxy](https://github.com/MISP/misp-galaxy) | commit `af375c0418b4815159604c4d948c6ad3034b1052` (2026-12-10), sha256 pinned | Dual-licensed **CC0-1.0 or BSD-2-Clause** ([LICENSE.md at the pin](https://github.com/MISP/misp-galaxy/blob/af375c0418b4815159604c4d948c6ad3034b1052/LICENSE.md)) | Weekly check |
| `kev/` | `tools/data/kev.mjs` | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) JSON feed | Not pinned (live daily feed); each file records `catalog_version`, `date_released`, `sha256` | U.S. Government work, public domain in the U.S. | Daily or with each site build |
| `opencti/` | `tools/data/opencti_export.py` (on pve) | VISI's OpenCTI: what VISI collected and published, TLP:CLEAR (or unmarked) objects only | `opencti/meta.json` (`exported_at`, `opencti_version`) | VISI's selection and links. The content is mostly third-party: see the next three rows. Report text is never copied | With each export |
| `opencti/` actors, targeting, most malware | (same) | [AlienVault OTX](https://otx.alienvault.com/) pulses (LevelBlue), ingested by OpenCTI's AlienVault connector | per pulse, via `reports.json` | [OTX / LevelBlue terms](https://otx.alienvault.com/); we publish names, relationships, dates and links, no pulse text | With each export |
| `opencti/indicators/` | (same) | The daily IoC digests' selection: AlienVault OTX and, when allowed, abuse.ch | `meta.indicator_selection` | Every indicator names its feeds (`feeds`, `source`, `source_terms`). **abuse.ch (URLhaus, ThreatFox, MalwareBazaar) indicators are left out** (`--abuse-ch exclude`, the default) until abuse.ch permits redistribution ([abuse.ch terms](https://abuse.ch/terms-of-use/)) | With each export |
| `opencti/reports.json` | (same) | Vendor reports, news (some through Google News links) and VISI's own digests and weekly reports | per report | Title, vendor, date and link only; VISI's own reports link to the PDF on visiutrgv.org | With each export |
| `intel/` | `tools/data/join.mjs` | Join of `opencti/` + `attack/` + `misp/` | `intel/meta.json` lists the input versions | Inherits the terms above (ATT&CK attribution required wherever ATT&CK text shows) | After any input changes |

## Files

`attack/` (ids are ATT&CK ids: G groups, S software, T techniques, TA tactics, C campaigns)

- `groups.json`: `{id, name, aliases, description, url, created, modified}`
- `software.json`: `{id, name, type: malware|tool, aliases, platforms, description, url}`
- `techniques.json`: `{id, name, tactics: [shortname], platforms, parent?, description, url}`
- `tactics.json`: `{id, name, shortname, order, description, url}` in matrix order
- `campaigns.json`: `{id, name, aliases, first_seen, last_seen, description, url}`
- `relationships.json`: `{from, rel: uses|attributed-to, to, procedure?}`; group/campaign -> technique carry
  the procedure text (max 280 chars), group/campaign -> software and software -> technique do not
- `meta.json`: version, source URL, sha256, attribution, counts, how many revoked/deprecated objects were dropped

Descriptions are the first paragraph only (max 800 chars) with `(Citation: ...)` markers and links removed.
Text is plain: ATT&CK's `<code>` markup becomes `backticks`, other formatting tags are removed, and placeholders
such as `<DOMAIN>` stay, so the site must escape this text when rendering it.
Revoked and deprecated objects, and every relationship touching one, are dropped.

`misp/actors.json`: `{uuid, name, synonyms, attack_ids, country, country_name, state_sponsor,
attribution_confidence, victims, target_categories, incident_type, refs}`. The galaxy's free-text
descriptions are left out on purpose: many are quoted from vendor reports. `country` is the
attributed origin as MISP records it, not a VISI finding.

`kev/kev.json`: header (`catalog_version`, `date_released`, `sha256`, `count`, `ransomware_known`)
and `vulnerabilities: [{cve, vendor, product, name, added, due, ransomware, cwes, description, action}]`,
newest first. The run fails if the entry count differs from the catalog's own `count`.

`opencti/` (written by the exporter; every record has `marking: "TLP:CLEAR"` and `marking_source`
`"TLP:CLEAR"` or `"unmarked"`; `meta.unmarked` counts the unmarked ones per file):

- `actors.json`, `malware.json`: names, aliases, dates, author, MITRE ids, report counts. Names held back by the
  name review (file names, companies, cut-off text) are not exported; they are listed for review in
  `out.review.json` on pve, which is never published.
- `targeting.json`, `uses.json`: relationships with `evidence` (every exported report that contains them, newest
  first; one article ingested twice is counted once) and `reports_total`.
- `reports.json`: title, vendor, date, link (`url_kind: "google-news-redirect"` when the only link is a Google News
  redirect), `visi_report` for VISI's own, `duplicate_of` for a second copy of the same article, ids of the objects named.
- `vulnerabilities.json`, `indicators.json` (+ `indicators/<date>.json` shards when large).

`intel/actors.json`: one record per actor (all ATT&CK groups, plus every OpenCTI actor):

- `ids: {attack, opencti: [...], misp}`, merged `aliases`, `description` (ATT&CK text only)
- `origin`: MISP Galaxy country, labelled `"attributed origin"`, with `basis` (`attack_id` or `name`), the CFR
  state sponsor and MISP confidence
- `targeting`: **VISI evidence only**: countries (ISO2), sectors and regions with the number of distinct exported
  TLP:CLEAR reports behind each (the union of report ids), and up to 25 report ids. A targets relationship with no
  exported report is not counted. British Indian Ocean Territory (IO) is dropped as an upstream mis-mapping.
- `reference_targeting`: MISP/CFR victims and categories, kept apart from VISI evidence
- `techniques: [{id, name, tactics, sources: attack|visi|opencti, visi_count?}]`, `software`, `campaigns`
- `in_visi_evidence` (backed by at least one exported report), `in_opencti`, `first_seen`, `last_seen`

`intel/targeting.json`: **what the globe draws**. `countries` (ISO2), `sectors` and `regions`, each with `reports`
(distinct reports behind any link to it), `actors: [{id, name, count, reports}]` (ids are `intel/actors.json` ids)
and `malware: [{id, opencti_id, name, attack_id, count, reports}]`. Malware counts: most of VISI's country
targeting is malware -> country, not actor -> country.

Matching: OpenCTI -> ATT&CK by G-id, else by name, else by alias, else through the matched MISP actor (its G-ids,
or its name and synonyms in ATT&CK) when that gives exactly one group; actor -> MISP by the G-id in MISP synonyms,
else by name or synonym. A name-only MISP match is refused when `tools/data/names-review.json` denies it or when
VISI has malware of that name and MISP describes a hacktivist group. Records that reach the same ATT&CK group or
MISP actor are merged; a MISP actor belongs to one actor (except distinct ATT&CK groups that MISP lists together).
Ambiguous aliases, refused and name-only MISP matches, dropped countries and unresolved country names are listed
in `intel/meta.json`. If `opencti/` is missing, `join.mjs` stops; `--fixture --out DIR` builds from the made-up
test fixture, refuses to write under `data/`, and marks `meta.fixture: true`. The site build must refuse
`intel/` when `meta.fixture` is true or `meta.inputs.opencti` starts with `FIXTURE`.

## Commands

```sh
node tools/data/attack.mjs        # download pinned ATT&CK, verify sha256, write attack/
node tools/data/misp_galaxy.mjs   # download pinned MISP Galaxy, verify sha256, write misp/
node tools/data/kev.mjs           # download today's KEV, write kev/
node tools/data/join.mjs          # write intel/ from opencti/ + attack/ + misp/
python tools/data/publish_gate.py data   # every public-site rule over every folder; exit 1 on any problem

# on pve, then copy out/ to data/opencti/ (replace the folder, do not merge):
set -a; . /root/visi-platform/secrets/opencti/cti-publisher.env; set +a
python3 opencti_export.py --out /root/visi-research-data/out   # builds out.tmp, gates it, swaps it in

node tools/data/check.mjs         # is anything newer upstream? one JSON line per source
node tools/data/check.mjs --bump  # re-pin ATT&CK and MISP Galaxy in tools/data/sources.json (for the weekly PR)
node --test test/data-*.test.mjs
```

A sha256 mismatch stops the loader before anything is written. `--bump` downloads the new upstream file and
pins its sha256; review the diff (and, for MISP, the LICENSE.md at the new commit) before merging the PR.
In GitHub Actions the checks set the step outputs `newer=true|false` and `error=true|false`; `check.mjs`
exits 1 when a source could not be checked. Set `GITHUB_TOKEN` for the MISP check
to avoid the unauthenticated GitHub API rate limit.

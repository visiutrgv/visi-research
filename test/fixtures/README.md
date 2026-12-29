# Test fixtures

- `detections/`: a small, hostile visi-detections tree. Rule text, roles and
  URLs carry `<script>`, `javascript:` and other markup so the tests can check
  that everything is escaped and that only https links become hrefs.
  `sigma/bad name.yml` has a file name that can't be a URL path and must be skipped.
  `owners.json` is the rule owners file VISI Ocelot writes, with fields that must never
  reach a page (a Keycloak sub, an email), a markup-laden name, a duplicate and
  entries for a skipped and a missing rule; `test_rule_beta` has no entry, so its
  owners fall back to its Sigma author.
- `evidence/`, `history.json`, `upstream-state.json`: matching replay output,
  CI history and upstream state for that tree. `test_rule_beta` has no evidence
  on purpose (the "not run yet" path).
- `evidence-real/`: hand-made evidence for the three rules in the real
  visi-detections checkout (branch public-evidence), in the shape
  `tools/sigma_test.py --evidence` writes. The matched events were picked from
  the recorded `tp-sysmon_linux.log` files with this site's own matcher, not by
  Zircolite, and the baseline is marked as skipped. Use it to look at the site
  against real rules:

      node build.mjs --detections ../visi-detections --evidence test/fixtures/evidence-real --out dist

`ti/` is a small copy of the main site's threat intelligence data (dsuyu1/visi `jekyll/_data` and `jekyll/_posts`): two digests (one with a `javascript:` PDF link that must be dropped), one weekly report, one highlighted-report post with raw HTML and bad links that must be neutralized, and one post that is not a highlighted report.

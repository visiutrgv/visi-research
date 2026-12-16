# Test fixtures

- `detections/`: a small, hostile visi-detections tree. Rule text, roles and
  URLs carry `<script>`, `javascript:` and other markup so the tests can check
  that everything is escaped and that only https links become hrefs.
  `sigma/bad name.yml` has a file name that can't be a URL path and must be skipped.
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

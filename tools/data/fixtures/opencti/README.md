TEST FIXTURE ONLY: made-up records with made-up names ("Fixture ...", G9xxx ids that
ATT&CK does not use) in the layout tools/data/opencti_export.py writes (actors.json,
malware.json, reports.json, targeting.json, uses.json with a shard index). Used by
test/data-join.test.mjs, and by `node tools/data/join.mjs --fixture --out DIR`, which
refuses to write under data/. Never publish output built from it.

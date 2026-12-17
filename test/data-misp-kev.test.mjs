import assert from 'node:assert/strict';
import { test } from 'node:test';

import { transformKev } from '../tools/data/kev.mjs';
import { transformActor, transformGalaxy } from '../tools/data/misp_galaxy.mjs';

const galaxy = {
  version: 300,
  values: [
    {
      uuid: 'u-1',
      value: 'Actor One',
      description: 'Vendor prose that must not be copied.',
      meta: {
        country: 'ru',
        'cfr-suspected-state-sponsor': 'Russian Federation',
        'attribution-confidence': '50',
        synonyms: ['Actor One', 'Bear One', 'G0007'],
        'name-attribution': ['Bear One:abc', 'G0099:def'],
        'cfr-suspected-victims': ['United States', 'Mexico'],
        'suspected-victims': ['Mexico', 'Canada'],
        'cfr-target-category': ['Government'],
        'targeted-sector': ['Education'],
        'cfr-type-of-incident': 'Espionage',
        refs: ['https://example.org/a', 'not a url'],
      },
    },
    { uuid: 'u-2', value: 'Actor Two', meta: { country: 'Nowhere' } },
    { uuid: 'u-3' },
  ],
};

test('MISP actor: origin, synonyms, ATT&CK ids, victims; no description', () => {
  const a = transformActor(galaxy.values[0]);

  assert.equal(a.country, 'RU');
  assert.equal(a.country_name, 'Russia');
  assert.equal(a.state_sponsor, 'Russian Federation');
  assert.equal(a.attribution_confidence, 50);
  assert.deepEqual(a.synonyms, ['Bear One']);
  assert.deepEqual(a.attack_ids, ['G0007', 'G0099']);
  assert.deepEqual(a.victims, ['United States', 'Mexico', 'Canada']);
  assert.deepEqual(a.target_categories, ['Government', 'Education']);
  assert.deepEqual(a.refs, ['https://example.org/a']);
  assert.equal('description' in a, false);
});

test('MISP galaxy: bad country codes become null, nameless values are skipped, license recorded', () => {
  const out = transformGalaxy(galaxy, { commit: 'abc', license: 'CC0-1.0 OR BSD-2-Clause' });

  assert.deepEqual(out.actors.map((a) => a.name), ['Actor One', 'Actor Two']);
  assert.equal(out.actors[1].country, null);
  assert.equal(out.meta.commit, 'abc');
  assert.match(out.meta.license, /CC0/);
  assert.equal(out.meta.counts.with_country, 1);
});

const kevFeed = {
  catalogVersion: '2026.12.15',
  dateReleased: '2026-12-15T00:00:00Z',
  count: 2,
  vulnerabilities: [
    { cveID: 'CVE-2024-0001', vendorProject: 'V', product: 'P', vulnerabilityName: 'N', dateAdded: '2024-01-02', dueDate: '2024-01-23', knownRansomwareCampaignUse: 'Unknown', cwes: ['CWE-79'], shortDescription: 'd', requiredAction: 'patch' },
    { cveID: 'CVE-2026-12345', vendorProject: 'W', product: 'Q', vulnerabilityName: 'M', dateAdded: '2026-12-15', dueDate: '2027-01-05', knownRansomwareCampaignUse: 'Known' },
  ],
};

test('KEV: newest first, ransomware flag, version recorded', () => {
  const out = transformKev(kevFeed, { sha256: 'h' });

  assert.equal(out.catalog_version, '2026.12.15');
  assert.deepEqual(out.vulnerabilities.map((v) => v.cve), ['CVE-2026-12345', 'CVE-2024-0001']);
  assert.equal(out.ransomware_known, 1);
  assert.deepEqual(out.vulnerabilities[1].cwes, ['CWE-79']);
});

test('KEV: count mismatch is an error', () => {
  assert.throws(() => transformKev({ ...kevFeed, count: 3 }), /count=3/);
});

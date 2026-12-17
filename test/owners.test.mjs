import assert from 'node:assert/strict';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { build } from '../build.mjs';
import { cleanName, readOwners, sigmaAuthors } from '../src/load.mjs';
import { people, person } from '../src/layout.mjs';

const FIX = fileURLToPath(new URL('./fixtures/', import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'visi-research-owners-'));
const read = (dir, path) => readFileSync(join(dir, path), 'utf8');

describe('owners.json', () => {
  test('keeps only a username and a name per owner, deduplicated, for usable rule names', () => {
    const warnings = [];
    const owners = readOwners(join(FIX, 'detections'), warnings);

    assert.deepEqual(owners.test_rule_alpha, [
      { username: 'damian', name: 'Damian Villarreal' },
      { username: null, name: 'Second Owner' },
    ]);
    assert.ok(!('bad name' in owners));
    assert.deepEqual(warnings, []);
  });

  test('a missing file is no owners and no warning; a broken one is a warning', () => {
    const warnings = [];
    const broken = join(tmp, 'broken');

    assert.deepEqual(readOwners(join(FIX, 'no-such-tree'), warnings), {});
    assert.deepEqual(warnings, []);
    mkdirSync(broken);
    writeFileSync(join(broken, 'owners.json'), '{ not json');
    assert.deepEqual(readOwners(broken, warnings), {});
    assert.equal(warnings.length, 1);
    writeFileSync(join(broken, 'owners.json'), '[]');
    assert.deepEqual(readOwners(broken, warnings), {});
    assert.equal(warnings.length, 2);
  });

  test('Sigma authors split into people with emails dropped', () => {
    assert.deepEqual(sigmaAuthors('Fixture <author@example.org>'), [{ username: null, name: 'Fixture' }]);
    assert.deepEqual(sigmaAuthors('Ana Garza, Luis Peña and Sam (sam@example.org)').map((a) => a.name), ['Ana Garza', 'Luis Peña', 'Sam']);
    assert.deepEqual(sigmaAuthors(null), []);
    // An affiliation in brackets is not part of the name the hub knows.
    assert.deepEqual(sigmaAuthors('Damian Villarreal (VISI)'), [{ username: null, name: 'Damian Villarreal' }]);
    assert.equal(cleanName('x@y.org'), '');
  });

  test('a person is a focusable hub-card trigger; VISI itself is not', () => {
    assert.equal(
      String(person({ username: 'damian', name: 'Damian Villarreal' })),
      '<span class="person-name person" data-author="damian" data-hub="https://hub.visiutrgv.org" tabindex="0">Damian Villarreal</span>',
    );
    assert.ok(String(person('<b>x</b>')).includes('data-author="&lt;b&gt;x&lt;/b&gt;"'));
    assert.equal(String(person('VISI')), '<span class="person-name">VISI</span>');
    assert.match(String(people(['A', 'B', 'C'])), /A<\/span>, <span[^>]*>B<\/span> and <span[^>]*>C</);
  });
});

describe('owners on the pages', () => {
  const out = join(tmp, 'with');

  before(() => {
    build({ detections: join(FIX, 'detections'), evidence: join(FIX, 'evidence'), ti: join(FIX, 'ti'), base: '/research/', out });
  });

  test('rule page lists the owners from owners.json and keeps the Sigma author', () => {
    const rule = read(out, 'detections/test_rule_alpha/index.html');

    assert.match(rule, /<dt>Owners<\/dt><dd class="owners"><span class="person-name person" data-author="damian" data-hub="https:\/\/hub.visiutrgv.org" tabindex="0">Damian Villarreal<\/span> and <span class="person-name person" data-author="Second Owner"/);
    assert.match(rule, /<dt>Author<\/dt><dd><span class="person-name person" data-author="Fixture"[^>]*>Fixture<\/span><\/dd>/);
    // Only the name and username from owners.json ever reach a page.
    for (const page of ['detections/test_rule_alpha/index.html', 'detections/index.html', 'index.html']) {
      const text = read(out, page);

      assert.ok(!text.includes('owner@example.org'), page);
      assert.ok(!text.includes('second@example.org'), page);
      assert.ok(!text.includes('00000000-aaaa'), page);
      assert.ok(!text.includes('Duplicate Damian'), page);
    }
  });

  test('rule cards and the rules table show the owners', () => {
    assert.match(read(out, 'index.html'), /<span class="owners"><span class="person-name person" data-author="damian"/);
    assert.match(read(out, 'detections/index.html'), /<span class="m-sub owners">Owners: <span class="person-name person" data-author="damian"/);
  });

  test('a rule without owners falls back to its Sigma author, and VISI stays plain', () => {
    const beta = read(out, 'detections/test_rule_beta/index.html');

    assert.match(beta, /<dt>Owner<\/dt><dd class="owners"><span class="person-name">VISI<\/span><\/dd>/);
  });

  test('threat intelligence authors are people too', () => {
    const ti = read(out, 'threat-intelligence/index.html');

    assert.match(ti, /Prepared by <span class="person-name person" data-author="Fixture Analyst"/);
    assert.match(read(out, 'threat-intelligence/fixture-highlight/index.html'), /By <span class="person-name person" data-author="Student Analyst"/);
  });

  test('the card script ships with every page', () => {
    assert.ok(read(out, 'site.js').includes('/api/public/authors/'));
    assert.ok(read(out, 'detections/test_rule_alpha/index.html').includes('/research/site.js?v='));
  });
});

describe('owners.json missing', () => {
  const tree = join(tmp, 'tree');
  const out = join(tmp, 'without');

  before(() => {
    cpSync(join(FIX, 'detections'), tree, { recursive: true });
    rmSync(join(tree, 'owners.json'));
    build({ detections: tree, out });
  });

  test('without owners the rule page says VISI owns it and the Sigma author stays an author', () => {
    const rule = read(out, 'detections/test_rule_alpha/index.html');

    assert.match(rule, /<dt>Owner<\/dt><dd class="owners"><span class="person-name">VISI<\/span><\/dd>/);
    assert.match(rule, /<dt>Author<\/dt><dd><span class="person-name person" data-author="Fixture"/);
    assert.ok(!/<dt>Owners?<\/dt><dd class="owners"><span class="person-name person" data-author="Fixture"/.test(rule));
  });

  test('the rules table labels the Sigma author fallback as Author, not Owner', () => {
    assert.match(read(out, 'detections/index.html'), /<span class="m-sub owners">Author: <span class="person-name person" data-author="Fixture"/);
  });
});

after(() => rmSync(tmp, { recursive: true, force: true }));

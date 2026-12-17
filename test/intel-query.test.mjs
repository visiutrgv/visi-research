import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';

import '../public/intel-query.js';
import { QUERY_EXAMPLES, QUERY_FIELDS } from '../src/intel-pages.mjs';

const Q = globalThis.VisiQuery;
const SOURCE = readFileSync(new URL('../public/intel-query.js', import.meta.url), 'utf8');

// Shaped like the files in dist/library/data/.
const table = (fields, rows) => ({ fields, rows });
const DATA = {
  actors: [
    { i: 'apt-a', n: 'APT A', a: ['Alpha Panda'], g: 'G0001', o: 'CN', v: 1, t: ['T1566.001', 'T1059'], c: [['US', 3], ['FR', 1]], s: [['Education', 2]], r: 4 },
    { i: 'apt-b', n: 'APT B', a: [], g: null, o: 'CN', v: 0, t: ['T1566.001', 'T1059', 'T1027'], c: [], s: [], r: 0 },
    { i: 'bear', n: 'Bear', a: ['Fancy'], g: 'G0007', o: 'RU', v: 1, t: [], c: [['US', 1]], s: [], r: 1 },
  ],
  targets: {
    countries: [
      { i: 'US', n: 'United States', r: 51, a: [['apt-a', 3], ['bear', 1]], m: [['Loader', 2]], o: 0 },
      { i: 'FR', n: 'France', r: 4, a: [['apt-a', 1]], m: [], o: 0 },
    ],
    sectors: [
      { i: 'education', n: 'Education', r: 27, a: [['apt-a', 2]], m: [] },
      { i: 'finance', n: 'Finance', r: 9, a: [], m: [] },
    ],
  },
  techniques: table(['i', 'n', 'k', 'p', 'g', 'd', 'p1'], [
    ['T1566', 'Phishing', ['initial-access'], null, 99, 0, 1],
    ['T1190', 'Exploit Public-Facing Application', ['initial-access'], null, 50, 1, 1],
    ['T1566.001', 'Spearphishing Attachment', ['initial-access'], 'T1566', 80, 0, 1],
    ['T1027', 'Obfuscated Files or Information', ['stealth'], null, 70, 0, 0],
  ]),
  kev: table(['c', 'v', 'p', 'n', 'a', 'd', 'r', 'w', 'x', 'm'], [
    ['CVE-2026-0001', 'Microsoft', 'Windows', 'Fixture Vulnerability', '2026-12-15', '2026-12-31', 1, ['CWE-20'], ['apt-a'], 1],
    ['CVE-2025-0003', 'Microsoft', 'Office', 'Old Vulnerability', '2025-06-01', '2025-06-22', 0, [], [], 0],
    ['CVE-2026-0002', 'Fixture', 'Router', 'Router Vulnerability', '2026-11-01', '2026-11-22', 1, ['CWE-787'], [], 2],
  ]),
};

const run = (q) => Q.run(q, DATA);
const ids = (res) => res.rows.map((r) => r.values[0]);
const err = (q) => {
  try {
    Q.run(q, DATA);
  } catch (e) {
    return e.message;
  }
  assert.fail(`${q} did not fail`);
};

describe('query language', () => {
  test('every example chip parses and returns rows on matching data', () => {
    for (const q of QUERY_EXAMPLES) {
      const parsed = Q.parse(q);

      assert.ok(Q.tables.includes(parsed.table), q);
    }
    assert.deepEqual(ids(run(QUERY_EXAMPLES[0])), ['apt-b', 'apt-a']);
    assert.deepEqual(ids(run(QUERY_EXAMPLES[1])), ['apt-a', 'bear']);
    assert.deepEqual(ids(run(QUERY_EXAMPLES[2])), ['apt-a', 'apt-b']);
    assert.deepEqual(ids(run(QUERY_EXAMPLES[3])), ['US', 'FR']);
    assert.deepEqual(ids(run(QUERY_EXAMPLES[4])), ['Education']);
    assert.deepEqual(ids(run(QUERY_EXAMPLES[5])), ['T1566', 'T1566.001', 'T1190']);
    assert.deepEqual(ids(run(QUERY_EXAMPLES[6])), ['CVE-2026-0001']);
    assert.deepEqual(ids(run(QUERY_EXAMPLES[7])), ['CVE-2026-0001', 'CVE-2026-0002']);
  });

  test('the fields the page lists are the fields the language knows', () => {
    for (const [t, list] of Object.entries(QUERY_FIELDS)) {
      assert.deepEqual(Q.fields(t), list.split(', ').map((f) => f.replace(/[#[\]]/g, '')), t);
    }
  });

  test('errors for unknown tables, fields and operators, and long queries', () => {
    assert.match(err('people where x=1'), /^Unknown table people\. Try: actors, techniques/);
    assert.match(err('actors where colour=red'), /^Unknown field colour for actors\. Try: id, name/);
    assert.match(err('actors where name ! x'), /Cannot read the query/);
    assert.match(err('actors where name x'), /Expected an operator after name/);
    assert.match(err('actors where name has x'), /has needs a list field/);
    assert.match(err('actors where techniques > many'), /is a number/);
    assert.match(err('actors where visi=maybe'), /yes or no/);
    assert.match(err(`actors where name~${'x'.repeat(500)}`), /longer than 500/);
    assert.match(err('actors where name="open'), /Cannot read the query/);
    assert.match(err('actors sort name sideways'), /Did not expect "sideways"/);
    assert.match(err(`actors where ${Array.from({ length: 9 }, () => 'visi=yes').join(' and ')}`), /at most 8 conditions/);
    assert.match(err(''), /Type a query/);
  });

  test('take is clamped to 500 and defaults to 100', () => {
    const big = Q.parse('actors take 9999');

    assert.equal(big.take, 500);
    assert.equal(big.clamped, true);
    assert.equal(Q.parse('actors').take, 100);
    assert.equal(run('actors take 1').rows.length, 1);
    assert.equal(run('actors take 1').total, 3);
  });

  test('has tests list membership and ~ is a case-insensitive contains', () => {
    assert.deepEqual(ids(run('actors where alias has "alpha panda"')), ['apt-a']);
    assert.deepEqual(ids(run('actors where alias has alpha')), []);
    assert.deepEqual(ids(run('actors where alias ~ ALPHA')), ['apt-a']);
    assert.deepEqual(ids(run('actors where name ~ apt')), ['apt-a', 'apt-b']);
    assert.deepEqual(ids(run('actors where sector has education')), ['apt-a']);
    assert.deepEqual(ids(run('countries where actor has bear')), ['US']);
    assert.deepEqual(ids(run('kev where cwe has cwe-787')), ['CVE-2026-0002']);
    assert.deepEqual(ids(run('actors where origin != CN')), ['bear']);
    assert.deepEqual(ids(run('techniques where sub=yes')), ['T1566.001']);
    assert.deepEqual(ids(run('kev where added >= 2026-01-01 and year = 2026')), ['CVE-2026-0001', 'CVE-2026-0002']);
  });

  test('sort asc and desc, missing values last', () => {
    assert.deepEqual(ids(run('countries sort reports')), ['FR', 'US']);
    assert.deepEqual(ids(run('countries sort reports desc')), ['US', 'FR']);
    assert.deepEqual(ids(run('actors sort name desc')), ['bear', 'apt-b', 'apt-a']);
    assert.deepEqual(ids(run('actors sort attack')), ['apt-a', 'bear', 'apt-b']);
    assert.deepEqual(ids(run('actors sort attack desc')), ['bear', 'apt-a', 'apt-b']);
  });

  test('prototype names are never fields or tables', () => {
    for (const name of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'prototype']) {
      assert.match(err(`actors where ${name}=1`), /Unknown field/, name);
      assert.match(err(`actors sort ${name}`), /Unknown field/, name);
      assert.match(err(`${name} where id=1`), /Unknown table/, name);
    }
    assert.equal(Q.fileFor('__proto__ x'), null);
    assert.equal(Q.fileFor('countries sort reports'), 'targets');
  });

  test('the source evaluates nothing as code', () => {
    assert.ok(!/\beval\s*\(/.test(SOURCE));
    assert.ok(!/\bFunction\s*\(/.test(SOURCE));
    assert.ok(!/innerHTML/.test(SOURCE));
    assert.ok(!/setTimeout\s*\(\s*['"`]/.test(SOURCE));
  });
});

describe('records', () => {
  test('resolves lookup indexes, one or a list; a bad index is null or dropped', () => {
    const rows = Q.records({ fields: ['c', 'v', 'w'], lookups: { v: ['Acme', 'Zed'], w: ['CWE-1', 'CWE-2'] }, rows: [['A', 1, [0, 1]], ['B', 9, [1, 7]], ['C', 'x', null]] });

    assert.deepEqual(rows.map((r) => ({ ...r })), [
      { c: 'A', v: 'Zed', w: ['CWE-1', 'CWE-2'] },
      { c: 'B', v: null, w: ['CWE-2'] },
      { c: 'C', v: null, w: null },
    ]);
    assert.deepEqual(Q.records({ fields: ['c'], lookups: { c: { length: 1, 0: 'x' } }, rows: [[0]] }).map((r) => r.c), [0], 'a lookup that is not a list is ignored');
  });

  test('kev queries run on the lookup form', () => {
    const kev = { fields: ['c', 'v', 'p', 'n', 'a', 'd', 'r', 'w', 'x', 'm'], lookups: { v: ['Microsoft'], p: ['Windows'], n: ['Bug'], w: ['CWE-20'] }, rows: [['CVE-2026-0001', 0, 0, 0, '2026-12-15', '2026-12-31', 1, [0], [], 0]] };
    const res = Q.run(Q.parse('kev where vendor=Microsoft and cwe has CWE-20'), { kev });

    assert.equal(res.total, 1);
    assert.deepEqual(res.rows[0].values.slice(0, 4), ['CVE-2026-0001', 'Microsoft', 'Windows', 'Bug']);
  });
});

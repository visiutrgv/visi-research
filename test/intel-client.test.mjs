// The page scripts on the built fixture pages: public/intel.js (matrix highlight,
// KEV search, query console), matrix.js and site.js block 9 (the list filter), run in the
// small DOM of test/helpers/dom.mjs with a stubbed fetch.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { build } from '../build.mjs';
import { fakeFetch, flush, page } from './helpers/dom.mjs';

const FIX = fileURLToPath(new URL('./fixtures/', import.meta.url));
const PUBLIC = fileURLToPath(new URL('../public/', import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'visi-client-'));
const out = join(tmp, 'site');
const read = (p) => readFileSync(join(out, p), 'utf8');
const json = (p) => JSON.parse(read(p));

before(() => {
  build({ detections: join(FIX, 'detections'), intel: join(FIX, 'intel-data'), geo: join(FIX, 'geo-mini.json'), out, now: new Date('2026-12-16T12:00:00Z') });
});
after(() => rmSync(tmp, { recursive: true, force: true }));

/** A built page with intel-query.js and intel.js run in it. */
function intelPage(path, { search = '', files = null, hold = [] } = {}) {
  const f = fakeFetch(files ?? { '/actors.json': json('library/data/actors.json'), '/kev.json': json('library/data/kev.json'), '/targets.json': json('library/data/targets.json'), '/techniques.json': json('library/data/techniques.json') }, { hold });
  const p = page(read(path), { url: `https://example.test/${path.replace(/index\.html$/, '')}${search}`, fetch: f.fetch });

  p.run(join(PUBLIC, 'intel-query.js'));
  p.run(join(PUBLIC, 'intel.js'));

  return { ...p, release: f.release, calls: f.calls };
}

const params = (p) => Object.fromEntries(new URLSearchParams(p.location.search));
const visibleRows = (p, sel) => p.$$(`${sel} tr`).filter((r) => !r.hidden);

describe('data paths', () => {
  test('the scripts fetch the JSON from /library/data/', async () => {
    const calls = [];

    for (const path of ['library/attack/index.html', 'library/kev/index.html', 'library/query/index.html']) {
      const p = intelPage(path, { search: path.includes('attack') ? '?actor=old-bear' : '' });

      await flush();
      calls.push(...p.calls);
    }
    assert.ok(calls.length > 0);
    for (const url of calls) assert.match(url, /^(?:https:\/\/example\.test)?\/library\/data\/[a-z]+\.json(\?|$)/);
  });
});

describe('matrix actor highlight (intel.js block A)', () => {
  test('restores ?actor=, marks the cells and names the actor for screen readers', async () => {
    const p = intelPage('library/attack/index.html', { search: '?actor=old-bear' });

    await flush();
    const on = p.$$('li.mx-cell').filter((c) => c.hasAttribute('data-on')).map((c) => c.dataset.t);

    assert.deepEqual(on, ['T1027']);
    assert.ok(p.$('#attack-matrix').hasAttribute('data-overlay'));
    assert.equal(p.$('[data-matrix-count]').textContent, '1 of 6 techniques used by Old Bear');
    assert.equal(p.$('select[data-matrix-actor]').value, 'old-bear');
    assert.deepEqual(p.$$('.mx-used').map((s) => s.textContent), [' (used by Old Bear)']);
    assert.equal(p.$('li.mx-cell[data-t="T1027"] a .mx-used').className, 'visually-hidden mx-used', 'inside the link, so the link says it');
    assert.equal(params(p).actor, 'old-bear');
  });

  test('a parent is on and opened when only a sub-technique is used', async () => {
    const p = intelPage('library/attack/index.html');
    const select = p.$('select[data-matrix-actor]');

    select.value = 'school-spider';
    select.dispatch('change');
    await flush();
    assert.ok(p.$('li.mx-cell[data-t="T1059.006"]').hasAttribute('data-on'));
    assert.ok(p.$('li.mx-cell[data-t="T1059"] details').open);
  });

  test('clearing the select before the data loads wins over the late response', async () => {
    const p = intelPage('library/attack/index.html', { hold: ['/actors.json'] });
    const select = p.$('select[data-matrix-actor]');

    select.value = 'school-spider';
    select.dispatch('change');
    select.value = '';
    select.dispatch('change');
    p.release('/actors.json');
    await flush();

    assert.ok(!p.$('#attack-matrix').hasAttribute('data-overlay'));
    assert.equal(p.$$('li.mx-cell').filter((c) => c.hasAttribute('data-on')).length, 0);
    assert.equal(p.$$('.mx-used').length, 0);
    assert.equal(p.$('[data-matrix-count]').textContent, '');
    assert.equal(params(p).actor, undefined, 'the URL keeps no stale actor');
  });

  test('switching actors leaves only the last one marked', async () => {
    const p = intelPage('library/attack/index.html');
    const select = p.$('select[data-matrix-actor]');

    for (const id of ['school-spider', 'old-bear']) {
      select.value = id;
      select.dispatch('change');
    }
    await flush();
    assert.deepEqual(p.$$('.mx-used').map((s) => s.textContent), [' (used by Old Bear)']);
    assert.equal(params(p).actor, 'old-bear');
  });
});

/** The matrix page in a browser with <dialog>: the matrix is 1000 wide, its box 300 (600 in the dialog). */
function matrixView({ dialogs = true } = {}) {
  const p = page(read('library/attack/index.html'), { url: 'https://example.test/library/attack/' });
  const make = p.document.createElement.bind(p.document);
  const matrix = p.$('[data-mx-scroll]');
  const box = () => (matrix.closest('dialog') ? (p.$('dialog').open ? 600 : 0) : 300);
  const px = (v) => Number(/-?[\d.]+/.exec(v ?? '')?.[0] ?? 0);
  let left = 0;

  Object.defineProperties(matrix, {
    clientWidth: { get: box },
    scrollWidth: { get: () => 1000 },
    scrollLeft: { get: () => (box() ? Math.min(left, 1000 - box()) : 0), set: (v) => { left = Math.max(0, Math.min(v, 1000 - box())); } },
  });
  p.document.createElement = (tag) => {
    const e = make(tag);

    Object.defineProperty(e, 'clientWidth', { get: box });
    e.getBoundingClientRect = () => {
      const x = px(e.style.transform);
      const width = e.className === 'mx-thumb' ? px(e.style.width) : box();

      return { left: x, right: x + width, top: 0, bottom: 200, width, height: 200 };
    };
    if (tag === 'dialog' && dialogs) {
      e.showModal = () => { e.open = true; };
      e.close = () => { e.open = false; e.dispatch('close'); };
    }
    return e;
  };
  p.$('[data-mx-view]').getBoundingClientRect = () => ({ height: 200 });
  p.window.pageYOffset = 120;
  p.window.scrollTo = (x, y) => { p.scrolledTo = y; };
  p.on = {};
  p.window.addEventListener = (type, fn) => { p.on[type] = fn; };
  p.run(join(PUBLIC, 'matrix.js'));
  p.scroll = (v) => { matrix.scrollLeft = v; matrix.dispatch('scroll'); };

  return p;
}

describe('matrix scroll bar and expanded view (matrix.js)', () => {
  test('the bar above shows where the matrix is, and dragging it moves the matrix', () => {
    const p = matrixView();
    const bar = p.$('.mx-bar');
    const thumb = p.$('.mx-thumb');
    const matrix = p.$('[data-mx-scroll]');

    assert.ok(!bar.hidden);
    assert.equal(bar.getAttribute('aria-hidden'), 'true', 'a second bar says nothing new to a screen reader');
    assert.equal(bar.nextSibling, matrix, 'right above the matrix');
    assert.equal(thumb.style.width, '90px', 'a 300 box shows 30% of 1000');
    p.scroll(350);
    assert.equal(thumb.style.transform, 'translateX(105px)', 'halfway along');
    // Hold the thumb 10px in and pull it 42px: a fifth of its 210px way is a fifth of 700.
    bar.dispatch('pointerdown', { button: 0, clientX: 115 });
    assert.equal(matrix.scrollLeft, 350, 'pressing the thumb alone moves nothing');
    bar.dispatch('pointermove', { clientX: 157 });
    assert.equal(Math.round(matrix.scrollLeft), 490);
    bar.dispatch('pointerup');
    bar.dispatch('pointermove', { clientX: 10 });
    assert.equal(Math.round(matrix.scrollLeft), 490, 'let go');
    matrix.dispatch('scroll');
    bar.dispatch('pointerdown', { button: 0, clientX: 45 });
    assert.equal(matrix.scrollLeft, 0, 'a press beside the thumb brings it there');
  });

  test('dragging the matrix with the mouse pans it, and a plain click still works', () => {
    const p = matrixView();
    const matrix = p.$('[data-mx-scroll]');
    const link = p.$('#attack-matrix a');
    const mouse = { button: 0, buttons: 1, pointerType: 'mouse' };

    matrix.clientHeight = 200;
    p.window.setTimeout = (fn) => { p.later = fn; };
    p.scroll(200);
    link.dispatch('pointerdown', { ...mouse, clientX: 150, clientY: 100 });
    matrix.dispatch('pointermove', { ...mouse, clientX: 147, clientY: 100 });
    assert.equal(matrix.scrollLeft, 200, 'a shaky click is not a drag');
    matrix.dispatch('pointermove', { ...mouse, clientX: 50, clientY: 60 });
    assert.equal(matrix.scrollLeft, 300);
    assert.equal(p.scrolledTo, 160, 'the page follows up and down');
    assert.ok(matrix.hasAttribute('data-panning'));
    matrix.dispatch('pointerup', mouse);
    assert.ok(!matrix.hasAttribute('data-panning'));
    matrix.dispatch('pointermove', { ...mouse, clientX: 0, clientY: 0 });
    assert.equal(matrix.scrollLeft, 300, 'let go');
    assert.ok(link.dispatch('click', { stopPropagation() {} }).defaultPrevented, 'the click that ends a drag opens nothing');
    p.later();
    assert.ok(!link.dispatch('click').defaultPrevented);

    for (const [target, pointerType, why] of [[link, 'touch', 'touch scrolls by itself'], [matrix, 'mouse', 'its own scroll bar']]) {
      target.dispatch('pointerdown', { ...mouse, pointerType, clientX: 150, clientY: 100 });
      matrix.dispatch('pointermove', { ...mouse, pointerType, clientX: 50, clientY: 100 });
      assert.equal(matrix.scrollLeft, 300, why);
    }
  });

  test('Expand moves the whole view into a dialog; Escape puts it back as it was', () => {
    const p = matrixView();
    const button = p.$('[data-mx-expand]');
    const view = p.$('[data-mx-view]');
    const home = view.parentNode;
    const index = home.children.indexOf(view);
    const dialog = p.$('dialog');

    p.scroll(350);
    assert.ok(!button.hidden);
    button.click();
    assert.ok(dialog.open);
    assert.equal(view.parentNode, dialog);
    assert.equal(p.$('[data-mx-label]').textContent, 'Collapse');
    assert.equal(p.document.activeElement, button);
    assert.ok(p.document.documentElement.classList.contains('mx-open'));
    assert.equal(p.$('[data-mx-scroll]').scrollLeft, 350);
    assert.equal(p.scrolledTo, 120, 'the page behind stays where it was');

    const event = button.dispatch('keydown', { key: 'Escape' });

    assert.ok(event.defaultPrevented);
    assert.ok(!dialog.open);
    assert.equal(home.children.indexOf(view), index);
    assert.equal(p.$('[data-mx-label]').textContent, 'Expand');
    assert.ok(!p.document.documentElement.classList.contains('mx-open'));
    button.click();
    assert.ok(dialog.open, 'it opens again');
  });

  test('Collapse goes back to the place on the page, unless the matrix moved while expanded', () => {
    const p = matrixView();
    const button = p.$('[data-mx-expand]');
    const matrix = p.$('[data-mx-scroll]');

    p.scroll(700);
    button.click();
    assert.equal(matrix.scrollLeft, 400, 'the wider dialog reaches its end sooner');
    button.click();
    assert.equal(matrix.scrollLeft, 700);
    button.click();
    p.scroll(250);
    button.click();
    assert.equal(matrix.scrollLeft, 250);
  });

  test('printing puts the matrix back on the page first', () => {
    const p = matrixView();

    p.on.beforeprint();
    assert.ok(!p.$('dialog').open);
    p.$('[data-mx-expand]').click();
    p.on.beforeprint();
    assert.ok(!p.$('dialog').open);
    assert.ok(!p.$('[data-mx-scroll]').closest('dialog'));
  });

  test('Escape closes an open menu before it closes the view', () => {
    const p = matrixView();
    const menu = p.$('[data-mx-view] details.more-menu');

    p.$('[data-mx-expand]').click();
    menu.open = true;
    menu.dispatch('keydown', { key: 'Escape' });
    assert.ok(p.$('dialog').open);
    menu.open = false;
    menu.dispatch('keydown', { key: 'Escape' });
    assert.ok(!p.$('dialog').open);
  });

  test('a browser without <dialog> keeps the bar and shows no button', () => {
    const p = matrixView({ dialogs: false });

    assert.ok(p.$('[data-mx-expand]').hidden);
    assert.ok(!p.$('.mx-bar').hidden);
  });
});

describe('KEV search (intel.js block B)', () => {
  const cves = (p) => visibleRows(p, '[data-kev-rows]').map((r) => r.querySelector('th').textContent);

  test('says how many rows it shows; lookups resolve to names', async () => {
    const p = intelPage('library/kev/index.html');

    await flush();
    assert.ok(!p.$('form[data-kev-filters]').hidden);
    assert.equal(p.$('[data-kev-count]').textContent, 'Showing 4 of 4 entries, newest first');
    assert.deepEqual(cves(p), ['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2025-0003', 'CVE-bad']);
    const first = p.$$('[data-kev-rows] tr')[0];

    assert.equal(first.querySelectorAll('td')[0].textContent, 'MicrosoftWindows');
    assert.equal(first.querySelectorAll('td')[1].textContent, 'Fixture Vulnerability');
    assert.ok(p.$('[data-kev-more]').hidden);
  });

  test('restores filters from the URL and writes them back', async () => {
    const p = intelPage('library/kev/index.html', { search: '?vendor=Fixture&year=2026&bogus=1' });

    await flush();
    assert.deepEqual(cves(p), ['CVE-2026-0002']);
    assert.equal(p.$('[data-kev-count]').textContent, 'Showing 1 of 1 matches (4 entries), newest first');
    assert.deepEqual(params(p), { vendor: 'Fixture', year: '2026' });
  });

  test('an option the form does not offer is ignored', async () => {
    const p = intelPage('library/kev/index.html', { search: '?vendor=Nope' });

    await flush();
    assert.equal(cves(p).length, 4);
  });

  test('ransomware, VISI evidence and words narrow the list', async () => {
    const p = intelPage('library/kev/index.html');
    const F = p.$('form[data-kev-filters]').elements;
    const set = (name, value) => {
      F[name].value = value;
      F[name].dispatch('input');
    };

    await flush();
    set('ransomware', 'yes');
    assert.deepEqual(cves(p), ['CVE-2026-0001']);
    set('ransomware', '');
    set('visi', 'yes');
    assert.deepEqual(cves(p), ['CVE-2026-0001'], 'actors or malware tie it to VISI evidence');
    set('visi', '');
    set('q', 'example SERVER');
    assert.deepEqual(cves(p), ['CVE-2025-0003']);
    assert.deepEqual(params(p), { q: 'example SERVER' });
    set('q', 'no such thing');
    assert.deepEqual(cves(p), []);
    assert.ok(!p.$('[data-kev-empty]').hidden);
  });

  test('pages through more than 100 matches', async () => {
    const kev = json('library/data/kev.json');
    const many = { ...kev, rows: Array.from({ length: 250 }, (_, i) => [`CVE-2026-${String(1000 + i)}`, 0, 0, 0, '2026-01-01', '2026-02-01', 0, [], [], 0]) };
    const p = intelPage('library/kev/index.html', { files: { '/kev.json': many, '/actors.json': [] } });

    await flush();
    assert.equal(visibleRows(p, '[data-kev-rows]').length, 100);
    assert.equal(p.$('[data-kev-count]').textContent, 'Showing 100 of 250 entries, newest first');
    assert.equal(p.$('[data-kev-more] .btn-label').textContent, 'Show 100 more');
    p.$('[data-kev-more]').click();
    p.$('[data-kev-more]').click();
    assert.equal(visibleRows(p, '[data-kev-rows]').length, 250);
    assert.ok(p.$('[data-kev-more]').hidden);
  });

  test('without the data file the server rows stay and a note shows', async () => {
    const p = intelPage('library/kev/index.html', { files: {} });

    await flush();
    assert.ok(!p.$('[data-kev-note]').hidden);
    assert.ok(p.$('form[data-kev-filters]').hidden);
    assert.equal(cves(p).length, 4);
  });
});

describe('query console (intel.js block C)', () => {
  const run = async (p, q) => {
    p.$('form[data-query-form]').elements.q.value = q;
    p.$('form[data-query-form]').dispatch('submit');
    await flush();
  };
  const links = (p) => p.$$('[data-query-out] tbody a').map((a) => a.getAttribute('href'));

  test('links each table\'s key column to its page', async () => {
    const p = intelPage('library/query/index.html');

    await run(p, 'sectors');
    assert.deepEqual(links(p), ['/library/sectors/education/']);
    await run(p, 'countries where iso2=US');
    assert.deepEqual(links(p), ['/library/countries/us/']);
    await run(p, 'actors where id=old-bear');
    assert.deepEqual(links(p), ['/library/actors/old-bear/']);
    await run(p, 'techniques where id=T1059.006');
    assert.deepEqual(links(p), ['/library/attack/T1059.006/']);
    await run(p, 'techniques where id=T1027');
    assert.deepEqual(links(p), [], 'no page: no link');
    await run(p, 'kev where cve=CVE-2026-0001');
    assert.deepEqual(links(p), ['https://nvd.nist.gov/vuln/detail/CVE-2026-0001']);
    await run(p, 'kev where vendor=Hostile');
    assert.deepEqual(links(p), [], 'a bad CVE id is text');
    assert.equal(params(p).q, 'kev where vendor=Hostile');
  });

  test('the "⋯" menu shows once Download CSV does', async () => {
    const p = intelPage('library/query/index.html');
    const menu = p.$('details.more-menu');

    assert.ok(menu.hidden, 'script-only items: hidden until a script shows one');
    await run(p, 'sectors');
    assert.ok(!menu.hidden);
    await run(p, 'sectors where name=Nothing');
    assert.ok(menu.hidden, 'no rows: no CSV, and no clipboard here for Copy link');
  });

  test('CSV quotes formula-like text but not plain numbers', async () => {
    const actor = (i, n, r = 0) => ({ i, n, a: [], g: null, o: null, v: 0, t: [], c: [], s: [], r });
    const actors = [actor('a1', '=1+1'), actor('a2', '-1+HYPERLINK("http://x","y")'), actor('a3', '-12'), actor('a4', '@sum'), actor('a5', '-1,234.5', -3), actor('a6', '+x')];
    const p = intelPage('library/query/index.html', { files: { '/actors.json': actors } });

    await run(p, 'actors sort id');
    p.$('[data-action="query-csv"]').click();
    const lines = p.blobs.at(-1).text.trim().split('\r\n');
    const names = lines.slice(1).map((l) => l.split(/,(?=(?:[^"]*"[^"]*")*[^"]*$)/)[1]);

    assert.equal(lines[0], 'id,name,origin,visi,attack,techniques,countries,reports');
    assert.deepEqual(names, [`'=1+1`, `"'-1+HYPERLINK(""http://x"",""y"")"`, '-12', `'@sum`, '"-1,234.5"', `'+x`]);
    assert.ok(lines[5].endsWith(',-3'), 'a negative number stays a number');
  });

  test('?q= runs on load; a parse error is shown, not thrown', async () => {
    const p = intelPage('library/query/index.html', { search: '?q=nosuchtable' });

    await flush();
    assert.ok(p.$('[data-query-out]').hidden);
    assert.ok(p.$('[data-query-count]').textContent.length > 0);
  });
});

describe('list filter (site.js block 9)', () => {
  // Block 9 alone: the rest of site.js wires up the header, menus and forms.
  const SITE = readFileSync(join(PUBLIC, 'site.js'), 'utf8');
  const block9 = SITE.slice(SITE.indexOf('/* 9. list filter */'), SITE.indexOf('/* 10. metric switch */'));
  const listPage = (search = '') => {
    const p = page(read('library/actors/index.html'), { url: `https://example.test/library/actors/${search}` });

    p.run('site.js#9', block9);

    return p;
  };
  const names = (p) => visibleRows(p, '[data-list]').map((r) => r.getAttribute('data-sort-name'));
  const set = (p, name, value) => {
    const el = p.$('form[data-list-filter]').elements[name];

    el.value = value;
    el.dispatch('input');
  };

  test('counts, searches every word and keeps the URL in step', () => {
    const p = listPage();

    assert.ok(!p.$('form[data-list-filter]').hidden);
    assert.equal(p.$('[data-list-count]').textContent, '4 actors');
    set(p, 'q', 'Kitten  school');
    assert.deepEqual(names(p), ['school spider']);
    assert.equal(p.$('[data-list-count]').textContent, '1 of 4 actors match');
    assert.deepEqual(params(p), { q: 'Kitten  school' });
    set(p, 'q', 'zzz');
    assert.ok(!p.$('[data-list-empty]').hidden);
  });

  test('a select matches whole tokens', () => {
    const p = listPage();

    set(p, 'origin', 'RU');
    assert.deepEqual(names(p).sort(), ['fixture group', 'old bear']);
    set(p, 'origin', '');
    set(p, 'src', 'visi');
    assert.deepEqual(names(p), ['school spider']);
    set(p, 'src', 'attack');
    assert.deepEqual(names(p), ['fixture group']);
  });

  test('sorts by a number, then by name; the default sort stays out of the URL', () => {
    const p = listPage();
    const order = () => p.$$('[data-list] tr').map((r) => r.getAttribute('data-sort-name'));

    set(p, 'sort', 'techniques');
    assert.deepEqual(order(), ['fixture group', 'school spider', '<script>alert(1)</script> panda', 'old bear']);
    assert.deepEqual(params(p), { sort: 'techniques' });
    set(p, 'sort', 'name');
    assert.deepEqual(order(), ['<script>alert(1)</script> panda', 'fixture group', 'old bear', 'school spider']);
    assert.deepEqual(params(p), {});
  });

  test('restores the URL, ignoring values the form does not offer', () => {
    const p = listPage('?origin=CN&src=nope&q=panda');

    assert.equal(p.$('form[data-list-filter]').elements.origin.value, 'CN');
    assert.equal(p.$('form[data-list-filter]').elements.src.value, '');
    assert.equal(names(p).length, 1);
  });
});

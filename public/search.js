// The site search: a bubble in the corner of every page that opens into a search bar and suggests
// pages as you type, and the full results at /search/. The index (src/search.mjs) loads the first time
// someone opens the search. Matching happens here, so nothing typed is sent anywhere.
//
//   VisiSearch.prepare(index)      -> the index, ready to search
//   VisiSearch.find(ready, query)  -> { hits: [{ kind, path, title, note }], instead }
(function () {
  'use strict';

  /* ---------------------------------------------------------- matching */

  // Lower case, no accents, and indicators as they really are: hxxp://evil[.]com -> evil.com.
  function plain(s) {
    s = String(s == null ? '' : s).toLowerCase();
    if (s.normalize) s = s.normalize('NFD').replace(/[\u0300-\u036f]/g, '');
    return s.replace(/[[({]\s*(?:\.|dot)\s*[\])}]/g, '.').replace(/[[(]\s*:\s*[\])]/g, ':').replace(/\bhxxp/g, 'http').replace(/\bhttps?:\/\//g, '').replace(/[\u2018\u2019]/g, "'").replace(/\s+/g, ' ').trim();
  }
  // Letters and digits only, so "apt 28" finds APT28 and "lock bit" finds LockBit.
  function tight(s) { return s.replace(/[^\p{L}\p{N}]+/gu, ''); }

  function prepare(index) {
    var rows = index.rows.map(function (r) {
      return { kind: r[0], path: r[1], title: r[2], note: r[3] || '', names: r[4] ? r[4].split('|') : [] };
    });
    var cve = index.kinds.findIndex(function (k) { return k[0] === 'cve'; });
    (index.cves || []).forEach(function (c) {
      rows.push({ kind: cve, path: 'library/kev/?q=' + encodeURIComponent(c[0]), title: c[0], note: c[1], names: [] });
    });
    rows.forEach(function (r) {
      r.t = plain(r.title);
      r.tt = tight(r.t);
      r.n = plain(r.note);
      r.w = r.names.map(plain);
    });
    return { kinds: index.kinds, start: index.start || [], rows: rows, vocabulary: null };
  }

  // How much each kind counts when two results match equally well.
  var WEIGHT = { page: 9, detection: 7, report: 7, family: 7, actor: 6, weekly: 5, technique: 5, country: 5, sector: 5, digest: 3, sample: 2, cve: 0 };

  var isWordChar = /[\p{L}\p{N}]/u;
  // 2 when a word of text starts with part, 1 when it is only inside a word, 0 when it isn't there.
  function inside(text, part) {
    var at = text.indexOf(part);
    if (at === -1) return 0;
    for (; at !== -1; at = text.indexOf(part, at + 1)) if (at === 0 || !isWordChar.test(text[at - 1])) return 2;
    return 1;
  }

  function endsWord(text, part) {
    for (var at = text.indexOf(part); at !== -1; at = text.indexOf(part, at + 1)) if (!isWordChar.test(text[at + part.length] || ' ')) return true;
    return false;
  }

  // 0 for no match. Every word has to be somewhere in the row; the title counts most.
  function score(row, query, parts, whole) {
    var total = 0;
    var name = '';
    var i, j, best, hit;
    for (i = 0; i < parts.length; i++) {
      // One to three letters have to start a word: "rat" is not "operation".
      var least = parts[i].length < 4 ? 2 : 1;
      hit = inside(row.t, parts[i]);
      best = hit >= least ? (hit === 2 ? 30 : 12) : 0;
      if (!best && parts[i].length === 3 && endsWord(row.t, parts[i])) best = 12; // "rat" is AsyncRAT
      if (!best) { hit = inside(row.n, parts[i]); if (hit >= least) best = hit === 2 ? 8 : 4; }
      for (j = 0; j < row.w.length && best < 10; j++) {
        hit = inside(row.w[j], parts[i]);
        if (hit >= least && best < (hit === 2 ? 10 : 5)) { best = hit === 2 ? 10 : 5; name = row.names[j]; }
      }
      if (!best) { total = 0; break; }
      total += best;
    }
    if (row.t === query || (whole.length > 1 && row.tt === whole)) total += 120;
    else if (row.t.indexOf(query) === 0) total += 40;
    else if (whole.length > 3 && row.tt.indexOf(whole) === 0) total += 30;
    for (j = 0; j < row.w.length; j++) {
      if (row.w[j] === query || (whole.length > 3 && tight(row.w[j]) === whole)) { total += 80; name = row.names[j]; break; }
    }
    return total ? { total: total, name: name } : null;
  }

  function search(ready, query) {
    var parts = query.split(' ').filter(function (w) { return tight(w); });
    var whole = tight(query);
    if (!parts.length) return [];
    var hits = [];
    ready.rows.forEach(function (row, order) {
      var s = score(row, query, parts, whole);
      if (!s) return;
      var key = ready.kinds[row.kind][0];
      // Say what matched when the row doesn't show it: an actor's other name, an indicator in a digest.
      var note = row.note;
      if (s.name && row.n.indexOf(plain(s.name)) === -1 && row.t.indexOf(plain(s.name)) === -1) {
        if (key === 'actor') note = 'Also called ' + s.name;
        // A digest's first two names are its date.
        else if ((key === 'digest' || key === 'weekly') && row.names.indexOf(s.name) > 1) note = (note ? note + ', including ' : 'Includes ') + s.name;
      }
      hits.push({ kind: row.kind, path: row.path, title: row.title, note: note, total: s.total + (WEIGHT[key] || 0), order: order });
    });
    return hits.sort(function (a, b) { return b.total - a.total || a.order - b.order; });
  }

  // Edits between two words (a swap of two letters is one), or anything over max.
  function distance(a, b, max) {
    if (Math.abs(a.length - b.length) > max) return max + 1;
    var before = null;
    var last = [];
    var i, j;
    for (j = 0; j <= b.length; j++) last[j] = j;
    for (i = 1; i <= a.length; i++) {
      var row = [i];
      for (j = 1; j <= b.length; j++) {
        row[j] = Math.min(last[j] + 1, row[j - 1] + 1, last[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
        if (before && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) row[j] = Math.min(row[j], before[j - 2] + 1);
      }
      before = last;
      last = row;
    }
    return last[b.length];
  }

  // The nearest word the index knows, for a word it doesn't: "ransomeware" -> "ransomware".
  function nearest(ready, word) {
    if (word.length < 4 || /\d/.test(word)) return null;
    if (!ready.vocabulary) {
      var seen = new Map();
      ready.rows.forEach(function (r) {
        [r.t, r.n].concat(ready.kinds[r.kind][0] === 'actor' ? r.w : []).join(' ').split(/[^\p{L}]+/u).forEach(function (w) { if (w.length > 3) seen.set(w, (seen.get(w) || 0) + 1); });
      });
      ready.vocabulary = seen;
    }
    var max = word.length > 7 ? 2 : 1;
    var best = null;
    ready.vocabulary.forEach(function (count, w) {
      if (w[0] !== word[0]) return;
      var d = distance(word, w, max);
      if (d <= max && (!best || d < best.d || (d === best.d && count > best.count))) best = { w: w, d: d, count: count };
    });
    return best && best.w;
  }

  /** Best first. instead: what was searched for when the words as typed find nothing. */
  function find(ready, text) {
    var query = plain(String(text == null ? '' : text).slice(0, 200)).replace(/^["']+|["']+$/g, '');
    var hits = search(ready, query);
    if (hits.length || !query) return { hits: hits, instead: null };
    var fixed = query.split(' ').map(function (w) {
      return search(ready, w).length ? w : nearest(ready, w) || w;
    }).join(' ');
    if (fixed === query) return { hits: [], instead: null };
    hits = search(ready, fixed);
    return { hits: hits, instead: hits.length ? fixed : null };
  }

  /** The first few to suggest: no kind takes more than three places while another is waiting. */
  function suggest(hits, count) {
    var used = {};
    var first = [];
    var rest = [];
    hits.forEach(function (h) {
      used[h.kind] = (used[h.kind] || 0) + 1;
      (used[h.kind] <= 3 ? first : rest).push(h);
    });
    if (first.length >= count) return first.slice(0, count);
    return first.concat(rest.slice(0, count - first.length));
  }

  window.VisiSearch = { prepare: prepare, find: find, suggest: suggest };

  /* ------------------------------------------------------------ shared */

  var script = document.currentScript;
  if (!script || !window.fetch || !window.Promise) return;
  var base = new URL('.', script.src);
  var calm = window.matchMedia('(prefers-reduced-motion: reduce)');
  var small = window.matchMedia('(max-width: 767px)');
  var loading = null;

  function load() {
    if (!loading) {
      loading = fetch(new URL(script.dataset.index, base)).then(function (r) {
        if (!r.ok) throw new Error(r.status);
        return r.json();
      }).then(prepare);
      loading.catch(function () { loading = null; }); // the next try asks again
    }
    return loading;
  }

  function make(tag, cls, text) {
    var el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text) el.textContent = text;
    return el;
  }

  var PATHS = { search: 'M4.5 11a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0-13 0M16 16l4 4', close: 'M6 6l12 12M18 6L6 18' };
  function icon(name, size) {
    var NS = 'http://www.w3.org/2000/svg';
    var svg = document.createElementNS(NS, 'svg');
    var path = document.createElementNS(NS, 'path');
    var attrs = { class: 'icon', width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', focusable: 'false' };
    Object.keys(attrs).forEach(function (k) { svg.setAttribute(k, attrs[k]); });
    path.setAttribute('d', PATHS[name]);
    svg.appendChild(path);
    return svg;
  }

  // The part of a title or note that matches what was typed, marked.
  function marked(el, title, query) {
    var words = query.trim().split(/\s+/).filter(Boolean).map(function (w) { return w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); });
    if (!words.length) { el.textContent = title; return el; }
    var re = new RegExp(words.sort(function (a, b) { return b.length - a.length; }).join('|'), 'giu');
    var at = 0;
    title.replace(re, function (m, i) {
      if (i && isWordChar.test(title[i - 1])) return m; // only where a word starts
      if (i > at) el.appendChild(document.createTextNode(title.slice(at, i)));
      el.appendChild(make('mark', '', m));
      at = i + m.length;
      return m;
    });
    el.appendChild(document.createTextNode(title.slice(at)));
    return el;
  }

  function resultRow(ready, hit, query) {
    var li = make('li');
    var a = make('a', 'found');
    var copy = make('span', 'found-copy');
    a.href = new URL(hit.path, base).href;
    copy.appendChild(marked(make('strong'), hit.title, query));
    if (hit.note) copy.appendChild(marked(make('small'), hit.note, query));
    a.appendChild(copy);
    a.appendChild(make('span', 'found-kind', ready.kinds[hit.kind][1]));
    li.appendChild(a);
    return li;
  }

  function onShortcut(act) {
    document.addEventListener('keydown', function (event) {
      if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey || event.key.toLowerCase() !== 'k') return;
      if (document.querySelector('dialog[open]')) return;
      event.preventDefault();
      act();
    });
  }

  // Kept after the #, which browsers never send.
  function resultsUrl(query) { return new URL('search/' + (query ? '#q=' + encodeURIComponent(query) : ''), base).href; }
  function countText(n) { return n === 1 ? '1 result' : n.toLocaleString('en-US') + ' results'; }
  var FAILED = 'The search didn\u2019t load. Check your connection and try again.';

  /* ------------------------------------------------------ results page */

  var pageForm = document.querySelector('[data-search-form]');
  if (pageForm) {
    resultsPage();
    return;
  }

  function resultsPage() {
    var STEP = 25;
    var input = pageForm.elements.q;
    var list = document.querySelector('[data-search-list]');
    var status = document.querySelector('[data-search-status]');
    var pills = document.querySelector('[data-search-kinds]');
    var more = document.querySelector('[data-search-more]');
    var group = '';
    var shown = STEP;
    var timer;

    function read() {
      var p = new URLSearchParams(location.hash.slice(1));
      input.value = p.get('q') || '';
      group = p.get('in') || '';
      shown = STEP;
    }
    function draw() {
      var query = input.value.trim();
      load().then(function (ready) {
        if (query !== input.value.trim()) return; // typed on while the index loaded
        var found = find(ready, query);
        var groups = new Map();
        found.hits.forEach(function (h) { var g = ready.kinds[h.kind][2]; groups.set(g, (groups.get(g) || 0) + 1); });
        if (group && !groups.has(group)) group = '';
        var hits = group ? found.hits.filter(function (h) { return ready.kinds[h.kind][2] === group; }) : found.hits;

        list.textContent = '';
        hits.slice(0, shown).forEach(function (h) { list.appendChild(resultRow(ready, h, found.instead || query)); });
        more.hidden = hits.length <= shown;
        more.firstElementChild.textContent = 'Show ' + Math.min(STEP, hits.length - shown) + ' more';
        status.textContent = !query ? 'Type something to search.'
          : !hits.length ? 'Nothing matches \u201c' + query + '\u201d. Try fewer words, a CVE number, a hash or a technique such as T1566.'
          : (found.instead ? 'Nothing matches \u201c' + query + '\u201d. Showing ' + countText(hits.length) + ' for \u201c' + found.instead + '\u201d.' : countText(hits.length));

        pills.textContent = '';
        pills.hidden = groups.size < 2;
        if (groups.size > 1) {
          [['', 'All', found.hits.length]].concat(Array.from(groups, function (g) { return [g[0], g[0], g[1]]; })).forEach(function (g) {
            var b = make('button', 'filter-pill', g[1] + ' (' + g[2].toLocaleString('en-US') + ')');
            b.type = 'button';
            b.setAttribute('aria-pressed', String(g[0] === group));
            b.addEventListener('click', function () {
              group = g[0];
              shown = STEP;
              draw().then(function () { var on = pills.querySelector('[aria-pressed="true"]'); if (on) on.focus(); });
            });
            pills.appendChild(b);
          });
        }
        var p = new URLSearchParams();
        if (query) p.set('q', query);
        if (group) p.set('in', group);
        history.replaceState(history.state, '', location.pathname + (p.toString() ? '#' + p : ''));
      }).catch(function () { status.textContent = FAILED; });
      return loading || Promise.resolve();
    }
    input.addEventListener('input', function () {
      clearTimeout(timer);
      timer = setTimeout(function () { group = ''; shown = STEP; draw(); }, 120);
    });
    pageForm.addEventListener('submit', function (event) { event.preventDefault(); clearTimeout(timer); draw(); });
    more.addEventListener('click', function () {
      var next = shown;
      shown += STEP;
      draw().then(function () { var a = list.children[next]; if (a) a.firstChild.focus(); });
    });
    window.addEventListener('hashchange', function () { read(); draw(); });
    onShortcut(function () { input.focus(); input.select(); });
    read();
    pageForm.hidden = false;
    draw();
    if (!input.value && !small.matches) input.focus();
  }

  /* ------------------------------------------------------------ bubble */

  var COUNT = 6;
  var root = make('div', 'finder');
  var bubble = make('button', 'finder-bubble');
  var box = make('div', 'finder-box');
  var bar = make('form', 'finder-bar');
  var field = make('input');
  var shut = make('button', 'finder-close');
  var panel = make('div', 'finder-panel');
  var heading = make('p', 'finder-head');
  var results = make('ul', 'finder-list');
  var all = make('a', 'finder-all');
  var live = make('p', 'sr-only');

  bubble.type = 'button';
  bubble.setAttribute('aria-label', 'Search VISI Research');
  bubble.setAttribute('aria-expanded', 'false');
  bubble.setAttribute('aria-controls', 'finder-box');
  bubble.setAttribute('aria-keyshortcuts', 'Control+K Meta+K');
  bubble.title = 'Search (Ctrl K)';
  bubble.appendChild(icon('search', 22));
  box.id = 'finder-box';
  box.hidden = true;
  box.setAttribute('role', 'search');
  box.setAttribute('aria-label', 'VISI Research');
  field.type = 'search';
  field.name = 'q';
  field.placeholder = 'Search VISI Research';
  field.autocomplete = 'off';
  field.maxLength = 200;
  field.spellcheck = false;
  field.enterKeyHint = 'search';
  field.setAttribute('autocapitalize', 'none');
  field.setAttribute('aria-label', 'Search VISI Research');
  shut.type = 'button';
  shut.setAttribute('aria-label', 'Close search');
  shut.appendChild(icon('close', 18));
  bar.appendChild(icon('search', 20));
  bar.appendChild(field);
  bar.appendChild(shut);
  live.setAttribute('role', 'status');
  panel.hidden = true;
  [heading, results, all].forEach(function (el) { panel.appendChild(el); });
  [bar, panel, live].forEach(function (el) { box.appendChild(el); });
  root.appendChild(bubble);
  root.appendChild(box);
  document.body.appendChild(root);

  /* motion: GSAP when it has loaded and the reader hasn't asked for less */
  var tl = null;
  var asked = false;
  function loadMotion() {
    if (asked || window.gsap || calm.matches) return;
    asked = true;
    var s = document.createElement('script');
    s.src = new URL(script.dataset.gsap, base).href;
    s.async = true;
    document.head.appendChild(s);
  }
  function motion() { return calm.matches ? null : window.gsap || null; }
  function settle() {
    if (!tl) return;
    tl.kill();
    tl = null;
    var moved = [bar, panel, field, shut].concat(Array.prototype.slice.call(results.children));
    window.gsap.killTweensOf(moved);
    window.gsap.set(moved, { clearProps: 'all' });
  }
  // How far the open bar is from the bubble, so one can turn into the other.
  function fromBubble() {
    var a = bubble.getBoundingClientRect();
    var b = bar.getBoundingClientRect();
    return { x: a.right - b.right, y: a.bottom - b.bottom, width: a.width, height: a.height, backgroundColor: getComputedStyle(bubble).backgroundColor };
  }

  var isOpen = false;
  function open() {
    if (isOpen) { field.focus(); return; }
    var menu = document.querySelector('details.menu');
    if (menu) menu.open = false;
    isOpen = true;
    settle();
    root.classList.remove('is-closing');
    root.classList.add('is-open'); // hides the bubble: the bar is where it was
    bubble.setAttribute('aria-expanded', 'true');
    box.hidden = false;
    fit();
    if (small.matches) document.documentElement.style.overflow = 'hidden';
    field.focus({ preventScroll: true }); // now, inside the tap, or phones keep the keyboard shut
    field.select();
    var g = motion();
    if (g) {
      var from = fromBubble();
      tl = g.timeline({ onComplete: settle });
      tl.from(bar, { x: from.x, y: from.y, width: from.width, height: from.height, backgroundColor: from.backgroundColor, duration: 0.42, ease: 'power3.out' }, 0)
        .from([field, shut], { opacity: 0, duration: 0.2 }, 0.16);
    }
    suggestions();
  }
  function close(back) {
    if (!isOpen) return;
    isOpen = false;
    settle();
    bubble.setAttribute('aria-expanded', 'false');
    document.documentElement.style.overflow = '';
    root.classList.remove('is-open');
    var g = motion();
    var done = function () {
      settle();
      box.hidden = panel.hidden = true;
      root.classList.remove('is-closing');
    };
    if (back) bubble.focus({ preventScroll: true });
    if (!g) { done(); return; }
    root.classList.add('is-closing');
    var to = fromBubble();
    tl = g.timeline({ onComplete: done });
    tl.to(panel, { opacity: 0, y: small.matches ? -8 : 8, duration: 0.12, ease: 'power1.in' }, 0)
      .to([field, shut], { opacity: 0, duration: 0.1 }, 0)
      .to(bar, { x: to.x, y: to.y, width: to.width, height: to.height, backgroundColor: to.backgroundColor, duration: 0.26, ease: 'power3.inOut' }, 0.04);
  }

  // Phones: the list ends where the keyboard starts.
  function fit() {
    var v = window.visualViewport;
    root.style.setProperty('--finder-room', Math.round(v ? v.height : window.innerHeight) + 'px');
  }

  var asking = 0;
  function suggestions() {
    var query = field.value.trim();
    var mine = ++asking;
    if (!loading) { heading.textContent = 'Loading\u2026'; heading.hidden = false; }
    load().then(function (ready) {
      if (mine !== asking || !isOpen) return;
      var found = query ? find(ready, query) : null;
      var first = found ? suggest(found.hits, COUNT) : ready.start.map(function (i) { return ready.rows[i]; });
      var had = Array.prototype.map.call(results.querySelectorAll('a'), function (a) { return a.href; });
      results.textContent = '';
      first.forEach(function (h) { results.appendChild(resultRow(ready, h, (found && found.instead) || query)); });
      results.hidden = !first.length;
      heading.textContent = !query ? 'Good places to start'
        : !first.length ? 'Nothing matches \u201c' + query + '\u201d. Try fewer words, a CVE number, a hash or a technique such as T1566.'
        : found.instead ? 'Nothing matches \u201c' + query + '\u201d. Showing \u201c' + found.instead + '\u201d.' : '';
      heading.hidden = !heading.textContent;
      all.hidden = !found || found.hits.length <= first.length;
      all.href = resultsUrl(query);
      all.textContent = found ? 'See all ' + countText(found.hits.length) : '';
      live.textContent = !found ? '' : first.length ? (found.instead ? heading.textContent + ' ' : '') + countText(found.hits.length) : heading.textContent;
      appear(had);
    }).catch(function () {
      if (mine !== asking) return;
      results.textContent = '';
      results.hidden = all.hidden = true;
      heading.textContent = live.textContent = FAILED;
      heading.hidden = false;
      appear([]);
    });
  }
  // The panel slides out the first time; after that only rows that weren't there before fade in.
  function appear(had) {
    var g = motion();
    var opened = panel.hidden;
    panel.hidden = false;
    if (!g) return;
    var fresh = Array.prototype.filter.call(results.children, function (li) { return had.indexOf(li.firstChild.href) === -1; });
    if (opened) g.from(panel, { opacity: 0, y: small.matches ? -10 : 10, duration: 0.28, delay: 0.14, ease: 'power2.out', clearProps: 'all' });
    if (fresh.length) g.from(fresh, { opacity: 0, y: opened ? 6 : 0, duration: 0.2, delay: opened ? 0.2 : 0, stagger: opened ? 0.035 : 0.015, ease: 'power1.out', clearProps: 'all' });
  }

  bubble.addEventListener('pointerenter', function () { loadMotion(); load().catch(function () {}); });
  bubble.addEventListener('focus', loadMotion);
  bubble.addEventListener('click', open);
  shut.addEventListener('click', function () { close(true); });
  field.addEventListener('input', suggestions);
  bar.addEventListener('submit', function (event) {
    event.preventDefault();
    if (field.value.trim()) location.href = resultsUrl(field.value.trim());
  });
  box.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') { event.preventDefault(); close(true); return; }
    var links = Array.prototype.slice.call(panel.querySelectorAll('a')).filter(function (a) { return !a.closest('[hidden]'); });
    var at = links.indexOf(document.activeElement);
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      if (!links.length || document.activeElement === shut) return;
      event.preventDefault();
      // Past either end is the field again.
      var next = event.key === 'ArrowDown' ? at + 1 : (at === -1 ? links.length : at) - 1;
      (links[next] || field).focus();
    } else if (at !== -1 && event.key.length === 1 && event.key !== ' ' && !event.ctrlKey && !event.metaKey && !event.altKey) {
      field.focus(); // keep typing from the list
    }
  });
  box.addEventListener('focusout', function (event) {
    if (event.relatedTarget && !root.contains(event.relatedTarget)) close(false);
  });
  document.addEventListener('pointerdown', function (event) { if (isOpen && !root.contains(event.target)) close(false); });
  onShortcut(function () { if (isOpen) close(true); else open(); });
  if (window.visualViewport) window.visualViewport.addEventListener('resize', function () { if (isOpen) fit(); });
  // Back to this page from a result: closed, as it was before.
  window.addEventListener('pageshow', function (event) { if (event.persisted) close(false); });
  // Small, and only once the page is done, so the first opening moves too.
  var idle = window.requestIdleCallback || function (f) { return setTimeout(f, 1500); };
  if (!(navigator.connection && navigator.connection.saveData)) window.addEventListener('load', function () { idle(loadMotion); });
})();

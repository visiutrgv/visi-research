// The VISI search: a bubble in the corner of every page that opens into a search bar and suggests
// pages as you type, and the full results at /search/. Matching happens here, so nothing typed is
// sent anywhere. visiutrgv.org loads this file too, and the hub has a copy of it.
//
// The script tag says what to search. data-index has one or more indexes (src/search.mjs has the
// format), separated by spaces, this site's own first; they load the first time someone opens the
// search. A path in an index is relative to its base or, without one, to where the index is.
// data-gsap is the motion library. data-results is the page that lists every result; without one the
// panel lists them. data-newtab opens other sites in a new tab. data-css is the stylesheet, for a page
// that shouldn't wait for it.
//
//   VisiSearch.prepare(indexes)    -> one index or a list of them, ready to search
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

  function split(s) { return s ? s.split('|') : []; }

  // Where a row leads. Only web pages: an index can come from another site.
  function address(path, base) {
    if (!base) return path;
    try {
      var url = new URL(path, base);
      return /^https?:$/.test(url.protocol) ? url.href : null;
    } catch (e) { return null; }
  }

  function prepare(indexes) {
    var kinds = [];
    var rows = [];
    var start = [];
    var listed = new Map(); // address: its row in an earlier index
    [].concat(indexes).forEach(function (index, i) {
      var own = index.kinds.map(function (k) {
        var at = kinds.findIndex(function (x) { return x[0] === k[0]; });
        return at === -1 ? kinds.push(k) - 1 : at;
      });
      var add = function (kind, path, title, note, names, more) {
        var row = { kind: kind, path: address(path, index.base), title: title, note: note || '', names: names.concat(more), own: names.length };
        var first = listed.get(row.path);
        if (first) { // one row for one address, found by the words of both
          first.names.splice.apply(first.names, [first.own, 0, title].concat(names));
          first.own += names.length + 1;
          first.names.push.apply(first.names, more);
        } else if (row.path !== null) rows.push(row);
        return row;
      };
      var made = index.rows.map(function (r) { return add(own[r[0]], r[1], r[2], r[3], split(r[4]), split(r[5])); });
      // Before anyone types, this site's own suggestions.
      if (!i) start = (index.start || []).map(function (n) { return made[n]; }).filter(function (r) { return r && r.path !== null; });
      var cve = kinds.findIndex(function (k) { return k[0] === 'cve'; });
      (index.cves || []).forEach(function (c) { add(cve, 'library/kev/?q=' + encodeURIComponent(c[0]), c[0], c[1], [], []); });
      rows.forEach(function (r) { if (!listed.has(r.path)) listed.set(r.path, r); });
    });
    rows.forEach(function (r) {
      r.t = plain(r.title);
      r.tt = tight(r.t);
      r.n = plain(r.note);
      r.w = r.names.map(plain);
    });
    return { kinds: kinds, start: start, rows: rows, vocabulary: null };
  }

  // How much each kind counts when two results match equally well.
  var WEIGHT = { page: 9, app: 9, member: 8, detection: 7, report: 7, family: 7, actor: 6, post: 6, event: 5, partner: 5, weekly: 5, technique: 5, country: 5, sector: 5, digest: 3, sample: 2, news: 2, job: 1, cve: 0 };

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
    var name = -1; // which of the row's other names matched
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
        if (hit >= least && best < (hit === 2 ? 10 : 5)) { best = hit === 2 ? 10 : 5; name = j; }
      }
      if (!best) { total = 0; break; }
      total += best;
    }
    if (row.t === query || (whole.length > 1 && row.tt === whole)) total += 120;
    else if (row.t.indexOf(query) === 0) total += 40;
    else if (whole.length > 3 && row.tt.indexOf(whole) === 0) total += 30;
    for (j = 0; j < row.w.length; j++) {
      if (row.w[j] === query || (whole.length > 3 && tight(row.w[j]) === whole)) { total += 80; name = j; break; }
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
      // Say what matched when the row doesn't show it: an actor's other name, an indicator in a digest,
      // malware seen in a country. What a row holds, rather than is called, comes after its own names.
      var note = row.note;
      var name = s.name === -1 ? '' : row.names[s.name];
      if (name && row.n.indexOf(row.w[s.name]) === -1 && row.t.indexOf(row.w[s.name]) === -1) {
        if (key === 'actor') note = (/^G\d{4}$/.test(name) ? 'ATT&CK ' : 'Also called ') + name;
        else if (s.name >= row.own) note = key === 'digest' ? (note ? note + ', including ' : 'Includes ') + name : 'Malware seen: ' + name;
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

  // An address, a domain, a link or a hash: something to look up exactly, not to guess at.
  function isIndicator(query) {
    return /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[^\s/@]+(?:\.[^\s/.]+)+(?:[:/]\S*)?)$/.test(query);
  }

  var COMMON = 'a about an and are by can do does for from how i in is it me my of on or show that the to was what when where which who why with'.split(' ');

  // Words together that no row has: without the common and unknown ones, then rows with any of them.
  function fewer(ready, query) {
    var known = query.split(' ').filter(function (w) { return COMMON.indexOf(w) === -1; }).map(function (w) { return { w: w, hits: search(ready, w) }; })
      .filter(function (x) { return x.hits.length; });
    if (!known.length) return null;
    var text = known.map(function (x) { return x.w; }).join(' ');
    var hits = search(ready, text);
    if (hits.length) return { hits: hits, instead: text };
    var best = new Map();
    known.forEach(function (x) {
      x.hits.forEach(function (h) { if (!best.has(h.path) || best.get(h.path).total < h.total) best.set(h.path, h); });
    });
    return { hits: Array.from(best.values()).sort(function (a, b) { return b.total - a.total || a.order - b.order; }), instead: known.map(function (x) { return x.w; }).join(' or ') };
  }

  /** Best first. instead: what was searched for when the words as typed find nothing. */
  function find(ready, text) {
    var query = plain(String(text == null ? '' : text).slice(0, 200)).replace(/^["']+|["']+$/g, '');
    var hits = search(ready, query);
    if (hits.length || !query || isIndicator(query)) return { hits: hits, instead: null };
    var fixed = query.split(' ').map(function (w) {
      if (COMMON.indexOf(w) !== -1 || search(ready, w).length) return w;
      var one = w.length > 3 && w.slice(-1) === 's' ? w.slice(0, -1) : '';
      return one && search(ready, one).length ? one : nearest(ready, w) || w;
    }).join(' ');
    if (fixed !== query) hits = search(ready, fixed);
    return hits.length ? { hits: hits, instead: fixed } : fewer(ready, fixed) || { hits: [], instead: null };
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

  /** What to say when nothing matches. The index has only the indicators a digest highlights. */
  function nothing(query) {
    return 'Nothing matches \u201c' + query + '\u201d. ' + (isIndicator(plain(query))
      ? 'The search has the highlighted indicators and sandbox samples only. Each digest\u2019s CSV has its full list.'
      : 'Try fewer words, or a name, a date or a CVE number.');
  }

  window.VisiSearch = { prepare: prepare, find: find, suggest: suggest, nothing: nothing };

  /* ------------------------------------------------------------ shared */

  var script = document.currentScript;
  if (!script || !window.fetch || !window.Promise) return;
  var base = new URL('.', script.src);
  var results = script.dataset.results ? new URL(script.dataset.results, base) : null;
  // The hub's members choose for themselves (its theme.js); everywhere else the system says.
  var reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
  function calm() {
    var html = document.documentElement;
    return html.hasAttribute('data-motion') ? html.hasAttribute('data-reduced-motion') : reduced.matches;
  }
  // Where a keyboard can cover the bottom of the screen, the search opens at the top (site.css has the same).
  var small = window.matchMedia('(max-width: 767px), (max-height: 500px), (hover: none) and (pointer: coarse)');
  var paths = script.dataset.index.trim().split(/\s+/);
  var lists = []; // the indexes that have arrived, in the order of data-index
  var ready = null; // what they hold together
  var loading = null;
  var complete = false; // each one has arrived or failed
  var redraw = function () {}; // the results page or the panel, when more has arrived

  // Asks for the indexes that aren't here yet. Each counts as soon as it arrives.
  function load() {
    if (loading) return loading;
    if (missing()) complete = false;
    loading = Promise.all(paths.map(function (path, i) {
      if (lists[i]) return null;
      var url = new URL(path, base);
      return fetch(url, window.AbortSignal && AbortSignal.timeout ? { signal: AbortSignal.timeout(10000) } : {}).then(function (r) {
        if (r.status === 404) return { kinds: [], rows: [] }; // a site that has none
        if (!r.ok) throw new Error(r.status);
        return r.json();
      }).then(function (index) {
        index.base = new URL(index.base || '.', url).href;
        var next = lists.slice();
        next[i] = index;
        ready = prepare(next.filter(Boolean));
        lists = next;
        redraw();
      }).catch(function () {}); // its pages stay out, and the next opening asks again
    })).then(function () {
      loading = null;
      if (complete) return;
      complete = true;
      redraw();
    });
    return loading;
  }
  function missing() { return lists.filter(Boolean).length < paths.length; }
  function partly(text) { return complete && missing() ? (text ? text.replace(/([^.])$/, '$1.') + ' ' : '') + 'Part of the search didn\u2019t load.' : text; }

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
    var words = query.trim().split(/\s+/).filter(function (w) { return w && COMMON.indexOf(w.toLowerCase()) === -1; }).map(function (w) { return w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); });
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
    if ('newtab' in script.dataset && a.origin !== location.origin) {
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
    }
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
  function resultsUrl(query) { return results.href + (query ? '#q=' + encodeURIComponent(query) : ''); }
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
      // The page waits for every list: its counts, filters and address are for all of them.
      if (!complete || !ready) { status.textContent = complete ? FAILED : 'Loading\u2026'; return; }
      var found = find(ready, query);
      var groups = new Map();
      found.hits.forEach(function (h) { var g = ready.kinds[h.kind][2]; groups.set(g, (groups.get(g) || 0) + 1); });
      if (group && !groups.has(group)) group = '';
      var hits = group ? found.hits.filter(function (h) { return ready.kinds[h.kind][2] === group; }) : found.hits;

      list.textContent = '';
      hits.slice(0, shown).forEach(function (h) { list.appendChild(resultRow(ready, h, found.instead || query)); });
      more.hidden = hits.length <= shown;
      more.firstElementChild.textContent = 'Show ' + Math.min(STEP, hits.length - shown) + ' more';
      status.textContent = partly(!query ? 'Type something to search.'
        : !hits.length ? nothing(query)
        : (found.instead ? 'Nothing matches \u201c' + query + '\u201d. Showing ' + countText(hits.length) + ' for \u201c' + found.instead + '\u201d.' : countText(hits.length)));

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
            draw();
            var on = pills.querySelector('[aria-pressed="true"]');
            if (on) on.focus();
          });
          pills.appendChild(b);
        });
      }
      var p = new URLSearchParams();
      if (query) p.set('q', query);
      if (group) p.set('in', group);
      history.replaceState(history.state, '', location.pathname + (p.toString() ? '#' + p : ''));
    }
    input.addEventListener('input', function () {
      clearTimeout(timer);
      timer = setTimeout(function () { group = ''; shown = STEP; if (!ready) load(); draw(); }, 120);
    });
    pageForm.addEventListener('submit', function (event) { event.preventDefault(); clearTimeout(timer); load(); draw(); });
    more.addEventListener('click', function () {
      var next = shown;
      shown += STEP;
      draw();
      var a = list.children[next];
      if (a) a.firstChild.focus();
    });
    window.addEventListener('hashchange', function () { read(); draw(); });
    onShortcut(function () { input.focus(); input.select(); });
    read();
    pageForm.hidden = false;
    redraw = draw;
    load();
    draw();
    if (!input.value && !small.matches) input.focus();
  }

  /* ------------------------------------------------------------ bubble */

  var COUNT = 6;
  var MORE = 100; // at a time, where the panel lists every result
  var most = COUNT;
  var root = make('div', 'finder');
  var bubble = make('button', 'finder-bubble');
  var box = make('div', 'finder-box');
  var bar = make('form', 'finder-bar');
  var field = make('input');
  var shut = make('button', 'finder-close');
  var panel = make('div', 'finder-panel');
  var heading = make('p', 'finder-head');
  var list = make('ul', 'finder-list');
  var all = make(results ? 'a' : 'button', 'finder-all');
  var live = make('p', 'sr-only');

  bubble.type = 'button';
  bubble.setAttribute('aria-label', 'Search VISI');
  bubble.setAttribute('aria-expanded', 'false');
  bubble.setAttribute('aria-controls', 'finder-box');
  bubble.setAttribute('aria-keyshortcuts', 'Control+K Meta+K');
  bubble.title = 'Search (Ctrl K)';
  bubble.appendChild(icon('search', 22));
  box.id = 'finder-box';
  box.hidden = true;
  box.tabIndex = -1; // a click on plain text keeps the focus here, and Escape and the arrows with it
  box.setAttribute('role', 'search');
  box.setAttribute('aria-label', 'VISI');
  field.type = 'search';
  field.name = 'q';
  field.placeholder = 'Search VISI';
  field.autocomplete = 'off';
  field.maxLength = 200;
  field.spellcheck = false;
  field.enterKeyHint = 'search';
  field.setAttribute('autocapitalize', 'none');
  field.setAttribute('aria-label', 'Search VISI');
  shut.type = 'button';
  shut.setAttribute('aria-label', 'Close search');
  shut.appendChild(icon('close', 18));
  bar.appendChild(icon('search', 20));
  bar.appendChild(field);
  bar.appendChild(shut);
  live.setAttribute('role', 'status');
  panel.hidden = true;
  if (!results) all.type = 'button';
  [heading, list, all].forEach(function (el) { panel.appendChild(el); });
  [bar, panel, live].forEach(function (el) { box.appendChild(el); });
  root.appendChild(bubble);
  root.appendChild(box);
  document.body.appendChild(root);
  if (script.dataset.css) {
    var css = document.createElement('link');
    css.rel = 'stylesheet';
    css.href = new URL(script.dataset.css, base).href;
    css.onload = function () { root.hidden = false; };
    root.hidden = true;
    document.head.appendChild(css);
  }

  /* motion: GSAP when it has loaded and the reader hasn't asked for less */
  var tl = null;
  var asked = false;
  function loadMotion() {
    if (asked || window.gsap || calm()) return;
    asked = true;
    var s = document.createElement('script');
    s.src = new URL(script.dataset.gsap, base).href;
    s.async = true;
    document.head.appendChild(s);
  }
  function motion() { return calm() ? null : window.gsap || null; }
  function settle() {
    if (!window.gsap) return;
    if (tl) tl.kill();
    tl = null;
    var moved = [bar, panel, field, shut].concat(Array.prototype.slice.call(list.children));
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
  var cameFrom = null; // what had the focus before the shortcut
  function open() {
    if (isOpen) { field.focus(); return; }
    if (root.hidden) return;
    var menu = document.querySelector('details.menu');
    if (menu) menu.open = false;
    isOpen = true;
    settle();
    root.classList.remove('is-closing');
    root.classList.add('is-open'); // hides the bubble: the bar is where it was
    bubble.setAttribute('aria-expanded', 'true');
    box.hidden = false;
    fit();
    if (small.matches) document.documentElement.classList.add('finder-lock');
    field.focus({ preventScroll: true }); // now, inside the tap, or phones keep the keyboard shut
    field.select();
    var g = motion();
    if (g) {
      var from = fromBubble();
      // The panel and its rows finish by themselves (appear).
      tl = g.timeline({ onComplete: function () { tl = null; g.set([bar, field, shut], { clearProps: 'all' }); } });
      tl.from(bar, { x: from.x, y: from.y, width: from.width, height: from.height, backgroundColor: from.backgroundColor, duration: 0.42, ease: 'power3.out' }, 0)
        .from([field, shut], { opacity: 0, duration: 0.2 }, 0.16);
    }
    most = COUNT;
    load();
    suggestions();
  }
  function close(back) {
    if (!isOpen) return;
    isOpen = enter = false;
    settle();
    bubble.setAttribute('aria-expanded', 'false');
    document.documentElement.classList.remove('finder-lock');
    root.classList.remove('is-open');
    var g = motion();
    var done = function () {
      settle();
      box.hidden = panel.hidden = true;
      root.classList.remove('is-closing');
    };
    if (back) (cameFrom && cameFrom.isConnected && cameFrom !== document.body && cameFrom.getClientRects().length ? cameFrom : bubble).focus({ preventScroll: true });
    cameFrom = null;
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

  var slow;
  var enter = false; // pressed, and the first result isn't sure yet (where there is no results page)
  function suggestions(late) {
    if (!isOpen) return;
    clearTimeout(slow);
    var query = field.value.trim();
    var found = ready && query ? find(ready, query) : null;
    if (!complete && (!ready || (query ? found.instead || !found.hits.length : !lists[0]))) {
      // Too early to say. Only a wait that is long enough to notice gets a word.
      if (late !== true) { slow = setTimeout(suggestions, 200, true); return; }
      heading.textContent = live.textContent = 'Loading\u2026';
      heading.hidden = false;
      if (panel.contains(document.activeElement)) field.focus({ preventScroll: true });
      list.hidden = all.hidden = true;
      appear([]);
      return;
    }
    var hits = found ? found.hits : [];
    var first = !ready ? [] : !found ? ready.start : most === COUNT ? suggest(hits, COUNT) : hits.slice(0, most);
    var had = Array.prototype.map.call(list.querySelectorAll('a'), function (a) { return a.href; });
    var focused = list.contains(document.activeElement) ? document.activeElement.href : null;
    list.textContent = '';
    first.forEach(function (h) { list.appendChild(resultRow(ready, h, (found && found.instead) || query)); });
    list.hidden = !first.length;
    heading.textContent = !ready ? FAILED : partly(!query ? 'Good places to start'
      : !first.length ? nothing(query)
      : found.instead ? 'Nothing matches \u201c' + query + '\u201d. Showing \u201c' + found.instead + '\u201d.' : '');
    heading.hidden = !heading.textContent;
    all.hidden = hits.length <= first.length;
    if (results) all.href = resultsUrl(query);
    all.textContent = most === COUNT ? 'See all ' + countText(hits.length) : 'Show ' + Math.min(MORE, hits.length - most) + ' more';
    live.textContent = !query && ready ? '' : first.length ? (heading.textContent ? heading.textContent + ' ' : '') + countText(hits.length) : heading.textContent;
    if (focused) (Array.prototype.find.call(list.querySelectorAll('a'), function (a) { return a.href === focused; }) || field).focus({ preventScroll: true });
    appear(had);
    if (enter && (lists[0] || complete)) {
      enter = false;
      if (first.length) list.querySelector('a').click();
    }
  }
  redraw = suggestions;
  // The panel slides out the first time; after that only rows that weren't there before fade in.
  function appear(had) {
    var g = motion();
    var opened = panel.hidden;
    panel.hidden = false;
    if (!g) return;
    var fresh = Array.prototype.filter.call(list.children, function (li) { return had.indexOf(li.firstChild.href) === -1; });
    if (opened) g.from(panel, { opacity: 0, y: small.matches ? -10 : 10, duration: 0.28, delay: 0.14, ease: 'power2.out', clearProps: 'all' });
    if (fresh.length) g.from(fresh, { opacity: 0, y: opened ? 6 : 0, duration: 0.2, delay: opened ? 0.2 : 0, stagger: opened ? 0.035 : 0.015, ease: 'power1.out', clearProps: 'all' });
  }

  bubble.addEventListener('pointerenter', function () { loadMotion(); load(); });
  bubble.addEventListener('focus', loadMotion);
  bubble.addEventListener('click', open);
  shut.addEventListener('click', function () { close(true); });
  field.addEventListener('input', function () { most = COUNT; enter = false; if (!ready) load(); suggestions(); });
  if (!results) {
    all.addEventListener('click', function () {
      var had = Array.prototype.map.call(list.querySelectorAll('a'), function (a) { return a.href; });
      most = most === COUNT ? MORE : most + MORE;
      suggestions();
      // On to the first one that wasn't there.
      (Array.prototype.find.call(list.querySelectorAll('a'), function (a) { return had.indexOf(a.href) === -1; }) || field).focus();
    });
  }
  bar.addEventListener('click', function (event) { if (!shut.contains(event.target)) field.focus(); });
  // A suggestion on this very page only scrolls: get out of its way.
  panel.addEventListener('click', function (event) {
    var a = event.target.closest('a');
    if (a && a.hash && a.href.split('#')[0] === location.href.split('#')[0] && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) close(false);
  });
  bar.addEventListener('submit', function (event) {
    event.preventDefault();
    if (!field.value.trim()) return;
    if (results) location.href = resultsUrl(field.value.trim());
    else { enter = true; if (!ready) load(); suggestions(); }
  });
  box.addEventListener('keydown', function (event) {
    if (event.key === 'Escape') { event.preventDefault(); close(true); return; }
    var links = Array.prototype.slice.call(panel.querySelectorAll('a, button')).filter(function (el) { return !el.closest('[hidden]'); });
    var at = links.indexOf(document.activeElement);
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      if (!links.length || document.activeElement === shut) return;
      event.preventDefault();
      // Past either end is the field again.
      var next = event.key === 'ArrowDown' ? at + 1 : (at === -1 ? links.length : at) - 1;
      (links[next] || field).focus();
    } else if ((at !== -1 || document.activeElement === box) && event.key.length === 1 && event.key !== ' ' && !event.ctrlKey && !event.metaKey && !event.altKey) {
      field.focus(); // keep typing from the list
    }
  });
  box.addEventListener('focusout', function (event) {
    if (event.relatedTarget && !root.contains(event.relatedTarget)) close(false);
  });
  document.addEventListener('pointerdown', function (event) { if (isOpen && !root.contains(event.target)) close(false); });
  onShortcut(function () {
    if (isOpen) { close(true); return; }
    cameFrom = document.activeElement;
    open();
  });
  if (window.visualViewport) window.visualViewport.addEventListener('resize', function () { if (isOpen) fit(); });
  // Back to this page from a result: closed, as it was before.
  window.addEventListener('pageshow', function (event) { if (event.persisted) close(false); });
  // Small, and only once the page is done, so the first opening moves too.
  var idle = window.requestIdleCallback || function (f) { return setTimeout(f, 1500); };
  if (!(navigator.connection && navigator.connection.saveData)) window.addEventListener('load', function () { idle(loadMotion); });
})();

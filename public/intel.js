// Intel pages, ES5: A. matrix actor highlight, B. KEV search, C. query console.
// Data: same-origin JSON from a[data-intel-src]; paths from a[data-intel-root].
// DOM via createElement and textContent only.
(function () {
  'use strict';

  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var rootLink = $('a[data-intel-root]');
  var ROOT = rootLink ? rootLink.href : '';
  var dates = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', month: 'short', day: 'numeric', year: 'numeric' });
  var nf = new Intl.NumberFormat('en-US');
  var each = function (list, fn) { Array.prototype.forEach.call(list, fn); };
  var some = function (list, fn) { return Array.prototype.some.call(list, fn); };

  var src = function (name) {
    var a = $('a[data-intel-src="' + name + '"]');
    return a ? a.href : null;
  };
  var cache = Object.create(null);
  var getJson = function (name) {
    if (!src(name) || !window.fetch) return Promise.reject(new Error(name));
    if (!cache[name]) {
      cache[name] = fetch(src(name), { credentials: 'same-origin' }).then(function (r) {
        if (!r.ok) throw new Error(name);
        return r.json();
      });
    }
    return cache[name];
  };
  var actorMap = function () {
    return getJson('actors').then(function (list) {
      var m = Object.create(null);
      (Array.isArray(list) ? list : []).forEach(function (a) { if (a && typeof a.i === 'string') m[a.i] = a; });
      return m;
    });
  };

  var el = function (tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  };
  var link = function (href, text, cls) {
    var a = el('a', cls || 'text-link', text);
    a.href = href;
    return a;
  };
  var put = function (parent, kids) {
    [].concat(kids).forEach(function (x) { if (x !== null && x !== undefined) parent.appendChild(typeof x === 'object' ? x : document.createTextNode(String(x))); });
    return parent;
  };
  var clear = function (node) { node.textContent = ''; return node; };
  var dash = function () { return el('span', 'muted', '-'); };
  var day = function (s) { return /^\d{4}-\d{2}-\d{2}$/.test(String(s || '')) ? dates.format(new Date(s + 'T00:00:00Z')) : ''; };
  var SAFE_ID = /^[a-z0-9][a-z0-9._-]*$/;
  var actorHref = function (id) { return ROOT && SAFE_ID.test(String(id)) ? ROOT + 'actors/' + id + '/' : null; };
  var cveHref = function (c) { return /^CVE-\d{4}-\d{4,}$/.test(String(c)) ? 'https://nvd.nist.gov/vuln/detail/' + c : null; };
  var syncUrl = function (params) {
    var q = params.toString();
    history.replaceState(null, '', location.pathname + (q ? '?' + q : '') + location.hash);
  };

  /* A. matrix overlay */
  (function () {
    var matrix = document.getElementById('attack-matrix');
    var select = $('select[data-matrix-actor]');
    if (!matrix || !select || !src('actors')) return;
    var count = $('[data-matrix-count]');
    var cells = matrix.querySelectorAll('li.mx-cell');
    var ids = Object.create(null);
    var total = 0;
    var serial = 0;
    each(cells, function (c) { if (!ids[c.dataset.t]) { ids[c.dataset.t] = 1; total++; } });
    var reset = function () {
      matrix.removeAttribute('data-overlay');
      each(cells, function (c) { c.removeAttribute('data-on'); });
      each(matrix.querySelectorAll('.mx-used'), function (s) { s.parentNode.removeChild(s); });
    };
    // Screen readers hear the highlight too: " (used by X)" in the cell's link.
    var mark = function (c, name) {
      var first = c.firstElementChild;
      var note = el('span', 'visually-hidden mx-used', ' (used by ' + name + ')');
      if (first && first.tagName === 'A') first.appendChild(note);
      else c.insertBefore(note, c.firstChild);
    };
    var apply = function (id) {
      var mine = ++serial;
      var params = new URLSearchParams(location.search);
      if (!id) {
        reset();
        count.textContent = '';
        params.delete('actor');
        return syncUrl(params);
      }
      actorMap().then(function (map) {
        if (mine !== serial) return;
        var a = map[id];
        reset();
        if (!a) { count.textContent = 'That actor is not in the data file.'; return; }
        var used = Object.create(null);
        var n = 0;
        (Array.isArray(a.t) ? a.t : []).forEach(function (t) { if (ids[t] && !used[t]) n++; used[t] = 1; });
        var hit = function (c) { return used[c.dataset.t] === 1; };
        var name = String(a.n || id);
        each(cells, function (c) {
          var details = $('details', c);
          var sub = details && some(details.querySelectorAll('li.mx-cell'), hit);
          if (hit(c) || sub) c.setAttribute('data-on', '');
          if (hit(c)) mark(c, name);
          if (sub) details.open = true;
        });
        matrix.setAttribute('data-overlay', '');
        count.textContent = nf.format(n) + ' of ' + nf.format(total) + ' techniques used by ' + name;
        params.set('actor', id);
        syncUrl(params);
      }, function () { if (mine === serial) count.textContent = 'Highlighting needs the actors data file.'; });
    };
    select.addEventListener('change', function () { apply(select.value); });
    select.closest('label').hidden = false;
    each(document.querySelectorAll('[data-matrix-nojs]'), function (p) { p.hidden = true; });
    var wanted = new URLSearchParams(location.search).get('actor');
    if (wanted && some(select.options, function (o) { return o.value === wanted; })) {
      select.value = wanted;
      apply(wanted);
    }
  })();

  /* B. KEV */
  (function () {
    var form = $('form[data-kev-filters]');
    var body = $('[data-kev-rows]');
    if (!form || !body) return;
    var count = $('[data-kev-count]');
    var more = $('[data-kev-more]');
    var F = form.elements;
    var PAGE = 100;
    var shown = PAGE;
    var rows = [];
    var actors = Object.create(null);

    var cell = function (tr, tag, kids, cls) {
      var c = put(el(tag, cls), kids);
      if (tag === 'th') c.setAttribute('scope', 'row');
      tr.appendChild(c);
    };
    var row = function (k) {
      var tr = el('tr');
      var who = [];
      (Array.isArray(k.x) ? k.x : []).forEach(function (id, i) {
        var name = actors[id] ? String(actors[id].n || id) : id;
        who.push(i ? ', ' : null, actorHref(id) ? link(actorHref(id), name, 'm-name text-link') : name);
      });
      if (k.m > 0) who.push(el('span', 'm-sub', 'Linked malware: ' + nf.format(k.m)));
      var pill = el('span', 'pill', 'Known');
      pill.setAttribute('data-tone', 'bad');
      cell(tr, 'th', cveHref(k.c) ? link(cveHref(k.c), k.c) : k.c, 'nowrap');
      cell(tr, 'td', [k.v, el('span', 'm-sub', k.p)]);
      cell(tr, 'td', k.n);
      cell(tr, 'td', day(k.a) || dash(), 'nowrap');
      cell(tr, 'td', day(k.d) || dash(), 'nowrap');
      cell(tr, 'td', k.r === 1 ? pill : dash());
      cell(tr, 'td', who.length ? who : dash());
      return tr;
    };
    var render = function () {
      var words = F.q.value.toLowerCase().split(/\s+/).filter(Boolean);
      var v = F.vendor.value;
      var y = F.year.value;
      var ransom = F.ransomware.value === 'yes';
      var visi = F.visi.value === 'yes';
      var matches = rows.filter(function (k) {
        var text = (k.c + ' ' + k.v + ' ' + k.p + ' ' + k.n).toLowerCase();
        return (!v || k.v === v) && (!y || String(k.a).slice(0, 4) === y) && (!ransom || k.r === 1) &&
          (!visi || (Array.isArray(k.x) && k.x.length > 0) || k.m > 0) && words.every(function (w) { return text.indexOf(w) !== -1; });
      });
      clear(body);
      matches.slice(0, shown).forEach(function (k) { body.appendChild(row(k)); });
      var noun = rows.length === 1 ? ' entry' : ' entries';
      var showing = 'Showing ' + nf.format(Math.min(shown, matches.length)) + ' of ';
      count.textContent = words.length || v || y || ransom || visi
        ? showing + nf.format(matches.length) + ' matches (' + nf.format(rows.length) + noun + '), newest first'
        : showing + nf.format(rows.length) + noun + ', newest first';
      $('[data-kev-empty]').hidden = matches.length > 0;
      more.hidden = matches.length <= shown;
      $('.btn-label', more).textContent = 'Show ' + nf.format(Math.min(PAGE, matches.length - shown)) + ' more';
      var next = new URLSearchParams();
      ['q', 'vendor', 'year', 'ransomware', 'visi'].forEach(function (n) { if (F[n].value.trim()) next.set(n, F[n].value.trim()); });
      syncUrl(next);
    };

    var names = actorMap().then(function (m) { actors = m; }, function () { /* ids stand in for names */ });
    getJson('kev').then(function (data) {
      rows = window.VisiQuery.records(data).filter(function (k) { return k && typeof k.c === 'string'; });
      rows.sort(function (a, b) { return String(b.a).localeCompare(String(a.a)) || b.c.localeCompare(a.c); });
      return names;
    }).then(function () {
      var params = new URLSearchParams(location.search);
      each(F, function (c) {
        var v = params.get(c.name);
        if (c.name && v !== null && (c.tagName !== 'SELECT' || some(c.options, function (o) { return o.value === v; }))) c.value = v;
      });
      var reset = function () { shown = PAGE; render(); };
      form.addEventListener('input', reset);
      form.addEventListener('change', reset);
      form.addEventListener('submit', function (e) { e.preventDefault(); });
      more.addEventListener('click', function () { shown += PAGE; render(); });
      form.hidden = false;
      render();
    }, function () { $('[data-kev-note]').hidden = false; });
  })();

  /* C. query console */
  (function () {
    var form = $('form[data-query-form]');
    var Q = window.VisiQuery;
    var csv = $('[data-action="query-csv"]');
    if (!form || !Q || !csv || !window.fetch) return;
    var input = form.elements.q;
    var tables = $('select[data-query-table]', form);
    var count = $('[data-query-count]');
    var out = $('[data-query-out]');
    var last = null;
    var serial = 0;
    // The "⋯" menu shows while any of its items is shown (site.js block 11 does the same for Copy link).
    var menu = csv.closest('details');
    var menuShown = function () {
      if (menu) menu.hidden = !some(menu.querySelectorAll('.more-link'), function (b) { return !b.hidden; });
    };

    var text = function (v) {
      if (v === null || v === undefined || v === '' || (Array.isArray(v) && !v.length)) return '-';
      if (typeof v === 'boolean') return v ? 'yes' : 'no';
      if (typeof v === 'number') return nf.format(v);
      return Array.isArray(v) ? v.join(', ') : String(v);
    };
    var hrefFor = function (table, col, r) {
      var id = String(r.i);
      if (table === 'kev') return col === 'cve' ? cveHref(r.c) : null;
      if (!ROOT) return null;
      if (table === 'actors' && col === 'id') return actorHref(id);
      if (table === 'countries' && col === 'iso2' && /^[A-Z]{2}$/.test(id)) return ROOT + 'countries/' + id.toLowerCase() + '/';
      if (table === 'sectors' && col === 'name' && SAFE_ID.test(id)) return ROOT + 'sectors/' + id + '/';
      if (table === 'techniques' && col === 'id' && r.p1 === 1 && /^T\d{4}(\.\d{3})?$/.test(id)) return ROOT + 'attack/' + id + '/';
      return null;
    };
    var show = function (res) {
      var head = el('tr');
      var body = $('tbody', out);
      res.columns.forEach(function (c) {
        var th = el('th', null, c);
        th.setAttribute('scope', 'col');
        head.appendChild(th);
      });
      clear($('thead', out)).appendChild(head);
      clear(body);
      res.rows.forEach(function (r) {
        var tr = el('tr');
        r.values.forEach(function (v, i) {
          var c = el(i ? 'td' : 'th', typeof v === 'number' ? 'num' : null);
          var href = hrefFor(res.table, res.columns[i], r.record);
          if (!i) c.setAttribute('scope', 'row');
          tr.appendChild(put(c, href ? link(href, text(v)) : text(v)));
        });
        body.appendChild(tr);
      });
      out.hidden = csv.hidden = !res.rows.length;
      menuShown();
      last = res;
      var noun = res.total === 1 ? ' row' : ' rows';
      count.textContent = nf.format(res.total) + noun + ' match' + (res.total > res.rows.length ? '; showing the first ' + nf.format(res.rows.length) + (res.clamped ? ' (take is at most 500)' : '') : '');
    };
    var fail = function (message) {
      out.hidden = csv.hidden = true;
      menuShown();
      last = null;
      count.textContent = message;
    };
    var run = function (query) {
      var mine = ++serial;
      var params = new URLSearchParams(location.search);
      if (query.trim()) params.set('q', query.trim()); else params.delete('q');
      syncUrl(params);
      var parsed;
      try { parsed = Q.parse(query); } catch (e) { return fail(e.message); }
      var file = Q.fileFor(query);
      count.textContent = 'Running';
      getJson(file).then(function (json) {
        if (mine !== serial) return;
        var data = {};
        data[file] = json;
        try { show(Q.run(parsed, data)); } catch (e) { fail(e.message); }
      }, function () { if (mine === serial) fail('The data file did not load. Try again, or download it below.'); });
    };

    form.addEventListener('submit', function (e) {
      e.preventDefault();
      run(input.value);
    });
    tables.addEventListener('change', function () {
      if (!tables.value) return;
      input.value = input.value.trim() ? input.value.replace(/^\s*\S*/, tables.value) : tables.value + ' ';
      tables.value = '';
      input.focus();
    });
    // CSV; text a spreadsheet would read as a formula gets a leading quote. Only a
    // plain number ("-12", "1,234.5") may start with a minus sign as it is.
    var csvCell = function (v) {
      var s = text(v);
      if (/^[=+\-@\t\r]/.test(s) && !/^-?\d[\d,]*(\.\d+)?$/.test(s)) s = "'" + s;
      return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
    };
    csv.addEventListener('click', function () {
      if (!last) return;
      var lines = [last.columns].concat(last.rows.map(function (r) { return r.values; })).map(function (r) { return r.map(csvCell).join(','); });
      var url = URL.createObjectURL(new Blob([lines.join('\r\n') + '\r\n'], { type: 'text/csv' }));
      var a = link(url, '');
      a.download = 'visi-intel-' + last.table + '.csv';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
      csv.closest('details').open = false;
    });

    form.hidden = false;
    each(document.querySelectorAll('[data-query-nojs]'), function (p) { p.hidden = true; });
    var start = new URLSearchParams(location.search).get('q');
    if (start) {
      input.value = start.slice(0, 500);
      run(input.value);
    }
  })();
})();

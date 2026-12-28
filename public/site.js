// Progressive enhancement only: every page works without this file.
// 1. Copy buttons: <button data-copy="id"> copies the text of element #id.
// 2. Email sign-up: ?list=weekly or ?list=daily preselects that list; the form is
//    sent in the background and a "check your inbox" note stays in its place (also
//    after a reload). Without this file the form posts to the hub as usual, and the
//    hub sends people back with ?m=<result>, which is shown too.
// 3. Home: filter the posts by kind, a page at a time (?kind=&shown=, so Back restores both).
// 4. Reports and feeds archive: search and filter (?q=&type=&month=), a page at a time.
// 7. Detections: search the rules by title, platform or ATT&CK technique (?q=).
// 5. "On this page": mark the section in view.
// 6. The mobile menu closes on Escape and when a link in it is followed; while open it keeps focus and stops the page scrolling.
// 7. People: hover, focus or tap a name to see the member's VISI profile card (from the hub's public
//    author endpoint, as on visiutrgv.org's blog). A name with no public profile stays plain text.
// 9. List filter (intel tables): search, select filters and sort over rows, synced to the URL.
// 10. Metric switch: buttons that set data-metric on the element they control (the map).
// 11. The "⋯" menu: Escape or a click outside closes it; "Copy link" copies the page address.
// 12. Long tables: the first rows, then "Show more".
// 13. Bar charts: a readout on hover or touch, and with the arrow keys once the chart has focus.
// 15b. Tabs (a sample's report): the section links become tabs, the address keeps the open one.
// 14. Timelines below the screen draw in step by step as they are scrolled to.
// 16. The top bar's Resources menu opens on hover, click or Enter.
// 17. GitHub links: hover or focus one to see the pull request, issue or commit (github.json, from the build).
(function () {
  'use strict';

  /* 1. copy */
  if (navigator.clipboard) {
    document.querySelectorAll('button[data-copy]').forEach(function (b) { b.hidden = false; });
    document.addEventListener('click', function (event) {
      var button = event.target.closest('button[data-copy]');
      if (!button) return;
      var source = document.getElementById(button.dataset.copy);
      if (!source) return;
      if (button.dataset.copied) return;
      var label = button.innerHTML;
      navigator.clipboard.writeText(source.textContent).then(function () {
        button.dataset.copied = 'yes';
        button.textContent = 'Copied';
        setTimeout(function () { button.innerHTML = label; delete button.dataset.copied; }, 1500);
      });
    });
  }

  /* 2. sign-up */
  var messages = {
    sent: 'Check your inbox to confirm. We sent a link to your address; nothing is mailed until you click it.',
    invalid: "That address doesn't look right. Check it and try again.",
    busy: 'Too many sign-ups just now. Try again in an hour.',
    off: "Sign-up opens soon. Email isn't sending yet.",
    check: "We couldn't confirm you're a person. Wait for the check above the button to finish, then try again.",
    none: 'Pick at least one: the daily digest, the weekly report or both.',
    wait: 'Wait a moment for the check above the button to finish, then press Subscribe again.',
    down: "We couldn't reach the sign-up service. Check your connection and try again.",
  };
  var KEY = 'visi-research-signup';
  var DAY = 86400000;
  var forms = Array.prototype.slice.call(document.querySelectorAll('[data-nl-form]'));
  var params0 = new URLSearchParams(location.search);
  var store = {
    get: function () { try { var v = JSON.parse(localStorage.getItem(KEY) || 'null'); return v && Date.now() - v.at < 3 * DAY ? v : null; } catch (e) { return null; } },
    set: function (v) { try { localStorage.setItem(KEY, JSON.stringify(v)); } catch (e) { /* private mode: the note still shows until the page is left */ } },
    clear: function () { try { localStorage.removeItem(KEY); } catch (e) { /* ignore */ } },
  };
  var say = function (form, text) {
    var status = form.querySelector('[data-nl-status]');
    status.textContent = text;
    status.hidden = false;
  };
  // After sending: the fields go away and a note with what to do next stays.
  var done = function (form, saved) {
    var lists = (saved.lists || []).map(function (l) { return l === 'weekly' ? 'the weekly threat report' : 'the daily IoC digest'; }).join(' and ');
    var note = document.createElement('div');
    note.className = 'nl-done';
    note.setAttribute('role', 'status');
    note.innerHTML = '<p class="nl-done-title"></p><p class="nl-done-text"></p><button type="button" class="btn btn-small">Use a different address</button>';
    note.querySelector('.nl-done-title').textContent = 'Check your inbox to confirm';
    note.querySelector('.nl-done-text').textContent = 'We sent a confirmation link' + (lists ? ' for ' + lists : '') + '. Nothing is mailed until you click it. If it has not arrived in ten minutes, look in your spam folder, or sign up again.';
    note.querySelector('button').addEventListener('click', function () {
      store.clear();
      forms.forEach(function (f) { var n = f.parentNode.querySelector('.nl-done'); if (n) n.remove(); f.hidden = false; });
      form.querySelector('input[type=email]').focus();
    });
    form.hidden = true;
    form.parentNode.insertBefore(note, form);
  };
  var want = params0.get('list');
  forms.forEach(function (form) {
    var boxes = Array.prototype.slice.call(form.querySelectorAll('input[name=list]'));
    if (want === 'weekly' || want === 'daily') boxes.forEach(function (b) { b.checked = b.dataset.list === want; });
    form.addEventListener('submit', function (event) {
      if (!window.fetch || !window.URLSearchParams || !window.FormData) return; // post the old way
      event.preventDefault();
      var lists = boxes.filter(function (b) { return b.checked; }).map(function (b) { return b.dataset.list; });
      if (!lists.length) return say(form, messages.none);
      var data = new FormData(form);
      if (form.querySelector('.cf-turnstile') && !data.get('cf-turnstile-response')) return say(form, messages.wait);
      var button = form.querySelector('button[type=submit]');
      button.disabled = true;
      // The hub answers with a redirect we can't read across origins, so this can't
      // tell a typo'd address from a good one; the note says what to do if no email comes.
      fetch(form.action, { method: 'POST', mode: 'no-cors', body: new URLSearchParams(data) }).then(function () {
        var saved = { at: Date.now(), lists: lists };
        store.set(saved);
        forms.forEach(function (f) { done(f, saved); });
        var note = form.parentNode.querySelector('.nl-done');
        if (note) note.scrollIntoView({ block: 'nearest' });
      }, function () {
        button.disabled = false;
        say(form, messages.down);
        if (window.turnstile) window.turnstile.reset(form.querySelector('.cf-turnstile'));
      });
    });
  });
  var pending = store.get();
  if (pending) forms.forEach(function (f) { done(f, pending); });
  var result = messages[params0.get('m')];
  if (result && !pending) {
    forms.forEach(function (f) { say(f, result); });
    if (forms[0] && !location.hash) forms[0].scrollIntoView({ block: 'center' });
  }

  /* 3. home filters */
  var PAGE = 14;
  var pills = document.querySelector('[data-post-filters]');
  var grid = document.querySelector('[data-post-grid]');
  if (pills && grid) {
    var cells = Array.prototype.slice.call(grid.children);
    var more = document.querySelector('[data-post-more]');
    var empty = document.querySelector('[data-post-empty]');
    var hp = new URLSearchParams(location.search);
    var kind = hp.get('kind') || '';
    if (!pills.querySelector('button[data-kind="' + kind.replace(/[^a-z]/g, '') + '"]')) kind = '';
    var shown = Math.max(PAGE, Math.min(500, parseInt(hp.get('shown'), 10) || PAGE));
    var press = function () {
      pills.querySelectorAll('button[data-kind]').forEach(function (x) { x.setAttribute('aria-pressed', String(x.dataset.kind === kind)); });
    };
    var remember = function () {
      var next = new URLSearchParams(location.search);
      if (kind) next.set('kind', kind); else next.delete('kind');
      if (shown > PAGE) next.set('shown', String(shown)); else next.delete('shown');
      var query = next.toString();
      history.replaceState(history.state, '', location.pathname + (query ? '?' + query : '') + location.hash);
    };
    var draw = function () {
      var matches = cells.filter(function (c) { return !kind || c.dataset.kind === kind; });
      cells.forEach(function (c) { c.hidden = true; });
      matches.slice(0, shown).forEach(function (c) { c.hidden = false; });
      if (empty) empty.hidden = matches.length > 0;
      if (more) {
        more.hidden = matches.length <= shown;
        (more.querySelector('.btn-label') || more).textContent = 'Show ' + Math.min(PAGE, matches.length - shown) + ' more';
      }
    };
    pills.addEventListener('click', function (event) {
      var b = event.target.closest('button[data-kind]');
      if (!b) return;
      kind = b.dataset.kind;
      shown = PAGE;
      press();
      draw();
      remember();
    });
    if (more) more.addEventListener('click', function () { shown += PAGE; draw(); remember(); });
    pills.hidden = false;
    press();
    draw();
  }

  /* 4. archive */
  var form = document.querySelector('[data-ti-filters]');
  var list = document.querySelector('[data-ti-archive]');
  if (form && list) {
    var APAGE = 10;
    var count = document.querySelector('[data-ti-count]');
    var aempty = document.querySelector('[data-ti-empty]');
    var amore = document.querySelector('[data-ti-more]');
    var aclear = document.querySelector('[data-ti-clear]');
    var items = Array.prototype.slice.call(list.querySelectorAll('[data-archive-item]'));
    var ashown = APAGE;

    items.sort(function (a, b) { return b.dataset.date.localeCompare(a.dataset.date); }).forEach(function (i) { list.appendChild(i); });

    var params = new URLSearchParams(location.search);
    ['q', 'type', 'month'].forEach(function (name) {
      if (params.has(name) && form.elements[name]) form.elements[name].value = params.get(name);
    });

    var render = function () {
      var words = form.elements.q.value.toLowerCase().split(/\s+/).filter(Boolean);
      var type = form.elements.type.value;
      var month = form.elements.month.value;
      var matches = items.filter(function (item) {
        return (!type || item.dataset.kind === type) && (!month || item.dataset.month === month) &&
          words.every(function (w) { return item.dataset.search.indexOf(w) !== -1; });
      });
      items.forEach(function (i) { i.hidden = true; });
      matches.slice(0, ashown).forEach(function (i) { i.hidden = false; });
      var filtered = words.length || type || month;
      count.textContent = filtered
        ? matches.length + ' of ' + items.length + ' ' + (items.length === 1 ? 'item' : 'items') + ' match'
        : items.length + ' ' + (items.length === 1 ? 'item' : 'items') + ', newest first';
      aempty.hidden = matches.length > 0;
      if (aclear) aclear.hidden = !filtered;
      amore.hidden = matches.length <= ashown;
      (amore.querySelector('.btn-label') || amore).textContent = 'Show ' + Math.min(APAGE, matches.length - ashown) + ' more';

      var next = new URLSearchParams();
      if (words.length) next.set('q', form.elements.q.value.trim());
      if (type) next.set('type', type);
      if (month) next.set('month', month);
      var query = next.toString();
      history.replaceState(null, '', location.pathname + (query ? '?' + query : '') + location.hash);
    };
    var reset = function () { ashown = APAGE; render(); };
    form.addEventListener('input', reset);
    form.addEventListener('change', reset);
    form.addEventListener('submit', function (event) { event.preventDefault(); });
    amore.addEventListener('click', function () { ashown += APAGE; render(); });
    if (aclear) aclear.addEventListener('click', function () { form.reset(); reset(); form.elements.q.focus(); });
    form.hidden = false;
    render();
  }

  /* 7b. sandbox sample search */
  var sform = document.querySelector('[data-sb-filters]');
  if (sform) {
    var srows = Array.prototype.slice.call(document.querySelectorAll('[data-sb-row]'));
    var scount = document.querySelector('[data-sb-count]');
    var sclear = document.querySelector('[data-sb-clear]');
    var sempty = document.querySelector('[data-sb-empty]');
    var sparams = new URLSearchParams(location.search);
    ['q', 'family', 'guest', 'verdict'].forEach(function (name) {
      var field = sform.elements[name];
      if (sparams.has(name) && field) field.value = sparams.get(name);
      if (field && field.selectedIndex === -1) field.selectedIndex = 0; // a value the list does not have
    });
    var sdraw = function () {
      var words = sform.elements.q.value.toLowerCase().split(/\s+/).filter(Boolean);
      var family = sform.elements.family.value;
      var guest = sform.elements.guest.value;
      var verdict = sform.elements.verdict.value;
      var n = 0;
      srows.forEach(function (row) {
        var ok = (!family || row.dataset.family === family) && (!guest || row.dataset.guest === guest) && (!verdict || row.dataset.verdict === verdict) &&
          words.every(function (w) { return row.dataset.search.indexOf(w) !== -1; });
        row.hidden = !ok;
        if (ok) n++;
      });
      var filtered = words.length || family || guest || verdict;
      scount.textContent = filtered
        ? n + ' of ' + srows.length + (srows.length === 1 ? ' sample matches' : ' samples match')
        : srows.length + (srows.length === 1 ? ' sample' : ' samples') + ', newest first';
      sclear.hidden = !filtered;
      sempty.hidden = n > 0;
      var next = new URLSearchParams();
      if (words.length) next.set('q', sform.elements.q.value.trim());
      if (family) next.set('family', family);
      if (guest) next.set('guest', guest);
      if (verdict) next.set('verdict', verdict);
      var query = next.toString();
      history.replaceState(history.state, '', location.pathname + (query ? '?' + query : '') + location.hash);
    };
    sform.addEventListener('input', sdraw);
    sform.addEventListener('change', sdraw);
    sform.addEventListener('submit', function (event) { event.preventDefault(); });
    sclear.addEventListener('click', function () { sform.reset(); sdraw(); sform.elements.q.focus(); });
    sform.hidden = false;
    sdraw();
  }

  /* 7. detection search */
  var rform = document.querySelector('[data-rule-filters]');
  if (rform) {
    var rows = Array.prototype.slice.call(document.querySelectorAll('[data-rule-row]'));
    var rcount = document.querySelector('[data-rule-count]');
    var rrow = document.querySelector('[data-rule-count-row]');
    var rclear = document.querySelector('[data-rule-clear]');
    var rempty = document.querySelector('[data-rule-empty]');
    var rq = rform.elements.q;
    rq.value = new URLSearchParams(location.search).get('q') || '';
    var rdraw = function () {
      var words = rq.value.toLowerCase().split(/\s+/).filter(Boolean);
      var n = 0;
      rows.forEach(function (row) {
        var ok = words.every(function (w) { return row.dataset.search.indexOf(w) !== -1; });
        row.hidden = !ok;
        if (ok) n++;
      });
      rrow.hidden = !words.length;
      rclear.hidden = !words.length;
      rcount.textContent = n + ' of ' + rows.length + (rows.length === 1 ? ' rule matches' : ' rules match');
      rempty.hidden = n > 0;
      var next = new URLSearchParams(location.search);
      if (words.length) next.set('q', rq.value.trim()); else next.delete('q');
      var query = next.toString();
      history.replaceState(history.state, '', location.pathname + (query ? '?' + query : '') + location.hash);
    };
    rform.addEventListener('input', rdraw);
    rform.addEventListener('submit', function (event) { event.preventDefault(); });
    rclear.addEventListener('click', function () { rq.value = ''; rdraw(); rq.focus(); });
    rform.hidden = false;
    rdraw();
  }

  /* 15b. tabs: <nav data-tabs> of links to sections. Any link to something inside a hidden section opens it. */
  document.querySelectorAll('[data-tabs]').forEach(function (nav) {
    var tabs = Array.prototype.slice.call(nav.querySelectorAll('a[href^="#"]'));
    var panels = tabs.map(function (t) { return document.getElementById(t.hash.slice(1)); });
    if (!tabs.length || panels.indexOf(null) !== -1) return;
    function show(i) {
      tabs.forEach(function (t, n) {
        t.setAttribute('aria-selected', String(n === i));
        t.tabIndex = n === i ? 0 : -1;
        panels[n].hidden = n !== i;
      });
    }
    // The tab that holds what a hash points to, or -1.
    function holding(hash) {
      var target = null;
      try { target = hash.length > 1 ? document.getElementById(decodeURIComponent(hash.slice(1))) : null; } catch (e) { target = null; }
      return target ? panels.findIndex(function (p) { return p.contains(target); }) : -1;
    }
    function open(i, focus) {
      show(i);
      history.replaceState(null, '', tabs[i].hash);
      if (focus) tabs[i].focus();
    }
    nav.setAttribute('role', 'tablist');
    tabs.forEach(function (t, i) {
      t.id = t.id || 'tab-' + panels[i].id;
      t.setAttribute('role', 'tab');
      t.setAttribute('aria-controls', panels[i].id);
      panels[i].setAttribute('role', 'tabpanel');
      panels[i].setAttribute('aria-labelledby', t.id);
      panels[i].removeAttribute('aria-label');
      t.addEventListener('click', function (event) {
        if (event.ctrlKey || event.metaKey || event.shiftKey) return;
        event.preventDefault();
        open(i, true);
      });
    });
    nav.addEventListener('keydown', function (event) {
      var at = tabs.indexOf(document.activeElement);
      var to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: tabs.length - 1, ' ': at }[event.key];
      if (at === -1 || to === undefined || event.ctrlKey || event.metaKey || event.altKey) return;
      event.preventDefault();
      open((to + tabs.length) % tabs.length, true);
    });
    document.addEventListener('click', function (event) {
      var link = event.target.closest('a[href^="#"]');
      if (!link || nav.contains(link)) return;
      var i = holding(link.hash);
      if (i !== -1) show(i);
    });
    window.addEventListener('hashchange', function () {
      var i = holding(location.hash);
      if (location.hash.length < 2) show(0);   // Back to the page as it was opened
      if (i === -1) return;
      show(i);
      document.getElementById(decodeURIComponent(location.hash.slice(1))).scrollIntoView();
    });
    var first = holding(location.hash);
    show(first === -1 ? 0 : first);
    if (first !== -1 && location.hash !== tabs[first].hash) document.getElementById(decodeURIComponent(location.hash.slice(1))).scrollIntoView();
  });

  /* 5. table of contents */
  var toc = document.querySelector('.toc');
  if (toc && 'IntersectionObserver' in window) {
    var links = new Map();
    toc.querySelectorAll('a[href^="#"]').forEach(function (a) { links.set(a.hash.slice(1), a); });
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        links.forEach(function (a) { a.removeAttribute('aria-current'); });
        var a = links.get(entry.target.id);
        if (a) a.setAttribute('aria-current', 'true');
      });
    }, { rootMargin: '-20% 0px -70% 0px' });
    links.forEach(function (_, id) { var el = document.getElementById(id); if (el) observer.observe(el); });
  }

  /* 6. menu */
  var menu = document.querySelector('details.menu');
  if (menu) {
    var toggle = menu.querySelector('summary');
    // While it is open the page behind stays put and Tab stays inside the menu.
    menu.addEventListener('toggle', function () {
      document.documentElement.style.overflow = menu.open ? 'hidden' : '';
      if (!menu.open && menu.contains(document.activeElement)) toggle.focus();
    });
    document.addEventListener('keydown', function (event) {
      if (!menu.open) return;
      if (event.key === 'Escape') { menu.open = false; toggle.focus(); return; }
      if (event.key !== 'Tab') return;
      var items = Array.prototype.filter.call(menu.querySelectorAll('summary, a[href]'), function (el) { return el.offsetParent !== null; });
      var first = items[0];
      var last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) { last.focus(); event.preventDefault(); }
      else if (!event.shiftKey && document.activeElement === last) { first.focus(); event.preventDefault(); }
      else if (!menu.contains(document.activeElement)) { first.focus(); event.preventDefault(); }
    });
    menu.addEventListener('click', function (event) { if (event.target.closest('a')) menu.open = false; });
    // Back at desktop width the menu is hidden; don't leave the page locked.
    if (window.matchMedia) window.matchMedia('(min-width: 1280px)').addEventListener('change', function (q) { if (q.matches) menu.open = false; });
  }
})();

// 5. Stats count up from zero when they come into view (as on the old Threat
// Intelligence page). Screen readers get the final number from a hidden copy;
// the moving one is aria-hidden. Skipped for reduced motion.
(function () {
  var cells = Array.prototype.slice.call(document.querySelectorAll('.stats dt, .tile-value'));
  if (!cells.length || !('IntersectionObserver' in window)) return;
  if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  var format = new Intl.NumberFormat('en-US');
  var DURATION = 1400;
  var easeOut = function (t) { return 1 - Math.pow(1 - t, 4); };
  var run = function (el) {
    var target = Number(el.getAttribute('data-target'));
    var shown = el.querySelector('[data-count]');
    var start = performance.now();
    var step = function (now) {
      var t = Math.min(1, (now - start) / DURATION);
      shown.textContent = format.format(Math.round(target * easeOut(t)));
      if (t < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  };
  var observer = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (!entry.isIntersecting) return;
      observer.unobserve(entry.target);
      run(entry.target);
    });
  }, { threshold: 0.6 });
  cells.forEach(function (el) {
    if (el.children.length) return;
    var final = el.textContent.trim();
    if (!/^\d[\d,]*$/.test(final)) return;
    el.setAttribute('data-target', final.replace(/,/g, ''));
    el.textContent = '';
    var hidden = document.createElement('span');
    hidden.className = 'sr-only';
    hidden.textContent = final;
    var moving = document.createElement('span');
    moving.setAttribute('aria-hidden', 'true');
    moving.setAttribute('data-count', '');
    moving.textContent = '0';
    el.appendChild(hidden);
    el.appendChild(moving);
    observer.observe(el);
  });
})();

/* 7. member cards */
(function () {
  'use strict';

  var names = Array.prototype.slice.call(document.querySelectorAll('.person[data-author]'));
  if (!names.length || !window.fetch) return;
  var cache = {};
  var card = null;
  var owner = null;
  var hideTimer;
  var quiet = null; // a name given focus back by Escape, which must not reopen its card

  function load(el) {
    var key = el.dataset.hub + '|' + el.dataset.author;
    if (!cache[key]) {
      cache[key] = fetch(el.dataset.hub + '/api/public/authors/' + encodeURIComponent(el.dataset.author), { credentials: 'omit' })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) { return d && typeof d.name === 'string' && d.name ? d : null; })
        .catch(function () { return null; });
    }
    return cache[key];
  }

  // The bio is Markdown; it is shown as plain text (no markup is ever parsed), shortened.
  function plain(md, max) {
    var t = String(md || '')
      .replace(/```[\s\S]*?```/g, ' ')
      .replace(/!\[[^\]]*\]\([^)]*\)/g, ' ')
      .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
      .replace(/<[^>]*>/g, ' ')
      .replace(/^\s{0,3}(#{1,6}|>|[-*+]|\d+[.)])\s+/gm, '')
      .replace(/(\*\*|__|~~|\*|_|`)(\S(?:[\s\S]*?\S)?)\1/g, '$2')
      .replace(/\s+/g, ' ')
      .trim();
    if (t.length <= max) return t;
    return t.slice(0, max - 1).replace(/\s+\S*$/, '') + '\u2026';
  }

  function add(parent, tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    parent.appendChild(node);
    return node;
  }

  function build(data, hub) {
    var root = document.createElement('div');
    root.className = 'member-card';
    root.id = 'member-card';
    // A disclosure, not a tooltip: it holds links the keyboard can reach.
    root.setAttribute('role', 'group');
    root.setAttribute('aria-label', data.name);

    var head = add(root, 'div', 'member-card-head');
    var avatar = typeof data.avatarUrl === 'string' && /^\/[^/]/.test(data.avatarUrl) ? hub + data.avatarUrl : null;
    if (avatar) {
      var img = add(head, 'img', 'member-card-avatar');
      img.src = avatar;
      img.alt = '';
      img.width = 48;
      img.height = 48;
    } else {
      add(head, 'span', 'member-card-avatar member-card-initial', data.name.trim().charAt(0).toUpperCase()).setAttribute('aria-hidden', 'true');
    }
    var who = add(head, 'div', 'member-card-who');
    add(who, 'strong', 'member-card-name', data.name);
    var sub = [data.title, data.pronouns].filter(function (x) { return typeof x === 'string' && x; });
    if (sub.length) add(who, 'span', 'member-card-sub', sub.join(', '));

    if (typeof data.headline === 'string' && data.headline) add(root, 'p', 'member-card-headline', plain(data.headline, 140));
    var bio = plain(data.bio, 240);
    if (bio) add(root, 'p', 'member-card-bio', bio);

    var links = (Array.isArray(data.links) ? data.links : []).filter(function (l) {
      return l && typeof l.url === 'string' && /^https:\/\/[^\s"'<>]+$/i.test(l.url) && typeof l.label === 'string' && l.label;
    });
    if (links.length) {
      var ul = add(root, 'ul', 'member-card-links');
      links.slice(0, 6).forEach(function (l) {
        var a = add(add(ul, 'li'), 'a', 'text-link', l.label);
        a.href = l.url;
        a.rel = 'noopener noreferrer';
        a.target = '_blank';
      });
    }
    return root;
  }

  function place(el) {
    var r = el.getBoundingClientRect();
    var w = card.offsetWidth;
    var h = card.offsetHeight;
    var left = Math.max(8, Math.min(window.innerWidth - w - 8, r.left));
    var below = r.bottom + 8;
    var top = below + h > window.innerHeight && r.top > h + 16 ? r.top - h - 8 : below;
    card.style.left = left + window.scrollX + 'px';
    card.style.top = top + window.scrollY + 'px';
  }

  function hide() {
    clearTimeout(hideTimer);
    if (owner) {
      owner.setAttribute('aria-expanded', 'false');
      owner.removeAttribute('aria-controls');
      owner.classList.remove('person-open');
    }
    if (card && card.parentNode) card.parentNode.removeChild(card);
    card = owner = null;
  }

  // Leaving a name or its card hides the card soon after, unless a click or tap opened it.
  function later() {
    clearTimeout(hideTimer);
    if (owner && owner.classList.contains('person-open')) return;
    hideTimer = setTimeout(hide, 150);
  }

  function show(el) {
    clearTimeout(hideTimer);
    if (owner === el) return;
    load(el).then(function (data) {
      // Skip if the reader moved on while the card loaded.
      if (!data || !el.matches(':hover, :focus, .person-open')) return;
      hide();
      card = build(data, el.dataset.hub);
      card.addEventListener('pointerenter', function () { clearTimeout(hideTimer); });
      card.addEventListener('pointerleave', later);
      card.addEventListener('focusin', function () { clearTimeout(hideTimer); });
      card.addEventListener('focusout', function (e) { if (!inside(e.relatedTarget)) later(); });
      card.addEventListener('keydown', cardKey);
      document.body.appendChild(card);
      owner = el;
      el.setAttribute('aria-expanded', 'true');
      el.setAttribute('aria-controls', 'member-card');
      place(el);
    });
  }

  // Focus within the open card or on its name.
  function inside(node) {
    return !!node && ((card && card.contains(node)) || (owner && owner.contains(node)));
  }

  function cardLinks() {
    return card ? Array.prototype.slice.call(card.querySelectorAll('a[href]')) : [];
  }

  // Everything the keyboard can reach on the page, in order, outside the card.
  function tabbables() {
    return Array.prototype.slice.call(document.querySelectorAll('a[href], button, input, select, textarea, summary, [tabindex]'))
      .filter(function (n) {
        return n.tabIndex >= 0 && !n.disabled && !(card && card.contains(n)) && n.getClientRects().length > 0;
      });
  }

  // The card lives at the end of the page so nothing clips it, so Tab is steered: from its
  // name into its links, and from its last link on to whatever follows the name.
  function cardKey(e) {
    if (e.key !== 'Tab' || !owner) return;
    var links = cardLinks();
    var i = links.indexOf(document.activeElement);
    if (e.shiftKey && i <= 0) {
      e.preventDefault();
      owner.focus();
    } else if (!e.shiftKey && i === links.length - 1) {
      e.preventDefault();
      var all = tabbables();
      var next = all[all.indexOf(owner) + 1];
      hide();
      if (next) next.focus();
    }
  }

  function toggle(el) {
    // A tap, click, Enter or Space opens the card and a second one closes it.
    if (owner === el && el.classList.contains('person-open')) { hide(); return; }
    el.classList.add('person-open');
    show(el);
  }

  names.forEach(function (el) {
    el.addEventListener('pointerenter', function (e) { if (e.pointerType !== 'touch') show(el); });
    el.addEventListener('pointerleave', later);
    el.setAttribute('role', 'button');
    el.setAttribute('aria-expanded', 'false');
    el.addEventListener('focus', function () {
      if (quiet === el) { quiet = null; return; }
      show(el);
    });
    el.addEventListener('blur', function (e) { if (!inside(e.relatedTarget)) later(); });
    el.addEventListener('click', function (e) {
      // Names sit inside cards whose whole area is a link; a tap on the name is for the name.
      e.preventDefault();
      e.stopPropagation();
      toggle(el);
    });
    el.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        e.stopPropagation();
        toggle(el);
      } else if (e.key === 'Tab' && !e.shiftKey && owner === el && card) {
        // Tab from an open name goes into its card's links first.
        var links = cardLinks();
        if (links.length) {
          e.preventDefault();
          clearTimeout(hideTimer);
          links[0].focus();
        }
      }
    });
    // A name with no public profile (or no answer from the hub) stays plain text.
    load(el).then(function (data) {
      if (data) return;
      el.removeAttribute('tabindex');
      el.removeAttribute('role');
      el.removeAttribute('aria-expanded');
      el.classList.remove('person');
      el.classList.add('person-plain');
    });
  });

  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape' || !card) return;
    var back = card.contains(document.activeElement) ? owner : null;
    hide();
    if (back) { quiet = back; back.focus(); }
  });
  document.addEventListener('pointerdown', function (e) {
    if (card && !card.contains(e.target) && !(owner && owner.contains(e.target))) hide();
  });
  window.addEventListener('scroll', function () { if (owner && card) place(owner); }, { passive: true });
  window.addEventListener('resize', function () { if (owner && card) place(owner); });
})();

/* 9. list filter */
(function () {
  'use strict';

  var form = document.querySelector('form[data-list-filter]');
  var body = document.querySelector('[data-list]');
  if (!form || !body) return;
  var count = document.querySelector('[data-list-count]');
  var empty = document.querySelector('[data-list-empty]');
  var rows = Array.prototype.slice.call(body.children);
  var controls = Array.prototype.filter.call(form.elements, function (el) { return el.name; });

  // Values come back from the URL only when the form offers them.
  var params = new URLSearchParams(location.search);
  controls.forEach(function (el) {
    if (!params.has(el.name)) return;
    var v = params.get(el.name);
    if (el.tagName !== 'SELECT' || Array.prototype.some.call(el.options, function (o) { return o.value === v; })) el.value = v;
  });

  var tokens = function (row, name) { return (row.getAttribute('data-' + name) || '').split(' '); };

  var render = function () {
    var words = '';
    var filters = [];
    var sort = null;
    controls.forEach(function (el) {
      if (el.name === 'q') words = el.value.toLowerCase().trim();
      else if (el.name === 'sort') sort = el.value;
      else if (el.value) filters.push([el.name, el.value]);
    });
    var parts = words.split(/\s+/).filter(Boolean);
    var shown = 0;
    rows.forEach(function (row) {
      var search = row.getAttribute('data-search') || '';
      var ok = parts.every(function (w) { return search.indexOf(w) !== -1; }) &&
        filters.every(function (f) { return tokens(row, f[0]).indexOf(f[1]) !== -1; });
      row.hidden = !ok;
      if (ok) shown++;
    });
    if (sort) {
      var key = 'data-sort-' + sort;
      var byName = function (a, b) { return (a.getAttribute('data-sort-name') || '').localeCompare(b.getAttribute('data-sort-name') || ''); };
      rows.slice().sort(function (a, b) {
        if (sort === 'name') return byName(a, b);
        return (Number(b.getAttribute(key)) || 0) - (Number(a.getAttribute(key)) || 0) || byName(a, b);
      }).forEach(function (row) { body.appendChild(row); });
    }
    if (count) {
      var noun = function (n) { return n === 1 ? count.getAttribute('data-one') : count.getAttribute('data-many'); };
      count.textContent = shown === rows.length ? rows.length + ' ' + noun(rows.length) : shown + ' of ' + rows.length + ' ' + noun(rows.length) + ' match';
    }
    if (empty) empty.hidden = shown > 0;

    var next = new URLSearchParams();
    controls.forEach(function (el) {
      var first = el.tagName === 'SELECT' && el.options.length ? el.options[0].value : '';
      if (el.value.trim() && el.value !== first) next.set(el.name, el.value.trim());
    });
    var query = next.toString();
    history.replaceState(null, '', location.pathname + (query ? '?' + query : '') + location.hash);
  };
  form.addEventListener('input', render);
  form.addEventListener('change', render);
  form.addEventListener('submit', function (event) { event.preventDefault(); });
  form.hidden = false;
  render();
})();

/* 10. metric switch */
(function () {
  'use strict';

  document.querySelectorAll('[data-metric-switch]').forEach(function (sw) {
    var buttons = Array.prototype.slice.call(sw.querySelectorAll('button[data-value]'));
    buttons.forEach(function (b) {
      b.addEventListener('click', function () {
        var target = document.getElementById(b.getAttribute('aria-controls'));
        if (target) target.setAttribute('data-metric', b.getAttribute('data-value'));
        buttons.forEach(function (x) { x.setAttribute('aria-pressed', String(x === b)); });
      });
    });
    sw.hidden = false;
  });
})();

/* 11. "⋯" menu */
(function () {
  'use strict';

  var menus = Array.prototype.slice.call(document.querySelectorAll('details.more-menu'));
  if (!menus.length) return;
  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape') return;
    menus.forEach(function (m) {
      if (!m.open) return;
      m.open = false;
      m.querySelector('summary').focus();
    });
  });
  document.addEventListener('click', function (event) {
    menus.forEach(function (m) { if (m.open && !m.contains(event.target)) m.open = false; });
  });
  if (navigator.clipboard) {
    document.querySelectorAll('[data-copy-url]').forEach(function (b) {
      b.hidden = false;
      b.addEventListener('click', function () {
        var label = b.textContent;
        navigator.clipboard.writeText(location.href).then(function () {
          b.textContent = 'Link copied';
          setTimeout(function () { b.textContent = label; }, 1500);
        });
      });
    });
  }
  // A menu starts hidden when all it holds is script-only buttons; it shows once one is shown.
  menus.forEach(function (m) {
    if (Array.prototype.some.call(m.querySelectorAll('.more-link'), function (b) { return !b.hidden; })) m.hidden = false;
  });
})();

/* 12. long tables: the first rows, then more when someone asks.
   Works with the list filter (9): it hides rows that don't match; this
   clips what is left to the first rows and offers "Show more" and "Show all".
   Without JS every row shows. The KEV table pages itself (intel.js). */
(function () {
  'use strict';

  var FIRST = 10;
  var STEP = 25;
  var form = document.querySelector('form[data-list-filter]');

  document.querySelectorAll('table.machines > tbody').forEach(function (body) {
    if (body.hasAttribute('data-kev-rows') || body.hasAttribute('data-all-rows') || body.children.length <= FIRST + 5) return;
    var wrap = body.closest('.table-wrap') || body.parentNode;
    var limit = FIRST;
    var bar = document.createElement('p');
    bar.className = 'table-more';
    var button = function (text) {
      var b = document.createElement('button');
      b.type = 'button';
      b.className = 'btn btn-ghost btn-small';
      b.textContent = text;
      bar.appendChild(b);
      return b;
    };
    var more = button('Show more');
    var all = button('Show all');
    var fewer = button('Show fewer');
    var note = document.createElement('span');
    note.className = 'table-more-count';
    bar.insertBefore(note, more);
    wrap.parentNode.insertBefore(bar, wrap.nextSibling);

    var draw = function () {
      var rows = Array.prototype.filter.call(body.children, function (r) { return !r.hidden; });
      Array.prototype.forEach.call(body.children, function (r) { r.classList.remove('clipped'); });
      rows.forEach(function (r, i) { if (i >= limit) r.classList.add('clipped'); });
      var left = rows.length - Math.min(limit, rows.length);
      note.textContent = 'Showing ' + Math.min(limit, rows.length) + ' of ' + rows.length;
      more.textContent = 'Show ' + Math.min(STEP, left) + ' more';
      more.hidden = left <= 0;
      all.textContent = 'Show all ' + rows.length;
      all.hidden = left <= STEP;
      fewer.hidden = left > 0 || rows.length <= FIRST;
      bar.hidden = rows.length <= FIRST;
    };
    more.addEventListener('click', function () { limit += STEP; draw(); });
    all.addEventListener('click', function () { limit = Infinity; draw(); });
    fewer.addEventListener('click', function () {
      limit = FIRST;
      draw();
      if (wrap.getBoundingClientRect().top < 0) wrap.scrollIntoView({ block: 'start' });
    });
    if (form && body.hasAttribute('data-list')) {
      var reset = function () { limit = FIRST; draw(); };
      form.addEventListener('input', reset);
      form.addEventListener('change', reset);
    }
    draw();
  });
})();

// 13. Bar charts: the day and its value above the bar in view.
(function () {
  document.querySelectorAll('[data-chart]').forEach(function (chart) {
    var plot = chart.querySelector('.chart-plot');
    var days = Array.prototype.slice.call(chart.querySelectorAll('.chart-day'));
    if (!plot || !days.length) return;
    var tip = document.createElement('div');
    var value = document.createElement('strong');
    var label = document.createElement('span');
    var at = -1;
    tip.className = 'chart-tip';
    tip.hidden = true;
    tip.setAttribute('aria-hidden', 'true');
    tip.appendChild(value);
    tip.appendChild(label);
    plot.parentNode.insertBefore(tip, plot.nextSibling);
    // A slider, so screen readers pass the arrow keys on and read each day out.
    plot.tabIndex = 0;
    plot.setAttribute('role', 'slider');
    plot.setAttribute('aria-readonly', 'true');
    plot.setAttribute('aria-valuemin', '0');
    plot.setAttribute('aria-valuemax', String(days.length - 1));
    plot.setAttribute('aria-valuenow', String(days.length - 1));
    plot.setAttribute('aria-valuetext', days[days.length - 1].getAttribute('data-day') + ', ' + days[days.length - 1].getAttribute('data-value'));
    var show = function (i) {
      if (i === at) return;
      if (at >= 0) days[at].classList.remove('is-on');
      at = i;
      tip.hidden = i < 0;
      if (i < 0) return;
      days[i].classList.add('is-on');
      value.textContent = days[i].getAttribute('data-value');
      label.textContent = days[i].getAttribute('data-day');
      plot.setAttribute('aria-valuenow', String(i));
      plot.setAttribute('aria-valuetext', label.textContent + ', ' + value.textContent);
      // Centred over its bar, but never past the chart's edges.
      var half = tip.offsetWidth / 2;
      var x = plot.offsetLeft + days[i].offsetLeft + days[i].offsetWidth / 2;
      tip.style.left = Math.max(half, Math.min(chart.clientWidth - half, x)) + 'px';
      var bar = days[i].querySelector('.chart-bar');
      tip.style.top = (plot.offsetTop + bar.offsetTop - tip.offsetHeight - 6) + 'px';
    };
    var pick = function (event) {
      var box = plot.getBoundingClientRect();
      var i = Math.floor(((event.clientX - box.left) / box.width) * days.length);
      show(Math.max(0, Math.min(days.length - 1, i)));
    };
    plot.addEventListener('pointermove', pick);
    plot.addEventListener('pointerdown', pick);
    plot.addEventListener('pointerleave', function (event) { if (event.pointerType === 'mouse') show(-1); });
    plot.addEventListener('focus', function () { if (at < 0) show(days.length - 1); });
    plot.addEventListener('blur', function () { show(-1); });
    window.addEventListener('resize', function () { show(-1); });
    document.addEventListener('pointerdown', function (event) { if (!plot.contains(event.target)) show(-1); });
    plot.addEventListener('keydown', function (event) {
      if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
      var last = days.length - 1;
      var on = Math.min(last, at + 1);
      var back = at < 0 ? last : Math.max(0, at - 1);
      var next = { ArrowRight: on, ArrowUp: on, ArrowLeft: back, ArrowDown: back, Home: 0, End: last, Escape: -1 }[event.key];
      if (next === undefined || (next < 0 && at < 0)) return;
      event.preventDefault();
      show(next);
    });
  });
})();

// 14. Timelines: each step's dot, line and text appear in turn once it is in view. One already on
// screen at load is left alone, and so is everything for people who prefer less motion.
(function () {
  if (!('IntersectionObserver' in window)) return;
  if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  document.querySelectorAll('.timeline').forEach(function (list) {
    if (list.getBoundingClientRect().top < window.innerHeight) return;
    var GAP = 350;
    var next = 0;
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        observer.unobserve(entry.target);
        // Steps side by side arrive together, so they take turns.
        var now = Date.now();
        next = Math.max(now, next);
        setTimeout(function () { entry.target.classList.add('is-in'); }, next - now);
        next += GAP;
      });
    }, { rootMargin: '0px 0px -12% 0px' });
    list.classList.add('is-waiting');
    Array.prototype.forEach.call(list.children, function (step) { observer.observe(step); });
  });
})();

// 15. Bar charts: the bars grow up from the axis, left to right, the first time a chart comes
// into view, on load as well. Nothing moves for people who prefer less motion.
(function () {
  if (!('IntersectionObserver' in window)) return;
  if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  var charts = document.querySelectorAll('[data-chart]');
  if (!charts.length) return;
  var observer = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (!entry.isIntersecting) return;
      observer.unobserve(entry.target);
      entry.target.classList.replace('is-waiting', 'is-growing');
    });
  }, { rootMargin: '0px 0px -10% 0px' });
  charts.forEach(function (chart) {
    var bars = chart.querySelectorAll('.chart-bar');
    // The whole sweep takes about half a second however many days there are.
    var step = Math.min(30, 500 / Math.max(1, bars.length));
    Array.prototype.forEach.call(bars, function (bar, i) { bar.style.setProperty('--grow-delay', Math.round(i * step) + 'ms'); });
    chart.classList.add('is-waiting');
    observer.observe(chart);
  });
})();

/* 16. the top bar's Resources menu, as on the main site (dsuyu1/visi jekyll/assets/nav-menu.js):
   the button toggles its panel, a mouse opens it on hover, and Escape, a click elsewhere or
   focus leaving closes it. */
(function () {
  'use strict';

  var hoverable = window.matchMedia('(hover: hover) and (pointer: fine)');

  document.querySelectorAll('[data-nav-menu]').forEach(function (nav) {
    var button = nav.querySelector('.nav-trigger');
    var panel = nav.querySelector('.nav-panel');
    var closeTimer = 0;
    var hoverOpenedAt = 0;
    var isOpen = function () { return !panel.hidden; };
    var setOpen = function (open) {
      clearTimeout(closeTimer);
      button.setAttribute('aria-expanded', String(open));
      panel.hidden = !open;
    };
    var byMouse = function (event) { return event.pointerType === 'mouse' && hoverable.matches; };

    // A click right after hover opened the panel would otherwise shut it again.
    button.addEventListener('click', function () { if (Date.now() - hoverOpenedAt >= 500) setOpen(!isOpen()); });
    nav.addEventListener('pointerenter', function (event) {
      if (!byMouse(event)) return;
      if (!isOpen()) hoverOpenedAt = Date.now();
      setOpen(true);
    });
    nav.addEventListener('pointerleave', function (event) {
      if (byMouse(event)) closeTimer = setTimeout(function () { setOpen(false); }, 180);
    });
    nav.addEventListener('keydown', function (event) {
      if (event.key !== 'Escape' || !isOpen()) return;
      setOpen(false);
      button.focus();
    });
    nav.addEventListener('focusout', function (event) { if (!nav.contains(event.relatedTarget)) setOpen(false); });
    document.addEventListener('click', function (event) { if (isOpen() && !nav.contains(event.target)) setOpen(false); });
  });
})();

/* 17. GitHub previews: a card over any link to a pull request, issue or commit. The build writes what it
   shows (tools/previews.mjs), so no visitor's browser calls GitHub. Without an entry the link stays a link. */
(function () {
  'use strict';

  if (!window.fetch || !document.currentScript) return;
  var FILE = new URL('github.json', document.currentScript.src).href;
  // The same pattern as tools/previews.mjs.
  var LINK = /^https:\/\/github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+)\/(?:(pull|issues)\/(\d+)|(commit)\/([0-9a-f]{7,40}))(?:[/?#].*)?$/;
  var WORD = { merged: 'Merged', open: 'Open', closed: 'Closed', draft: 'Draft', 'issue-open': 'Open', 'issue-closed': 'Closed' };
  var TONE = { merged: 'ok', open: 'wait', draft: 'wait', 'issue-open': 'wait' };
  var SVG = 'http://www.w3.org/2000/svg';
  var data = null;
  var card = null;
  var link = null; // the link the card is for, or is about to be for
  var over = false; // the pointer is on that link or its card
  var timer;

  function load() {
    if (!data) {
      data = fetch(FILE).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) { return d && d.items && d.icons ? d : null; }).catch(function () { return null; });
    }
    return data;
  }

  function add(parent, tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    parent.appendChild(node);
    return node;
  }

  function day(v) {
    var d = new Date(v);
    return v && !isNaN(d) ? d.toLocaleDateString('en-US', { timeZone: 'UTC', month: 'short', day: 'numeric', year: 'numeric' }) : '';
  }

  function plural(n, word) { return n.toLocaleString('en-US') + ' ' + word + (n === 1 ? '' : 's'); }

  function build(p, icons) {
    var root = document.createElement('div');
    root.className = 'member-card gh-card';
    root.id = 'gh-card';
    root.setAttribute('role', 'tooltip');

    var top = add(root, 'div', 'gh-card-top');
    add(top, 'span', 'gh-card-repo', p.repo);
    if (WORD[p.state]) {
      var pill = add(top, 'span', 'pill', WORD[p.state]);
      pill.dataset.tone = TONE[p.state] || 'off';
    }

    var title = add(root, 'p', 'gh-card-title');
    var svg = document.createElementNS(SVG, 'svg');
    var path = document.createElementNS(SVG, 'path');
    svg.setAttribute('viewBox', '0 0 16 16');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('class', 'gh-icon');
    svg.dataset.tone = TONE[p.state] || 'off';
    path.setAttribute('d', icons[p.state] || '');
    svg.appendChild(path);
    title.appendChild(svg);
    var words = add(title, 'span', '', p.title + ' ');
    add(words, 'span', 'gh-card-id', p.kind === 'commit' ? p.id : '#' + p.id);

    if (p.text) add(root, 'p', 'member-card-bio', p.text);

    var foot = add(root, 'p', 'gh-card-foot');
    var when = day(p.date);
    var ended = p.state !== 'open' && p.state !== 'draft' && p.state !== 'issue-open' ? day(p.ended) : '';
    add(foot, 'span', '', (p.kind === 'commit' ? 'Committed' : 'Opened') + (when ? ' ' + when : '') + (p.author ? ' by ' + p.author : ''));
    if (ended) add(foot, 'span', '', WORD[p.state] + ' ' + ended);
    if (typeof p.added === 'number' && typeof p.removed === 'number') add(foot, 'span', 'num', '+' + p.added.toLocaleString('en-US') + ' \u2212' + p.removed.toLocaleString('en-US') + (p.files ? ' in ' + plural(p.files, 'file') : ''));
    if (p.comments) add(foot, 'span', '', plural(p.comments, 'comment'));
    return root;
  }

  function place() {
    // A link can wrap: hang the card from its first line, or stand it on it near the bottom of the window.
    var r = link.getClientRects()[0];
    if (!r) { hide(); return; }
    var all = link.getBoundingClientRect();
    var h = card.offsetHeight;
    var below = all.bottom + 8;
    var top = below + h > window.innerHeight && all.top > h + 16 ? all.top - h - 8 : below;
    card.style.left = Math.max(8, Math.min(document.documentElement.clientWidth - card.offsetWidth - 8, r.left)) + window.scrollX + 'px';
    card.style.top = top + window.scrollY + 'px';
  }

  function hide() {
    clearTimeout(timer);
    if (link) link.removeAttribute('aria-describedby');
    if (card) card.remove();
    card = link = null;
    over = false;
  }

  // The card stays while the pointer is on it or its link, and while the keyboard is on the link.
  function later() {
    clearTimeout(timer);
    timer = setTimeout(function () {
      if (!over && !(link && link.matches(':focus-visible'))) hide();
    }, 150);
  }

  function leave() {
    over = false;
    later();
  }

  function show(el, key, wait) {
    clearTimeout(timer);
    if (link === el && card) return;
    hide();
    link = el;
    timer = setTimeout(function () {
      load().then(function (d) {
        if (link !== el || card || !d || !Object.prototype.hasOwnProperty.call(d.items, key)) return;
        card = build(d.items[key], d.icons);
        // The pointer may move onto the card, to read or select its text.
        card.addEventListener('pointerenter', function () { over = true; clearTimeout(timer); });
        card.addEventListener('pointerleave', leave);
        document.body.appendChild(card);
        el.setAttribute('aria-describedby', 'gh-card');
        place();
      });
    }, wait);
  }

  function find(target) {
    var el = target.closest ? target.closest('a[href^="https://github.com/"]') : null;
    var m = el && LINK.exec(el.href);
    return m ? { el: el, key: m[1] + '/' + m[2] + '/' + (m[3] || m[5]) + '/' + (m[4] || m[6]) } : null;
  }

  // A tap follows the link, so touch gets no card.
  document.addEventListener('pointerover', function (e) {
    var hit = e.pointerType === 'touch' ? null : find(e.target);
    if (!hit) return;
    show(hit.el, hit.key, 120);
    over = true;
  });
  document.addEventListener('pointerout', function (e) {
    if (link && link.contains(e.target) && !link.contains(e.relatedTarget)) leave();
  });
  document.addEventListener('focusin', function (e) {
    var hit = find(e.target);
    if (hit && hit.el.matches(':focus-visible')) show(hit.el, hit.key, 0);
  });
  document.addEventListener('focusout', function (e) { if (link && link === e.target) later(); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') hide(); });
  window.addEventListener('resize', hide);
  // The browser may keep this page for the Back button, as it looks now.
  window.addEventListener('pagehide', hide);
})();

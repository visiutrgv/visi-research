// Progressive enhancement only: every page works without this file.
// 1. Copy buttons: <button data-copy="id"> copies the text of element #id.
// 2. Email sign-up: ?list=weekly or ?list=daily preselects that list; the form is
//    sent in the background and a "check your inbox" note stays in its place (also
//    after a reload). Without this file the form posts to the hub as usual, and the
//    hub sends people back with ?m=<result>, which is shown too.
// 3. Home: filter the posts by kind, a page at a time (?kind=&shown=, so Back restores both).
// 4. Threat Intelligence archive: search and filter (?q=&type=&month=), a page at a time.
// 7. Detections: search the rules by title, platform or ATT&CK technique (?q=).
// 5. "On this page": mark the section in view.
// 6. The mobile menu closes on Escape and when a link in it is followed; while open it keeps focus and stops the page scrolling.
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
      var label = button.textContent;
      navigator.clipboard.writeText(source.textContent).then(function () {
        button.textContent = 'Copied';
        setTimeout(function () { button.textContent = label; }, 1500);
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
    var APAGE = 20;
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

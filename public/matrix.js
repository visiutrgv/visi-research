// The ATT&CK matrix page, ES5: a scroll bar above the matrix, dragging it like a map, and
// the expanded view.
// Without this script the matrix still scrolls in its box.
(function () {
  'use strict';

  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var div = function (cls) {
    var e = document.createElement('div');
    if (cls) e.className = cls;
    return e;
  };
  var view = $('[data-mx-view]');
  var scroller = $('[data-mx-scroll]');
  if (!view || !scroller) return;

  // The bar above. It is drawn here, not a second native one: some browsers hide those until
  // they move. Keyboards and screen readers have the matrix itself, so it is hidden from them.
  var bar = div('mx-bar');
  var track = div('mx-track');
  var thumb = div('mx-thumb');
  var at = 0; // the last sideways position seen; a closed dialog has none to read
  var x = 0; // how far along the track the thumb is
  var held = null; // during a drag: the pointer position that puts the thumb at the start
  bar.setAttribute('aria-hidden', 'true');
  bar.hidden = true;
  track.appendChild(thumb);
  bar.appendChild(track);
  view.insertBefore(bar, scroller);
  var room = function () { return scroller.scrollWidth - scroller.clientWidth; };
  var draw = function () {
    if (!scroller.clientWidth) return;
    at = scroller.scrollLeft;
    bar.hidden = !(room() > 1);
    if (bar.hidden) return;
    track.style.width = scroller.clientWidth + 2 + 'px'; // as long as the bar below, its border included
    var width = Math.max(40, track.clientWidth * scroller.clientWidth / scroller.scrollWidth);
    thumb.style.width = width + 'px';
    x = (track.clientWidth - width) * at / room();
    thumb.style.transform = 'translateX(' + x + 'px)';
  };
  var drag = function (event) {
    var free = track.clientWidth - thumb.getBoundingClientRect().width;
    if (free > 0) scroller.scrollLeft = (event.clientX - held) / free * room();
  };
  var drop = function () {
    held = null;
    thumb.removeAttribute('data-held');
  };
  // A press on the thumb holds it there; a press beside it brings its middle to the pointer.
  bar.addEventListener('pointerdown', function (event) {
    if (event.button) return;
    var r = thumb.getBoundingClientRect();
    held = r.left - x + (event.clientX >= r.left && event.clientX <= r.right ? event.clientX - r.left : r.width / 2);
    thumb.setAttribute('data-held', '');
    if (bar.setPointerCapture) bar.setPointerCapture(event.pointerId);
    event.preventDefault();
    drag(event);
  });
  bar.addEventListener('pointermove', function (event) { if (held !== null) drag(event); });
  ['pointerup', 'pointercancel', 'lostpointercapture'].forEach(function (type) { bar.addEventListener(type, drop); });
  scroller.addEventListener('scroll', draw);
  draw();
  if (window.ResizeObserver) new ResizeObserver(draw).observe(scroller);
  else window.addEventListener('resize', draw);

  // Dragging the matrix with the mouse moves it, like a map. A plain click still opens what is
  // under it, and touch screens already do this themselves.
  var pan = null;
  var panned = false; // the click that ends a drag opens nothing
  // What moves up and down: the matrix's box or the whole view when expanded, else the page.
  var tall = function () {
    var box = scroller.closest('dialog');
    if (!box) return null;
    return scroller.scrollHeight > scroller.clientHeight + 1 ? scroller : box;
  };
  var letGo = function () {
    if (pan && pan.moving) {
      panned = true;
      setTimeout(function () { panned = false; }, 0);
    }
    pan = null;
    scroller.removeAttribute('data-panning');
  };
  scroller.addEventListener('pointerdown', function (event) {
    // The box itself is hit only on its own scroll bars.
    if (event.button || event.pointerType !== 'mouse' || event.target === scroller) return;
    var box = tall();
    pan = { x: event.clientX, y: event.clientY, left: scroller.scrollLeft, box: box, top: box ? box.scrollTop : window.pageYOffset, moving: false };
  });
  scroller.addEventListener('pointermove', function (event) {
    if (!pan) return;
    if (!(event.buttons & 1)) { letGo(); return; }
    var dx = event.clientX - pan.x;
    var dy = event.clientY - pan.y;
    if (!pan.moving) {
      if (Math.abs(dx) < 5 && Math.abs(dy) < 5) return;
      pan.moving = true;
      scroller.setAttribute('data-panning', '');
      if (scroller.setPointerCapture) scroller.setPointerCapture(event.pointerId);
    }
    scroller.scrollLeft = pan.left - dx;
    if (pan.box) pan.box.scrollTop = pan.top - dy;
    else window.scrollTo(window.pageXOffset, pan.top - dy);
  });
  ['pointerup', 'pointercancel', 'lostpointercapture'].forEach(function (type) { scroller.addEventListener(type, letGo); });
  // The browser's own drag of a link or of selected text would take over.
  ['dragstart', 'selectstart'].forEach(function (type) {
    scroller.addEventListener(type, function (event) { if (pan) event.preventDefault(); });
  });
  scroller.addEventListener('click', function (event) {
    if (!panned) return;
    event.preventDefault();
    event.stopPropagation();
  }, true);
  scroller.setAttribute('data-pan', '');

  // The expanded view: a modal dialog the view moves into and back out of, so open
  // sub-techniques, the highlighted actor and the scroll position all stay.
  var button = $('[data-mx-expand]');
  var dialog = document.createElement('dialog');
  if (!button || !dialog.showModal) return;
  var label = $('[data-mx-label]', button);
  var place = div(); // keeps the view's room on the page
  var root = document.documentElement;
  var EASE = 'cubic-bezier(0.2, 0.7, 0.2, 1)';
  var leaving = false;
  var pressedOutside = false;
  var pageAt = 0; // the position on the page when the view left it
  var firstAt = 0; // and the one it got in the dialog, which is wider and may not reach as far
  dialog.className = 'mx-dialog';
  dialog.setAttribute('aria-label', 'ATT&CK matrix, expanded');
  view.parentNode.insertBefore(dialog, view);

  var calm = function () { return !dialog.animate || (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches); };
  // The dialog drawn where the view sits on the page.
  var small = function () {
    var a = place.getBoundingClientRect();
    var b = dialog.getBoundingClientRect();
    var top = Math.max(0, Math.min(a.top - b.top, b.height / 2));
    return { transform: 'translate(' + (a.left - b.left) + 'px, ' + top + 'px) scale(' + a.width / b.width + ')', opacity: 0.4 };
  };
  var fade = function (from, to, ms) {
    try { dialog.animate({ opacity: [from, to] }, { duration: ms, easing: 'ease-out', fill: 'forwards', pseudoElement: '::backdrop' }); } catch (e) { /* no backdrop animation: it just appears */ }
  };
  var settle = function () {
    if (dialog.getAnimations) dialog.getAnimations({ subtree: true }).forEach(function (a) { a.cancel(); });
  };
  // Moving the view drops its scroll position and the focus; the page behind must not move either.
  var move = function (parent, before) {
    var y = window.pageYOffset;
    drop();
    letGo();
    parent.insertBefore(view, before);
    return function (left) {
      scroller.scrollLeft = left;
      draw();
      button.focus({ preventScroll: true });
      window.scrollTo(0, y);
    };
  };
  var expand = function () {
    if (dialog.open) return;
    pageAt = scroller.scrollLeft;
    place.style.height = view.getBoundingClientRect().height + 'px';
    view.parentNode.insertBefore(place, view);
    var restore = move(dialog, null);
    root.classList.add('mx-open');
    label.textContent = 'Collapse';
    dialog.showModal();
    restore(pageAt);
    firstAt = scroller.scrollLeft;
    if (calm()) return;
    dialog.animate([small(), { transform: 'none', opacity: 1 }], { duration: 260, easing: EASE });
    fade(0, 0.8, 260);
  };
  // Every way out ends here, the browser's own included (the close event).
  var tidy = function () {
    if (!place.parentNode) return;
    settle();
    var left = Math.abs(at - firstAt) <= 1 ? pageAt : at;
    var restore = move(place.parentNode, place);
    place.parentNode.removeChild(place);
    root.classList.remove('mx-open');
    label.textContent = 'Expand';
    leaving = false;
    scroller.scrollTop = 0;
    restore(left);
    if (!calm()) view.animate({ opacity: [0.4, 1] }, { duration: 140, easing: 'ease-out' });
  };
  dialog.addEventListener('close', tidy);
  var shut = function () {
    if (!dialog.open) return;
    at = scroller.scrollLeft;
    dialog.close();
    tidy();
  };
  var collapse = function () {
    if (!dialog.open || leaving) return;
    if (calm()) { shut(); return; }
    leaving = true;
    settle();
    var end = function () { if (leaving) shut(); };
    dialog.animate([{ transform: 'none', opacity: 1 }, small()], { duration: 200, easing: 'ease-in', fill: 'forwards' }).onfinish = end;
    fade(0.8, 0, 200);
    setTimeout(end, 400); // a tab in the background may not finish the animation
  };
  button.addEventListener('click', function () { if (dialog.open) collapse(); else expand(); });
  // Escape closes an open menu (site.js block 11) or list first, then the view.
  dialog.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape' || event.target.tagName === 'OPTION') return;
    event.preventDefault();
    if (!$('details.more-menu[open]', dialog)) collapse();
  });
  dialog.addEventListener('cancel', function (event) { event.preventDefault(); collapse(); });
  var outside = function (event) {
    var r = dialog.getBoundingClientRect();
    return event.target === dialog && (event.clientX < r.left || event.clientX > r.right || event.clientY < r.top || event.clientY > r.bottom);
  };
  dialog.addEventListener('mousedown', function (event) { pressedOutside = outside(event); });
  dialog.addEventListener('click', function (event) { if (pressedOutside && outside(event)) collapse(); });
  window.addEventListener('beforeprint', shut); // paper gets the whole matrix, not the window's part of it
  button.hidden = false;
})();

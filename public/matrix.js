// The ATT&CK matrix page, ES5: a second scroll bar above the matrix, and the expanded
// view. Without this script the matrix still scrolls in its box.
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

  // The bar above: a scrolling strip as wide inside as the matrix. Keyboards and screen
  // readers have the matrix itself, so it is hidden from them.
  var bar = div('mx-bar');
  var spacer = div();
  bar.setAttribute('aria-hidden', 'true');
  bar.setAttribute('tabindex', '-1');
  bar.hidden = true;
  bar.appendChild(spacer);
  view.insertBefore(bar, scroller);
  // Each follows the other. `at` is the last position seen or handed over, so a strip answers
  // only its own sideways moves: not the other's, and not the matrix scrolling down.
  var strips = [{ node: bar, at: 0 }, { node: scroller, at: 0 }];
  var slide = function (strip, left) {
    strip.node.scrollLeft = left;
    strip.at = strip.node.scrollLeft;
  };
  var follow = function (from, to) {
    from.node.addEventListener('scroll', function () {
      if (!scroller.clientWidth || from.node.scrollLeft === from.at) return;
      from.at = from.node.scrollLeft;
      slide(to, from.at);
    });
  };
  follow(strips[0], strips[1]);
  follow(strips[1], strips[0]);
  var size = function () {
    var extra = scroller.scrollWidth - scroller.clientWidth;
    bar.hidden = !(extra > 1);
    if (bar.hidden) return;
    spacer.style.width = bar.clientWidth + extra + 'px';
    slide(strips[0], scroller.scrollLeft);
  };
  size();
  if (window.ResizeObserver) {
    var watch = new ResizeObserver(size);
    watch.observe(scroller);
  } else window.addEventListener('resize', size);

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
  // Moving the view drops its scroll position; the page behind must not move either.
  var move = function (parent, before) {
    var left = scroller.clientWidth ? scroller.scrollLeft : strips[1].at;
    var y = window.pageYOffset;
    parent.insertBefore(view, before);
    return function () {
      slide(strips[1], left);
      size();
      button.focus({ preventScroll: true });
      window.scrollTo(0, y);
    };
  };
  var expand = function () {
    if (dialog.open) return;
    place.style.height = view.getBoundingClientRect().height + 'px';
    view.parentNode.insertBefore(place, view);
    var restore = move(dialog, null);
    root.classList.add('mx-open');
    label.textContent = 'Collapse';
    dialog.showModal();
    restore();
    if (calm()) return;
    dialog.animate([small(), { transform: 'none', opacity: 1 }], { duration: 260, easing: EASE });
    fade(0, 0.8, 260);
  };
  // Every way out ends here, the browser's own included (the close event).
  var tidy = function () {
    if (!place.parentNode) return;
    settle();
    var restore = move(place.parentNode, place);
    place.parentNode.removeChild(place);
    root.classList.remove('mx-open');
    label.textContent = 'Expand';
    leaving = false;
    scroller.scrollTop = 0;
    restore();
    if (!calm()) view.animate({ opacity: [0.4, 1] }, { duration: 140, easing: 'ease-out' });
  };
  dialog.addEventListener('close', tidy);
  var collapse = function () {
    if (!dialog.open || leaving) return;
    strips[1].at = scroller.scrollLeft; // a closed dialog has none to read
    if (calm()) { dialog.close(); tidy(); return; }
    leaving = true;
    settle();
    var end = function () { if (leaving && dialog.open) { dialog.close(); tidy(); } };
    dialog.animate([{ transform: 'none', opacity: 1 }, small()], { duration: 200, easing: 'ease-in', fill: 'forwards' }).onfinish = end;
    fade(0.8, 0, 200);
    setTimeout(end, 400); // a tab in the background may not finish the animation
  };
  button.addEventListener('click', function () { if (dialog.open) collapse(); else expand(); });
  // Escape closes an open menu first (site.js block 11), then the view.
  dialog.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape') return;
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
  button.hidden = false;
})();

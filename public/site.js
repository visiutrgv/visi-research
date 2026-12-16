// Progressive enhancement only: every page works without this file.
// 1. Copy buttons: <button data-copy="id"> copies the text of element #id.
// 2. The theme switch in the top bar, wired to theme.js (window.visiTheme).
(function () {
  if (navigator.clipboard) {
    document.querySelectorAll('button[data-copy]').forEach(function (button) {
      button.hidden = false;
    });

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

  var themes = window.visiTheme;
  var group = document.querySelector('.theme-switch');
  if (!themes || !group) return;

  function sync() {
    var choice = themes.modeChoice();
    group.querySelectorAll('button[data-value]').forEach(function (b) {
      b.setAttribute('aria-checked', String(b.dataset.value === choice));
    });
  }

  group.hidden = false;
  sync();
  group.addEventListener('click', function (event) {
    var b = event.target.closest('button[data-value]');
    if (b) themes.set(b.dataset.value);
  });
  document.addEventListener('visi:theme', sync);
})();

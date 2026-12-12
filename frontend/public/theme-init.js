/* theme-init.js: load this first in <head>, as a plain same-origin script (it works under a strict CSP).
   It applies the saved appearance before first paint so the page never flashes the wrong theme.
   <html data-app="your-app-key"> names the app; every page of the app, sign-in included, uses the same key. */
(function () {
  var root = document.documentElement, app = root.getAttribute('data-app') || 'app';
  try {
    var theme = localStorage.getItem(app + '-theme');
    if (theme === 'light' || theme === 'dark') root.setAttribute('data-app-theme', theme);
    if (localStorage.getItem(app + '-skin') === 'sketch') root.setAttribute('data-skin', 'sketch');
  } catch (e) { /* storage may be unavailable; the system theme applies */ }
})();

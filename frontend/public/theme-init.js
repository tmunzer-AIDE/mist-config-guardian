// Applies the saved color theme before the first paint, so the page never
// flashes the other palette while the application loads. ThemeService owns the
// preference afterwards; both read and write the same storage key.
(() => {
  let saved = null;
  try {
    saved = window.localStorage.getItem('config-guardian.theme');
  } catch {
    // Storage can be unavailable in privacy-restricted contexts.
  }
  const preference = saved === 'light' || saved === 'dark' ? saved : 'system';
  const systemLight = window.matchMedia('(prefers-color-scheme: light)').matches;
  const root = document.documentElement;
  root.dataset.themePreference = preference;
  root.dataset.theme = preference === 'system' ? (systemLight ? 'light' : 'dark') : preference;
})();

// Sets data-theme on <html> before first paint to avoid a flash of the wrong
// theme. Kept as an external same-origin file so it passes the server CSP
// (script-src 'self', no 'unsafe-inline'). The React app owns the preference
// afterwards; this only mirrors the resolution rule in src/lib/theme.ts.
(function () {
  try {
    var pref = window.localStorage.getItem('umbra.theme');
    var dark =
      pref === 'dark' ||
      (pref !== 'light' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'light');
  }
})();

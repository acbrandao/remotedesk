// Applies the saved theme before first paint (kept external so the page
// needs no inline script under the Content-Security-Policy).
(function () {
  try {
    var t = localStorage.getItem('rd.theme') || 'system'
    var dark = t === 'dark' || (t === 'system' && matchMedia('(prefers-color-scheme: dark)').matches)
    document.documentElement.classList.toggle('dark', dark)
  } catch (e) {}
})()

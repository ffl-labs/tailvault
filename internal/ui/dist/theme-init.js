// Dark-first: apply the stored theme before first paint (external file so the CSP can forbid inline scripts).
try {
  if (localStorage.getItem('tv-theme') === 'light') document.documentElement.classList.remove('dark')
} catch (e) {}

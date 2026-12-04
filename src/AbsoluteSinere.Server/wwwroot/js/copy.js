// Copy-to-clipboard for elements with [data-copy]. No inline handlers (CSP).
(() => {
  'use strict';
  for (const btn of document.querySelectorAll('button[data-copy]')) {
    const label = btn.getAttribute('aria-label') || 'Copy';
    const status = btn.parentElement?.querySelector('[data-copy-status]');
    btn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(btn.dataset.copy || '');
        btn.setAttribute('aria-label', 'Copied');
        btn.classList.add('copied');
        if (status) status.textContent = 'Copied to clipboard';
        setTimeout(() => { btn.setAttribute('aria-label', label); btn.classList.remove('copied'); if (status) status.textContent = ''; }, 2000);
      } catch {
        if (status) status.textContent = 'Copy failed. Select the text and copy it manually.';
      }
    });
  }
})();

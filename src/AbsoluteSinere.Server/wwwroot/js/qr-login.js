// QR login - desktop side. No third-party code. Polls a browser-bound status endpoint (QL-08).
(() => {
  'use strict';
  const panel = document.getElementById('qr-panel');
  if (!panel) return;
  const tx = panel.dataset.tx;
  const af = panel.dataset.af;
  const back = panel.dataset.back;
  const img = document.getElementById('qr-image');
  const code = document.getElementById('qr-code');
  const status = document.getElementById('qr-status');
  const timer = document.getElementById('qr-timer');
  let expiresAt = 0;
  let pollHandle = 0;
  let tickHandle = 0;
  let busy = false;

  const messages = {
    pending: 'Waiting for your phone...',
    scanned: 'Code scanned. Approve the request on your phone.',
    approved: 'Approved. Signing you in...',
    denied: 'The request was denied on your phone.',
    expired: 'This code has expired. Select "New code" to try again.',
    cancelled: 'Cancelled.',
  };

  function setStatus(text) { status.textContent = text; }
  function stop() { clearInterval(pollHandle); clearInterval(tickHandle); }

  async function create() {
    stop();
    img.replaceChildren(Object.assign(document.createElement('span'), { className: 'muted', textContent: 'Generating code...' }));
    code.textContent = '--';
    setStatus(messages.pending);
    try {
      const res = await fetch('/api/auth/qr-login/challenges', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-XSRF-TOKEN': af },
        body: JSON.stringify({ tx }),
      });
      if (!res.ok) { setStatus('QR sign-in is unavailable. Use another sign-in method.'); img.replaceChildren(); return; }
      const data = await res.json();
      // The SVG is generated server-side by our own encoder and contains no script or external references.
      const doc = new DOMParser().parseFromString(data.svg, 'image/svg+xml');
      const svg = doc.documentElement;
      if (svg.nodeName.toLowerCase() !== 'svg' || svg.querySelector('script, foreignObject')) throw new Error('unexpected QR payload');
      img.replaceChildren(document.importNode(svg, true));
      code.textContent = data.comparisonCode;
      expiresAt = Date.parse(data.expiresAt);
      tickHandle = setInterval(tick, 1000);
      pollHandle = setInterval(poll, 2000);
      tick();
    } catch {
      setStatus('Could not create a QR code. Check your connection and try again.');
    }
  }

  function tick() {
    const s = Math.max(0, Math.round((expiresAt - Date.now()) / 1000));
    timer.textContent = s > 0 ? `Code expires in ${s} s` : '';
    if (s <= 0) { stop(); setStatus(messages.expired); img.classList.add('muted'); }
  }

  async function poll() {
    if (busy) return;
    busy = true;
    try {
      const res = await fetch('/api/auth/qr-login/status', { credentials: 'same-origin', cache: 'no-store' });
      if (!res.ok) return;
      const data = await res.json();
      if (data.status === 'consumed' && data.next) { stop(); setStatus(messages.approved); window.location.assign(data.next); return; }
      setStatus(messages[data.status] || messages.pending);
      if (data.status === 'denied' || data.status === 'expired' || data.status === 'cancelled') stop();
    } finally { busy = false; }
  }

  document.getElementById('qr-refresh').addEventListener('click', create);
  document.getElementById('qr-cancel').addEventListener('click', async () => {
    stop();
    try { await fetch('/api/auth/qr-login/cancel', { method: 'POST', credentials: 'same-origin', headers: { 'X-XSRF-TOKEN': af } }); } catch { /* ignore */ }
    window.location.assign(back);
  });
  create();
})();

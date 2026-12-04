// AbsoluteSinere marketing site: progressive enhancement only. The page is complete without JS.
(() => {
  'use strict';

  // Set this to the project's GitHub URL; every [data-repo] link picks it up.
  const REPO_URL = 'https://github.com/kasadara-labs/Absolute-Sinere';

  const root = document.documentElement;
  root.classList.remove('no-js');
  root.classList.add('js');
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  document.querySelectorAll('a[data-repo]').forEach(a => { a.href = REPO_URL; });

  const year = document.getElementById('year');
  if (year) year.textContent = String(new Date().getFullYear());

  // Nav: glass background after scrolling, active link per section, mobile menu.
  const nav = document.querySelector('.nav');
  const onScroll = () => nav?.classList.toggle('scrolled', window.scrollY > 12);
  onScroll();
  window.addEventListener('scroll', onScroll, { passive: true });

  const toggle = document.querySelector('.nav-toggle');
  const links = document.getElementById('nav-links');
  const setMenu = open => {
    toggle?.setAttribute('aria-expanded', String(open));
    toggle?.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    links?.classList.toggle('open', open);
  };
  toggle?.addEventListener('click', () => setMenu(toggle.getAttribute('aria-expanded') !== 'true'));
  links?.addEventListener('click', e => { if (e.target instanceof HTMLAnchorElement) setMenu(false); });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && toggle?.getAttribute('aria-expanded') === 'true') { setMenu(false); toggle.focus(); }
  });

  const navAnchors = Array.from(document.querySelectorAll('.nav-links a[href^="#"]'));
  if ('IntersectionObserver' in window) {
    const sectionObserver = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (!entry.isIntersecting) return;
        navAnchors.forEach(a => a.classList.toggle('active', a.getAttribute('href') === '#' + entry.target.id));
      });
    }, { rootMargin: '-45% 0px -50% 0px' });
    navAnchors.forEach(a => {
      const target = document.querySelector(a.getAttribute('href') ?? '');
      if (target) sectionObserver.observe(target);
    });

    // Scroll reveal.
    const revealObserver = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (!entry.isIntersecting) return;
        entry.target.classList.add('is-visible');
        revealObserver.unobserve(entry.target);
      });
    }, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });
    document.querySelectorAll('.reveal').forEach(el => revealObserver.observe(el));

    // Count-up stats.
    const countObserver = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (!entry.isIntersecting) return;
        countObserver.unobserve(entry.target);
        const el = entry.target;
        const end = Number(el.getAttribute('data-count'));
        if (!Number.isFinite(end) || end === 0 || reduceMotion) return;
        const start = performance.now();
        const step = now => {
          const t = Math.min(1, (now - start) / 1200);
          el.textContent = String(Math.round(end * (1 - Math.pow(1 - t, 3))));
          if (t < 1) requestAnimationFrame(step);
        };
        requestAnimationFrame(step);
      });
    }, { threshold: 0.6 });
    document.querySelectorAll('[data-count]').forEach(el => countObserver.observe(el));
  } else {
    document.querySelectorAll('.reveal').forEach(el => el.classList.add('is-visible'));
  }

  // Pointer-following glow on feature cards.
  if (!reduceMotion) {
    document.querySelectorAll('.glow-card').forEach(card => {
      card.addEventListener('pointermove', e => {
        const r = card.getBoundingClientRect();
        card.style.setProperty('--mx', `${e.clientX - r.left}px`);
        card.style.setProperty('--my', `${e.clientY - r.top}px`);
      });
    });
  }

  // Tap to flip SINERE letters (hover/focus handle pointer and keyboard).
  document.querySelectorAll('.flip').forEach(btn => {
    btn.addEventListener('click', () => btn.classList.toggle('flipped'));
  });

  // Copy commands.
  document.querySelectorAll('.copy-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const src = document.getElementById(btn.getAttribute('data-copy') ?? '');
      if (!src || !navigator.clipboard) return;
      try {
        await navigator.clipboard.writeText(src.textContent?.trim() ?? '');
        btn.textContent = 'Copied';
        btn.classList.add('done');
      } catch {
        btn.textContent = 'Copy failed';
      }
      setTimeout(() => { btn.textContent = 'Copy'; btn.classList.remove('done'); }, 1800);
    });
  });
})();

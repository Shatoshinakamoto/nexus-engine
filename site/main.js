/* NEXUS Engine — site interactions (no dependencies). */
(() => {
  'use strict';

  // --- Active nav link (per page) ---------------------------------------
  const here = (location.pathname.split('/').pop() || 'index.html').toLowerCase();
  document.querySelectorAll('.links a[href]').forEach((a) => {
    const href = a.getAttribute('href') || '';
    if (href.startsWith('#')) return; // in-page anchors handled by scroll
    const target = href.split('/').pop().toLowerCase();
    if (target === here || (here === 'index.html' && (href.endsWith('index.html') || href === './' || href === '.'))) {
      a.classList.add('active');
    }
  });

  // --- Sticky nav shadow -------------------------------------------------
  const nav = document.querySelector('.nav');
  const onScroll = () => {
    if (!nav) return;
    nav.classList.toggle('scrolled', window.scrollY > 8);
  };
  onScroll();
  window.addEventListener('scroll', onScroll, { passive: true });

  // --- Mobile menu -------------------------------------------------------
  const toggle = document.getElementById('navToggle');
  const links = document.getElementById('navLinks');
  if (toggle && links) {
    toggle.addEventListener('click', () => {
      const open = links.classList.toggle('open');
      toggle.setAttribute('aria-expanded', String(open));
    });
    links.addEventListener('click', (event) => {
      if (event.target instanceof HTMLAnchorElement) {
        links.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
      }
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        links.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
      }
    });
  }

  // --- Tabs (quickstart, etc.) ------------------------------------------
  const tabs = Array.from(document.querySelectorAll('.tab'));
  const panels = Array.from(document.querySelectorAll('.panel'));

  function activate(tab) {
    const id = tab.getAttribute('aria-controls');
    tabs.forEach((t) => {
      const selected = t === tab;
      t.classList.toggle('active', selected);
      t.setAttribute('aria-selected', String(selected));
      t.tabIndex = selected ? 0 : -1;
    });
    panels.forEach((panel) => {
      const show = panel.id === id;
      panel.classList.toggle('active', show);
      panel.hidden = !show;
    });
  }

  const initiallySelected = tabs.find((tab) => tab.getAttribute('aria-selected') === 'true');
  if (initiallySelected) activate(initiallySelected);

  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => activate(tab));
    tab.addEventListener('keydown', (event) => {
      const keys = ['ArrowLeft', 'ArrowRight', 'Home', 'End'];
      if (!keys.includes(event.key)) return;
      event.preventDefault();
      let next = index;
      if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
      if (event.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
      if (event.key === 'Home') next = 0;
      if (event.key === 'End') next = tabs.length - 1;
      tabs[next].focus();
      activate(tabs[next]);
    });
  });

  // --- Copy buttons ------------------------------------------------------
  document.querySelectorAll('[data-copy]').forEach((button) => {
    button.addEventListener('click', async () => {
      const panel = button.closest('.panel') || button.closest('.step') || button.closest('figure');
      const code = panel ? panel.querySelector('pre code') : null;
      if (!code) return;
      const text = code.textContent || '';
      try {
        await navigator.clipboard.writeText(text);
        const original = button.textContent;
        button.textContent = 'Copied';
        button.classList.add('done');
        window.setTimeout(() => {
          button.textContent = original;
          button.classList.remove('done');
        }, 1600);
      } catch {
        button.textContent = 'Press Ctrl+C';
        window.setTimeout(() => { button.textContent = 'Copy'; }, 1600);
      }
    });
  });

  // --- Screenshot gallery: filter + lightbox ----------------------------
  const filterButtons = Array.from(document.querySelectorAll('.filter-btn'));
  const shots = Array.from(document.querySelectorAll('.shot'));
  if (filterButtons.length && shots.length) {
    filterButtons.forEach((btn) => {
      btn.addEventListener('click', () => {
        filterButtons.forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        const filter = btn.getAttribute('data-filter');
        shots.forEach((shot) => {
          const cats = (shot.getAttribute('data-cat') || '').split(' ');
          shot.classList.toggle('hidden', !(filter === 'all' || cats.includes(filter)));
        });
      });
    });
  }

  // Lightbox
  const lb = document.createElement('div');
  lb.className = 'lightbox';
  lb.setAttribute('role', 'dialog');
  lb.setAttribute('aria-modal', 'true');
  lb.setAttribute('aria-label', 'Screenshot viewer');
  lb.innerHTML = '<button class="lb-close" type="button" aria-label="Close">Close ✕</button>' +
    '<img alt="" /><div class="lb-caption"></div>';
  document.body.appendChild(lb);
  const lbImg = lb.querySelector('img');
  const lbCap = lb.querySelector('.lb-caption');
  const lbClose = lb.querySelector('.lb-close');

  function openLightbox(src, caption) {
    lbImg.src = src;
    lbImg.alt = caption || '';
    lbCap.textContent = caption || '';
    lb.classList.add('open');
    document.body.style.overflow = 'hidden';
  }
  function closeLightbox() {
    lb.classList.remove('open');
    document.body.style.overflow = '';
    lbImg.src = '';
  }
  document.querySelectorAll('.shot a').forEach((a) => {
    a.addEventListener('click', (event) => {
      event.preventDefault();
      const img = a.querySelector('img');
      const fig = a.closest('figure');
      const cap = fig ? fig.querySelector('figcaption') : null;
      const caption = cap ? cap.textContent.trim() : (img ? img.alt : '');
      openLightbox(a.getAttribute('href'), caption);
    });
  });
  lbClose.addEventListener('click', closeLightbox);
  lb.addEventListener('click', (event) => { if (event.target === lb) closeLightbox(); });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && lb.classList.contains('open')) closeLightbox();
  });

  // --- Smooth-scroll offset for sticky nav on in-page anchors ------------
  document.querySelectorAll('a[href^="#"]').forEach((a) => {
    a.addEventListener('click', (event) => {
      const id = a.getAttribute('href');
      if (id.length < 2) return;
      const el = document.querySelector(id);
      if (!el) return;
      event.preventDefault();
      const top = el.getBoundingClientRect().top + window.scrollY - 84;
      window.scrollTo({ top, behavior: 'smooth' });
      history.replaceState(null, '', id);
    });
  });

})();

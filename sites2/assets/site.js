/**
 * File: sites2/assets/site.js
 * Purpose: the behaviour of the sites2 prototype pages: the small-screen menu, the theme
 *          switch, section reveal, the numbered tab lists, the before/after sliders, the
 *          sideways list buttons, the replay of the recorded run and the copy buttons.
 *          Every page works without this file; it only adds comfort.
 *
 * Inputs:  the page's own markup (data-* hooks written by sites2/src/*.mjs), pointer and
 *          keyboard events, localStorage key "nexus-sites2-theme".
 * Outputs: class and attribute changes on the page; one localStorage value; text copied
 *          to the clipboard when a Copy button is pressed.
 *
 * Trust boundary: there is no outside input. The script makes no network request (the
 *          site's policy is connect-src 'none'), reads no URL parameter and no cookie.
 *
 * Security controls:
 *   - CSP script-src 'self' (OWASP ASVS V14.4): same-origin file; no eval, no Function,
 *     no inline handlers, no innerHTML. Text is written with textContent only (CWE-79).
 *   - CSP style-src 'self': positions are set through the CSSOM (style.setProperty),
 *     never through a style attribute string.
 *   - CWE-20: the theme value written to storage is one of two fixed strings; a slider
 *     value is clamped to 0..100 before use.
 *   - Privacy: no analytics, no beacons, no third-party code.
 *
 * Dependencies: none (plain ECMAScript, runs in current browsers).
 */
(function () {
  'use strict';

  var root = document.documentElement;
  var reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /** Shorthand for querySelectorAll as an array. */
  function all(selector, scope) {
    return Array.prototype.slice.call((scope || document).querySelectorAll(selector));
  }

  /* ---- Small-screen menu ------------------------------------------------------------ */
  (function menu() {
    var button = document.querySelector('[data-nav-toggle]');
    var nav = document.querySelector('[data-nav]');
    if (!button || !nav) return;
    function set(open) {
      nav.classList.toggle('is-open', open);
      button.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    button.addEventListener('click', function () { set(button.getAttribute('aria-expanded') !== 'true'); });
    // Escape closes the menu and returns focus to its button (WCAG 2.1.2: no keyboard trap).
    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && button.getAttribute('aria-expanded') === 'true') { set(false); button.focus(); }
    });
    nav.addEventListener('click', function (event) { if (event.target.closest('a')) set(false); });
  }());

  /* ---- Theme switch ------------------------------------------------------------------ */
  (function theme() {
    var button = document.querySelector('[data-theme-toggle]');
    if (!button) return;
    var label = button.querySelector('[data-theme-label]');
    var system = window.matchMedia('(prefers-color-scheme: light)');
    function current() {
      var set = root.getAttribute('data-theme');
      if (set === 'light' || set === 'dark') return set;
      return system.matches ? 'light' : 'dark';
    }
    function describe() { if (label) label.textContent = current() === 'dark' ? 'Use the light theme' : 'Use the dark theme'; }
    button.hidden = false;
    describe();
    button.addEventListener('click', function () {
      // SECURITY: only one of two fixed strings is ever stored or set (CWE-20).
      var next = current() === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { window.localStorage.setItem('nexus-sites2-theme', next); } catch (err) { /* storage blocked: the choice lasts for this page */ }
      describe();
    });
  }());

  /* ---- Header line once the page is scrolled ------------------------------------------ */
  (function header() {
    var top = document.querySelector('[data-top]');
    if (!top) return;
    function update() { top.classList.toggle('is-stuck', window.scrollY > 8); }
    update();
    window.addEventListener('scroll', update, { passive: true });
  }());

  /* ---- Reveal sections as they come into view ----------------------------------------- */
  (function reveal() {
    var items = all('.reveal');
    if (!items.length || reduceMotion || !('IntersectionObserver' in window)) return;
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) { entry.target.classList.add('is-in'); observer.unobserve(entry.target); }
      });
    }, { rootMargin: '0px 0px -8% 0px', threshold: 0.05 });
    // The hidden start state exists only once this class is set, so a failed script never hides content.
    root.classList.add('js-reveal');
    items.forEach(function (item) { observer.observe(item); });
  }());

  /* ---- Numbered tab lists (WAI-ARIA tabs pattern, manual activation by click, automatic by arrows) ---- */
  all('[data-tabs]').forEach(function (group) {
    var tabs = all('[data-tab]', group);
    var panels = all('[data-panel]', group);
    if (!tabs.length || tabs.length !== panels.length) return;
    function select(index, focus) {
      tabs.forEach(function (tab, i) {
        var on = i === index;
        tab.setAttribute('aria-selected', on ? 'true' : 'false');
        tab.tabIndex = on ? 0 : -1;
        panels[i].hidden = !on;
      });
      if (focus) tabs[index].focus();
      // On small screens the tabs are a sideways strip: keep the chosen one in view.
      if (tabs[index].scrollIntoView && focus) tabs[index].scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
    tabs.forEach(function (tab, i) {
      tab.addEventListener('click', function () { select(i, false); });
      tab.addEventListener('keydown', function (event) {
        var next = null;
        if (event.key === 'ArrowDown' || event.key === 'ArrowRight') next = (i + 1) % tabs.length;
        else if (event.key === 'ArrowUp' || event.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = tabs.length - 1;
        if (next === null) return;
        event.preventDefault();
        select(next, true);
      });
    });
    select(0, false);
  });

  /* ---- Before/after sliders ------------------------------------------------------------ */
  all('[data-compare]').forEach(function (box) {
    var input = box.querySelector('[data-compare-input]');
    if (!input) return;
    function update() {
      // SECURITY: clamp the value before it reaches a style property (CWE-20).
      var value = Math.min(100, Math.max(0, Number(input.value) || 0));
      box.style.setProperty('--pos', value + '%');
    }
    input.addEventListener('input', update);
    update();
  });

  /* ---- Sideways list buttons ----------------------------------------------------------- */
  (function scroller() {
    var track = document.querySelector('[data-scroller]');
    var bar = document.querySelector('[data-scroller-buttons]');
    if (!track || !bar) return;
    var buttons = all('[data-scroll]', bar);
    function step() {
      var card = track.querySelector('li');
      return card ? card.getBoundingClientRect().width + 20 : 320;
    }
    function update() {
      var max = track.scrollWidth - track.clientWidth - 2;
      buttons.forEach(function (button) {
        var dir = Number(button.getAttribute('data-scroll'));
        button.disabled = dir < 0 ? track.scrollLeft <= 2 : track.scrollLeft >= max;
      });
    }
    buttons.forEach(function (button) {
      button.addEventListener('click', function () {
        var dir = Number(button.getAttribute('data-scroll')) < 0 ? -1 : 1;
        track.scrollBy({ left: dir * step(), behavior: reduceMotion ? 'auto' : 'smooth' });
      });
    });
    bar.hidden = false;
    track.addEventListener('scroll', update, { passive: true });
    window.addEventListener('resize', update);
    update();
  }());

  /* ---- Replay of the recorded run ------------------------------------------------------ */
  all('[data-replay]').forEach(function (term) {
    var steps = all('[data-step]', term);
    var button = term.querySelector('[data-replay-button]');
    if (!steps.length || reduceMotion) return;   // with reduced motion the full transcript is simply shown
    var timers = [];
    var delays = [300, 1200, 3000, 3900];        // the pause before the third line stands for the 3 s wait of the real run
    function play() {
      timers.forEach(window.clearTimeout);
      timers = [];
      term.classList.add('is-armed');
      steps.forEach(function (step) { step.classList.remove('is-on', 'is-typing'); });
      steps.forEach(function (step, i) {
        timers.push(window.setTimeout(function () {
          step.classList.add('is-on');
          if (i === 1) step.classList.add('is-typing');
          if (i === 2 && steps[1]) steps[1].classList.remove('is-typing');
        }, delays[i] !== undefined ? delays[i] : 3900 + (i - 3) * 800));
      });
    }
    if (button) { button.hidden = false; button.addEventListener('click', play); }
    if ('IntersectionObserver' in window) {
      var seen = new IntersectionObserver(function (entries) {
        if (entries.some(function (entry) { return entry.isIntersecting; })) { seen.disconnect(); play(); }
      }, { threshold: 0.5 });
      seen.observe(term);
    }
  });

  /* ---- Copy buttons -------------------------------------------------------------------- */
  all('[data-copy]').forEach(function (button) {
    if (!navigator.clipboard || !navigator.clipboard.writeText) { button.hidden = true; return; }
    var block = button.closest('.code');
    var source = block && block.querySelector('pre');
    if (!source) { button.hidden = true; return; }
    button.addEventListener('click', function () {
      navigator.clipboard.writeText(source.textContent).then(function () {
        button.textContent = 'Copied';
        window.setTimeout(function () { button.textContent = 'Copy'; }, 2000);
      }, function () {
        button.textContent = 'Select and copy';
      });
    });
  });
}());

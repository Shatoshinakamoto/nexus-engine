/**
 * File: sites2/assets/theme.js
 * Purpose: runs before the page is painted. It marks the document as script-enabled and
 *          applies the colour theme the visitor chose earlier, so the page never flashes
 *          the wrong theme. Loaded without `defer` on purpose; it is a few lines.
 *
 * Inputs:  localStorage key "nexus-sites2-theme" (written by site.js on this same origin).
 * Outputs: class "js" instead of "no-js" on <html>; attribute data-theme="light|dark".
 *
 * Trust boundary: localStorage can be changed by anything running on this origin, so the
 *          stored value is treated as untrusted input.
 *
 * Security controls:
 *   - CWE-20: the stored value is used only if it is exactly "light" or "dark" (allow-list);
 *     it is never written into HTML.
 *   - CSP script-src 'self' (OWASP ASVS V14.4): a same-origin file, no inline script.
 *   - Privacy: one preference, kept on this device; nothing is sent anywhere.
 *
 * Dependencies: none.
 */
(function () {
  'use strict';
  var root = document.documentElement;
  root.classList.remove('no-js');
  root.classList.add('js');
  try {
    var stored = window.localStorage.getItem('nexus-sites2-theme');
    // SECURITY: allow-list check before the value reaches the DOM (CWE-20).
    if (stored === 'light' || stored === 'dark') root.setAttribute('data-theme', stored);
  } catch (err) {
    // Storage can be blocked (private mode, policy). The system setting then decides, through CSS.
  }
}());

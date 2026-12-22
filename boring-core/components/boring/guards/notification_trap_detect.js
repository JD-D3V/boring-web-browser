// Copyright 2026 boring. BSD style license.
// Bounded visible overlay and headline text extractor for fake-CAPTCHA and
// notification Allow-trap detection. Runs in an isolated world
// (NotificationGuardTabHelper) and evaluates to a frozen plain object so
// Node.js can test it directly (test_notification_trap_detect.js).
//
// Privacy invariant: NEVER reads form input contents, typed text, or field
// data. Skips hidden nodes and all form-input elements, and bounds extracted
// text to <= 16 KiB.
(() => {
  'use strict';

  const MAX_TEXT_CHARS = 16 * 1024;
  const MAX_HEADLINE_CHARS = 512;
  const MAX_NODES = 1200;
  const MAX_OVERLAY_CANDIDATES = 400;
  const COMPACT_PAGE_LIMIT = 4096;

  const SKIP_TAGS = new Set([
    'INPUT', 'TEXTAREA', 'SELECT', 'OPTION', 'OPTGROUP',
    'SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'SVG',
    'CANVAS', 'IFRAME', 'OBJECT', 'EMBED', 'HEAD',
    'AUDIO', 'VIDEO', 'SOURCE', 'TRACK', 'META', 'LINK',
  ]);

  const OVERLAY_SELECTOR =
      'dialog, [role="dialog"], [role="alertdialog"], [aria-modal="true"]';
  const OVERLAY_CANDIDATE_SELECTOR =
      'dialog, [role="dialog"], [role="alertdialog"], [aria-modal="true"], ' +
      'div, section, aside, main';

  function cleanSpaces(raw, limit) {
    const text = String(raw || '')
        .replace(/[\u200B-\u200D\u2060\uFEFF]/g, '')
        .replace(/\s+/g, ' ')
        .trim();
    return limit ? text.slice(0, limit) : text;
  }

  function attrOf(el, name) {
    if (!el || typeof el.getAttribute !== 'function') return '';
    return String(el.getAttribute(name) || '');
  }

  function isElementVisible(win, el) {
    if (!el) return false;
    const tag = String(el.tagName || '').toUpperCase();
    if (SKIP_TAGS.has(tag)) return false;
    if (el.hidden) return false;
    if (attrOf(el, 'aria-hidden').toLowerCase() === 'true') return false;
    if (win && typeof win.getComputedStyle === 'function') {
      const style = win.getComputedStyle(el);
      if (style) {
        if (style.display === 'none' || style.visibility === 'hidden' ||
            parseFloat(style.opacity) < 0.05) {
          return false;
        }
      }
    }
    if (typeof el.getBoundingClientRect === 'function') {
      const rect = el.getBoundingClientRect();
      if (rect && rect.width === 0 && rect.height === 0) {
        return false;
      }
    }
    return true;
  }

  // Safely collects visible text under `root` without touching input elements,
  // hidden subtrees, scripts, or styles, stopping at `budget` characters.
  function collectVisibleText(root, win, budget) {
    if (!root || budget <= 0) return '';
    const chunks = [];
    let total = 0;
    let visited = 0;
    const stack = [root];

    while (stack.length > 0 && total < budget && visited < MAX_NODES) {
      const node = stack.pop();
      if (!node) continue;
      visited++;

      // Text node (nodeType === 3)
      if (node.nodeType === 3) {
        const chunk = cleanSpaces(node.nodeValue || node.textContent || '');
        if (chunk) {
          const remaining = budget - total;
          const piece = chunk.length > remaining ? chunk.slice(0, remaining) : chunk;
          chunks.push(piece);
          total += piece.length + 1;
        }
        continue;
      }

      // Element node (nodeType === 1 or element-like object)
      if (node.nodeType === 1 || node.tagName) {
        if (!isElementVisible(win, node)) continue;
        const children = node.childNodes;
        if (children && children.length) {
          for (let i = children.length - 1; i >= 0; i--) {
            stack.push(children[i]);
          }
        } else if (typeof node.textContent === 'string' && !children) {
          // Support lightweight mock elements in tests that expose textContent
          // without childNodes.
          const chunk = cleanSpaces(node.textContent);
          if (chunk) {
            const remaining = budget - total;
            const piece = chunk.length > remaining ? chunk.slice(0, remaining) : chunk;
            chunks.push(piece);
            total += piece.length + 1;
          }
        }
      }
    }

    return cleanSpaces(chunks.join(' '), budget);
  }

  function isOverlayElement(el, win, viewportArea) {
    if (!isElementVisible(win, el)) return false;
    if (typeof el.matches === 'function') {
      try {
        if (el.matches(OVERLAY_SELECTOR)) return true;
      } catch (_e) {}
    }
    if (!win || typeof win.getComputedStyle !== 'function') return false;
    const style = win.getComputedStyle(el);
    if (!style) return false;
    const pos = style.position;
    const zIndex = parseInt(style.zIndex, 10);
    const positioned =
        pos === 'fixed' || pos === 'sticky' ||
        (pos === 'absolute' && Number.isFinite(zIndex) && zIndex > 0);
    if (!positioned) return false;
    if (typeof el.getBoundingClientRect !== 'function') return true;
    const rect = el.getBoundingClientRect();
    const area = (rect.width || 0) * (rect.height || 0);
    if (area <= 0) return false;
    if (viewportArea > 0 && area < 0.04 * viewportArea) return false;
    // Skip full-document page wrappers packed with navigation links.
    if (typeof el.querySelectorAll === 'function' &&
        el.querySelectorAll('a[href]').length > 8) {
      return false;
    }
    return true;
  }

  function findHeadline(doc, win, overlays) {
    for (const overlay of overlays) {
      if (overlay && typeof overlay.querySelectorAll === 'function') {
        const heads = overlay.querySelectorAll('h1, h2, h3, [role="heading"]');
        for (let i = 0; i < Math.min(heads.length, 8); i++) {
          if (!isElementVisible(win, heads[i])) continue;
          const text = collectVisibleText(heads[i], win, MAX_HEADLINE_CHARS);
          if (text.length >= 2) return text;
        }
      }
    }
    if (doc && typeof doc.querySelectorAll === 'function') {
      const heads = doc.querySelectorAll('h1, h2, [role="heading"]');
      for (let i = 0; i < Math.min(heads.length, 12); i++) {
        if (!isElementVisible(win, heads[i])) continue;
        const text = collectVisibleText(heads[i], win, MAX_HEADLINE_CHARS);
        if (text.length >= 2) return text;
      }
    }
    return cleanSpaces(doc && doc.title, MAX_HEADLINE_CHARS);
  }

  function extractTrapText(doc, win) {
    if (!doc) {
      return {text: '', headline: '', hasOverlay: false, isCompactPage: false};
    }

    const vw = (win && win.innerWidth) || 1280;
    const vh = (win && win.innerHeight) || 720;
    const viewportArea = vw * vh;

    const overlays = [];
    if (typeof doc.querySelectorAll === 'function') {
      const candidates = doc.querySelectorAll(OVERLAY_CANDIDATE_SELECTOR);
      const limit = Math.min(candidates.length, MAX_OVERLAY_CANDIDATES);
      for (let i = 0; i < limit; i++) {
        const el = candidates[i];
        if (isOverlayElement(el, win, viewportArea)) {
          overlays.push(el);
          if (overlays.length >= 8) break;
        }
      }
    }

    const headline = findHeadline(doc, win, overlays);
    const parts = [];
    let remaining = MAX_TEXT_CHARS;

    const pushPiece = (piece) => {
      if (!piece || remaining <= 0) return;
      const clipped = piece.length > remaining ? piece.slice(0, remaining) : piece;
      parts.push(clipped);
      remaining -= clipped.length + 1;
    };

    if (overlays.length > 0) {
      const seen = new Set();
      for (const overlay of overlays) {
        if (remaining <= 0) break;
        const snippet = collectVisibleText(overlay, win, Math.min(remaining, 6144));
        if (snippet && !seen.has(snippet)) {
          seen.add(snippet);
          pushPiece(snippet);
        }
      }
    }

    let bodyText = '';
    if (doc.body && remaining > 0) {
      bodyText = collectVisibleText(doc.body, win, remaining);
      if (bodyText && (parts.length === 0 || !parts[0].includes(bodyText))) {
        pushPiece(bodyText);
      }
    }

    const hasArticle = typeof doc.querySelectorAll === 'function' &&
        doc.querySelectorAll('article, nav').length > 0;
    const combined = cleanSpaces(parts.join(' '), MAX_TEXT_CHARS);
    const isCompactPage = !hasArticle && combined.length <= COMPACT_PAGE_LIMIT;

    return {
      text: combined,
      headline,
      hasOverlay: overlays.length > 0,
      isCompactPage,
    };
  }

  return Object.freeze({extractTrapText});
})();

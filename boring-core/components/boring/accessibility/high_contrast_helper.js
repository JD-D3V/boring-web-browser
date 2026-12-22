// Copyright 2026 boring. BSD style license.
// Zero-dependency isolated-world keyboard ergonomics, focus-trap escape,
// accessible stylesheet injection, and plain-language ARIA live-region helper
// for Boring Browser.
//
// Design invariants:
//   - Zero external assets (no remote fonts, images, stylesheets, or network calls).
//   - Isolated-world safe: never attaches state to window, document, or globalThis.
//   - Detects keyboard focus traps (repeated Tab/Shift+Tab stuck on a single
//     element or looping inside a non-dialog container) and supports Alt+Escape
//     and double-Escape escape to a safe landmark or top of page.
//   - Injects and removes a dedicated accessibility <style> tag without
//     clobbering existing page stylesheets or inline styles.
//   - Emits plain-language ARIA live announcements (zero em dashes) on
//     focus-trap escape, zoom changes, and comfort preset changes.
//   - Performs 100% listener, timer, and DOM teardown on detach() and unload.
(function () {
  'use strict';

  const STYLE_ATTR = 'data-boring-a11y-style';
  const LIVE_ATTR = 'data-boring-a11y-live';
  const TEMP_TABINDEX_ATTR = 'data-boring-a11y-temp-tabindex';

  const MIN_ZOOM_PCT = 50;
  const MAX_ZOOM_PCT = 300;
  const DEFAULT_ZOOM_PCT = 100;

  const MIN_FONT_SIZE_PX_MIN = 0;
  const MIN_FONT_SIZE_PX_MAX = 24;

  const DEFAULT_SINGLE_ELEMENT_THRESHOLD = 2;
  const DEFAULT_DOUBLE_ESCAPE_WINDOW_MS = 600;
  const MAX_TAB_HISTORY = 16;
  const MAX_LOOP_SIZE = 6;
  const MAX_DOM_NODES = 10000;

  const PRESET_CONFIGS = Object.freeze({
    standard: Object.freeze({
      name: 'standard',
      label: 'Standard',
      defaultZoomPct: 100,
      minFontSizePx: 0,
      alwaysShowFocusRing: false,
      forceReducedMotion: false,
      highLegibilityFont: false,
      underlineAllLinks: false,
    }),
    large_print: Object.freeze({
      name: 'large_print',
      label: 'Large Print',
      defaultZoomPct: 125,
      minFontSizePx: 16,
      alwaysShowFocusRing: true,
      forceReducedMotion: false,
      highLegibilityFont: false,
      underlineAllLinks: true,
    }),
    calm_motion: Object.freeze({
      name: 'calm_motion',
      label: 'Calm Motion',
      defaultZoomPct: 100,
      minFontSizePx: 0,
      alwaysShowFocusRing: true,
      forceReducedMotion: true,
      highLegibilityFont: false,
      underlineAllLinks: false,
    }),
    high_contrast_focus: Object.freeze({
      name: 'high_contrast_focus',
      label: 'High-Contrast Focus',
      defaultZoomPct: 125,
      minFontSizePx: 0,
      alwaysShowFocusRing: true,
      forceReducedMotion: true,
      highLegibilityFont: false,
      underlineAllLinks: true,
    }),
  });

  // Strictly closure-private registry keyed by document so re-attaching
  // cleanly tears down the prior instance without polluting page globals.
  const activeHelpers = typeof WeakMap === 'function' ? new WeakMap() : null;

  function clampInt(value, min, max, fallback) {
    const n = Number(value);
    if (!Number.isFinite(n)) {
      return fallback;
    }
    const rounded = Math.round(n);
    if (rounded < min) {
      return min;
    }
    if (rounded > max) {
      return max;
    }
    return rounded;
  }

  function clampZoomPct(zoomPct) {
    return clampInt(zoomPct, MIN_ZOOM_PCT, MAX_ZOOM_PCT, DEFAULT_ZOOM_PCT);
  }

  function clampMinFontSizePx(px) {
    return clampInt(px, MIN_FONT_SIZE_PX_MIN, MIN_FONT_SIZE_PX_MAX, 0);
  }

  function normalizePresetName(raw) {
    if (typeof raw !== 'string') {
      return null;
    }
    const norm = raw.trim().toLowerCase().replace(/-/g, '_');
    return Object.prototype.hasOwnProperty.call(PRESET_CONFIGS, norm)
      ? norm
      : null;
  }

  function getPresetConfig(raw) {
    const name = normalizePresetName(raw);
    return name ? Object.assign({}, PRESET_CONFIGS[name]) : null;
  }

  function sanitizePlainText(text) {
    if (typeof text !== 'string') {
      return '';
    }
    return text
      .replace(/[\u0000-\u001F\u007F]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function buildA11yStylesheet(config) {
    const cfg = config || {};
    const alwaysShowFocusRing = Boolean(cfg.alwaysShowFocusRing);
    const forceReducedMotion = Boolean(cfg.forceReducedMotion);
    const underlineAllLinks = Boolean(cfg.underlineAllLinks);
    const highLegibilityFont = Boolean(cfg.highLegibilityFont);
    const minFontSizePx = clampMinFontSizePx(cfg.minFontSizePx);

    if (
      !alwaysShowFocusRing &&
      !forceReducedMotion &&
      !underlineAllLinks &&
      !highLegibilityFont &&
      minFontSizePx <= 0
    ) {
      return '';
    }

    const blocks = [];
    const rootLines = [
      ':root {',
      '  --boring-a11y-focus-ring: #005fcc;',
      '  --boring-a11y-focus-halo: #ffffff;',
    ];
    if (minFontSizePx > 0) {
      rootLines.push(
        '  --boring-a11y-min-font-size: ' + String(minFontSizePx) + 'px;'
      );
    }
    rootLines.push('}');
    blocks.push(rootLines.join('\n'));

    if (alwaysShowFocusRing) {
      blocks.push(
        [
          '@media (prefers-color-scheme: dark) {',
          '  :root {',
          '    --boring-a11y-focus-ring: #66b2ff;',
          '    --boring-a11y-focus-halo: #000000;',
          '  }',
          '}',
        ].join('\n')
      );
      blocks.push(
        [
          '@media (prefers-contrast: more) {',
          '  :root {',
          '    --boring-a11y-focus-ring: #ffea00;',
          '    --boring-a11y-focus-halo: #000000;',
          '  }',
          '}',
        ].join('\n')
      );
      blocks.push(
        [
          ':focus-visible,',
          'a:focus,',
          'button:focus,',
          'input:focus,',
          'select:focus,',
          'textarea:focus,',
          'summary:focus,',
          '[tabindex]:focus {',
          '  outline: 3px solid var(--boring-a11y-focus-ring) !important;',
          '  outline-offset: 2px !important;',
          '  box-shadow: 0 0 0 5px var(--boring-a11y-focus-halo) !important;',
          '}',
        ].join('\n')
      );
    }

    if (forceReducedMotion) {
      blocks.push(
        [
          '*,',
          '*::before,',
          '*::after {',
          '  animation-duration: 0.001ms !important;',
          '  animation-iteration-count: 1 !important;',
          '  transition-duration: 0.001ms !important;',
          '  transition-delay: 0ms !important;',
          '  scroll-behavior: auto !important;',
          '}',
        ].join('\n')
      );
    }

    if (underlineAllLinks) {
      blocks.push(
        [
          'a[href],',
          'a[href] *,',
          '[role="link"] {',
          '  text-decoration-line: underline !important;',
          '  text-decoration-thickness: max(0.08em, 1.5px) !important;',
          '  text-underline-offset: 0.16em !important;',
          '  text-decoration-skip-ink: auto !important;',
          '}',
        ].join('\n')
      );
    }

    if (highLegibilityFont) {
      blocks.push(
        [
          'body,',
          'p,',
          'li,',
          'dd,',
          'dt,',
          'blockquote,',
          'td,',
          'th,',
          'label,',
          'input,',
          'textarea,',
          'button,',
          'select {',
          '  font-family: "Atkinson Hyperlegible", Verdana, Tahoma, "Segoe UI", system-ui, -apple-system, sans-serif !important;',
          '  letter-spacing: 0.02em !important;',
          '  word-spacing: 0.08em !important;',
          '}',
        ].join('\n')
      );
    }

    if (minFontSizePx > 0) {
      blocks.push(
        [
          'body,',
          'p,',
          'li,',
          'dd,',
          'dt,',
          'blockquote,',
          'td,',
          'th,',
          'label,',
          'input,',
          'textarea,',
          'button,',
          'select {',
          '  font-size: max(1em, var(--boring-a11y-min-font-size));',
          '}',
        ].join('\n')
      );
    }

    return blocks.join('\n\n') + '\n';
  }

  function formatTrapDetectedAnnouncement() {
    return 'Keyboard focus appears trapped. Press Alt+Escape or press Escape twice to move focus out.';
  }

  function formatEscapeAnnouncement(destinationLabel) {
    const dest = sanitizePlainText(destinationLabel) || 'top of page';
    return 'Escaped keyboard focus trap. Focus moved to ' + dest + '.';
  }

  function formatZoomAnnouncement(zoomPct, host) {
    const pct = clampZoomPct(zoomPct);
    const cleanHost = sanitizePlainText(host);
    if (cleanHost) {
      return 'Zoom set to ' + String(pct) + '% for ' + cleanHost + '.';
    }
    return 'Default zoom set to ' + String(pct) + '%.';
  }

  function formatPresetAnnouncement(presetName) {
    const norm = normalizePresetName(presetName);
    if (norm === 'standard') {
      return 'Comfort preset reset to Standard.';
    }
    if (norm === 'large_print') {
      return 'Comfort preset set to Large Print: 125% zoom, 16px minimum text size, clear focus ring, and underlined links.';
    }
    if (norm === 'calm_motion') {
      return 'Comfort preset set to Calm Motion: reduced page animations and always-visible focus ring.';
    }
    if (norm === 'high_contrast_focus') {
      return 'Comfort preset set to High-Contrast Focus: 125% zoom, high-visibility focus ring, underlined links, and reduced motion.';
    }
    return 'Accessibility settings updated.';
  }

  function getAttr(el, name) {
    if (!el || typeof el !== 'object') {
      return null;
    }
    if (typeof el.getAttribute === 'function') {
      return el.getAttribute(name);
    }
    if (el.attributes && typeof el.attributes.get === 'function') {
      const val = el.attributes.get(name);
      return val === undefined ? null : val;
    }
    return null;
  }

  function hasAttr(el, name) {
    if (!el || typeof el !== 'object') {
      return false;
    }
    if (typeof el.hasAttribute === 'function') {
      return el.hasAttribute(name);
    }
    return getAttr(el, name) !== null;
  }

  function getTagName(el) {
    if (!el || typeof el.tagName !== 'string') {
      return '';
    }
    return el.tagName.toUpperCase();
  }

  function getChildNodes(node) {
    if (!node || typeof node !== 'object') {
      return [];
    }
    if (node.childNodes && typeof node.childNodes.length === 'number') {
      return node.childNodes;
    }
    if (node.children && typeof node.children.length === 'number') {
      return node.children;
    }
    return [];
  }

  function isOwnHelperElement(el) {
    return hasAttr(el, STYLE_ATTR) || hasAttr(el, LIVE_ATTR);
  }

  function isElementHidden(el, win) {
    if (!el || typeof el !== 'object') {
      return true;
    }
    if (isOwnHelperElement(el)) {
      return true;
    }
    if (el.hidden === true || hasAttr(el, 'hidden') || hasAttr(el, 'inert')) {
      return true;
    }
    const ariaHidden = getAttr(el, 'aria-hidden');
    if (
      typeof ariaHidden === 'string' &&
      ariaHidden.trim().toLowerCase() === 'true'
    ) {
      return true;
    }
    if (el.style && typeof el.style === 'object') {
      const disp =
        typeof el.style.display === 'string'
          ? el.style.display.trim().toLowerCase()
          : '';
      const vis =
        typeof el.style.visibility === 'string'
          ? el.style.visibility.trim().toLowerCase()
          : '';
      if (disp === 'none' || vis === 'hidden' || vis === 'collapse') {
        return true;
      }
    }
    if (win && typeof win.getComputedStyle === 'function') {
      try {
        const cs = win.getComputedStyle(el);
        if (cs) {
          const cDisp =
            typeof cs.display === 'string'
              ? cs.display.trim().toLowerCase()
              : '';
          const cVis =
            typeof cs.visibility === 'string'
              ? cs.visibility.trim().toLowerCase()
              : '';
          if (cDisp === 'none' || cVis === 'hidden' || cVis === 'collapse') {
            return true;
          }
        }
      } catch (_err) {
        // Ignore computed-style errors on detached or stub elements.
      }
    }
    return false;
  }

  function isElementOrAncestorHidden(el, win) {
    let cur = el;
    let depth = 0;
    while (cur && depth < 128) {
      if (isElementHidden(cur, win)) {
        return true;
      }
      cur = cur.parentNode || null;
      depth += 1;
    }
    return false;
  }

  function isNodeInside(node, container) {
    if (!node || !container) {
      return false;
    }
    let cur = node;
    let depth = 0;
    while (cur && depth < 128) {
      if (cur === container) {
        return true;
      }
      cur = cur.parentNode || null;
      depth += 1;
    }
    return false;
  }

  function isLegitimateModalDialog(el) {
    if (!el || typeof el !== 'object') {
      return false;
    }
    const tag = getTagName(el);
    if (tag === 'DIALOG') {
      if (el.open === true || hasAttr(el, 'open')) {
        return true;
      }
    }
    const role = (getAttr(el, 'role') || '').trim().toLowerCase();
    const ariaModal = (getAttr(el, 'aria-modal') || '').trim().toLowerCase();
    if ((role === 'dialog' || role === 'alertdialog') && ariaModal === 'true') {
      return true;
    }
    return false;
  }

  function findModalDialogAncestor(el) {
    let cur = el;
    let depth = 0;
    while (cur && depth < 128) {
      if (isLegitimateModalDialog(cur)) {
        return cur;
      }
      cur = cur.parentNode || null;
      depth += 1;
    }
    return null;
  }

  function isDocumentRootElement(el, doc) {
    if (!el || !doc) {
      return false;
    }
    return el === doc.body || el === doc.documentElement || el === doc;
  }

  function isNaturallyFocusable(el) {
    if (!el || typeof el !== 'object') {
      return false;
    }
    if (el.disabled === true || hasAttr(el, 'disabled')) {
      return false;
    }
    const tag = getTagName(el);
    if (tag === 'A' || tag === 'AREA') {
      return hasAttr(el, 'href');
    }
    if (tag === 'BUTTON' || tag === 'SELECT' || tag === 'TEXTAREA' || tag === 'SUMMARY') {
      return true;
    }
    if (tag === 'INPUT') {
      const inputType = (getAttr(el, 'type') || '').trim().toLowerCase();
      return inputType !== 'hidden';
    }
    const tabindex = getAttr(el, 'tabindex');
    if (tabindex !== null && tabindex !== '') {
      const parsed = Number(tabindex);
      return Number.isFinite(parsed) && parsed >= 0;
    }
    return false;
  }

  function isElementTabbable(el, win) {
    if (!el || typeof el !== 'object') {
      return false;
    }
    if (isElementOrAncestorHidden(el, win)) {
      return false;
    }
    return isNaturallyFocusable(el);
  }

  function getAncestors(el) {
    const chain = [];
    let cur = el;
    let depth = 0;
    while (cur && depth < 128) {
      chain.push(cur);
      cur = cur.parentNode || null;
      depth += 1;
    }
    return chain;
  }

  function findLowestCommonAncestor(elements) {
    if (!elements || elements.length === 0) {
      return null;
    }
    let common = getAncestors(elements[0]);
    for (let i = 1; i < elements.length; i++) {
      const set = new Set(getAncestors(elements[i]));
      common = common.filter(function (node) {
        return set.has(node);
      });
      if (common.length === 0) {
        return null;
      }
    }
    return common[0] || null;
  }

  function classifyLandmark(el) {
    const tag = getTagName(el);
    const role = (getAttr(el, 'role') || '').trim().toLowerCase();
    if (tag === 'MAIN' || role === 'main') {
      return { priority: 1, label: 'main content' };
    }
    if (tag === 'NAV' || role === 'navigation') {
      return { priority: 2, label: 'navigation landmark' };
    }
    if (tag === 'HEADER' || role === 'banner') {
      return { priority: 3, label: 'page header' };
    }
    if (tag === 'H1') {
      return { priority: 4, label: 'main heading' };
    }
    if (role === 'region') {
      return { priority: 5, label: 'page region' };
    }
    return null;
  }

  function walkVisibleElements(rootNode, win, visitor) {
    if (!rootNode || typeof rootNode !== 'object') {
      return;
    }
    let visited = 0;
    const stack = [rootNode];
    while (stack.length > 0 && visited < MAX_DOM_NODES) {
      const node = stack.pop();
      if (!node || typeof node !== 'object') {
        continue;
      }
      visited += 1;
      const isEl = node.nodeType === 1 || typeof node.tagName === 'string';
      if (isEl) {
        if (isElementHidden(node, win)) {
          continue;
        }
        if (visitor(node) === false) {
          return;
        }
      }
      const children = getChildNodes(node);
      for (let i = children.length - 1; i >= 0; i--) {
        stack.push(children[i]);
      }
    }
  }

  function findSafeEscapeTarget(doc, win, activeEl, excludedContainer) {
    const rootNode = (doc && (doc.body || doc.documentElement)) || null;
    if (!rootNode) {
      return { target: null, label: 'top of page' };
    }

    let bestLandmark = null;
    let bestPriority = 999;
    let bestLandmarkLabel = '';
    let firstOutsideFocusable = null;

    walkVisibleElements(rootNode, win, function (node) {
      if (node === doc.body || node === doc.documentElement) {
        return true;
      }
      if (node === activeEl) {
        return true;
      }
      if (excludedContainer && isNodeInside(node, excludedContainer)) {
        return true;
      }
      // Never land on an element that itself contains the trapped element,
      // unless it's the final body fallback.
      if (activeEl && isNodeInside(activeEl, node)) {
        return true;
      }

      const landmark = classifyLandmark(node);
      if (landmark && landmark.priority < bestPriority) {
        bestPriority = landmark.priority;
        bestLandmark = node;
        bestLandmarkLabel = landmark.label;
      }

      if (!firstOutsideFocusable && isNaturallyFocusable(node)) {
        firstOutsideFocusable = node;
      }
      return true;
    });

    if (bestLandmark) {
      return { target: bestLandmark, label: bestLandmarkLabel };
    }
    if (firstOutsideFocusable) {
      return {
        target: firstOutsideFocusable,
        label: 'next available page control',
      };
    }
    return { target: rootNode, label: 'top of page' };
  }

  function hasOutsideEscapeTarget(doc, win, excludedContainer) {
    const rootNode = (doc && (doc.body || doc.documentElement)) || null;
    if (!rootNode || !excludedContainer) {
      return false;
    }
    let found = false;
    walkVisibleElements(rootNode, win, function (node) {
      if (node === doc.body || node === doc.documentElement) {
        return true;
      }
      if (isNodeInside(node, excludedContainer)) {
        return true;
      }
      if (isNodeInside(excludedContainer, node)) {
        return true;
      }
      if (classifyLandmark(node) || isNaturallyFocusable(node)) {
        found = true;
        return false;
      }
      return true;
    });
    return found;
  }

  function removeNode(node) {
    if (node && node.parentNode && typeof node.parentNode.removeChild === 'function') {
      node.parentNode.removeChild(node);
    }
  }

  function attachAccessibilityHelper(doc, options) {
    const opts = options || {};
    const targetDoc =
      doc || (typeof document !== 'undefined' ? document : null);
    if (!targetDoc || typeof targetDoc.createElement !== 'function') {
      throw new Error('attachAccessibilityHelper requires a valid DOM document');
    }

    const win =
      opts.window ||
      (targetDoc.defaultView ? targetDoc.defaultView : null) ||
      (typeof window !== 'undefined' ? window : null);

    if (activeHelpers && activeHelpers.has(targetDoc)) {
      const prior = activeHelpers.get(targetDoc);
      if (prior && typeof prior.detach === 'function') {
        prior.detach();
      }
    }

    const nowFn =
      typeof opts.now === 'function'
        ? opts.now
        : function () {
            return Date.now();
          };

    const singleElementThreshold = clampInt(
      opts.singleElementThreshold !== undefined
        ? opts.singleElementThreshold
        : DEFAULT_SINGLE_ELEMENT_THRESHOLD,
      2,
      10,
      DEFAULT_SINGLE_ELEMENT_THRESHOLD
    );
    const doubleEscapeWindowMs = clampInt(
      opts.doubleEscapeWindowMs !== undefined
        ? opts.doubleEscapeWindowMs
        : DEFAULT_DOUBLE_ESCAPE_WINDOW_MS,
      100,
      3000,
      DEFAULT_DOUBLE_ESCAPE_WINDOW_MS
    );

    const onTrapDetected =
      typeof opts.onTrapDetected === 'function' ? opts.onTrapDetected : null;
    const onEscape =
      typeof opts.onEscape === 'function' ? opts.onEscape : null;
    const onAnnounce =
      typeof opts.onAnnounce === 'function' ? opts.onAnnounce : null;

    let detached = false;
    let styleEl = null;
    let liveEl = null;
    let currentStyleConfig = {
      alwaysShowFocusRing: false,
      forceReducedMotion: false,
      underlineAllLinks: false,
      highLegibilityFont: false,
      minFontSizePx: 0,
    };
    let lastAnnouncement = '';
    let lastEscapeAtMs = 0;

    let stuckSingleCount = 0;
    let tabHistory = [];
    let pendingTabCheck = null;
    let pendingTimerId = null;
    let trapState = {
      trapped: false,
      kind: 'none',
      element: null,
      container: null,
    };

    const registeredListeners = [];
    const tempTabIndexTargets = new Set();

    function addTrackedListener(target, type, handler, listenerOpts) {
      if (!target || typeof target.addEventListener !== 'function') {
        return;
      }
      target.addEventListener(type, handler, listenerOpts);
      registeredListeners.push({
        target,
        type,
        handler,
        options: listenerOpts,
      });
    }

    function removeTrackedListener(target, type, handler, listenerOpts) {
      for (let i = registeredListeners.length - 1; i >= 0; i--) {
        const entry = registeredListeners[i];
        if (
          entry.target === target &&
          entry.type === type &&
          entry.handler === handler &&
          Boolean(entry.options) === Boolean(listenerOpts)
        ) {
          if (
            entry.target &&
            typeof entry.target.removeEventListener === 'function'
          ) {
            entry.target.removeEventListener(
              entry.type,
              entry.handler,
              entry.options
            );
          }
          registeredListeners.splice(i, 1);
        }
      }
    }

    function removeAllTrackedListeners() {
      for (let i = registeredListeners.length - 1; i >= 0; i--) {
        const entry = registeredListeners[i];
        if (
          entry.target &&
          typeof entry.target.removeEventListener === 'function'
        ) {
          entry.target.removeEventListener(
            entry.type,
            entry.handler,
            entry.options
          );
        }
      }
      registeredListeners.length = 0;
    }

    function clearPendingTimer() {
      if (pendingTimerId !== null) {
        if (typeof opts.cancelCheck === 'function') {
          opts.cancelCheck(pendingTimerId);
        } else if (typeof clearTimeout === 'function') {
          clearTimeout(pendingTimerId);
        }
        pendingTimerId = null;
      }
    }

    function restoreTempTabIndex(el) {
      if (!el || !tempTabIndexTargets.has(el)) {
        return;
      }
      tempTabIndexTargets.delete(el);
      if (typeof el.removeAttribute === 'function') {
        el.removeAttribute('tabindex');
        el.removeAttribute(TEMP_TABINDEX_ATTR);
      }
    }

    function restoreAllTempTabIndexes() {
      const snapshot = Array.from(tempTabIndexTargets);
      for (let i = 0; i < snapshot.length; i++) {
        restoreTempTabIndex(snapshot[i]);
      }
    }

    function ensureLiveRegion() {
      if (detached) {
        return null;
      }
      if (liveEl && liveEl.parentNode) {
        return liveEl;
      }
      const mount = targetDoc.body || targetDoc.documentElement;
      if (!mount || typeof mount.appendChild !== 'function') {
        return null;
      }
      liveEl = targetDoc.createElement('div');
      liveEl.setAttribute(LIVE_ATTR, 'true');
      liveEl.setAttribute('role', 'status');
      liveEl.setAttribute('aria-live', 'polite');
      liveEl.setAttribute('aria-atomic', 'true');
      if (liveEl.style && typeof liveEl.style === 'object') {
        liveEl.style.position = 'fixed';
        liveEl.style.width = '1px';
        liveEl.style.height = '1px';
        liveEl.style.margin = '-1px';
        liveEl.style.padding = '0';
        liveEl.style.border = '0';
        liveEl.style.overflow = 'hidden';
        liveEl.style.clip = 'rect(0, 0, 0, 0)';
        liveEl.style.whiteSpace = 'nowrap';
      }
      mount.appendChild(liveEl);
      return liveEl;
    }

    function announce(message) {
      if (detached) {
        return '';
      }
      const clean = sanitizePlainText(message);
      lastAnnouncement = clean;
      const region = ensureLiveRegion();
      if (region) {
        region.textContent = clean;
      }
      if (onAnnounce && clean) {
        onAnnounce(clean);
      }
      return clean;
    }

    function removeStyles() {
      if (styleEl) {
        removeNode(styleEl);
        styleEl = null;
      }
      currentStyleConfig = {
        alwaysShowFocusRing: false,
        forceReducedMotion: false,
        underlineAllLinks: false,
        highLegibilityFont: false,
        minFontSizePx: 0,
      };
    }

    function applyStyles(config) {
      if (detached) {
        return '';
      }
      const cfg = config || {};
      const normalized = {
        alwaysShowFocusRing: Boolean(cfg.alwaysShowFocusRing),
        forceReducedMotion: Boolean(cfg.forceReducedMotion),
        underlineAllLinks: Boolean(cfg.underlineAllLinks),
        highLegibilityFont: Boolean(cfg.highLegibilityFont),
        minFontSizePx: clampMinFontSizePx(cfg.minFontSizePx),
      };
      currentStyleConfig = normalized;

      const css = buildA11yStylesheet(normalized);
      if (!css) {
        if (styleEl) {
          removeNode(styleEl);
          styleEl = null;
        }
        return '';
      }

      const mount = targetDoc.head || targetDoc.documentElement || targetDoc.body;
      if (!mount || typeof mount.appendChild !== 'function') {
        return css;
      }
      if (!styleEl) {
        styleEl = targetDoc.createElement('style');
        styleEl.setAttribute(STYLE_ATTR, 'true');
        styleEl.setAttribute('type', 'text/css');
        mount.appendChild(styleEl);
      } else if (!styleEl.parentNode) {
        mount.appendChild(styleEl);
      }
      styleEl.textContent = css;
      return css;
    }

    function applyPreset(presetName, presetOpts) {
      if (detached) {
        return null;
      }
      const cfg = getPresetConfig(presetName);
      if (!cfg) {
        return null;
      }
      applyStyles(cfg);
      const silent = Boolean(presetOpts && presetOpts.silent);
      const announcement = silent
        ? ''
        : announce(formatPresetAnnouncement(cfg.name));
      return {
        preset: cfg.name,
        config: cfg,
        announcement,
      };
    }

    function resetToStandard(resetOpts) {
      return applyPreset('standard', resetOpts);
    }

    function announceZoom(zoomPct, host) {
      if (detached) {
        return '';
      }
      return announce(formatZoomAnnouncement(zoomPct, host));
    }

    function announcePreset(presetName) {
      if (detached) {
        return '';
      }
      return announce(formatPresetAnnouncement(presetName));
    }

    function resetTrapDetection() {
      stuckSingleCount = 0;
      tabHistory = [];
      trapState = {
        trapped: false,
        kind: 'none',
        element: null,
        container: null,
      };
    }

    function setTrapDetected(kind, element, container) {
      const wasTrapped = trapState.trapped;
      trapState = {
        trapped: true,
        kind,
        element: element || null,
        container: container || null,
      };
      if (!wasTrapped) {
        announce(formatTrapDetectedAnnouncement());
        if (onTrapDetected) {
          onTrapDetected(Object.assign({}, trapState));
        }
      }
    }

    function detectContainerLoop() {
      if (tabHistory.length < 4) {
        return null;
      }
      const lastDir = tabHistory[tabHistory.length - 1].shiftKey;
      const sameDir = [];
      for (let i = tabHistory.length - 1; i >= 0; i--) {
        if (tabHistory[i].shiftKey !== lastDir) {
          break;
        }
        sameDir.push(tabHistory[i].element);
      }
      sameDir.reverse();

      for (let cycleLen = 2; cycleLen <= MAX_LOOP_SIZE; cycleLen++) {
        if (sameDir.length < cycleLen * 2) {
          continue;
        }
        const start = sameDir.length - cycleLen * 2;
        const firstHalf = sameDir.slice(start, start + cycleLen);
        const secondHalf = sameDir.slice(start + cycleLen);

        if (new Set(firstHalf).size !== cycleLen) {
          continue;
        }
        let matchesCycle = true;
        for (let k = 0; k < cycleLen; k++) {
          if (firstHalf[k] !== secondHalf[k]) {
            matchesCycle = false;
            break;
          }
        }
        if (!matchesCycle) {
          continue;
        }

        const lca = findLowestCommonAncestor(firstHalf);
        if (!lca || isDocumentRootElement(lca, targetDoc)) {
          continue;
        }
        if (findModalDialogAncestor(lca)) {
          continue;
        }
        if (!hasOutsideEscapeTarget(targetDoc, win, lca)) {
          continue;
        }
        return {
          container: lca,
          cycleElements: firstHalf,
        };
      }
      return null;
    }

    function evaluateTabTransition(beforeEl, afterEl, shiftKey) {
      if (detached) {
        return trapState;
      }
      if (!afterEl || isDocumentRootElement(afterEl, targetDoc)) {
        resetTrapDetection();
        return trapState;
      }

      if (findModalDialogAncestor(afterEl)) {
        resetTrapDetection();
        return trapState;
      }

      if (
        beforeEl &&
        afterEl === beforeEl &&
        !isDocumentRootElement(beforeEl, targetDoc)
      ) {
        stuckSingleCount += 1;
        if (stuckSingleCount >= singleElementThreshold) {
          const parentBox =
            beforeEl.parentNode &&
            !isDocumentRootElement(beforeEl.parentNode, targetDoc) &&
            !findModalDialogAncestor(beforeEl.parentNode)
              ? beforeEl.parentNode
              : null;
          setTrapDetected('single_element', afterEl, parentBox);
        }
        return trapState;
      }

      // Focus moved to a different element.
      stuckSingleCount = 0;
      const dir = Boolean(shiftKey);
      if (
        tabHistory.length === 0 &&
        beforeEl &&
        !isDocumentRootElement(beforeEl, targetDoc) &&
        !findModalDialogAncestor(beforeEl)
      ) {
        tabHistory.push({ element: beforeEl, shiftKey: dir });
      }
      tabHistory.push({ element: afterEl, shiftKey: dir });
      if (tabHistory.length > MAX_TAB_HISTORY) {
        tabHistory.splice(0, tabHistory.length - MAX_TAB_HISTORY);
      }

      const loop = detectContainerLoop();
      if (loop) {
        setTrapDetected('container_loop', afterEl, loop.container);
      } else if (trapState.trapped) {
        // Focus moved outside the previously detected trap.
        const stillInside =
          trapState.container && isNodeInside(afterEl, trapState.container);
        if (!stillInside) {
          trapState = {
            trapped: false,
            kind: 'none',
            element: null,
            container: null,
          };
        }
      }
      return trapState;
    }

    function flushPendingTabCheck() {
      if (!pendingTabCheck) {
        return trapState;
      }
      const step = pendingTabCheck;
      pendingTabCheck = null;
      clearPendingTimer();
      return evaluateTabTransition(
        step.beforeEl,
        targetDoc.activeElement || null,
        step.shiftKey
      );
    }

    function focusTargetSafely(target) {
      if (!target || typeof target !== 'object') {
        return false;
      }
      const needsTempTabIndex =
        !isNaturallyFocusable(target) && !hasAttr(target, 'tabindex');
      if (needsTempTabIndex && typeof target.setAttribute === 'function') {
        target.setAttribute('tabindex', '-1');
        target.setAttribute(TEMP_TABINDEX_ATTR, 'true');
        tempTabIndexTargets.add(target);
        const onBlur = function () {
          removeTrackedListener(target, 'blur', onBlur, false);
          restoreTempTabIndex(target);
        };
        addTrackedListener(target, 'blur', onBlur, false);
      }
      if (typeof target.focus === 'function') {
        try {
          target.focus({ preventScroll: false });
        } catch (_err) {
          try {
            target.focus();
          } catch (_err2) {
            return false;
          }
        }
        return true;
      }
      return false;
    }

    function escapeFocusTrap(escapeOpts) {
      if (detached) {
        return {
          escaped: false,
          reason: 'detached',
          trigger: '',
          target: null,
          destinationLabel: '',
          announcement: '',
        };
      }

      flushPendingTabCheck();

      const info = escapeOpts || {};
      const trigger = info.trigger || 'manual';
      const ev = info.event || null;
      if (ev) {
        if (typeof ev.preventDefault === 'function') {
          ev.preventDefault();
        }
        if (typeof ev.stopPropagation === 'function') {
          ev.stopPropagation();
        }
      }

      const activeEl = targetDoc.activeElement || null;
      let excludedContainer = null;
      if (
        trapState.container &&
        activeEl &&
        isNodeInside(activeEl, trapState.container)
      ) {
        excludedContainer = trapState.container;
      } else if (activeEl) {
        const modal = findModalDialogAncestor(activeEl);
        if (modal) {
          excludedContainer = modal;
        }
      }

      const found = findSafeEscapeTarget(
        targetDoc,
        win,
        activeEl,
        excludedContainer
      );
      const target = found.target;
      const focused = target ? focusTargetSafely(target) : false;
      const destinationLabel = found.label;

      resetTrapDetection();
      lastEscapeAtMs = 0;

      const announcement = announce(formatEscapeAnnouncement(destinationLabel));
      const result = {
        escaped: focused || Boolean(target),
        trigger,
        target,
        destinationLabel,
        announcement,
      };
      if (onEscape) {
        onEscape(result);
      }
      return result;
    }

    function handleKeyDown(event) {
      if (detached || !event) {
        return;
      }
      const key = typeof event.key === 'string' ? event.key : '';

      if (key === 'Escape' || key === 'Esc') {
        clearPendingTimer();
        pendingTabCheck = null;

        // Alt+Escape immediately escapes any focus trap.
        if (event.altKey && !event.ctrlKey && !event.metaKey) {
          escapeFocusTrap({ trigger: 'alt_escape', event });
          return;
        }

        // Plain double-Escape within doubleEscapeWindowMs also escapes.
        if (!event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
          const ts = Number(nowFn());
          const elapsed = ts - lastEscapeAtMs;
          if (
            lastEscapeAtMs > 0 &&
            Number.isFinite(elapsed) &&
            elapsed >= 0 &&
            elapsed <= doubleEscapeWindowMs
          ) {
            lastEscapeAtMs = 0;
            escapeFocusTrap({ trigger: 'double_escape', event });
          } else {
            lastEscapeAtMs = Number.isFinite(ts) ? ts : 0;
          }
          return;
        }
      }

      // Any non-Escape key clears the double-Escape window.
      lastEscapeAtMs = 0;

      if (key === 'Tab' && !event.altKey && !event.ctrlKey && !event.metaKey) {
        // Finalize any earlier pending Tab step synchronously before starting
        // the next one so rapid Tab bursts never lose transitions.
        flushPendingTabCheck();

        const beforeEl = targetDoc.activeElement || null;
        const shiftKey = Boolean(event.shiftKey);
        pendingTabCheck = { beforeEl, shiftKey };

        const runCheck = function () {
          pendingTimerId = null;
          flushPendingTabCheck();
        };

        if (typeof opts.scheduleCheck === 'function') {
          pendingTimerId = opts.scheduleCheck(runCheck);
        } else if (typeof setTimeout === 'function') {
          pendingTimerId = setTimeout(runCheck, 0);
        }
      }
    }

    function handlePageHide() {
      detach();
    }

    function getState() {
      return {
        detached,
        hasStyleElement: Boolean(styleEl && styleEl.parentNode),
        hasLiveRegion: Boolean(liveEl && liveEl.parentNode),
        styleConfig: Object.assign({}, currentStyleConfig),
        trap: Object.assign({}, trapState),
        stuckSingleCount,
        lastAnnouncement,
        trackedListenerCount: registeredListeners.length,
        tempTabIndexCount: tempTabIndexTargets.size,
      };
    }

    function detach() {
      if (detached) {
        return;
      }
      detached = true;
      clearPendingTimer();
      pendingTabCheck = null;
      removeAllTrackedListeners();
      restoreAllTempTabIndexes();
      if (styleEl) {
        removeNode(styleEl);
        styleEl = null;
      }
      if (liveEl) {
        removeNode(liveEl);
        liveEl = null;
      }
      resetTrapDetection();
      lastEscapeAtMs = 0;
      if (activeHelpers && activeHelpers.get(targetDoc) === controller) {
        activeHelpers.delete(targetDoc);
      }
    }

    addTrackedListener(targetDoc, 'keydown', handleKeyDown, true);
    if (win && win !== targetDoc) {
      addTrackedListener(win, 'pagehide', handlePageHide, false);
      addTrackedListener(win, 'beforeunload', handlePageHide, false);
    }

    if (opts.initialPreset) {
      applyPreset(opts.initialPreset, { silent: true });
    } else if (opts.initialStyles) {
      applyStyles(opts.initialStyles);
    }

    const controller = {
      applyStyles,
      removeStyles,
      applyPreset,
      resetToStandard,
      announce,
      announceZoom,
      announcePreset,
      escapeFocusTrap,
      flushPendingTabCheck,
      getState,
      detach,
    };

    if (activeHelpers) {
      activeHelpers.set(targetDoc, controller);
    }

    return controller;
  }

  const api = Object.freeze({
    STYLE_ATTR,
    LIVE_ATTR,
    TEMP_TABINDEX_ATTR,
    PRESET_CONFIGS,
    clampZoomPct,
    clampMinFontSizePx,
    normalizePresetName,
    getPresetConfig,
    buildA11yStylesheet,
    formatTrapDetectedAnnouncement,
    formatEscapeAnnouncement,
    formatZoomAnnouncement,
    formatPresetAnnouncement,
    isLegitimateModalDialog,
    isElementTabbable,
    attachAccessibilityHelper,
  });

  if (typeof module === 'object' && module && module.exports) {
    module.exports = api;
  }
  return api;
})();

// Copyright 2026 boring. BSD style license.
// Zero-dependency isolated-world article outline, reading-time estimator,
// and print-header metadata builder for Boring Browser Reader Mode.
//
// Design invariants:
//   - Zero external assets and zero network calls.
//   - Isolated-world safe: never attaches state to window, document, or globalThis.
//   - Extracts a clean <h1>-<h4> table-of-contents tree, skipping hidden and
//     empty headings, and generating collision-free anchor IDs without ever
//     clobbering existing element IDs.
//   - Computes accurate word counts and reading-time estimates across both
//     Latin/whitespace scripts and CJK character density.
//   - Builds clean, XSS-safe print-header metadata using textContent only,
//     with zero em dashes.
(function (root) {
  'use strict';

  const DEFAULT_LATIN_WPM = 220;
  const DEFAULT_CJK_CPM = 450;
  const MIN_READING_RATE = 40;
  const MAX_READING_RATE = 2000;
  const MAX_HEADING_LENGTH = 160;
  const MAX_METADATA_LENGTH = 240;
  const MAX_DOM_NODES = 50000;
  const MAX_SLUG_LENGTH = 64;

  const PRINT_HEADER_ATTR = 'data-boring-reader-print-header';
  const OUTLINE_ATTR = 'data-boring-reader-toc';
  const CHROME_ATTR = 'data-boring-reader-chrome';

  const SKIP_TAGS = Object.freeze({
    SCRIPT: true,
    STYLE: true,
    NOSCRIPT: true,
    TEMPLATE: true,
    SVG: true,
    IFRAME: true,
    OBJECT: true,
    EMBED: true,
    AUDIO: true,
    VIDEO: true,
    CANVAS: true,
  });

  const BLOCK_BREAK_TAGS = Object.freeze({
    ADDRESS: true,
    ARTICLE: true,
    ASIDE: true,
    BLOCKQUOTE: true,
    BR: true,
    DD: true,
    DETAILS: true,
    DIV: true,
    DL: true,
    DT: true,
    FIGCAPTION: true,
    FIGURE: true,
    FOOTER: true,
    H1: true,
    H2: true,
    H3: true,
    H4: true,
    H5: true,
    H6: true,
    HEADER: true,
    HR: true,
    LI: true,
    MAIN: true,
    NAV: true,
    OL: true,
    P: true,
    PRE: true,
    SECTION: true,
    SUMMARY: true,
    TABLE: true,
    TD: true,
    TH: true,
    TR: true,
    UL: true,
  });

  const HEADING_LEVELS = Object.freeze({
    H1: 1,
    H2: 2,
    H3: 3,
    H4: 4,
  });

  const CHROME_ATTRIBUTES = Object.freeze([
    'data-boring-reader-chrome',
    'data-boring-reader-toc',
    'data-boring-reader-tts',
    'data-boring-reader-print-header',
  ]);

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

  function setAttr(el, name, value) {
    if (!el || typeof el !== 'object') {
      return;
    }
    if (typeof el.setAttribute === 'function') {
      el.setAttribute(name, String(value));
    }
    if (name === 'id') {
      el.id = String(value);
    }
  }

  function getTagName(el) {
    if (!el || typeof el.tagName !== 'string') {
      return '';
    }
    return el.tagName.toUpperCase();
  }

  function getElementId(el) {
    if (!el || typeof el !== 'object') {
      return '';
    }
    if (typeof el.id === 'string' && el.id.trim().length > 0) {
      return el.id.trim();
    }
    const attrId = getAttr(el, 'id');
    if (typeof attrId === 'string' && attrId.trim().length > 0) {
      return attrId.trim();
    }
    return '';
  }

  function isReaderChromeElement(el) {
    for (let i = 0; i < CHROME_ATTRIBUTES.length; i++) {
      if (hasAttr(el, CHROME_ATTRIBUTES[i])) {
        return true;
      }
    }
    return false;
  }

  function isElementHidden(el, win) {
    if (!el || typeof el !== 'object') {
      return true;
    }
    const tag = getTagName(el);
    if (SKIP_TAGS[tag]) {
      return true;
    }
    if (isReaderChromeElement(el)) {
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

  function isElementOrAncestorHidden(el, stopAt, win) {
    let cur = el;
    let depth = 0;
    while (cur && depth < 128) {
      if (isElementHidden(cur, win)) {
        return true;
      }
      if (cur === stopAt) {
        break;
      }
      cur = cur.parentNode || null;
      depth += 1;
    }
    return false;
  }

  function normalizeWhitespace(text) {
    if (typeof text !== 'string') {
      return '';
    }
    return text
      .replace(/[\u0000-\u001F\u007F]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function truncateClean(text, maxChars) {
    const clean = normalizeWhitespace(text);
    const limit =
      typeof maxChars === 'number' && maxChars > 0
        ? Math.floor(maxChars)
        : MAX_HEADING_LENGTH;
    if (clean.length <= limit) {
      return clean;
    }
    let cut = limit;
    // Never split a UTF-16 surrogate pair.
    if (cut > 0) {
      const code = clean.charCodeAt(cut - 1);
      if (code >= 0xd800 && code <= 0xdbff) {
        cut -= 1;
      }
    }
    return clean.slice(0, cut).trim();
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

  function getVisibleNodeText(node, win, state) {
    if (!node || typeof node !== 'object') {
      return '';
    }
    if (state.visited >= MAX_DOM_NODES) {
      return '';
    }
    state.visited += 1;

    // Text node (nodeType === 3) or synthetic text holder without tagName.
    if (node.nodeType === 3) {
      return typeof node.nodeValue === 'string'
        ? node.nodeValue
        : typeof node.textContent === 'string'
          ? node.textContent
          : '';
    }

    const isElement =
      node.nodeType === 1 || typeof node.tagName === 'string';
    const tag = isElement ? getTagName(node) : '';
    if (isElement && isElementHidden(node, win)) {
      return '';
    }
    if (tag === 'BR' || tag === 'HR') {
      return ' ';
    }

    const children = getChildNodes(node);
    const isBlock = Boolean(BLOCK_BREAK_TAGS[tag]);
    if (children.length === 0) {
      const leaf =
        typeof node.textContent === 'string'
          ? node.textContent
          : typeof node.innerText === 'string'
            ? node.innerText
            : '';
      return isBlock && leaf ? ' ' + leaf + ' ' : leaf;
    }

    const parts = [];
    for (let i = 0; i < children.length; i++) {
      const piece = getVisibleNodeText(children[i], win, state);
      if (piece) {
        parts.push(piece);
      }
    }
    const joined = parts.join('');
    return isBlock && joined ? ' ' + joined + ' ' : joined;
  }

  function resolveDocumentAndRoot(docOrRoot, options) {
    const opts = options || {};
    let doc = opts.document || null;
    let container = docOrRoot || null;

    if (
      container &&
      typeof container === 'object' &&
      !container.tagName &&
      (container.body || container.documentElement)
    ) {
      doc = doc || container;
      container = container.body || container.documentElement;
    } else if (container && container.ownerDocument) {
      doc = doc || container.ownerDocument;
    }

    if (!doc && typeof document !== 'undefined') {
      doc = document;
    }
    if (!container && doc) {
      container = doc.body || doc.documentElement || doc;
    }

    const win =
      opts.window ||
      (doc && doc.defaultView ? doc.defaultView : null) ||
      (typeof window !== 'undefined' ? window : null);

    return { doc, container, win };
  }

  function collectExistingIds(doc, fallbackRoot) {
    const ids = new Set();
    const roots = [];
    const docRoot = doc && (doc.documentElement || doc.body);
    if (docRoot) {
      roots.push(docRoot);
    }
    if (fallbackRoot && fallbackRoot !== docRoot) {
      roots.push(fallbackRoot);
    }
    if (roots.length === 0) {
      return ids;
    }

    let visited = 0;
    const seenNodes = new Set();
    for (let r = 0; r < roots.length && visited < MAX_DOM_NODES; r++) {
      const stack = [roots[r]];
      while (stack.length > 0 && visited < MAX_DOM_NODES) {
        const node = stack.pop();
        if (!node || typeof node !== 'object' || seenNodes.has(node)) {
          continue;
        }
        seenNodes.add(node);
        visited += 1;
        const existing = getElementId(node);
        if (existing) {
          ids.add(existing);
        }
        const children = getChildNodes(node);
        for (let i = children.length - 1; i >= 0; i--) {
          stack.push(children[i]);
        }
      }
    }

    if (ids.size === 0 && doc && typeof doc.querySelectorAll === 'function') {
      try {
        const list = doc.querySelectorAll('[id]');
        for (let i = 0; i < list.length && i < MAX_DOM_NODES; i++) {
          const existing = getElementId(list[i]);
          if (existing) {
            ids.add(existing);
          }
        }
      } catch (_err) {
        // Ignore querySelectorAll errors on stub documents.
      }
    }
    return ids;
  }

  function slugifyHeading(text) {
    const clean = normalizeWhitespace(text);
    if (!clean) {
      return '';
    }
    let normalized = clean;
    if (typeof normalized.normalize === 'function') {
      try {
        normalized = normalized
          .normalize('NFKD')
          .replace(/[\u0300-\u036F]/g, '');
      } catch (_err) {
        // Fallback to raw text if Unicode normalize is unavailable.
      }
    }
    const slug = normalized
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, MAX_SLUG_LENGTH)
      .replace(/-+$/g, '');
    return slug;
  }

  function allocateUniqueId(baseSlug, usedIds, doc) {
    const isTaken = function (candidate) {
      if (usedIds.has(candidate)) {
        return true;
      }
      if (doc && typeof doc.getElementById === 'function') {
        try {
          if (doc.getElementById(candidate) !== null) {
            usedIds.add(candidate);
            return true;
          }
        } catch (_err) {
          // Ignore stub getElementById errors.
        }
      }
      return false;
    };

    if (!baseSlug) {
      let counter = 1;
      while (isTaken('section-' + String(counter))) {
        counter += 1;
      }
      const chosen = 'section-' + String(counter);
      usedIds.add(chosen);
      return chosen;
    }

    if (!isTaken(baseSlug)) {
      usedIds.add(baseSlug);
      return baseSlug;
    }
    let suffix = 2;
    while (isTaken(baseSlug + '-' + String(suffix))) {
      suffix += 1;
    }
    const chosen = baseSlug + '-' + String(suffix);
    usedIds.add(chosen);
    return chosen;
  }

  function extractOutline(docOrRoot, options) {
    const opts = options || {};
    const mutateDom = opts.mutateDom !== false;
    const maxTitleLength =
      typeof opts.maxTitleLength === 'number' && opts.maxTitleLength > 0
        ? Math.floor(opts.maxTitleLength)
        : MAX_HEADING_LENGTH;

    const { doc, container, win } = resolveDocumentAndRoot(docOrRoot, opts);
    if (!container) {
      return { tree: [], flat: [], headingCount: 0 };
    }

    const usedIds = collectExistingIds(doc, container);
    const headingElements = [];

    // Prefer deterministic DOM traversal so hidden ancestors are pruned early.
    const children = getChildNodes(container);
    if (children.length > 0 || HEADING_LEVELS[getTagName(container)]) {
      let visited = 0;
      const walk = function (node) {
        if (!node || typeof node !== 'object' || visited >= MAX_DOM_NODES) {
          return;
        }
        visited += 1;
        const isEl = node.nodeType === 1 || typeof node.tagName === 'string';
        if (!isEl) {
          return;
        }
        if (isElementHidden(node, win)) {
          return;
        }
        const tag = getTagName(node);
        if (HEADING_LEVELS[tag]) {
          headingElements.push(node);
          return;
        }
        const kids = getChildNodes(node);
        for (let i = 0; i < kids.length; i++) {
          walk(kids[i]);
        }
      };
      walk(container);
    } else if (typeof container.querySelectorAll === 'function') {
      const found = container.querySelectorAll('h1, h2, h3, h4');
      for (let i = 0; i < found.length && i < MAX_DOM_NODES; i++) {
        if (!isElementOrAncestorHidden(found[i], container, win)) {
          headingElements.push(found[i]);
        }
      }
    }

    const flat = [];
    const tree = [];
    const stack = [];

    for (let i = 0; i < headingElements.length; i++) {
      const el = headingElements[i];
      const level = HEADING_LEVELS[getTagName(el)];
      if (!level) {
        continue;
      }
      const rawText = getVisibleNodeText(el, win, { visited: 0 });
      const text = truncateClean(rawText, maxTitleLength);
      if (!text) {
        continue;
      }

      const existingId = getElementId(el);
      let id = existingId;
      let generatedId = false;
      if (!id) {
        const slug = slugifyHeading(text);
        id = allocateUniqueId(slug, usedIds, doc);
        generatedId = true;
        if (mutateDom) {
          setAttr(el, 'id', id);
        }
      } else {
        usedIds.add(id);
      }

      const item = {
        id,
        level,
        text,
        generatedId,
        element: el,
        children: [],
      };
      flat.push(item);

      while (stack.length > 0 && stack[stack.length - 1].level >= level) {
        stack.pop();
      }
      if (stack.length > 0) {
        stack[stack.length - 1].children.push(item);
      } else {
        tree.push(item);
      }
      stack.push(item);
    }

    return {
      tree,
      flat,
      headingCount: flat.length,
    };
  }

  // Matches Han ideographs (BMP + Extension A + Compatibility + Extensions B-F),
  // Japanese Hiragana/Katakana, halfwidth Katakana, and Bopomofo. Excludes
  // CJK punctuation (U+3000-U+303F, U+FF00-U+FF64) so punctuation never
  // inflates character counts.
  function isCjkCharacterCodePoint(cp) {
    if (cp >= 0x4e00 && cp <= 0x9fff) return true; // CJK Unified Ideographs
    if (cp >= 0x3400 && cp <= 0x4dbf) return true; // CJK Ext A
    if (cp >= 0x3040 && cp <= 0x309f) return true; // Hiragana
    if (cp >= 0x30a0 && cp <= 0x30ff) return true; // Katakana
    if (cp >= 0x31f0 && cp <= 0x31ff) return true; // Katakana Phonetic Ext
    if (cp >= 0x3100 && cp <= 0x312f) return true; // Bopomofo
    if (cp >= 0xf900 && cp <= 0xfaff) return true; // CJK Compat Ideographs
    if (cp >= 0xff65 && cp <= 0xff9f) return true; // Halfwidth Katakana
    if (cp >= 0x20000 && cp <= 0x2fa1f) return true; // CJK Ext B-F + Compat
    return false;
  }

  function isCjkPunctuationCodePoint(cp) {
    if (cp >= 0x3000 && cp <= 0x303f) return true; // CJK Symbols & Punctuation
    if (cp >= 0xff00 && cp <= 0xff64) return true; // Fullwidth ASCII/punct
    if (cp >= 0xfe30 && cp <= 0xfe4f) return true; // CJK Compatibility Forms
    return false;
  }

  function isWordToken(token) {
    if (!token) {
      return false;
    }
    for (let i = 0; i < token.length; i++) {
      const cp = token.codePointAt(i);
      if (cp > 0xffff) {
        i += 1;
      }
      // ASCII letters/digits.
      if (
        (cp >= 0x30 && cp <= 0x39) ||
        (cp >= 0x41 && cp <= 0x5a) ||
        (cp >= 0x61 && cp <= 0x7a)
      ) {
        return true;
      }
      // Latin Extended, Greek, Cyrillic, Arabic, Hebrew, Devanagari, Hangul,
      // and other non-punctuation Unicode letters/digits.
      if (
        (cp >= 0x00c0 && cp <= 0x024f) ||
        (cp >= 0x0370 && cp <= 0x052f) ||
        (cp >= 0x0590 && cp <= 0x06ff) ||
        (cp >= 0x0900 && cp <= 0x1eff) ||
        (cp >= 0xac00 && cp <= 0xd7af)
      ) {
        return true;
      }
    }
    return false;
  }

  function countWordsAndCjk(text) {
    if (typeof text !== 'string' || text.length === 0) {
      return { latinWordCount: 0, cjkCharCount: 0, wordCount: 0 };
    }

    let cjkCharCount = 0;
    const nonCjkParts = [];

    for (let i = 0; i < text.length; i++) {
      const cp = text.codePointAt(i);
      const step = cp > 0xffff ? 2 : 1;
      if (isCjkCharacterCodePoint(cp)) {
        cjkCharCount += 1;
        nonCjkParts.push(' ');
      } else if (isCjkPunctuationCodePoint(cp)) {
        nonCjkParts.push(' ');
      } else {
        nonCjkParts.push(step === 2 ? text.slice(i, i + 2) : text[i]);
      }
      if (step === 2) {
        i += 1;
      }
    }

    const stripped = nonCjkParts.join('');
    const rawTokens = stripped.split(/[\s/\\|]+/);
    let latinWordCount = 0;
    for (let i = 0; i < rawTokens.length; i++) {
      if (isWordToken(rawTokens[i])) {
        latinWordCount += 1;
      }
    }

    return {
      latinWordCount,
      cjkCharCount,
      wordCount: latinWordCount + cjkCharCount,
    };
  }

  function extractArticleText(docOrRoot, options) {
    if (typeof docOrRoot === 'string') {
      return normalizeWhitespace(docOrRoot);
    }
    const { container, win } = resolveDocumentAndRoot(docOrRoot, options);
    if (!container) {
      return '';
    }
    return normalizeWhitespace(
      getVisibleNodeText(container, win, { visited: 0 })
    );
  }

  function clampReadingRate(value, fallback) {
    const n = Number(value);
    if (!Number.isFinite(n)) {
      return fallback;
    }
    if (n < MIN_READING_RATE) {
      return MIN_READING_RATE;
    }
    if (n > MAX_READING_RATE) {
      return MAX_READING_RATE;
    }
    return Math.round(n);
  }

  function estimateReadingTime(textOrRoot, options) {
    const opts = options || {};
    const latinWordsPerMinute = clampReadingRate(
      opts.latinWordsPerMinute,
      DEFAULT_LATIN_WPM
    );
    const cjkCharsPerMinute = clampReadingRate(
      opts.cjkCharsPerMinute,
      DEFAULT_CJK_CPM
    );

    const text =
      typeof textOrRoot === 'string'
        ? textOrRoot
        : extractArticleText(textOrRoot, opts);
    const counts = countWordsAndCjk(text);

    if (counts.wordCount === 0) {
      return {
        latinWordCount: 0,
        cjkCharCount: 0,
        wordCount: 0,
        rawMinutes: 0,
        estimatedMinutes: 0,
        estimatedSeconds: 0,
        latinWordsPerMinute,
        cjkCharsPerMinute,
        label: '0 min read',
      };
    }

    const rawMinutes =
      counts.latinWordCount / latinWordsPerMinute +
      counts.cjkCharCount / cjkCharsPerMinute;
    const estimatedSeconds = Math.max(1, Math.ceil(rawMinutes * 60));
    const estimatedMinutes = Math.max(1, Math.ceil(rawMinutes));

    return {
      latinWordCount: counts.latinWordCount,
      cjkCharCount: counts.cjkCharCount,
      wordCount: counts.wordCount,
      rawMinutes: Math.round(rawMinutes * 1000) / 1000,
      estimatedMinutes,
      estimatedSeconds,
      latinWordsPerMinute,
      cjkCharsPerMinute,
      label: String(estimatedMinutes) + ' min read',
    };
  }

  function sanitizePrintUrl(rawUrl) {
    if (typeof rawUrl !== 'string') {
      return '';
    }
    const trimmed = rawUrl.trim();
    if (!trimmed) {
      return '';
    }
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        return '';
      }
      // Strip embedded credentials before displaying on printed output.
      parsed.username = '';
      parsed.password = '';
      return parsed.href;
    } catch (_err) {
      return '';
    }
  }

  function extractHostFromUrl(safeUrl) {
    if (!safeUrl) {
      return '';
    }
    try {
      return new URL(safeUrl).hostname || '';
    } catch (_err) {
      return '';
    }
  }

  function formatIsoDate(dateInput) {
    const d =
      dateInput instanceof Date
        ? dateInput
        : dateInput !== undefined && dateInput !== null
          ? new Date(dateInput)
          : new Date();
    if (Number.isNaN(d.getTime())) {
      return '';
    }
    const year = String(d.getUTCFullYear()).padStart(4, '0');
    const month = String(d.getUTCMonth() + 1).padStart(2, '0');
    const day = String(d.getUTCDate()).padStart(2, '0');
    return year + '-' + month + '-' + day;
  }

  function findFirstMatchingElement(rootEl, predicate) {
    if (!rootEl || typeof rootEl !== 'object') {
      return null;
    }
    let visited = 0;
    const stack = [rootEl];
    while (stack.length > 0 && visited < MAX_DOM_NODES) {
      const node = stack.pop();
      visited += 1;
      if (!node || typeof node !== 'object') {
        continue;
      }
      if (predicate(node)) {
        return node;
      }
      const children = getChildNodes(node);
      for (let i = children.length - 1; i >= 0; i--) {
        stack.push(children[i]);
      }
    }
    return null;
  }

  function findMetaContent(doc, keyAttr, keyValue) {
    if (!doc) {
      return '';
    }
    const target = keyValue.toLowerCase();
    const scanRoot = doc.head || doc.documentElement || doc;
    const match = findFirstMatchingElement(scanRoot, function (node) {
      if (getTagName(node) !== 'META') {
        return false;
      }
      const attrVal = getAttr(node, keyAttr);
      return (
        typeof attrVal === 'string' && attrVal.trim().toLowerCase() === target
      );
    });
    if (match) {
      const content = getAttr(match, 'content');
      if (typeof content === 'string') {
        return truncateClean(content, MAX_METADATA_LENGTH);
      }
    }
    return '';
  }

  function findCanonicalHref(doc) {
    if (!doc) {
      return '';
    }
    const scanRoot = doc.head || doc.documentElement || doc;
    const match = findFirstMatchingElement(scanRoot, function (node) {
      if (getTagName(node) !== 'LINK') {
        return false;
      }
      const rel = getAttr(node, 'rel');
      return (
        typeof rel === 'string' &&
        rel.toLowerCase().split(/\s+/).indexOf('canonical') >= 0
      );
    });
    return match ? getAttr(match, 'href') || '' : '';
  }

  function findFirstVisibleTag(rootEl, tagName, win) {
    if (!rootEl) {
      return null;
    }
    let result = null;
    let visited = 0;
    const walk = function (node) {
      if (
        result ||
        !node ||
        typeof node !== 'object' ||
        visited >= MAX_DOM_NODES
      ) {
        return;
      }
      visited += 1;
      const isEl = node.nodeType === 1 || typeof node.tagName === 'string';
      if (!isEl || isElementHidden(node, win)) {
        return;
      }
      if (getTagName(node) === tagName) {
        result = node;
        return;
      }
      const kids = getChildNodes(node);
      for (let i = 0; i < kids.length; i++) {
        walk(kids[i]);
        if (result) {
          return;
        }
      }
    };
    walk(rootEl);
    return result;
  }

  function buildPrintMetadata(docOrRoot, options) {
    const opts = options || {};
    const { doc, container, win } = resolveDocumentAndRoot(docOrRoot, opts);

    let title = typeof opts.title === 'string' ? opts.title : '';
    if (!title && container) {
      const h1 = findFirstVisibleTag(container, 'H1', win);
      if (h1) {
        title = getVisibleNodeText(h1, win, { visited: 0 });
      }
    }
    if (!title && doc) {
      title =
        findMetaContent(doc, 'property', 'og:title') ||
        (typeof doc.title === 'string' ? doc.title : '');
    }
    title = truncateClean(title, MAX_METADATA_LENGTH) || 'Untitled article';

    const rawUrl =
      typeof opts.url === 'string'
        ? opts.url
        : findCanonicalHref(doc) ||
          (doc && doc.location && typeof doc.location.href === 'string'
            ? doc.location.href
            : '');
    const url = sanitizePrintUrl(rawUrl);

    let byline = typeof opts.byline === 'string' ? opts.byline : '';
    if (!byline && doc) {
      byline = findMetaContent(doc, 'name', 'author');
    }
    if (!byline && container) {
      const authorEl = findFirstMatchingElement(container, function (node) {
        if (isElementHidden(node, win)) {
          return false;
        }
        const rel = getAttr(node, 'rel');
        if (typeof rel === 'string' && rel.toLowerCase() === 'author') {
          return true;
        }
        const cls =
          typeof node.className === 'string'
            ? node.className
            : getAttr(node, 'class') || '';
        return /\bbyline\b/i.test(cls);
      });
      if (authorEl) {
        byline = getVisibleNodeText(authorEl, win, { visited: 0 });
      }
    }
    byline = truncateClean(byline, MAX_METADATA_LENGTH);

    let siteName = typeof opts.siteName === 'string' ? opts.siteName : '';
    if (!siteName && doc) {
      siteName = findMetaContent(doc, 'property', 'og:site_name');
    }
    if (!siteName && url) {
      siteName = extractHostFromUrl(url);
    }
    siteName = truncateClean(siteName, MAX_METADATA_LENGTH);

    let publishedDate =
      typeof opts.publishedDate === 'string' ? opts.publishedDate : '';
    if (!publishedDate && doc) {
      publishedDate = findMetaContent(doc, 'property', 'article:published_time');
    }
    if (!publishedDate && container) {
      const timeEl = findFirstVisibleTag(container, 'TIME', win);
      if (timeEl) {
        publishedDate =
          getAttr(timeEl, 'datetime') ||
          getVisibleNodeText(timeEl, win, { visited: 0 });
      }
    }
    publishedDate = truncateClean(publishedDate, 64);

    const printedAt =
      opts.now !== undefined ? formatIsoDate(opts.now) : formatIsoDate(new Date());

    const readingTime =
      opts.readingTime || estimateReadingTime(container || '', opts);

    const summaryParts = [];
    if (siteName) {
      summaryParts.push(siteName);
    }
    if (byline) {
      summaryParts.push(byline);
    }
    if (publishedDate) {
      summaryParts.push(publishedDate);
    }
    if (readingTime.wordCount > 0) {
      summaryParts.push(readingTime.label);
    }
    if (printedAt) {
      summaryParts.push('Printed ' + printedAt);
    }

    return {
      title,
      byline,
      siteName,
      url,
      publishedDate,
      printedAt,
      wordCount: readingTime.wordCount,
      latinWordCount: readingTime.latinWordCount,
      cjkCharCount: readingTime.cjkCharCount,
      estimatedMinutes: readingTime.estimatedMinutes,
      readingTimeLabel: readingTime.label,
      summaryLine: summaryParts.join(' | '),
    };
  }

  function renderPrintHeader(doc, metadata) {
    if (!doc || typeof doc.createElement !== 'function') {
      throw new Error('renderPrintHeader requires a valid DOM document');
    }
    const meta = metadata || {};
    const header = doc.createElement('header');
    setAttr(header, PRINT_HEADER_ATTR, 'true');
    setAttr(header, 'aria-label', 'Print article header');

    const titleEl = doc.createElement('div');
    setAttr(titleEl, 'data-part', 'print-title');
    titleEl.textContent = meta.title || 'Untitled article';
    header.appendChild(titleEl);

    if (meta.summaryLine) {
      const metaEl = doc.createElement('div');
      setAttr(metaEl, 'data-part', 'print-meta');
      metaEl.textContent = meta.summaryLine;
      header.appendChild(metaEl);
    }

    if (meta.url) {
      const urlEl = doc.createElement('div');
      setAttr(urlEl, 'data-part', 'print-url');
      urlEl.textContent = meta.url;
      header.appendChild(urlEl);
    }

    return header;
  }

  function renderOutlineList(doc, nodes) {
    const list = doc.createElement('ol');
    for (let i = 0; i < nodes.length; i++) {
      const node = nodes[i];
      const li = doc.createElement('li');
      setAttr(li, 'data-heading-level', String(node.level));

      const link = doc.createElement('a');
      setAttr(link, 'href', '#' + node.id);
      link.textContent = node.text;
      li.appendChild(link);

      if (node.children && node.children.length > 0) {
        li.appendChild(renderOutlineList(doc, node.children));
      }
      list.appendChild(li);
    }
    return list;
  }

  function renderOutlineNav(doc, outline) {
    if (!doc || typeof doc.createElement !== 'function') {
      throw new Error('renderOutlineNav requires a valid DOM document');
    }
    const nav = doc.createElement('nav');
    setAttr(nav, OUTLINE_ATTR, 'true');
    setAttr(nav, CHROME_ATTR, 'true');
    setAttr(nav, 'aria-label', 'Article outline');

    const tree = outline && Array.isArray(outline.tree) ? outline.tree : [];
    if (tree.length > 0) {
      nav.appendChild(renderOutlineList(doc, tree));
    }
    return nav;
  }

  function analyzeArticle(docOrRoot, options) {
    const opts = options || {};
    const outline = extractOutline(docOrRoot, opts);
    const readingTime = estimateReadingTime(docOrRoot, opts);
    const printMetadata = buildPrintMetadata(
      docOrRoot,
      Object.assign({}, opts, { readingTime })
    );
    return {
      outline,
      readingTime,
      printMetadata,
    };
  }

  const api = Object.freeze({
    DEFAULT_LATIN_WPM,
    DEFAULT_CJK_CPM,
    MAX_HEADING_LENGTH,
    MAX_DOM_NODES,
    PRINT_HEADER_ATTR,
    OUTLINE_ATTR,
    CHROME_ATTR,
    isElementHidden,
    slugifyHeading,
    extractOutline,
    isCjkCharacterCodePoint,
    countWordsAndCjk,
    extractArticleText,
    estimateReadingTime,
    sanitizePrintUrl,
    buildPrintMetadata,
    renderPrintHeader,
    renderOutlineNav,
    analyzeArticle,
  });

  if (typeof module !== 'undefined' && module && module.exports) {
    module.exports = api;
  }

  return api;
})(typeof globalThis !== 'undefined' ? globalThis : this);

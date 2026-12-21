// Copyright 2026 boring. BSD style license.
// Isolated-world DOM text extractor, batcher, applier, and lossless reverter
// for private on-device page translation. Zero external dependencies and zero
// network calls; never exposes state to the page main world.
(function (root) {
  'use strict';

  const NODE_ELEMENT = 1;
  const NODE_TEXT = 3;
  const SVG_NAMESPACE = 'http://www.w3.org/2000/svg';
  const MATH_NAMESPACE = 'http://www.w3.org/1998/Math/MathML';

  const SKIP_TAGS = Object.freeze(new Set([
    'CODE',
    'PRE',
    'SCRIPT',
    'STYLE',
    'NOSCRIPT',
    'TEXTAREA',
    'INPUT',
    'SELECT',
    'OPTION',
    'SVG',
    'MATH',
    'IFRAME',
    'OBJECT',
    'EMBED',
    'TEMPLATE',
    'CANVAS',
    'AUDIO',
    'VIDEO',
    'KBD',
    'SAMP',
    'VAR',
  ]));

  const BLOCK_TAGS = Object.freeze(new Set([
    'ADDRESS',
    'ARTICLE',
    'ASIDE',
    'BLOCKQUOTE',
    'CAPTION',
    'DD',
    'DETAILS',
    'DIALOG',
    'DIV',
    'DL',
    'DT',
    'FIELDSET',
    'FIGCAPTION',
    'FIGURE',
    'FOOTER',
    'FORM',
    'H1',
    'H2',
    'H3',
    'H4',
    'H5',
    'H6',
    'HEADER',
    'LI',
    'MAIN',
    'NAV',
    'OL',
    'P',
    'SECTION',
    'SUMMARY',
    'TABLE',
    'TD',
    'TH',
    'TR',
    'UL',
  ]));

  const DEFAULT_MAX_BATCH_CHARS = 4000;
  const DEFAULT_MAX_BATCH_NODES = 64;
  const DEFAULT_MAX_TOTAL_NODES = 10000;
  const TITLE_ID = '__title__';

  function getAttr(el, name) {
    if (!el || typeof el.getAttribute !== 'function') {
      return null;
    }
    const val = el.getAttribute(name);
    return val === undefined ? null : val;
  }

  function hasAttr(el, name) {
    if (!el) {
      return false;
    }
    if (typeof el.hasAttribute === 'function') {
      return Boolean(el.hasAttribute(name));
    }
    return getAttr(el, name) !== null;
  }

  function hasClass(el, className) {
    if (!el) {
      return false;
    }
    if (el.classList && typeof el.classList.contains === 'function') {
      return Boolean(el.classList.contains(className));
    }
    let raw = getAttr(el, 'class');
    if (raw === null && typeof el.className === 'string') {
      raw = el.className;
    }
    if (!raw) {
      return false;
    }
    const parts = String(raw).trim().split(/\s+/);
    for (let i = 0; i < parts.length; i++) {
      if (parts[i] === className) {
        return true;
      }
    }
    return false;
  }

  function isContentEditableElement(el) {
    if (!el) {
      return false;
    }
    if (el.isContentEditable === true) {
      return true;
    }
    if (hasAttr(el, 'contenteditable')) {
      const val = String(getAttr(el, 'contenteditable') || '')
        .trim()
        .toLowerCase();
      if (val === '' || val === 'true' || val === 'plaintext-only') {
        return true;
      }
    }
    return false;
  }

  function isTranslateNo(el) {
    if (!el) {
      return false;
    }
    if (el.translate === false) {
      return true;
    }
    const attr = getAttr(el, 'translate');
    if (attr !== null && String(attr).trim().toLowerCase() === 'no') {
      return true;
    }
    return false;
  }

  function isHiddenElement(el, getStyleFn) {
    if (!el) {
      return true;
    }
    if (el.hidden === true || hasAttr(el, 'hidden')) {
      return true;
    }
    if (el.style) {
      const d = String(el.style.display || '').trim().toLowerCase();
      const v = String(el.style.visibility || '').trim().toLowerCase();
      if (d === 'none' || v === 'hidden' || v === 'collapse') {
        return true;
      }
    }
    if (typeof getStyleFn === 'function') {
      try {
        const cs = getStyleFn(el);
        if (cs) {
          const d = String(cs.display || '').trim().toLowerCase();
          const v = String(cs.visibility || '').trim().toLowerCase();
          if (d === 'none' || v === 'hidden' || v === 'collapse') {
            return true;
          }
        }
      } catch {
        // Ignore computed-style errors on detached or non-stylable nodes.
      }
    }
    return false;
  }

  function isSkippedElement(el, getStyleFn) {
    if (!el || el.nodeType !== NODE_ELEMENT) {
      return true;
    }
    const tag = String(el.tagName || el.nodeName || '').toUpperCase();
    if (SKIP_TAGS.has(tag)) {
      return true;
    }
    if (el.namespaceURI === SVG_NAMESPACE ||
        el.namespaceURI === MATH_NAMESPACE) {
      return true;
    }
    if (isContentEditableElement(el)) {
      return true;
    }
    if (isTranslateNo(el)) {
      return true;
    }
    if (hasClass(el, 'notranslate')) {
      return true;
    }
    if (isHiddenElement(el, getStyleFn)) {
      return true;
    }
    return false;
  }

  function splitWhitespace(raw) {
    const str = String(raw == null ? '' : raw);
    const match = /^(\s*)([\s\S]*?)(\s*)$/.exec(str);
    if (!match || !match[2]) {
      return null;
    }
    return {
      leading: match[1],
      core: match[2],
      trailing: match[3],
    };
  }

  function isNodeConnected(node) {
    if (!node) {
      return false;
    }
    if (typeof node.isConnected === 'boolean') {
      return node.isConnected;
    }
    return Boolean(node.parentNode);
  }

  function normalizeTranslationsInput(translations) {
    const map = new Map();
    if (!translations) {
      return map;
    }
    if (translations instanceof Map) {
      for (const [id, text] of translations.entries()) {
        if (typeof id === 'string' && typeof text === 'string') {
          map.set(id, text);
        }
      }
      return map;
    }
    if (Array.isArray(translations)) {
      for (let i = 0; i < translations.length; i++) {
        const item = translations[i];
        if (item && typeof item.id === 'string' &&
            typeof item.text === 'string') {
          map.set(item.id, item.text);
        }
      }
      return map;
    }
    if (typeof translations === 'object') {
      const keys = Object.keys(translations);
      for (let i = 0; i < keys.length; i++) {
        const k = keys[i];
        const v = translations[k];
        if (typeof v === 'string') {
          map.set(k, v);
        }
      }
    }
    return map;
  }

  function createTranslator(doc, options) {
    if (!doc || typeof doc !== 'object') {
      throw new Error('createTranslator requires a Document object');
    }
    const opts = options && typeof options === 'object' ? options : {};
    const maxBatchChars = Math.max(
      1,
      Number.isFinite(opts.maxBatchChars)
        ? Math.floor(opts.maxBatchChars)
        : DEFAULT_MAX_BATCH_CHARS
    );
    const maxBatchNodes = Math.max(
      1,
      Number.isFinite(opts.maxBatchNodes)
        ? Math.floor(opts.maxBatchNodes)
        : DEFAULT_MAX_BATCH_NODES
    );
    const maxTotalNodes = Math.max(
      1,
      Number.isFinite(opts.maxTotalNodes)
        ? Math.floor(opts.maxTotalNodes)
        : DEFAULT_MAX_TOTAL_NODES
    );
    const includeTitle = opts.includeTitle !== false;
    const getStyleFn =
      typeof opts.getComputedStyle === 'function'
        ? opts.getComputedStyle
        : doc.defaultView && typeof doc.defaultView.getComputedStyle === 'function'
          ? doc.defaultView.getComputedStyle.bind(doc.defaultView)
          : typeof globalThis.getComputedStyle === 'function'
            ? globalThis.getComputedStyle.bind(globalThis)
            : null;

    let state = 'original';
    let nextNodeSeq = 0;
    let nextBlockSeq = 0;

    // Preserves true original values across repeated extract/apply/revert calls.
    const entriesById = new Map();
    const idByNode = new Map();
    const blockIdByElement = new Map();
    let originalHtmlLang = null;
    let htmlLangModified = false;

    function getBlockId(blockEl) {
      if (!blockEl) {
        return 'b0';
      }
      let bid = blockIdByElement.get(blockEl);
      if (!bid) {
        bid = 'b' + (++nextBlockSeq);
        blockIdByElement.set(blockEl, bid);
      }
      return bid;
    }

    function registerTextNode(textNode, blockId) {
      let existingId = idByNode.get(textNode);
      if (existingId) {
        const entry = entriesById.get(existingId);
        // If we are still in 'original' state and the page updated the text
        // before translation, refresh the captured original text.
        if (entry && !entry.applied) {
          const live = String(textNode.nodeValue == null ? '' : textNode.nodeValue);
          if (live !== entry.originalValue) {
            const parts = splitWhitespace(live);
            if (!parts) {
              return null;
            }
            entry.originalValue = live;
            entry.leading = parts.leading;
            entry.core = parts.core;
            entry.trailing = parts.trailing;
          }
          entry.blockId = blockId;
        }
        return entry || null;
      }

      const raw = String(textNode.nodeValue == null ? '' : textNode.nodeValue);
      const parts = splitWhitespace(raw);
      if (!parts) {
        return null;
      }
      const id = 'n' + (++nextNodeSeq);
      const entry = {
        id,
        node: textNode,
        isTitle: false,
        originalValue: raw,
        leading: parts.leading,
        core: parts.core,
        trailing: parts.trailing,
        blockId,
        applied: false,
        lastAppliedValue: null,
      };
      idByNode.set(textNode, id);
      entriesById.set(id, entry);
      return entry;
    }

    function registerTitleEntry() {
      if (!includeTitle || typeof doc.title !== 'string') {
        return null;
      }
      let entry = entriesById.get(TITLE_ID);
      if (entry) {
        if (!entry.applied && doc.title !== entry.originalValue) {
          const parts = splitWhitespace(doc.title);
          if (!parts) {
            entriesById.delete(TITLE_ID);
            return null;
          }
          entry.originalValue = doc.title;
          entry.leading = parts.leading;
          entry.core = parts.core;
          entry.trailing = parts.trailing;
        }
        return entry;
      }
      const parts = splitWhitespace(doc.title);
      if (!parts) {
        return null;
      }
      entry = {
        id: TITLE_ID,
        node: null,
        isTitle: true,
        originalValue: doc.title,
        leading: parts.leading,
        core: parts.core,
        trailing: parts.trailing,
        blockId: 'b_title',
        applied: false,
        lastAppliedValue: null,
      };
      entriesById.set(TITLE_ID, entry);
      return entry;
    }

    function extract() {
      const items = [];
      const rootNode = doc.body || doc.documentElement;

      const titleEntry = registerTitleEntry();
      if (titleEntry) {
        items.push({
          id: titleEntry.id,
          text: titleEntry.core,
          leadingWhitespace: titleEntry.leading,
          trailingWhitespace: titleEntry.trailing,
          blockId: titleEntry.blockId,
          isTitle: true,
        });
      }

      if (rootNode && !isSkippedElement(rootNode, getStyleFn)) {
        // Explicit iterative pre-order DFS so document order is preserved
        // without risking recursion-depth overflow on deep DOM trees.
        const rootBlockId = getBlockId(rootNode);
        const stack = [{ node: rootNode, blockId: rootBlockId }];

        while (stack.length > 0 && items.length < maxTotalNodes) {
          const frame = stack.pop();
          const node = frame.node;
          if (!node) {
            continue;
          }
          if (node.nodeType === NODE_TEXT) {
            const entry = registerTextNode(node, frame.blockId);
            if (entry) {
              items.push({
                id: entry.id,
                text: entry.core,
                leadingWhitespace: entry.leading,
                trailingWhitespace: entry.trailing,
                blockId: entry.blockId,
                isTitle: false,
              });
            }
            continue;
          }
          if (node.nodeType !== NODE_ELEMENT) {
            continue;
          }
          if (node !== rootNode && isSkippedElement(node, getStyleFn)) {
            continue;
          }
          const tag = String(node.tagName || node.nodeName || '').toUpperCase();
          const nextBlockId = BLOCK_TAGS.has(tag)
            ? getBlockId(node)
            : frame.blockId;

          const children = node.childNodes;
          if (children && children.length > 0) {
            for (let i = children.length - 1; i >= 0; i--) {
              stack.push({ node: children[i], blockId: nextBlockId });
            }
          }
        }
      }

      // Partition items into bounded batches while keeping document order.
      const batches = [];
      let currentItems = [];
      let currentChars = 0;

      for (let i = 0; i < items.length; i++) {
        const item = items[i];
        const len = item.text.length;
        const exceedsChars =
          currentItems.length > 0 && currentChars + len > maxBatchChars;
        const exceedsCount = currentItems.length >= maxBatchNodes;
        if (exceedsChars || exceedsCount) {
          batches.push({
            batchIndex: batches.length,
            charCount: currentChars,
            items: currentItems,
          });
          currentItems = [];
          currentChars = 0;
        }
        currentItems.push(item);
        currentChars += len;
      }
      if (currentItems.length > 0) {
        batches.push({
          batchIndex: batches.length,
          charCount: currentChars,
          items: currentItems,
        });
      }

      return {
        state,
        totalNodes: items.length,
        batches,
        items,
      };
    }

    function apply(translations, meta) {
      const map = normalizeTranslationsInput(translations);
      let appliedCount = 0;
      let skippedCount = 0;

      for (const [id, translatedCore] of map.entries()) {
        const entry = entriesById.get(id);
        if (!entry) {
          skippedCount++;
          continue;
        }
        const nextValue = entry.leading + translatedCore + entry.trailing;
        if (entry.isTitle) {
          doc.title = nextValue;
          entry.applied = true;
          entry.lastAppliedValue = nextValue;
          appliedCount++;
          continue;
        }
        if (!isNodeConnected(entry.node)) {
          skippedCount++;
          continue;
        }
        entry.node.nodeValue = nextValue;
        entry.applied = true;
        entry.lastAppliedValue = nextValue;
        appliedCount++;
      }

      const optsMeta = meta && typeof meta === 'object' ? meta : null;
      if (optsMeta && optsMeta.updateHtmlLang === true &&
          typeof optsMeta.targetLang === 'string' &&
          optsMeta.targetLang.trim() &&
          doc.documentElement &&
          typeof doc.documentElement.setAttribute === 'function') {
        if (!htmlLangModified) {
          originalHtmlLang = getAttr(doc.documentElement, 'lang');
          htmlLangModified = true;
        }
        doc.documentElement.setAttribute('lang', optsMeta.targetLang.trim());
      }

      if (appliedCount > 0) {
        state = 'translated';
      }
      return {
        state,
        appliedCount,
        skippedCount,
      };
    }

    function revert() {
      let revertedCount = 0;
      for (const entry of entriesById.values()) {
        if (!entry.applied) {
          continue;
        }
        if (entry.isTitle) {
          doc.title = entry.originalValue;
          entry.applied = false;
          entry.lastAppliedValue = null;
          revertedCount++;
          continue;
        }
        if (isNodeConnected(entry.node)) {
          entry.node.nodeValue = entry.originalValue;
          revertedCount++;
        }
        entry.applied = false;
        entry.lastAppliedValue = null;
      }

      if (htmlLangModified && doc.documentElement) {
        if (originalHtmlLang === null) {
          if (typeof doc.documentElement.removeAttribute === 'function') {
            doc.documentElement.removeAttribute('lang');
          }
        } else if (typeof doc.documentElement.setAttribute === 'function') {
          doc.documentElement.setAttribute('lang', originalHtmlLang);
        }
        htmlLangModified = false;
        originalHtmlLang = null;
      }

      state = 'original';
      return {
        state,
        revertedCount,
      };
    }

    function extractLanguageSample(maxChars) {
      const cap = Math.max(
        64,
        Number.isFinite(maxChars) ? Math.floor(maxChars) : 4096
      );
      const snapshot = extract();
      const parts = [];
      let total = 0;
      for (let i = 0; i < snapshot.items.length && total < cap; i++) {
        const piece = snapshot.items[i].text;
        if (!piece) {
          continue;
        }
        const remaining = cap - total;
        if (piece.length <= remaining) {
          parts.push(piece);
          total += piece.length + 1;
        } else {
          parts.push(piece.slice(0, remaining));
          total = cap;
        }
      }
      const htmlLang = doc.documentElement
        ? getAttr(doc.documentElement, 'lang') || ''
        : '';
      return {
        htmlLang,
        text: parts.join(' '),
      };
    }

    function getState() {
      let translatedNodes = 0;
      for (const entry of entriesById.values()) {
        if (entry.applied) {
          translatedNodes++;
        }
      }
      return {
        state,
        trackedNodes: entriesById.size,
        translatedNodes,
      };
    }

    return Object.freeze({
      extract,
      apply,
      revert,
      extractLanguageSample,
      getState,
    });
  }

  const api = Object.freeze({
    createTranslator,
    SKIP_TAGS,
    SVG_NAMESPACE,
    TITLE_ID,
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else if (root) {
    root.__boringTranslateDom = api;
  }
  return api;
})(typeof globalThis !== 'undefined' ? globalThis : this);

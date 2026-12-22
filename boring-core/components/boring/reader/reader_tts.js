// Copyright 2026 boring. BSD style license.
// Zero-dependency strictly local OS-voice read-aloud controller for Boring
// Browser Reader Mode over window.speechSynthesis.
//
// Privacy and ergonomics invariants:
//   - STRICTLY local OS voices only: explicitly requires
//     `voice.localService === true`. Remote/cloud voices are never listed,
//     never selected, and never spoken through. If zero local OS voices exist,
//     playback refuses cleanly so zero article text ever leaves the device.
//   - Zero external assets, zero network calls, zero em dashes.
//   - Isolated-world safe: never attaches state to window, document, or globalThis.
//   - Paragraph and sentence chunking with current-paragraph highlight,
//     play/pause/resume/stop, next/previous paragraph skip, speed clamping
//     (0.6x..2.0x), and clean cancellation on navigation/unload.
(function (root) {
  'use strict';

  const MIN_TTS_RATE = 0.6;
  const MAX_TTS_RATE = 2.0;
  const DEFAULT_TTS_RATE = 1.0;
  const DEFAULT_MAX_CHUNK_CHARS = 240;
  const MAX_DOM_NODES = 50000;

  const ACTIVE_PARAGRAPH_ATTR = 'data-boring-reader-tts-active';
  const ACTIVE_PARAGRAPH_CLASS = 'boring-reader-tts-active';

  const SKIP_TAGS = Object.freeze({
    SCRIPT: true,
    STYLE: true,
    NOSCRIPT: true,
    TEMPLATE: true,
    SVG: true,
    IFRAME: true,
    NAV: true,
    BUTTON: true,
    DIALOG: true,
    AUDIO: true,
    VIDEO: true,
    CANVAS: true,
  });

  const BLOCK_TAGS = Object.freeze({
    H1: true,
    H2: true,
    H3: true,
    H4: true,
    H5: true,
    H6: true,
    P: true,
    LI: true,
    BLOCKQUOTE: true,
    FIGCAPTION: true,
    PRE: true,
    DT: true,
    DD: true,
  });

  const CHROME_ATTRIBUTES = Object.freeze([
    'data-boring-reader-chrome',
    'data-boring-reader-toc',
    'data-boring-reader-tts',
    'data-boring-reader-print-header',
  ]);

  function clampNumber(value, min, max) {
    if (!Number.isFinite(value)) {
      return min;
    }
    if (value < min) {
      return min;
    }
    if (value > max) {
      return max;
    }
    return value;
  }

  function roundTwoDecimals(value) {
    const rounded = Math.round(value * 100) / 100;
    return rounded === 0 ? 0 : rounded;
  }

  function clampTtsRate(rate) {
    const n = Number(rate);
    if (!Number.isFinite(n)) {
      return DEFAULT_TTS_RATE;
    }
    return roundTwoDecimals(clampNumber(n, MIN_TTS_RATE, MAX_TTS_RATE));
  }

  function formatTtsRate(rate) {
    const clamped = clampTtsRate(rate);
    const text = Number.isInteger(clamped)
      ? clamped.toFixed(1)
      : String(clamped);
    return text + 'x';
  }

  function isStrictlyLocalVoice(voice) {
    return Boolean(
      voice &&
        typeof voice === 'object' &&
        voice.localService === true &&
        typeof voice.name === 'string' &&
        voice.name.trim().length > 0
    );
  }

  function filterLocalVoices(voices) {
    if (!voices || typeof voices.length !== 'number') {
      return [];
    }
    const local = [];
    for (let i = 0; i < voices.length; i++) {
      const voice = voices[i];
      if (isStrictlyLocalVoice(voice)) {
        local.push(voice);
      }
    }
    return local;
  }

  function normalizeLang(lang) {
    if (typeof lang !== 'string') {
      return '';
    }
    return lang.trim().toLowerCase().replace(/_/g, '-');
  }

  function primaryLangSubtag(lang) {
    const norm = normalizeLang(lang);
    if (!norm) {
      return '';
    }
    const dash = norm.indexOf('-');
    return dash >= 0 ? norm.slice(0, dash) : norm;
  }

  function selectLocalVoice(voices, preferredLang, preferredVoice) {
    const local = filterLocalVoices(voices);
    if (local.length === 0) {
      return null;
    }

    // Explicit caller voice preference (must still be strictly local).
    if (preferredVoice) {
      const targetUri =
        typeof preferredVoice === 'string'
          ? preferredVoice.trim()
          : typeof preferredVoice.voiceURI === 'string'
            ? preferredVoice.voiceURI.trim()
            : '';
      const targetName =
        typeof preferredVoice === 'string'
          ? preferredVoice.trim()
          : typeof preferredVoice.name === 'string'
            ? preferredVoice.name.trim()
            : '';

      for (let i = 0; i < local.length; i++) {
        const v = local[i];
        if (
          (targetUri && v.voiceURI === targetUri) ||
          (targetName && v.name === targetName)
        ) {
          return v;
        }
      }
    }

    const wantedLang = normalizeLang(preferredLang);
    const wantedPrimary = primaryLangSubtag(wantedLang);

    if (wantedLang) {
      // Exact language match, preferring OS default local voice.
      let exactFallback = null;
      for (let i = 0; i < local.length; i++) {
        const v = local[i];
        if (normalizeLang(v.lang) === wantedLang) {
          if (v.default === true) {
            return v;
          }
          if (!exactFallback) {
            exactFallback = v;
          }
        }
      }
      if (exactFallback) {
        return exactFallback;
      }

      // Primary language subtag match (e.g. en-GB for en-US).
      let primaryFallback = null;
      for (let i = 0; i < local.length; i++) {
        const v = local[i];
        if (primaryLangSubtag(v.lang) === wantedPrimary) {
          if (v.default === true) {
            return v;
          }
          if (!primaryFallback) {
            primaryFallback = v;
          }
        }
      }
      if (primaryFallback) {
        return primaryFallback;
      }
    }

    // Fallback to OS default local voice, else first local voice.
    for (let i = 0; i < local.length; i++) {
      if (local[i].default === true) {
        return local[i];
      }
    }
    return local[0];
  }

  function normalizeText(text) {
    if (typeof text !== 'string') {
      return '';
    }
    return text
      .replace(/[\u0000-\u001F\u007F]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function splitLongSegment(segment, maxChars) {
    const out = [];
    let remaining = segment.trim();
    while (remaining.length > maxChars) {
      let splitAt = -1;
      // Prefer clause punctuation within the second half of the window.
      const minPreferred = Math.floor(maxChars * 0.4);
      for (let i = maxChars; i >= minPreferred; i--) {
        const ch = remaining[i - 1];
        if (
          ch === ',' ||
          ch === ';' ||
          ch === ':' ||
          ch === '\u3001' ||
          ch === '\uFF0C' ||
          ch === '\uFF1B'
        ) {
          splitAt = i;
          break;
        }
      }
      // Next prefer whitespace boundary.
      if (splitAt < 0) {
        for (let i = maxChars; i >= minPreferred; i--) {
          if (/\s/.test(remaining[i])) {
            splitAt = i;
            break;
          }
        }
      }
      // Hard cut while avoiding splitting a UTF-16 surrogate pair.
      if (splitAt < 0) {
        splitAt = maxChars;
        const code = remaining.charCodeAt(splitAt - 1);
        if (code >= 0xd800 && code <= 0xdbff) {
          splitAt -= 1;
        }
      }
      const head = remaining.slice(0, splitAt).trim();
      if (head) {
        out.push(head);
      }
      remaining = remaining.slice(splitAt).trim();
    }
    if (remaining) {
      out.push(remaining);
    }
    return out;
  }

  function splitIntoSentences(text, maxChunkChars) {
    const clean = normalizeText(text);
    if (!clean) {
      return [];
    }
    const limit =
      typeof maxChunkChars === 'number' && maxChunkChars >= 20
        ? Math.floor(maxChunkChars)
        : DEFAULT_MAX_CHUNK_CHARS;

    const rawSentences = [];
    let start = 0;
    for (let i = 0; i < clean.length; i++) {
      const ch = clean[i];
      const isCjkTerm =
        ch === '\u3002' || ch === '\uFF01' || ch === '\uFF1F';
      const isLatinTerm =
        (ch === '.' || ch === '!' || ch === '?') &&
        (i + 1 === clean.length ||
          /[\s"'\u201D\u2019)\]\u300D\u300F\uFF09]/.test(clean[i + 1]));

      if (isCjkTerm || isLatinTerm) {
        let end = i + 1;
        while (
          end < clean.length &&
          /["'\u201D\u2019)\]\u300D\u300F\uFF09]/.test(clean[end])
        ) {
          end += 1;
        }
        const piece = clean.slice(start, end).trim();
        if (piece) {
          rawSentences.push(piece);
        }
        start = end;
        i = end - 1;
      }
    }
    if (start < clean.length) {
      const tail = clean.slice(start).trim();
      if (tail) {
        rawSentences.push(tail);
      }
    }

    const chunks = [];
    for (let i = 0; i < rawSentences.length; i++) {
      const seg = rawSentences[i];
      if (seg.length <= limit) {
        chunks.push(seg);
      } else {
        const parts = splitLongSegment(seg, limit);
        for (let j = 0; j < parts.length; j++) {
          chunks.push(parts[j]);
        }
      }
    }
    return chunks;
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

  function isElementHidden(el, win) {
    if (!el || typeof el !== 'object') {
      return true;
    }
    if (SKIP_TAGS[getTagName(el)]) {
      return true;
    }
    for (let i = 0; i < CHROME_ATTRIBUTES.length; i++) {
      if (hasAttr(el, CHROME_ATTRIBUTES[i])) {
        return true;
      }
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
        // Ignore computed-style errors on stub elements.
      }
    }
    return false;
  }

  function containsReadableBlockChild(el, win) {
    const stack = [];
    const kids = getChildNodes(el);
    for (let i = kids.length - 1; i >= 0; i--) {
      stack.push(kids[i]);
    }
    let seen = 0;
    while (stack.length > 0 && seen < 500) {
      const node = stack.pop();
      seen += 1;
      if (!node || typeof node !== 'object') {
        continue;
      }
      const isEl = node.nodeType === 1 || typeof node.tagName === 'string';
      if (!isEl || isElementHidden(node, win)) {
        continue;
      }
      if (BLOCK_TAGS[getTagName(node)]) {
        return true;
      }
      const sub = getChildNodes(node);
      for (let i = sub.length - 1; i >= 0; i--) {
        stack.push(sub[i]);
      }
    }
    return false;
  }

  function extractVisibleText(node, win, state) {
    if (!node || typeof node !== 'object' || state.visited >= MAX_DOM_NODES) {
      return '';
    }
    state.visited += 1;
    if (node.nodeType === 3) {
      return typeof node.nodeValue === 'string'
        ? node.nodeValue
        : typeof node.textContent === 'string'
          ? node.textContent
          : '';
    }
    const isEl = node.nodeType === 1 || typeof node.tagName === 'string';
    const tag = isEl ? getTagName(node) : '';
    if (isEl && isElementHidden(node, win)) {
      return '';
    }
    if (tag === 'BR' || tag === 'HR') {
      return ' ';
    }
    const kids = getChildNodes(node);
    const isBlock = Boolean(BLOCK_TAGS[tag] || tag === 'DIV' || tag === 'TR');
    if (kids.length === 0) {
      const leaf =
        typeof node.textContent === 'string'
          ? node.textContent
          : typeof node.innerText === 'string'
            ? node.innerText
            : '';
      return isBlock && leaf ? ' ' + leaf + ' ' : leaf;
    }
    const parts = [];
    for (let i = 0; i < kids.length; i++) {
      const piece = extractVisibleText(kids[i], win, state);
      if (piece) {
        parts.push(piece);
      }
    }
    const joined = parts.join('');
    return isBlock && joined ? ' ' + joined + ' ' : joined;
  }

  function extractParagraphs(rootEl, options) {
    const opts = options || {};
    const maxChunkChars =
      typeof opts.maxChunkChars === 'number' && opts.maxChunkChars >= 20
        ? Math.floor(opts.maxChunkChars)
        : DEFAULT_MAX_CHUNK_CHARS;
    const win =
      opts.window ||
      (rootEl && rootEl.ownerDocument && rootEl.ownerDocument.defaultView
        ? rootEl.ownerDocument.defaultView
        : typeof window !== 'undefined'
          ? window
          : null);

    if (!rootEl || typeof rootEl !== 'object') {
      return [];
    }
    const container =
      !rootEl.tagName && (rootEl.body || rootEl.documentElement)
        ? rootEl.body || rootEl.documentElement
        : rootEl;

    const paragraphs = [];
    let visited = 0;

    const walk = function (node) {
      if (!node || typeof node !== 'object' || visited >= MAX_DOM_NODES) {
        return;
      }
      visited += 1;
      const isEl = node.nodeType === 1 || typeof node.tagName === 'string';
      if (!isEl || isElementHidden(node, win)) {
        return;
      }
      const tag = getTagName(node);
      if (BLOCK_TAGS[tag] && !containsReadableBlockChild(node, win)) {
        const text = normalizeText(
          extractVisibleText(node, win, { visited: 0 })
        );
        if (text) {
          const chunks = splitIntoSentences(text, maxChunkChars);
          if (chunks.length > 0) {
            paragraphs.push({
              index: paragraphs.length,
              element: node,
              text,
              chunks,
            });
          }
        }
        return;
      }
      const kids = getChildNodes(node);
      for (let i = 0; i < kids.length; i++) {
        walk(kids[i]);
      }
    };

    walk(container);
    return paragraphs;
  }

  function applyHighlight(el, autoScroll, win) {
    if (!el || typeof el !== 'object') {
      return;
    }
    if (typeof el.setAttribute === 'function') {
      el.setAttribute(ACTIVE_PARAGRAPH_ATTR, 'true');
      el.setAttribute('aria-current', 'true');
    }
    if (el.classList && typeof el.classList.add === 'function') {
      el.classList.add(ACTIVE_PARAGRAPH_CLASS);
    }
    if (autoScroll && typeof el.scrollIntoView === 'function') {
      let behavior = 'smooth';
      if (win && typeof win.matchMedia === 'function') {
        try {
          if (win.matchMedia('(prefers-reduced-motion: reduce)').matches) {
            behavior = 'auto';
          }
        } catch (_err) {
          behavior = 'auto';
        }
      }
      try {
        el.scrollIntoView({ behavior, block: 'center' });
      } catch (_err) {
        // Ignore stub scrollIntoView errors.
      }
    }
  }

  function clearHighlight(el) {
    if (!el || typeof el !== 'object') {
      return;
    }
    if (typeof el.removeAttribute === 'function') {
      el.removeAttribute(ACTIVE_PARAGRAPH_ATTR);
      el.removeAttribute('aria-current');
    }
    if (el.classList && typeof el.classList.remove === 'function') {
      el.classList.remove(ACTIVE_PARAGRAPH_CLASS);
    }
  }

  function createReaderTtsController(rootEl, options) {
    const opts = options || {};
    const doc =
      opts.document ||
      (rootEl && rootEl.ownerDocument
        ? rootEl.ownerDocument
        : !rootEl || rootEl.tagName
          ? typeof document !== 'undefined'
            ? document
            : null
          : rootEl);
    const win =
      opts.window ||
      (doc && doc.defaultView
        ? doc.defaultView
        : typeof window !== 'undefined'
          ? window
          : null);
    const synth =
      opts.speechSynthesis !== undefined
        ? opts.speechSynthesis
        : win && win.speechSynthesis
          ? win.speechSynthesis
          : typeof speechSynthesis !== 'undefined'
            ? speechSynthesis
            : null;
    const UtteranceCtor =
      opts.UtteranceCtor !== undefined
        ? opts.UtteranceCtor
        : win && typeof win.SpeechSynthesisUtterance === 'function'
          ? win.SpeechSynthesisUtterance
          : typeof SpeechSynthesisUtterance === 'function'
            ? SpeechSynthesisUtterance
            : null;

    const autoScroll = opts.autoScroll !== false;
    const maxChunkChars =
      typeof opts.maxChunkChars === 'number' && opts.maxChunkChars >= 20
        ? Math.floor(opts.maxChunkChars)
        : DEFAULT_MAX_CHUNK_CHARS;
    const onStateChange =
      typeof opts.onStateChange === 'function' ? opts.onStateChange : null;

    let rate = clampTtsRate(
      opts.rate !== undefined ? opts.rate : DEFAULT_TTS_RATE
    );
    let preferredLang =
      typeof opts.lang === 'string' && opts.lang.trim()
        ? opts.lang.trim()
        : doc &&
            doc.documentElement &&
            typeof doc.documentElement.lang === 'string'
          ? doc.documentElement.lang.trim()
          : '';
    let preferredVoice =
      typeof opts.voice === 'string' && opts.voice.trim()
        ? opts.voice.trim()
        : isStrictlyLocalVoice(opts.voice)
          ? opts.voice.voiceURI || opts.voice.name
          : null;
    let status = 'idle'; // 'idle' | 'speaking' | 'paused'
    let paragraphIndex = 0;
    let chunkIndex = 0;
    let highlightedEl = null;
    let speechEpoch = 0;
    let needsRestartOnResume = false;
    let destroyed = false;
    let lastError = '';

    let paragraphs = extractParagraphs(rootEl, {
      window: win,
      maxChunkChars,
    });

    const registeredListeners = [];

    function addTrackedListener(target, type, handler) {
      if (!target || typeof target.addEventListener !== 'function') {
        return;
      }
      target.addEventListener(type, handler);
      registeredListeners.push({ target, type, handler });
    }

    function removeAllTrackedListeners() {
      for (let i = registeredListeners.length - 1; i >= 0; i--) {
        const entry = registeredListeners[i];
        if (
          entry.target &&
          typeof entry.target.removeEventListener === 'function'
        ) {
          entry.target.removeEventListener(entry.type, entry.handler);
        }
      }
      registeredListeners.length = 0;
    }

    function isSupported() {
      return Boolean(
        synth &&
          typeof synth.speak === 'function' &&
          typeof synth.cancel === 'function' &&
          typeof synth.getVoices === 'function' &&
          typeof UtteranceCtor === 'function'
      );
    }

    function readRawVoices() {
      if (!synth || typeof synth.getVoices !== 'function') {
        return [];
      }
      try {
        const list = synth.getVoices();
        return list && typeof list.length === 'number' ? list : [];
      } catch (_err) {
        return [];
      }
    }

    function getLocalVoices() {
      return filterLocalVoices(readRawVoices());
    }

    function getSelectedVoice() {
      return selectLocalVoice(readRawVoices(), preferredLang, preferredVoice);
    }

    function setActiveHighlight(el) {
      if (highlightedEl && highlightedEl !== el) {
        clearHighlight(highlightedEl);
      }
      highlightedEl = el || null;
      if (highlightedEl) {
        applyHighlight(highlightedEl, autoScroll, win);
      }
    }

    function clearActiveHighlight() {
      if (highlightedEl) {
        clearHighlight(highlightedEl);
        highlightedEl = null;
      }
    }

    function getState() {
      const localVoices = getLocalVoices();
      return {
        status,
        rate,
        paragraphIndex,
        chunkIndex,
        paragraphCount: paragraphs.length,
        activeParagraphElement: highlightedEl,
        voice: getSelectedVoice(),
        localVoiceCount: localVoices.length,
        destroyed,
        lastError,
      };
    }

    function emitStateChange() {
      if (onStateChange && !destroyed) {
        onStateChange(getState());
      }
    }

    function cancelSynthSpeech() {
      speechEpoch += 1;
      if (synth && typeof synth.cancel === 'function') {
        try {
          synth.cancel();
        } catch (_err) {
          // Ignore cancel errors during teardown.
        }
      }
    }

    function speakCurrentChunk() {
      if (destroyed) {
        return { ok: false, reason: 'destroyed' };
      }
      if (!isSupported()) {
        status = 'idle';
        clearActiveHighlight();
        return { ok: false, reason: 'unsupported' };
      }
      if (paragraphs.length === 0) {
        status = 'idle';
        clearActiveHighlight();
        return { ok: false, reason: 'no_content' };
      }

      // STRICT PRIVACY GUARD: never speak without a verified local OS voice.
      const voice = getSelectedVoice();
      if (!isStrictlyLocalVoice(voice)) {
        status = 'idle';
        clearActiveHighlight();
        lastError = 'no_local_voice';
        emitStateChange();
        return { ok: false, reason: 'no_local_voice' };
      }

      if (paragraphIndex < 0) {
        paragraphIndex = 0;
      }
      if (paragraphIndex >= paragraphs.length) {
        status = 'idle';
        paragraphIndex = 0;
        chunkIndex = 0;
        clearActiveHighlight();
        emitStateChange();
        return { ok: true, finished: true };
      }

      const para = paragraphs[paragraphIndex];
      if (!para || chunkIndex >= para.chunks.length) {
        paragraphIndex += 1;
        chunkIndex = 0;
        return speakCurrentChunk();
      }

      cancelSynthSpeech();
      const myEpoch = speechEpoch;
      const chunkText = para.chunks[chunkIndex];

      const utterance = new UtteranceCtor(chunkText);
      // Double-verify localService === true immediately before binding.
      if (voice.localService !== true) {
        status = 'idle';
        clearActiveHighlight();
        lastError = 'remote_voice_blocked';
        return { ok: false, reason: 'no_local_voice' };
      }
      utterance.voice = voice;
      utterance.lang = voice.lang || preferredLang || 'en-US';
      utterance.rate = rate;

      utterance.onend = function () {
        if (destroyed || myEpoch !== speechEpoch || status !== 'speaking') {
          return;
        }
        chunkIndex += 1;
        if (chunkIndex >= para.chunks.length) {
          paragraphIndex += 1;
          chunkIndex = 0;
        }
        if (paragraphIndex >= paragraphs.length) {
          status = 'idle';
          paragraphIndex = 0;
          chunkIndex = 0;
          needsRestartOnResume = false;
          clearActiveHighlight();
          emitStateChange();
          return;
        }
        speakCurrentChunk();
      };

      utterance.onerror = function (ev) {
        if (destroyed || myEpoch !== speechEpoch) {
          return;
        }
        const errCode =
          ev && typeof ev.error === 'string' ? ev.error : 'synthesis_error';
        if (errCode === 'interrupted' || errCode === 'canceled') {
          return;
        }
        lastError = errCode;
        status = 'idle';
        needsRestartOnResume = false;
        clearActiveHighlight();
        emitStateChange();
      };

      status = 'speaking';
      needsRestartOnResume = false;
      lastError = '';
      setActiveHighlight(para.element);
      synth.speak(utterance);
      emitStateChange();
      return {
        ok: true,
        paragraphIndex,
        chunkIndex,
        voice,
        rate,
      };
    }

    function play(startParagraphIndex) {
      if (destroyed) {
        return { ok: false, reason: 'destroyed' };
      }
      if (startParagraphIndex === undefined && status === 'paused') {
        return resume();
      }
      if (typeof startParagraphIndex === 'number') {
        if (
          !Number.isInteger(startParagraphIndex) ||
          startParagraphIndex < 0 ||
          startParagraphIndex >= paragraphs.length
        ) {
          return { ok: false, reason: 'invalid_index' };
        }
        paragraphIndex = startParagraphIndex;
        chunkIndex = 0;
      } else if (status === 'idle') {
        if (paragraphIndex < 0 || paragraphIndex >= paragraphs.length) {
          paragraphIndex = 0;
        }
        chunkIndex = 0;
      }
      return speakCurrentChunk();
    }

    function pause() {
      if (destroyed || status !== 'speaking') {
        return false;
      }
      if (synth && typeof synth.pause === 'function') {
        synth.pause();
      }
      status = 'paused';
      emitStateChange();
      return true;
    }

    function resume() {
      if (destroyed || status !== 'paused') {
        return { ok: false, reason: 'not_paused' };
      }
      if (needsRestartOnResume) {
        return speakCurrentChunk();
      }
      const voice = getSelectedVoice();
      if (!isStrictlyLocalVoice(voice)) {
        lastError = 'no_local_voice';
        stop();
        return { ok: false, reason: 'no_local_voice' };
      }
      if (synth && typeof synth.resume === 'function') {
        synth.resume();
      }
      status = 'speaking';
      emitStateChange();
      return { ok: true, paragraphIndex, chunkIndex, voice, rate };
    }

    function togglePlayPause() {
      if (destroyed) {
        return { ok: false, reason: 'destroyed' };
      }
      if (status === 'speaking') {
        pause();
        return { ok: true, status: 'paused' };
      }
      if (status === 'paused') {
        return resume();
      }
      return play();
    }

    function stop() {
      cancelSynthSpeech();
      status = 'idle';
      paragraphIndex = 0;
      chunkIndex = 0;
      needsRestartOnResume = false;
      clearActiveHighlight();
      emitStateChange();
      return true;
    }

    function jumpToParagraph(targetIndex) {
      if (destroyed) {
        return { ok: false, moved: false, reason: 'destroyed' };
      }
      if (
        !Number.isInteger(targetIndex) ||
        targetIndex < 0 ||
        targetIndex >= paragraphs.length
      ) {
        return { ok: false, moved: false, reason: 'out_of_range' };
      }
      const prevStatus = status;
      paragraphIndex = targetIndex;
      chunkIndex = 0;

      if (prevStatus === 'speaking') {
        const res = speakCurrentChunk();
        return Object.assign({ moved: true }, res);
      }
      if (prevStatus === 'paused') {
        cancelSynthSpeech();
        needsRestartOnResume = true;
        setActiveHighlight(paragraphs[paragraphIndex].element);
        emitStateChange();
        return { ok: true, moved: true, paragraphIndex };
      }
      emitStateChange();
      return { ok: true, moved: true, paragraphIndex };
    }

    function nextParagraph() {
      if (destroyed) {
        return { ok: false, moved: false, reason: 'destroyed' };
      }
      if (paragraphs.length === 0) {
        return { ok: false, moved: false, reason: 'no_content' };
      }
      if (paragraphIndex + 1 >= paragraphs.length) {
        return {
          ok: false,
          moved: false,
          reason: 'end_of_article',
          paragraphIndex,
        };
      }
      return jumpToParagraph(paragraphIndex + 1);
    }

    function previousParagraph() {
      if (destroyed) {
        return { ok: false, moved: false, reason: 'destroyed' };
      }
      if (paragraphs.length === 0) {
        return { ok: false, moved: false, reason: 'no_content' };
      }
      if (paragraphIndex === 0) {
        if (status === 'speaking' && chunkIndex > 0) {
          return jumpToParagraph(0);
        }
        return {
          ok: false,
          moved: false,
          reason: 'start_of_article',
          paragraphIndex: 0,
        };
      }
      return jumpToParagraph(paragraphIndex - 1);
    }

    function setRate(nextRate) {
      const clamped = clampTtsRate(nextRate);
      if (destroyed) {
        return rate;
      }
      rate = clamped;
      if (status === 'speaking') {
        speakCurrentChunk();
      } else if (status === 'paused') {
        cancelSynthSpeech();
        needsRestartOnResume = true;
        emitStateChange();
      } else {
        emitStateChange();
      }
      return rate;
    }

    function setVoice(voiceOrName) {
      if (destroyed) {
        return { ok: false, reason: 'destroyed' };
      }
      if (
        voiceOrName &&
        typeof voiceOrName === 'object' &&
        voiceOrName.localService !== true
      ) {
        return { ok: false, reason: 'remote_voice_rejected' };
      }

      const raw = readRawVoices();
      const targetName =
        typeof voiceOrName === 'string'
          ? voiceOrName.trim()
          : voiceOrName && typeof voiceOrName.name === 'string'
            ? voiceOrName.name.trim()
            : '';
      const targetUri =
        typeof voiceOrName === 'string'
          ? voiceOrName.trim()
          : voiceOrName && typeof voiceOrName.voiceURI === 'string'
            ? voiceOrName.voiceURI.trim()
            : '';

      if (!targetName && !targetUri) {
        preferredVoice = null;
        emitStateChange();
        return { ok: true, voice: getSelectedVoice() };
      }

      // Check whether the requested voice exists as a remote-only voice so we
      // can return an explicit privacy rejection reason.
      let matchedRemote = false;
      for (let i = 0; i < raw.length; i++) {
        const v = raw[i];
        if (!v || typeof v !== 'object') {
          continue;
        }
        const nameMatch = targetName && v.name === targetName;
        const uriMatch = targetUri && v.voiceURI === targetUri;
        if (nameMatch || uriMatch) {
          if (isStrictlyLocalVoice(v)) {
            preferredVoice = v.voiceURI || v.name;
            if (status === 'speaking') {
              speakCurrentChunk();
            } else if (status === 'paused') {
              cancelSynthSpeech();
              needsRestartOnResume = true;
              emitStateChange();
            } else {
              emitStateChange();
            }
            return { ok: true, voice: v };
          }
          matchedRemote = true;
        }
      }

      return {
        ok: false,
        reason: matchedRemote ? 'remote_voice_rejected' : 'voice_not_found',
      };
    }

    function refreshParagraphs() {
      if (destroyed) {
        return 0;
      }
      const wasActive = status !== 'idle';
      if (wasActive) {
        stop();
      }
      paragraphs = extractParagraphs(rootEl, {
        window: win,
        maxChunkChars,
      });
      paragraphIndex = 0;
      chunkIndex = 0;
      emitStateChange();
      return paragraphs.length;
    }

    function destroy() {
      if (destroyed) {
        return;
      }
      cancelSynthSpeech();
      clearActiveHighlight();
      removeAllTrackedListeners();
      status = 'idle';
      paragraphIndex = 0;
      chunkIndex = 0;
      needsRestartOnResume = false;
      destroyed = true;
    }

    const handleUnload = function () {
      destroy();
    };

    const handleVoicesChanged = function () {
      if (!destroyed) {
        emitStateChange();
      }
    };

    if (win) {
      addTrackedListener(win, 'pagehide', handleUnload);
      addTrackedListener(win, 'beforeunload', handleUnload);
      addTrackedListener(win, 'unload', handleUnload);
    }
    if (synth) {
      addTrackedListener(synth, 'voiceschanged', handleVoicesChanged);
    }

    return {
      isSupported,
      getLocalVoices,
      getSelectedVoice,
      setVoice,
      getRate: function () {
        return rate;
      },
      setRate,
      getParagraphs: function () {
        return paragraphs.slice();
      },
      refreshParagraphs,
      getState,
      play,
      pause,
      resume,
      togglePlayPause,
      stop,
      nextParagraph,
      previousParagraph,
      jumpToParagraph,
      destroy,
      detach: destroy,
    };
  }

  const api = Object.freeze({
    MIN_TTS_RATE,
    MAX_TTS_RATE,
    DEFAULT_TTS_RATE,
    DEFAULT_MAX_CHUNK_CHARS,
    ACTIVE_PARAGRAPH_ATTR,
    ACTIVE_PARAGRAPH_CLASS,
    clampTtsRate,
    formatTtsRate,
    isStrictlyLocalVoice,
    filterLocalVoices,
    selectLocalVoice,
    splitIntoSentences,
    extractParagraphs,
    createReaderTtsController,
  });

  if (typeof module !== 'undefined' && module && module.exports) {
    module.exports = api;
  }

  return api;
})(typeof globalThis !== 'undefined' ? globalThis : this);

// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// LINT.IfChange(JSThemesAndFonts)

// These classes must agree with the font classes in distilledpage_common.css.
const themeClasses = ['light', 'dark', 'sepia'];
const fontFamilyClasses = ['sans-serif', 'serif', 'monospace', 'Lexend'];

// LINT.ThenChange(//components/web_distiller/core/viewer.cc:JSThemesAndFonts)

// The style guide recommends preferring $() to getElementById(). Chrome's
// standard implementation of $() is imported from chrome://resources, which the
// distilled page is prohibited from accessing. A version of it is
// re-implemented here to allow stylistic consistency with other JS code.
function $(id) {
  return document.getElementById(id);
}

/**
 * A helper function that calls the post-processing functions on a given
 * element.
 * @param {HTMLElement} element The container element of the article.
 */
function postProcessElement(element) {
  const tryStep = (fn) => {
    try {
      fn(element);
    } catch (e) {
      // Use a generic error message to avoid leaking potentially sensitive
      // information from the DOM.
      console.error('Post-processing step failed.');
    }
  };

  // Remove surviving extraneous elements first so they don't interfere with
  // downstream classifiers and processing.
  tryStep(removeExtraneousElementsFrom);

  // Wrap tables to make them scrollable.
  tryStep(wrapTables);

  // The distiller leaves iframes in place, and they need the proper structure
  // and classes to be styled correctly.
  tryStep(addClassesToYoutubeIFrames);
  // WebDistiller will leave placeholders, which need to be replaced with
  // actual iframes.
  tryStep(fillYouTubePlaceholders);
  tryStep(sanitizeLinks);
  tryStep(identifyEmptySVGs);
  tryStep((el) => ImageClassifier.processImagesIn(el));
  tryStep((el) => ListClassifier.processListsIn(el));
}

function addToPage(html) {
  const div = document.createElement('div');
  div.innerHTML = html;
  $('content').appendChild(div);
  postProcessElement(div);
  boringScheduleErgonomicsRefresh();
}

function hideLoadingIndicator() {
  $('loading-indicator').className = 'hidden';
}

// Sets the title.
function setTitle(title, documentTitleSuffix) {
  $('title-holder').textContent = title;
  if (documentTitleSuffix) {
    document.title = title + documentTitleSuffix;
  } else {
    document.title = title;
  }
  boringUpdatePrintHeader();
}

// Set the text direction of the document ('ltr', 'rtl', or 'auto').
function setTextDirection(direction) {
  document.body.setAttribute('dir', direction);
}

// Get the currently applied appearance setting.
function getAppearanceSetting(settingClasses) {
  const cls = Array.from(document.body.classList)
                  .find((cls) => settingClasses.includes(cls));
  return cls ? cls : settingClasses[0];
}

function useTheme(theme) {
  SettingsDialog.getInstance().useTheme(theme);
}

function useFontFamily(fontFamily) {
  SettingsDialog.getInstance().useFontFamily(fontFamily);
}

function setLinksEnabled(enabled) {
  document.body.classList.toggle('links-hidden', !enabled);
}

function updateToolbarColor(theme) {
  let toolbarColor;
  if (theme === 'sepia') {
    toolbarColor = '#BF9A73';
  } else if (theme === 'dark') {
    toolbarColor = '#1A1A1A';
  } else {
    toolbarColor = '#F5F5F5';
  }
  $('theme-color').content = toolbarColor;
}

/**
 * Called to set the baseFontSize for the pinch/slider (whichever is active).
 */
function useBaseFontSize(size) {
  if (navigator.userAgent.toLowerCase().indexOf('android') > -1) {
    Pincher.getInstance().useBaseFontSize(size);
  } else {
    FontSizeSlider.getInstance().useBaseFontSize(size);
  }
}

function useFontScaling(scale, restoreCenter = true) {
  if (navigator.userAgent.toLowerCase().indexOf('android') > -1) {
    Pincher.getInstance().useFontScaling(scale, restoreCenter);
  } else {
    FontSizeSlider.getInstance().useFontScaling(scale, restoreCenter);
  }
}

/**
 * Finds a paragraph with `innerText` matching `hash` and `charCount`, then
 * scrolls to that paragraph with the provided `progress` corresponding to the
 * location to scroll to wrt. that paragraph, 0 being the top of that
 * paragraph, 1 being the bottom.
 * @param {number} hash The hash of the paragraph's innerText.
 * @param {number} charCount The character count of the paragraph's innerText.
 * @param {number} progress The scroll progress within the paragraph (0-1).
 */
function scrollToParagraphByHash(hash, charCount, progress) {
  const targetHash = hash;
  const targetCharCount = charCount;
  const paragraphs = document.querySelectorAll('p');
  for (let i = 0; i < paragraphs.length; i++) {
    const p = paragraphs[i];
    const pText = p.innerText;
    if (pText.length === targetCharCount) {
      // Only compute hash if the length already matches.
      const hashCode = (s) =>
          s.split('').reduce((a, b) => ((a << 5) - a + b.charCodeAt(0)) | 0, 0);
      const pHash = hashCode(pText);
      if (pHash === targetHash) {
        const rect = p.getBoundingClientRect();
        const scrollOffset = (window.scrollY + rect.top) +
            (rect.height * progress) - (window.innerHeight / 2);
        window.scrollTo(0, scrollOffset);
        break;
      }
    }
  }
}

/**
 * Initializes the Web Distiller viewer UI components based on the platform.
 * This function should be called after the DOM is loaded.
 */
function initializeWebDistillerViewer() {
  // boring: reading time, heading outline TOC, print header, and strictly
  // local-only speechSynthesis Read Aloud.
  boringStartReadTime();
  boringInitReaderErgonomics();
  // boring: before the dialog's own listener opens the box.
  $('settings-toggle').addEventListener('click', boringPlaceSettings, true);
  window.addEventListener('resize', boringPlaceSettings);
  // The settings dialog is always present.
  SettingsDialog.getInstance();
  if (navigator.userAgent.toLowerCase().indexOf('android') > -1) {
    Pincher.getInstance();
  } else {
    FontSizeSlider.getInstance();
  }
}

// boring: the Aa box opens under its button and ends where the button does,
// at every text size: the column, and with it the button, gets wider with the
// text. The numbers are for distilledpage_desktop.css. They stay while the box
// is open, so it does not move under the slider.
function boringPlaceSettings() {
  const button = $('settings-toggle').getBoundingClientRect();
  const page = document.documentElement.clientWidth;
  const room = getComputedStyle(document.body).direction === 'rtl' ?
      button.left :
      page - button.right;
  const width = Math.min(320, page - 24);
  const end = Math.max(12, Math.min(room, page - 12 - width));
  const style = $('settings-dialog').style;
  style.setProperty('--boring-box-end', end + 'px');
  style.setProperty('--boring-box-top', Math.max(12, button.bottom + 12) + 'px');
}

// boring: show an estimated reading time under the title. The article
// arrives a piece at a time, so watch the content and update as it
// grows. 220 words a minute is an average adult reading speed.
function boringUpdateReadTime() {
  const line = document.getElementById('boring-read-time');
  const content = document.getElementById('content');
  if (!line || !content) {
    return;
  }
  const words = (content.innerText || '').split(/\s+/).filter(
      (word) => word.length > 0).length;
  if (words < 50) {
    line.textContent = '';
    return;
  }
  const minutes = Math.max(1, Math.round(words / 220));
  line.textContent = minutes === 1 ? '1 minute read' : minutes + ' minute read';
}

function boringStartReadTime() {
  boringUpdateReadTime();
  const content = document.getElementById('content');
  if (content) {
    new MutationObserver(() => {
      boringUpdateReadTime();
      boringScheduleErgonomicsRefresh();
    }).observe(content, {subtree: true, childList: true, characterData: true});
  }
}

// ---------------------------------------------------------------------------
// boring: Reader Mode Ergonomics (Heading TOC, Print Header, Local-Only TTS)
// Strictly local execution: zero network calls, zero cloud TTS voices
// (requires voice.localService === true), and DOM textContent-only rendering
// so untrusted article headings can never inject markup.
// ---------------------------------------------------------------------------

const BORING_TTS_MIN_RATE = 0.6;
const BORING_TTS_MAX_RATE = 2.0;
const BORING_TTS_MAX_CHUNK_CHARS = 240;
const BORING_MAX_HEADING_CHARS = 160;
const BORING_ACTIVE_TTS_CLASS = 'boring-reader-tts-active';
const BORING_ACTIVE_TTS_ATTR = 'data-boring-reader-tts-active';

let boringRefreshTimer = null;
let boringTtsController = null;

function boringPrefersReducedMotion() {
  return Boolean(
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches);
}

function boringIsReaderChromeNode(el) {
  if (!el || typeof el.hasAttribute !== 'function') {
    return false;
  }
  return el.hasAttribute('data-boring-reader-chrome') ||
      el.hasAttribute('data-boring-reader-toc') ||
      el.hasAttribute('data-boring-reader-tts') ||
      el.hasAttribute('data-boring-reader-print-header');
}

function boringIsNodeHidden(el) {
  if (!el || el.nodeType !== 1) {
    return true;
  }
  if (boringIsReaderChromeNode(el) || el.hidden ||
      el.getAttribute('aria-hidden') === 'true') {
    return true;
  }
  const style = window.getComputedStyle ? window.getComputedStyle(el) : null;
  if (style && (style.display === 'none' || style.visibility === 'hidden')) {
    return true;
  }
  return false;
}

function boringHasHiddenAncestor(el, stopAt) {
  let cur = el;
  while (cur && cur !== stopAt) {
    if (boringIsNodeHidden(cur)) {
      return true;
    }
    cur = cur.parentElement;
  }
  return false;
}

function boringSlugifyHeading(text) {
  const cleaned = String(text || '')
      .toLowerCase()
      .replace(/[^a-z0-9\s-]/g, '')
      .trim()
      .replace(/[\s-]+/g, '-')
      .slice(0, 64);
  return cleaned || 'section';
}

function boringExtractHeadings(contentRoot) {
  if (!contentRoot) {
    return [];
  }
  const usedIds = new Set();
  const existingWithIds = document.querySelectorAll('[id]');
  for (let i = 0; i < existingWithIds.length; i++) {
    if (existingWithIds[i].id) {
      usedIds.add(existingWithIds[i].id);
    }
  }

  const headings = [];
  const rawNodes = contentRoot.querySelectorAll('h1, h2, h3, h4');
  for (let i = 0; i < rawNodes.length; i++) {
    const el = rawNodes[i];
    if (boringHasHiddenAncestor(el, contentRoot)) {
      continue;
    }
    const text = (el.textContent || '').replace(/\s+/g, ' ').trim();
    if (!text) {
      continue;
    }
    const level = parseInt(el.tagName.slice(1), 10) || 2;
    let id = (el.id || '').trim();
    if (!id) {
      const base = 'boring-heading-' + boringSlugifyHeading(text);
      id = base;
      let suffix = 2;
      while (usedIds.has(id)) {
        id = base + '-' + suffix;
        suffix++;
      }
      el.id = id;
    }
    usedIds.add(id);
    headings.push({
      id,
      level,
      text: text.length > BORING_MAX_HEADING_CHARS
          ? text.slice(0, BORING_MAX_HEADING_CHARS - 3) + '...'
          : text,
      element: el,
    });
  }
  return headings;
}

function boringBuildOutlineTree(headings) {
  const root = [];
  const stack = [];
  for (let i = 0; i < headings.length; i++) {
    const item = {
      id: headings[i].id,
      level: headings[i].level,
      text: headings[i].text,
      element: headings[i].element,
      children: [],
    };
    while (stack.length > 0 && stack[stack.length - 1].level >= item.level) {
      stack.pop();
    }
    if (stack.length === 0) {
      root.push(item);
    } else {
      stack[stack.length - 1].children.push(item);
    }
    stack.push(item);
  }
  return root;
}

function boringRenderOutlineList(nodes) {
  const ol = document.createElement('ol');
  for (let i = 0; i < nodes.length; i++) {
    const node = nodes[i];
    const li = document.createElement('li');
    li.setAttribute('data-heading-level', String(node.level));
    const link = document.createElement('a');
    link.setAttribute('href', '#' + node.id);
    link.textContent = node.text;
    link.addEventListener('click', (ev) => {
      ev.preventDefault();
      if (node.element && typeof node.element.scrollIntoView === 'function') {
        node.element.scrollIntoView({
          behavior: boringPrefersReducedMotion() ? 'auto' : 'smooth',
          block: 'start',
        });
      }
    });
    li.appendChild(link);
    if (node.children.length > 0) {
      li.appendChild(boringRenderOutlineList(node.children));
    }
    ol.appendChild(li);
  }
  return ol;
}

function boringRefreshOutline() {
  const content = $('content');
  const tocAside = $('boring-reader-toc');
  const tocNav = $('boring-toc-nav');
  const tocToggle = $('boring-toc-toggle');
  if (!content || !tocAside || !tocNav || !tocToggle) {
    return;
  }
  const headings = boringExtractHeadings(content);
  while (tocNav.firstChild) {
    tocNav.removeChild(tocNav.firstChild);
  }
  if (headings.length === 0) {
    tocToggle.hidden = true;
    tocAside.hidden = true;
    tocToggle.setAttribute('aria-expanded', 'false');
    document.body.classList.remove('boring-toc-open');
    return;
  }
  tocToggle.hidden = false;
  const tree = boringBuildOutlineTree(headings);
  tocNav.appendChild(boringRenderOutlineList(tree));
}

function boringUpdatePrintHeader() {
  const header = $('boring-print-header');
  if (!header) {
    return;
  }
  while (header.firstChild) {
    header.removeChild(header.firstChild);
  }
  const titleText =
      ($('title-holder') && $('title-holder').textContent || document.title || '')
          .replace(/\s+/g, ' ')
          .trim();
  const readTimeText =
      ($('boring-read-time') && $('boring-read-time').textContent || '').trim();
  if (titleText) {
    const titleSpan = document.createElement('div');
    titleSpan.className = 'boring-print-title';
    titleSpan.textContent = titleText;
    header.appendChild(titleSpan);
  }
  const metaParts = [];
  if (readTimeText) {
    metaParts.push(readTimeText);
  }
  const href = window.location ? String(window.location.href || '') : '';
  if (href.startsWith('http://') || href.startsWith('https://')) {
    try {
      const parsed = new URL(href);
      parsed.username = '';
      parsed.password = '';
      parsed.hash = '';
      metaParts.push(parsed.toString());
    } catch (_err) {
      // Skip unparseable URLs.
    }
  }
  if (metaParts.length > 0) {
    const metaDiv = document.createElement('div');
    metaDiv.className = 'boring-print-meta';
    metaDiv.textContent = metaParts.join(' | ');
    header.appendChild(metaDiv);
  }
}

function boringIsStrictlyLocalVoice(voice) {
  return Boolean(
      voice && typeof voice === 'object' && voice.localService === true &&
      typeof voice.name === 'string' && voice.name.trim().length > 0);
}

function boringGetLocalVoices() {
  const synth = window.speechSynthesis;
  if (!synth || typeof synth.getVoices !== 'function') {
    return [];
  }
  const all = synth.getVoices() || [];
  const local = [];
  for (let i = 0; i < all.length; i++) {
    if (boringIsStrictlyLocalVoice(all[i])) {
      local.push(all[i]);
    }
  }
  return local;
}

function boringClampTtsRate(rate) {
  const n = Number(rate);
  if (!Number.isFinite(n)) {
    return 1.0;
  }
  return Math.max(BORING_TTS_MIN_RATE, Math.min(BORING_TTS_MAX_RATE, n));
}

function boringSplitTextChunks(text) {
  const clean = String(text || '').replace(/\s+/g, ' ').trim();
  if (!clean) {
    return [];
  }
  const sentences = clean.match(/[^.!?]+[.!?]+|[^.!?]+$/g) || [clean];
  const chunks = [];
  for (let i = 0; i < sentences.length; i++) {
    let seg = sentences[i].trim();
    while (seg.length > BORING_TTS_MAX_CHUNK_CHARS) {
      let cut = seg.lastIndexOf(' ', BORING_TTS_MAX_CHUNK_CHARS);
      if (cut < 40) {
        cut = BORING_TTS_MAX_CHUNK_CHARS;
      }
      chunks.push(seg.slice(0, cut).trim());
      seg = seg.slice(cut).trim();
    }
    if (seg) {
      chunks.push(seg);
    }
  }
  return chunks;
}

function boringCollectTtsParagraphs(contentRoot) {
  if (!contentRoot) {
    return [];
  }
  const selector = 'h1, h2, h3, h4, h5, h6, p, li, blockquote, figcaption, pre, dt, dd';
  const nodes = contentRoot.querySelectorAll(selector);
  const paragraphs = [];
  for (let i = 0; i < nodes.length; i++) {
    const el = nodes[i];
    if (boringHasHiddenAncestor(el, contentRoot)) {
      continue;
    }
    const text = (el.textContent || '').replace(/\s+/g, ' ').trim();
    if (!text) {
      continue;
    }
    const chunks = boringSplitTextChunks(text);
    if (chunks.length > 0) {
      paragraphs.push({element: el, chunks});
    }
  }
  return paragraphs;
}

function boringCreateLocalTtsController() {
  const synth = window.speechSynthesis || null;
  const playBtn = $('boring-tts-play');
  const prevBtn = $('boring-tts-prev');
  const nextBtn = $('boring-tts-next');
  const stopBtn = $('boring-tts-stop');
  const rateSelect = $('boring-tts-rate');
  const voiceSelect = $('boring-tts-voice');
  const statusEl = $('boring-tts-status');

  let paragraphs = [];
  let paragraphIndex = 0;
  let chunkIndex = 0;
  let status = 'idle';
  let rate = 1.0;
  let selectedVoiceKey = '';
  let activeElement = null;
  let generation = 0;

  function setStatusText(text) {
    if (statusEl) {
      statusEl.textContent = text;
    }
  }

  function clearHighlight() {
    if (activeElement) {
      activeElement.classList.remove(BORING_ACTIVE_TTS_CLASS);
      activeElement.removeAttribute(BORING_ACTIVE_TTS_ATTR);
      activeElement = null;
    }
  }

  function highlightParagraph(el) {
    clearHighlight();
    if (!el) {
      return;
    }
    activeElement = el;
    el.classList.add(BORING_ACTIVE_TTS_CLASS);
    el.setAttribute(BORING_ACTIVE_TTS_ATTR, 'true');
    if (typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({
        behavior: boringPrefersReducedMotion() ? 'auto' : 'smooth',
        block: 'center',
      });
    }
  }

  function resolveVoice() {
    const localVoices = boringGetLocalVoices();
    if (localVoices.length === 0) {
      return null;
    }
    if (selectedVoiceKey) {
      for (let i = 0; i < localVoices.length; i++) {
        const key = localVoices[i].voiceURI || localVoices[i].name;
        if (key === selectedVoiceKey) {
          return localVoices[i];
        }
      }
    }
    const docLang = (document.documentElement.lang || navigator.language || '')
        .toLowerCase()
        .split('-')[0];
    if (docLang) {
      for (let i = 0; i < localVoices.length; i++) {
        const vLang = String(localVoices[i].lang || '').toLowerCase();
        if (vLang === docLang || vLang.startsWith(docLang + '-')) {
          return localVoices[i];
        }
      }
    }
    return localVoices[0];
  }

  function populateVoiceList() {
    if (!voiceSelect) {
      return;
    }
    const localVoices = boringGetLocalVoices();
    while (voiceSelect.firstChild) {
      voiceSelect.removeChild(voiceSelect.firstChild);
    }
    if (localVoices.length === 0) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = 'No local voice';
      voiceSelect.appendChild(opt);
      voiceSelect.disabled = true;
      return;
    }
    voiceSelect.disabled = false;
    const active = resolveVoice();
    for (let i = 0; i < localVoices.length; i++) {
      const voice = localVoices[i];
      const key = voice.voiceURI || voice.name;
      const opt = document.createElement('option');
      opt.value = key;
      opt.textContent = voice.lang ? voice.name + ' (' + voice.lang + ')' : voice.name;
      if (active && (active.voiceURI || active.name) === key) {
        opt.selected = true;
        selectedVoiceKey = key;
      }
      voiceSelect.appendChild(opt);
    }
  }

  function updateButtons() {
    if (playBtn) {
      playBtn.textContent = status === 'speaking' ? 'Pause' : 'Play';
      playBtn.setAttribute(
          'aria-label',
          status === 'speaking' ? 'Pause read aloud' : 'Play read aloud');
    }
    const hasParagraphs = paragraphs.length > 0;
    if (prevBtn) {
      prevBtn.disabled = !hasParagraphs || paragraphIndex <= 0;
    }
    if (nextBtn) {
      nextBtn.disabled = !hasParagraphs || paragraphIndex >= paragraphs.length - 1;
    }
    if (stopBtn) {
      stopBtn.disabled = status === 'idle';
    }
  }

  function cancelSpeech() {
    generation++;
    if (synth && typeof synth.cancel === 'function') {
      try {
        synth.cancel();
      } catch (_err) {
        // Ignore teardown cancellation errors.
      }
    }
  }

  function stop() {
    cancelSpeech();
    clearHighlight();
    status = 'idle';
    paragraphIndex = 0;
    chunkIndex = 0;
    setStatusText('');
    updateButtons();
  }

  function speakCurrentChunk() {
    if (!synth || typeof window.SpeechSynthesisUtterance !== 'function') {
      setStatusText('Read aloud unavailable');
      status = 'idle';
      updateButtons();
      return;
    }
    const voice = resolveVoice();
    // Strictly refuse playback if no local OS voice is available.
    if (!voice || !boringIsStrictlyLocalVoice(voice)) {
      cancelSpeech();
      clearHighlight();
      status = 'idle';
      setStatusText('No local OS voice available');
      updateButtons();
      return;
    }
    if (paragraphIndex >= paragraphs.length) {
      stop();
      return;
    }
    const para = paragraphs[paragraphIndex];
    if (chunkIndex >= para.chunks.length) {
      paragraphIndex++;
      chunkIndex = 0;
      speakCurrentChunk();
      return;
    }

    highlightParagraph(para.element);
    const token = ++generation;
    const utterance = new window.SpeechSynthesisUtterance(para.chunks[chunkIndex]);
    utterance.voice = voice;
    if (voice.lang) {
      utterance.lang = voice.lang;
    }
    utterance.rate = rate;
    utterance.onend = () => {
      if (token !== generation || status !== 'speaking') {
        return;
      }
      chunkIndex++;
      speakCurrentChunk();
    };
    utterance.onerror = () => {
      if (token !== generation) {
        return;
      }
      stop();
    };
    status = 'speaking';
    setStatusText(
        'Paragraph ' + (paragraphIndex + 1) + ' of ' + paragraphs.length);
    updateButtons();
    synth.speak(utterance);
  }

  function refreshParagraphs() {
    const prevEl = paragraphs[paragraphIndex]
        ? paragraphs[paragraphIndex].element
        : null;
    paragraphs = boringCollectTtsParagraphs($('content'));
    if (prevEl) {
      const idx = paragraphs.findIndex((p) => p.element === prevEl);
      if (idx >= 0) {
        paragraphIndex = idx;
      }
    }
    if (paragraphIndex >= paragraphs.length) {
      paragraphIndex = 0;
      chunkIndex = 0;
    }
    updateButtons();
  }

  function playOrPause() {
    if (status === 'speaking') {
      if (synth && typeof synth.pause === 'function') {
        synth.pause();
        status = 'paused';
        setStatusText('Paused');
        updateButtons();
      } else {
        stop();
      }
      return;
    }
    if (status === 'paused' && synth && typeof synth.resume === 'function') {
      synth.resume();
      status = 'speaking';
      setStatusText(
          'Paragraph ' + (paragraphIndex + 1) + ' of ' + paragraphs.length);
      updateButtons();
      return;
    }
    refreshParagraphs();
    if (paragraphs.length === 0) {
      setStatusText('Nothing to read');
      return;
    }
    cancelSpeech();
    speakCurrentChunk();
  }

  function jumpRelative(delta) {
    refreshParagraphs();
    if (paragraphs.length === 0) {
      return;
    }
    const next = Math.max(
        0, Math.min(paragraphs.length - 1, paragraphIndex + delta));
    paragraphIndex = next;
    chunkIndex = 0;
    if (status === 'speaking' || status === 'paused') {
      cancelSpeech();
      speakCurrentChunk();
    } else {
      highlightParagraph(paragraphs[paragraphIndex].element);
      updateButtons();
    }
  }

  if (playBtn) {
    playBtn.addEventListener('click', playOrPause);
  }
  if (prevBtn) {
    prevBtn.addEventListener('click', () => jumpRelative(-1));
  }
  if (nextBtn) {
    nextBtn.addEventListener('click', () => jumpRelative(1));
  }
  if (stopBtn) {
    stopBtn.addEventListener('click', stop);
  }
  if (rateSelect) {
    rateSelect.addEventListener('change', () => {
      rate = boringClampTtsRate(rateSelect.value);
      if (status === 'speaking') {
        cancelSpeech();
        speakCurrentChunk();
      }
    });
  }
  if (voiceSelect) {
    voiceSelect.addEventListener('change', () => {
      selectedVoiceKey = voiceSelect.value || '';
      if (status === 'speaking') {
        cancelSpeech();
        speakCurrentChunk();
      }
    });
  }
  if (synth && typeof synth.addEventListener === 'function') {
    synth.addEventListener('voiceschanged', populateVoiceList);
  }
  window.addEventListener('pagehide', stop);
  window.addEventListener('beforeunload', stop);
  window.addEventListener('unload', stop);

  populateVoiceList();
  refreshParagraphs();

  return {
    refreshParagraphs,
    stop,
    populateVoiceList,
  };
}

function boringScheduleErgonomicsRefresh() {
  if (boringRefreshTimer !== null) {
    return;
  }
  boringRefreshTimer = window.setTimeout(() => {
    boringRefreshTimer = null;
    boringRefreshOutline();
    boringUpdatePrintHeader();
    if (boringTtsController) {
      boringTtsController.refreshParagraphs();
    }
  }, 60);
}

function boringInitReaderErgonomics() {
  const tocToggle = $('boring-toc-toggle');
  const tocAside = $('boring-reader-toc');
  if (tocToggle && tocAside) {
    tocToggle.addEventListener('click', () => {
      const open = tocAside.hidden;
      tocAside.hidden = !open;
      tocToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      document.body.classList.toggle('boring-toc-open', open);
    });
  }

  const ttsToggle = $('boring-tts-toggle');
  const ttsBar = $('boring-reader-tts-bar');
  if (ttsToggle && ttsBar) {
    ttsToggle.addEventListener('click', () => {
      const open = ttsBar.hidden;
      ttsBar.hidden = !open;
      ttsToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open && boringTtsController) {
        boringTtsController.populateVoiceList();
        boringTtsController.refreshParagraphs();
      } else if (!open && boringTtsController) {
        boringTtsController.stop();
      }
    });
  }

  boringTtsController = boringCreateLocalTtsController();
  boringRefreshOutline();
  boringUpdatePrintHeader();
}

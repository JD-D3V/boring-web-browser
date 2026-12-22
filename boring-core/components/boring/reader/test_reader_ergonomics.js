// Copyright 2026 boring. BSD style license.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const readerOutline = require('./reader_outline.js');
const readerTts = require('./reader_tts.js');

// Zero-dependency DOM, EventTarget, and SpeechSynthesis mock for isolated
// Node.js testing (verifying zero leaked listeners, zero cloud voice leaks,
// and clean DOM highlight lifecycle).
class MockEventTarget {
  constructor() {
    this._listeners = [];
  }

  addEventListener(type, handler) {
    this._listeners.push({ type, handler });
  }

  removeEventListener(type, handler) {
    const idx = this._listeners.findIndex(
      (l) => l.type === type && l.handler === handler
    );
    if (idx >= 0) {
      this._listeners.splice(idx, 1);
    }
  }

  dispatch(type, eventObj = {}) {
    const ev = Object.assign({ type, target: this }, eventObj);
    const snapshot = this._listeners.slice();
    for (const entry of snapshot) {
      if (entry.type === type) {
        entry.handler(ev);
      }
    }
    return ev;
  }

  get listenerCount() {
    return this._listeners.length;
  }
}

class MockClassList {
  constructor() {
    this._set = new Set();
  }

  add(name) {
    this._set.add(String(name));
  }

  remove(name) {
    this._set.delete(String(name));
  }

  contains(name) {
    return this._set.has(String(name));
  }
}

class MockTextNode {
  constructor(value) {
    this.nodeType = 3;
    this.nodeValue = String(value);
    this.textContent = this.nodeValue;
    this.parentNode = null;
  }
}

class MockElement extends MockEventTarget {
  constructor(tagName, ownerDocument, attrs = {}, text = '') {
    super();
    this.nodeType = 1;
    this.tagName = String(tagName).toUpperCase();
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.childNodes = [];
    this.attributes = new Map();
    this.style = {};
    this.classList = new MockClassList();
    this.hidden = false;
    this.id = '';
    this.className = '';
    this.scrollIntoViewCalls = [];
    this._textContent = '';

    for (const [k, v] of Object.entries(attrs)) {
      this.setAttribute(k, v);
    }
    if (text) {
      this.textContent = text;
    }
  }

  get textContent() {
    if (this.childNodes.length === 0) {
      return this._textContent;
    }
    return this.childNodes.map((c) => c.textContent || '').join('');
  }

  set textContent(val) {
    this._textContent = String(val);
    this.childNodes = [];
  }

  setAttribute(name, value) {
    const key = String(name).toLowerCase();
    const strVal = String(value);
    this.attributes.set(key, strVal);
    if (key === 'id') {
      this.id = strVal;
    } else if (key === 'class') {
      this.className = strVal;
    } else if (key === 'hidden') {
      this.hidden = true;
    }
  }

  getAttribute(name) {
    const key = String(name).toLowerCase();
    return this.attributes.has(key) ? this.attributes.get(key) : null;
  }

  hasAttribute(name) {
    return this.attributes.has(String(name).toLowerCase());
  }

  removeAttribute(name) {
    const key = String(name).toLowerCase();
    this.attributes.delete(key);
    if (key === 'id') {
      this.id = '';
    } else if (key === 'hidden') {
      this.hidden = false;
    }
  }

  appendChild(child) {
    if (child.parentNode && typeof child.parentNode.removeChild === 'function') {
      child.parentNode.removeChild(child);
    }
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }

  scrollIntoView(arg) {
    this.scrollIntoViewCalls.push(arg);
  }
}

class MockDocument extends MockEventTarget {
  constructor(opts = {}) {
    super();
    this.defaultView = opts.window || new MockEventTarget();
    this.title = opts.title || '';
    this.location = { href: opts.url || '' };
    this.documentElement = new MockElement('html', this);
    this.documentElement.lang = opts.lang || 'en-US';
    this.head = new MockElement('head', this);
    this.body = new MockElement('body', this);
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
  }

  createElement(tag) {
    return new MockElement(tag, this);
  }

  createTextNode(text) {
    return new MockTextNode(text);
  }

  getElementById(id) {
    const stack = [this.documentElement];
    while (stack.length > 0) {
      const node = stack.pop();
      if (node.nodeType === 1 && node.id === id) {
        return node;
      }
      if (node.childNodes) {
        for (let i = node.childNodes.length - 1; i >= 0; i--) {
          stack.push(node.childNodes[i]);
        }
      }
    }
    return null;
  }
}

class MockUtterance {
  constructor(text) {
    this.text = text;
    this.voice = null;
    this.lang = '';
    this.rate = 1.0;
    this.onend = null;
    this.onerror = null;
  }
}

class MockSpeechSynthesis extends MockEventTarget {
  constructor(voices = []) {
    super();
    this._voices = voices;
    this.spoken = [];
    this.activeUtterance = null;
    this.paused = false;
    this.cancelCalls = 0;
    this.pauseCalls = 0;
    this.resumeCalls = 0;
  }

  setVoices(voices) {
    this._voices = voices;
    this.dispatch('voiceschanged');
  }

  getVoices() {
    return this._voices.slice();
  }

  speak(utterance) {
    this.paused = false;
    this.activeUtterance = utterance;
    this.spoken.push(utterance);
  }

  pause() {
    this.paused = true;
    this.pauseCalls += 1;
  }

  resume() {
    this.paused = false;
    this.resumeCalls += 1;
  }

  cancel() {
    this.cancelCalls += 1;
    this.paused = false;
    this.activeUtterance = null;
  }

  finishCurrent() {
    const current = this.activeUtterance;
    assert.ok(current, 'expected an active utterance to finish');
    this.activeUtterance = null;
    if (typeof current.onend === 'function') {
      current.onend({ utterance: current });
    }
  }
}

test('source invariants: zero em dashes, zero external assets/network, isolated-world safe', () => {
  for (const filename of ['reader_outline.js', 'reader_tts.js']) {
    const src = fs.readFileSync(path.join(__dirname, filename), 'utf8');
    assert.equal(src.includes(String.fromCharCode(0x2014)), false, filename);
    assert.equal(src.toLowerCase().includes('&' + 'mdash;'), false, filename);
    assert.equal(/\bhttps?:\/\//i.test(src), false, 'URL literal in ' + filename);
    assert.equal(/\bfetch\s*\(/i.test(src), false, 'fetch() in ' + filename);
    assert.equal(/\bXMLHttpRequest\b/i.test(src), false, 'XHR in ' + filename);
    assert.equal(/\bWebSocket\b/i.test(src), false, 'WebSocket in ' + filename);

    // Executing inside a fresh VM sandbox must leak zero globals onto
    // window, document, or globalThis.
    const sandbox = { window: {}, document: {}, URL };
    vm.createContext(sandbox);
    const exported = vm.runInContext(src, sandbox);
    assert.equal(typeof exported, 'object', filename);
    assert.deepEqual(Object.keys(sandbox.window), [], filename);
    assert.deepEqual(Object.keys(sandbox.document), [], filename);
  }
});

test('reader_outline: extracts h1-h4 tree, skips hidden/empty/chrome/h5-h6, preserves existing IDs without collisions', () => {
  const doc = new MockDocument({ title: 'Fallback Doc Title' });
  const article = doc.createElement('article');
  doc.body.appendChild(article);

  // Non-heading element occupying id="overview" so heading generator MUST NOT collide.
  const existingBox = new MockElement('div', doc, { id: 'overview' }, 'Hero box');
  article.appendChild(existingBox);

  // Reader chrome heading MUST be skipped.
  const chromeNav = new MockElement('div', doc, { 'data-boring-reader-chrome': 'true' });
  chromeNav.appendChild(new MockElement('h2', doc, {}, 'Reader Settings'));
  article.appendChild(chromeNav);

  // Valid h1 with pre-existing ID (MUST NOT be clobbered!).
  const h1 = new MockElement('h1', doc, { id: 'custom-title-id' }, 'Main Article');
  article.appendChild(h1);

  // h2 colliding with existing div#overview -> must become overview-2.
  const h2Overview = new MockElement('h2', doc, {}, 'Overview');
  article.appendChild(h2Overview);

  // Duplicate h3 with same text "Details" twice -> details, details-2.
  const h3DetailsA = new MockElement('h3', doc, {}, 'Details');
  const h4Sub = new MockElement('h4', doc, {}, 'Caf\u00e9 & R\u00e9sum\u00e9');
  const h5Ignored = new MockElement('h5', doc, {}, 'Too Deep H5');
  const h6Ignored = new MockElement('h6', doc, {}, 'Too Deep H6');
  const h3DetailsB = new MockElement('h3', doc, {}, 'Details');
  article.appendChild(h3DetailsA);
  article.appendChild(h4Sub);
  article.appendChild(h5Ignored);
  article.appendChild(h6Ignored);
  article.appendChild(h3DetailsB);

  // Hidden headings (hidden attr, aria-hidden, display:none, hidden parent) & empty heading.
  article.appendChild(new MockElement('h2', doc, { hidden: '' }, 'Hidden Attr'));
  article.appendChild(new MockElement('h2', doc, { 'aria-hidden': 'true' }, 'Aria Hidden'));
  const dispNone = new MockElement('h2', doc, {}, 'Display None');
  dispNone.style.display = 'none';
  article.appendChild(dispNone);
  const hiddenParent = new MockElement('section', doc);
  hiddenParent.style.visibility = 'hidden';
  hiddenParent.appendChild(new MockElement('h2', doc, {}, 'Hidden Ancestor'));
  article.appendChild(hiddenParent);
  article.appendChild(new MockElement('h2', doc, {}, '   \n\t  '));

  // CJK-only heading (falls back to collision-free section-1) and skipped level h2 -> h4.
  const h2Cjk = new MockElement('h2', doc, {}, '\u7b2c\u4e8c\u7ae0 \u603b\u7ed3');
  const h4Skipped = new MockElement('h4', doc, { id: 'custom-title-id-keep' }, 'Appendix');
  article.appendChild(h2Cjk);
  article.appendChild(h4Skipped);

  // Heading with inline span + hidden badge inside it.
  const h2Inline = new MockElement('h2', doc);
  h2Inline.appendChild(doc.createTextNode('un'));
  h2Inline.appendChild(new MockElement('strong', doc, {}, 'break'));
  h2Inline.appendChild(doc.createTextNode('able '));
  h2Inline.appendChild(new MockElement('span', doc, { 'aria-hidden': 'true' }, '#'));
  article.appendChild(h2Inline);

  const outline = readerOutline.extractOutline(article, { document: doc });

  // Verify existing non-heading and heading IDs were NEVER clobbered.
  assert.equal(existingBox.id, 'overview');
  assert.equal(h1.id, 'custom-title-id');
  assert.equal(h4Skipped.id, 'custom-title-id-keep');

  // Verify generated IDs are collision-free and applied cleanly.
  assert.equal(h2Overview.id, 'overview-2');
  assert.equal(h3DetailsA.id, 'details');
  assert.equal(h4Sub.id, 'cafe-resume');
  assert.equal(h3DetailsB.id, 'details-2');
  assert.equal(h2Cjk.id, 'section-1');
  assert.equal(h2Inline.id, 'unbreakable');

  // Check flat list order and count (8 visible h1-h4 headings).
  assert.equal(outline.headingCount, 8);
  assert.deepEqual(
    outline.flat.map((n) => [n.level, n.id, n.text, n.generatedId]),
    [
      [1, 'custom-title-id', 'Main Article', false],
      [2, 'overview-2', 'Overview', true],
      [3, 'details', 'Details', true],
      [4, 'cafe-resume', 'Caf\u00e9 & R\u00e9sum\u00e9', true],
      [3, 'details-2', 'Details', true],
      [2, 'section-1', '\u7b2c\u4e8c\u7ae0 \u603b\u7ed3', true],
      [4, 'custom-title-id-keep', 'Appendix', false],
      [2, 'unbreakable', 'unbreakable', true],
    ]
  );

  // Verify nested tree hierarchy.
  assert.equal(outline.tree.length, 1);
  const rootNode = outline.tree[0];
  assert.equal(rootNode.id, 'custom-title-id');
  assert.equal(rootNode.children.length, 3); // overview-2, section-1, unbreakable
  assert.equal(rootNode.children[0].children.length, 2); // details, details-2
  assert.equal(rootNode.children[0].children[0].children.length, 1); // cafe-resume
  assert.equal(rootNode.children[1].children.length, 1); // Appendix (h4 under h2)

  // Verify rendered outline nav carries chrome/toc attributes for @media print hiding.
  const nav = readerOutline.renderOutlineNav(doc, outline);
  assert.equal(nav.getAttribute('data-boring-reader-toc'), 'true');
  assert.equal(nav.getAttribute('data-boring-reader-chrome'), 'true');
  assert.equal(nav.getAttribute('aria-label'), 'Article outline');

  // Detached subtree (with ownerDocument but not attached to doc.body) must
  // still scan its own existing IDs to prevent collisions.
  const detached = doc.createElement('article');
  const detachedAnchor = new MockElement('div', doc, { id: 'detached-intro' }, 'Anchor');
  const detachedHeading = new MockElement('h2', doc, {}, 'Detached Intro');
  detached.appendChild(detachedAnchor);
  detached.appendChild(detachedHeading);
  const detachedOutline = readerOutline.extractOutline(detached, { document: doc });
  assert.equal(detachedAnchor.id, 'detached-intro');
  assert.equal(detachedHeading.id, 'detached-intro-2');
  assert.equal(detachedOutline.flat[0].id, 'detached-intro-2');
});

test('reader_outline: accurate word count and reading time for Latin, CJK, mixed, and DOM filtering', () => {
  // 1. Empty text -> 0 words, 0 min.
  const empty = readerOutline.estimateReadingTime('   \n\t  ');
  assert.equal(empty.wordCount, 0);
  assert.equal(empty.estimatedMinutes, 0);
  assert.equal(empty.label, '0 min read');

  // 2. Pure Latin prose (440 words at 220 WPM -> exactly 2 min read).
  const latin440 = Array.from({ length: 440 }, (_, i) => 'word' + i).join(' ');
  const latinRes = readerOutline.estimateReadingTime(latin440);
  assert.equal(latinRes.latinWordCount, 440);
  assert.equal(latinRes.cjkCharCount, 0);
  assert.equal(latinRes.wordCount, 440);
  assert.equal(latinRes.estimatedMinutes, 2);
  assert.equal(latinRes.label, '2 min read');

  // 3. Pure CJK prose (900 Han/Kana chars + CJK punctuation excluded -> 900 chars at 450 CPM = 2 min).
  const cjkUnit = '\u9605\u8bfb\u6a21\u5f0f\u652f\u6301\u672c\u5730\u6392\u7248'; // 10 Han chars
  const cjk900 = Array.from({ length: 90 }, () => cjkUnit + '\u3002\uff0c\u3001').join('');
  const cjkRes = readerOutline.estimateReadingTime(cjk900);
  assert.equal(cjkRes.latinWordCount, 0);
  assert.equal(cjkRes.cjkCharCount, 900);
  assert.equal(cjkRes.wordCount, 900);
  assert.equal(cjkRes.estimatedMinutes, 2);
  assert.equal(cjkRes.label, '2 min read');

  // 4. Japanese Hiragana + Katakana + Han + mixed English technical terms.
  const mixed = 'Boring Browser\u306f\u30ed\u30fc\u30ab\u30eb\u97f3\u58f0\u3067UTF-8\u8a18\u4e8b\u3092\u8aad\u307f\u4e0a\u3052\u307e\u3059\u3002';
  // Latin tokens: Boring, Browser, UTF-8 (3 words)
  // CJK chars: はローカル音声で記事を読み上げます (17 chars; 。 excluded)
  const mixedCounts = readerOutline.countWordsAndCjk(mixed);
  assert.equal(mixedCounts.latinWordCount, 3);
  assert.equal(mixedCounts.cjkCharCount, 17);
  assert.equal(mixedCounts.wordCount, 20);
  const mixedEst = readerOutline.estimateReadingTime(mixed);
  assert.equal(mixedEst.estimatedMinutes, 1);

  // 5. DOM text extraction skips scripts, hidden nodes, and reader chrome, while
  //    preserving word boundaries across block tags and keeping inline words intact.
  const doc = new MockDocument();
  const article = doc.createElement('article');
  const p1 = new MockElement('p', doc);
  p1.appendChild(doc.createTextNode('Read'));
  p1.appendChild(new MockElement('strong', doc, {}, 'ability'));
  p1.appendChild(doc.createTextNode(' matters.'));
  article.appendChild(p1);
  article.appendChild(new MockElement('p', doc, {}, 'Second paragraph here.'));
  article.appendChild(new MockElement('script', doc, {}, 'var ignoreMe = 12345;'));
  article.appendChild(new MockElement('div', doc, { hidden: '' }, 'Secret hidden text'));
  article.appendChild(
    new MockElement('div', doc, { 'data-boring-reader-chrome': 'true' }, 'Chrome button')
  );
  doc.body.appendChild(article);

  const domEst = readerOutline.estimateReadingTime(article, { document: doc });
  // Visible words: "Readability", "matters.", "Second", "paragraph", "here." -> 5 words.
  assert.equal(domEst.latinWordCount, 5);
  assert.equal(domEst.wordCount, 5);
  assert.equal(domEst.estimatedMinutes, 1);
});

test('reader_outline: builds sanitized print-header metadata with zero em dashes and safe URLs', () => {
  const doc = new MockDocument({
    title: 'Doc Fallback',
    url: 'https://user:secret@news.example.org/articles/reader-mode?ref=1',
  });
  doc.head.appendChild(new MockElement('meta', doc, { name: 'author', content: 'Jane Doe' }));
  doc.head.appendChild(
    new MockElement('meta', doc, { property: 'og:site_name', content: 'Example Journal' })
  );
  doc.head.appendChild(
    new MockElement('meta', doc, {
      property: 'article:published_time',
      content: '2026-03-14',
    })
  );

  const article = doc.createElement('article');
  article.appendChild(new MockElement('h1', doc, {}, 'Local First Reading Ergonomics'));
  article.appendChild(
    new MockElement('p', doc, {}, 'Clean typography makes long articles comfortable to read.')
  );
  doc.body.appendChild(article);

  const analysis = readerOutline.analyzeArticle(article, {
    document: doc,
    now: '2026-04-10T12:00:00Z',
  });
  const meta = analysis.printMetadata;
  assert.equal(meta.title, 'Local First Reading Ergonomics');
  assert.equal(meta.byline, 'Jane Doe');
  assert.equal(meta.siteName, 'Example Journal');
  // Credentials stripped from URL!
  assert.equal(meta.url, 'https://news.example.org/articles/reader-mode?ref=1');
  assert.equal(meta.publishedDate, '2026-03-14');
  assert.equal(meta.printedAt, '2026-04-10');
  assert.equal(meta.readingTimeLabel, '1 min read');
  assert.equal(meta.summaryLine.includes(String.fromCharCode(0x2014)), false);
  assert.equal(
    meta.summaryLine,
    'Example Journal | Jane Doe | 2026-03-14 | 1 min read | Printed 2026-04-10'
  );

  // Reject unsafe URL schemes in print metadata.
  assert.equal(readerOutline.sanitizePrintUrl('javascript:alert(1)'), '');
  assert.equal(readerOutline.sanitizePrintUrl('data:text/html,hi'), '');
  assert.equal(readerOutline.sanitizePrintUrl('file:///C:/secret.txt'), '');

  // Rendered print header uses textContent (zero raw HTML) and print attribute.
  const headerEl = readerOutline.renderPrintHeader(doc, meta);
  assert.equal(headerEl.getAttribute('data-boring-reader-print-header'), 'true');
  assert.equal(headerEl.childNodes.length, 3);
  assert.equal(headerEl.childNodes[0].textContent, 'Local First Reading Ergonomics');
  assert.equal(headerEl.childNodes[1].textContent, meta.summaryLine);
  assert.equal(headerEl.childNodes[2].textContent, meta.url);
});

test('reader_tts: STRICT local OS-voice filtering rejects all remote/cloud voices and refuses cloud fallback', () => {
  const mixedVoices = [
    { name: 'Google US English Cloud', voiceURI: 'cloud-en', lang: 'en-US', localService: false, default: true },
    { name: 'Spoofed Truthy Voice', voiceURI: 'spoof-1', lang: 'en-US', localService: 'true', default: true },
    { name: 'Undefined Local Voice', voiceURI: 'undef-1', lang: 'en-US' },
    { name: 'Microsoft David Desktop', voiceURI: 'os-david', lang: 'en-US', localService: true, default: false },
    { name: 'Microsoft Haruka Desktop', voiceURI: 'os-haruka', lang: 'ja-JP', localService: true, default: false },
    { name: 'Microsoft Zira Desktop', voiceURI: 'os-zira', lang: 'en-US', localService: true, default: true },
  ];

  // filterLocalVoices MUST keep ONLY strict `localService === true` voices.
  const localOnly = readerTts.filterLocalVoices(mixedVoices);
  assert.deepEqual(
    localOnly.map((v) => v.name),
    ['Microsoft David Desktop', 'Microsoft Haruka Desktop', 'Microsoft Zira Desktop']
  );

  // Language matching picks local default for en-US, exact local voice for ja-JP.
  assert.equal(readerTts.selectLocalVoice(mixedVoices, 'en-US').name, 'Microsoft Zira Desktop');
  assert.equal(readerTts.selectLocalVoice(mixedVoices, 'ja-JP').name, 'Microsoft Haruka Desktop');
  // Requesting a remote cloud voice by name is rejected and falls back to local.
  assert.equal(
    readerTts.selectLocalVoice(mixedVoices, 'en-US', 'Google US English Cloud').name,
    'Microsoft Zira Desktop'
  );

  // CRITICAL PRIVACY TEST: If ONLY cloud/remote voices exist, selectLocalVoice
  // returns null and play() MUST refuse to call speechSynthesis.speak()!
  const cloudOnlyVoices = [
    { name: 'Cloud Voice A', voiceURI: 'cloud-a', lang: 'en-US', localService: false, default: true },
    { name: 'Cloud Voice B', voiceURI: 'cloud-b', lang: 'en-GB', localService: false },
  ];
  assert.equal(readerTts.selectLocalVoice(cloudOnlyVoices, 'en-US'), null);

  const doc = new MockDocument();
  const article = doc.createElement('article');
  article.appendChild(new MockElement('p', doc, {}, 'Private medical record paragraph.'));
  doc.body.appendChild(article);

  const cloudSynth = new MockSpeechSynthesis(cloudOnlyVoices);
  const ctrl = readerTts.createReaderTtsController(article, {
    document: doc,
    window: doc.defaultView,
    speechSynthesis: cloudSynth,
    UtteranceCtor: MockUtterance,
  });

  assert.equal(ctrl.getLocalVoices().length, 0);
  const playRes = ctrl.play();
  assert.equal(playRes.ok, false);
  assert.equal(playRes.reason, 'no_local_voice');
  assert.equal(cloudSynth.spoken.length, 0, 'ZERO text may be sent when only cloud voices exist');
  assert.equal(ctrl.getState().status, 'idle');

  // Explicit setVoice targeting a remote cloud voice returns remote_voice_rejected.
  assert.deepEqual(ctrl.setVoice('Cloud Voice A'), {
    ok: false,
    reason: 'remote_voice_rejected',
  });
  ctrl.destroy();
});

test('reader_tts: paragraph/sentence chunking, highlighting, pause/resume, skip, speed clamping, and unload cleanup', () => {
  // Speed clamping helper (0.6x..2.0x, default 1.0x).
  assert.equal(readerTts.clampTtsRate(undefined), 1.0);
  assert.equal(readerTts.clampTtsRate(NaN), 1.0);
  assert.equal(readerTts.clampTtsRate(Infinity), 1.0);
  assert.equal(readerTts.clampTtsRate(0.1), 0.6);
  assert.equal(readerTts.clampTtsRate(0.6), 0.6);
  assert.equal(readerTts.clampTtsRate(1.35), 1.35);
  assert.equal(readerTts.clampTtsRate(2.0), 2.0);
  assert.equal(readerTts.clampTtsRate(4.5), 2.0);
  assert.equal(readerTts.formatTtsRate(1), '1.0x');
  assert.equal(readerTts.formatTtsRate(1.25), '1.25x');

  // Sentence splitting handles Latin, decimals, quotes, CJK, and long clauses.
  assert.deepEqual(
    readerTts.splitIntoSentences('Version 1.5 shipped. Ready now? Yes!'),
    ['Version 1.5 shipped.', 'Ready now?', 'Yes!']
  );
  assert.deepEqual(
    readerTts.splitIntoSentences('\u300c\u3053\u3093\u306b\u3061\u306f\u3002\u300d\u6b21\u306e\u6587\u3067\u3059\uff01'),
    ['\u300c\u3053\u3093\u306b\u3061\u306f\u3002\u300d', '\u6b21\u306e\u6587\u3067\u3059\uff01']
  );
  const longRunOn = 'alpha beta gamma delta epsilon, zeta eta theta iota kappa lambda mu nu xi omicron pi';
  const splitLong = readerTts.splitIntoSentences(longRunOn, 40);
  assert.ok(splitLong.length >= 2);
  for (const chunk of splitLong) {
    assert.ok(chunk.length <= 40, 'chunk exceeded limit: ' + chunk);
  }

  // Build article DOM with multiple paragraphs, blockquote wrapping <p>, hidden text, and chrome.
  const win = new MockEventTarget();
  const doc = new MockDocument({ window: win, lang: 'en-US' });
  const article = doc.createElement('article');
  const p0 = new MockElement('p', doc, {}, 'First sentence. Second sentence.');
  const bq = new MockElement('blockquote', doc);
  const p1 = new MockElement('p', doc, {}, 'Quoted insight paragraph.');
  bq.appendChild(p1);
  const p2 = new MockElement('p', doc, {}, 'Final closing thought.');
  const hiddenP = new MockElement('p', doc, { hidden: '' }, 'Do not read hidden text.');
  const chromeBar = new MockElement('div', doc, { 'data-boring-reader-tts': 'true' });
  chromeBar.appendChild(new MockElement('p', doc, {}, 'Ignore TTS toolbar text'));

  article.appendChild(p0);
  article.appendChild(bq);
  article.appendChild(hiddenP);
  article.appendChild(chromeBar);
  article.appendChild(p2);
  doc.body.appendChild(article);

  const localVoice = {
    name: 'Local OS Voice',
    voiceURI: 'os-local-en',
    lang: 'en-US',
    localService: true,
    default: true,
  };
  const remoteVoice = {
    name: 'Cloud Remote Voice',
    voiceURI: 'cloud-remote-en',
    lang: 'en-US',
    localService: false,
    default: false,
  };
  const synth = new MockSpeechSynthesis([remoteVoice, localVoice]);

  const ctrl = readerTts.createReaderTtsController(article, {
    document: doc,
    window: win,
    speechSynthesis: synth,
    UtteranceCtor: MockUtterance,
    rate: 1.25,
  });

  // Extracted exactly 3 readable paragraphs (blockquote unwrapped to p1, hidden & chrome skipped).
  assert.equal(ctrl.getParagraphs().length, 3);
  assert.deepEqual(ctrl.getParagraphs()[0].chunks, ['First sentence.', 'Second sentence.']);

  // Play starts at paragraph 0, chunk 0, using strictly local voice at 1.25x.
  const started = ctrl.play();
  assert.equal(started.ok, true);
  assert.equal(synth.spoken.length, 1);
  assert.equal(synth.spoken[0].text, 'First sentence.');
  assert.equal(synth.spoken[0].voice.localService, true);
  assert.equal(synth.spoken[0].voice.name, 'Local OS Voice');
  assert.equal(synth.spoken[0].rate, 1.25);
  assert.equal(p0.getAttribute('data-boring-reader-tts-active'), 'true');
  assert.equal(p0.classList.contains('boring-reader-tts-active'), true);
  assert.equal(p1.getAttribute('data-boring-reader-tts-active'), null);

  // Finishing chunk 0 advances to chunk 1 inside the same paragraph 0.
  synth.finishCurrent();
  assert.equal(synth.spoken.length, 2);
  assert.equal(synth.spoken[1].text, 'Second sentence.');
  assert.equal(p0.getAttribute('data-boring-reader-tts-active'), 'true');

  // Changing rate mid-speech clamps (5.0 -> 2.0) and immediately restarts current chunk!
  const staleUtterance = synth.spoken[1];
  assert.equal(ctrl.setRate(5.0), 2.0);
  assert.equal(synth.spoken.length, 3);
  assert.equal(synth.spoken[2].text, 'Second sentence.');
  assert.equal(synth.spoken[2].rate, 2.0);
  // Stale cancelled utterance firing onend MUST be ignored by speechEpoch guard.
  staleUtterance.onend();
  assert.equal(synth.spoken.length, 3);

  // Pause & resume lifecycle.
  assert.equal(ctrl.pause(), true);
  assert.equal(ctrl.getState().status, 'paused');
  assert.equal(synth.pauseCalls, 1);

  // Skip next paragraph while paused -> moves highlight to p1 and restarts cleanly on resume.
  const skipWhilePaused = ctrl.nextParagraph();
  assert.equal(skipWhilePaused.ok, true);
  assert.equal(skipWhilePaused.moved, true);
  assert.equal(p0.getAttribute('data-boring-reader-tts-active'), null);
  assert.equal(p1.getAttribute('data-boring-reader-tts-active'), 'true');

  const resumed = ctrl.resume();
  assert.equal(resumed.ok, true);
  assert.equal(ctrl.getState().status, 'speaking');
  assert.equal(synth.spoken.at(-1).text, 'Quoted insight paragraph.');
  assert.equal(synth.spoken.at(-1).voice.localService, true);

  // Next paragraph while speaking -> moves to p2 and speaks immediately.
  const nextRes = ctrl.nextParagraph();
  assert.equal(nextRes.ok, true);
  assert.equal(p1.getAttribute('data-boring-reader-tts-active'), null);
  assert.equal(p2.getAttribute('data-boring-reader-tts-active'), 'true');
  assert.equal(synth.spoken.at(-1).text, 'Final closing thought.');

  // Next past last paragraph fails cleanly without throwing.
  const pastEnd = ctrl.nextParagraph();
  assert.equal(pastEnd.ok, false);
  assert.equal(pastEnd.reason, 'end_of_article');

  // Previous paragraph goes back to p1.
  const prevRes = ctrl.previousParagraph();
  assert.equal(prevRes.ok, true);
  assert.equal(p2.getAttribute('data-boring-reader-tts-active'), null);
  assert.equal(p1.getAttribute('data-boring-reader-tts-active'), 'true');

  // Stop clears highlight and resets to idle at paragraph 0.
  ctrl.stop();
  assert.equal(ctrl.getState().status, 'idle');
  assert.equal(ctrl.getState().paragraphIndex, 0);
  assert.equal(p1.getAttribute('data-boring-reader-tts-active'), null);

  // Start playing again, then fire window 'pagehide' -> MUST cancel speech,
  // clear highlight, mark destroyed, and remove 100% of event listeners!
  assert.equal(ctrl.play().ok, true);
  assert.equal(p0.getAttribute('data-boring-reader-tts-active'), 'true');
  assert.ok(win.listenerCount > 0);
  assert.ok(synth.listenerCount > 0);

  const cancelsBeforeUnload = synth.cancelCalls;
  win.dispatch('pagehide');
  assert.equal(ctrl.getState().destroyed, true);
  assert.equal(ctrl.getState().status, 'idle');
  assert.ok(synth.cancelCalls > cancelsBeforeUnload);
  assert.equal(p0.getAttribute('data-boring-reader-tts-active'), null);
  assert.equal(p0.classList.contains('boring-reader-tts-active'), false);
  assert.equal(win.listenerCount, 0);
  assert.equal(synth.listenerCount, 0);

  // Subsequent calls after unload/destroy are safe no-ops.
  assert.deepEqual(ctrl.play(), { ok: false, reason: 'destroyed' });
  ctrl.destroy();

  // Also verify beforeunload cancellation, togglePlayPause, and non-cancel onerror recovery.
  const win2 = new MockEventTarget();
  const doc2 = new MockDocument({ window: win2, lang: 'en-US' });
  const art2 = doc2.createElement('article');
  const para2 = new MockElement('p', doc2, {}, 'Before unload cleanup check.');
  art2.appendChild(para2);
  doc2.body.appendChild(art2);
  const synth2 = new MockSpeechSynthesis([remoteVoice, localVoice]);
  const ctrl2 = readerTts.createReaderTtsController(art2, {
    document: doc2,
    window: win2,
    speechSynthesis: synth2,
    UtteranceCtor: MockUtterance,
    // Passing a cloud voice option MUST be ignored in favor of local OS voice.
    voice: remoteVoice,
  });
  assert.equal(ctrl2.togglePlayPause().ok, true);
  assert.equal(synth2.spoken[0].voice.localService, true);
  assert.equal(ctrl2.togglePlayPause().status, 'paused');
  assert.equal(ctrl2.togglePlayPause().ok, true);
  assert.equal(ctrl2.getState().status, 'speaking');
  // Simulate audio hardware synthesis error -> cleans highlight and resets to idle.
  synth2.activeUtterance.onerror({ error: 'audio-hardware' });
  assert.equal(ctrl2.getState().status, 'idle');
  assert.equal(ctrl2.getState().lastError, 'audio-hardware');
  assert.equal(para2.getAttribute('data-boring-reader-tts-active'), null);
  // Start again and trigger beforeunload -> must cancel and remove listeners.
  assert.equal(ctrl2.play().ok, true);
  win2.dispatch('beforeunload');
  assert.equal(ctrl2.getState().destroyed, true);
  assert.equal(para2.getAttribute('data-boring-reader-tts-active'), null);
  assert.equal(win2.listenerCount, 0);
  assert.equal(synth2.listenerCount, 0);

  // If local OS voices disappear while paused, resume() must emit onStateChange
  // with lastError === 'no_local_voice' already populated and refuse to resume.
  const win3 = new MockEventTarget();
  const doc3 = new MockDocument({ window: win3, lang: 'en-US' });
  const art3 = doc3.createElement('article');
  art3.appendChild(new MockElement('p', doc3, {}, 'Local voice disappears while paused.'));
  doc3.body.appendChild(art3);
  const synth3 = new MockSpeechSynthesis([remoteVoice, localVoice]);
  const observedStates = [];
  const ctrl3 = readerTts.createReaderTtsController(art3, {
    document: doc3,
    window: win3,
    speechSynthesis: synth3,
    UtteranceCtor: MockUtterance,
    onStateChange(st) {
      observedStates.push({ status: st.status, lastError: st.lastError });
    },
  });
  assert.equal(ctrl3.play().ok, true);
  assert.equal(ctrl3.pause(), true);
  // Remove local voice, leaving only remote cloud voice.
  synth3.setVoices([remoteVoice]);
  const resumeRes = ctrl3.resume();
  assert.deepEqual(resumeRes, { ok: false, reason: 'no_local_voice' });
  assert.equal(synth3.resumeCalls, 0);
  assert.equal(observedStates.at(-1).status, 'idle');
  assert.equal(observedStates.at(-1).lastError, 'no_local_voice');
  ctrl3.destroy();
});

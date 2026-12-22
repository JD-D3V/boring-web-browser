// Copyright 2026 boring. BSD style license.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const domTranslator = require('./dom_translator.js');
const bergamotBridge = require('./bergamot_bridge.js');

// Lightweight DOM stub matching test_dom_translator.js for end-to-end offline tests.
class MockNode {
  constructor(nodeType) {
    this.nodeType = nodeType;
    this.parentNode = null;
    this.childNodes = [];
  }
  get isConnected() {
    let cur = this;
    while (cur.parentNode) {
      cur = cur.parentNode;
    }
    return cur.nodeType === 9;
  }
}

class MockText extends MockNode {
  constructor(value) {
    super(3);
    this.nodeValue = String(value);
  }
  get textContent() {
    return this.nodeValue;
  }
}

class MockElement extends MockNode {
  constructor(tagName, attrs = {}, children = []) {
    super(1);
    this.tagName = String(tagName).toUpperCase();
    this.nodeName = this.tagName;
    this.namespaceURI = 'http://www.w3.org/1999/xhtml';
    this.attributes = new Map();
    for (const [k, v] of Object.entries(attrs)) {
      this.attributes.set(k.toLowerCase(), String(v));
    }
    this.style = {};
    this.hidden = false;
    for (const child of children) {
      this.appendChild(child);
    }
  }
  appendChild(child) {
    if (typeof child === 'string') {
      child = new MockText(child);
    }
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  getAttribute(name) {
    const key = String(name).toLowerCase();
    return this.attributes.has(key) ? this.attributes.get(key) : null;
  }
  hasAttribute(name) {
    return this.attributes.has(String(name).toLowerCase());
  }
  setAttribute(name, value) {
    this.attributes.set(String(name).toLowerCase(), String(value));
  }
  removeAttribute(name) {
    this.attributes.delete(String(name).toLowerCase());
  }
  get textContent() {
    return this.childNodes.map((c) => c.textContent).join('');
  }
}

class MockDocument extends MockNode {
  constructor(bodyChildren, opts = {}) {
    super(9);
    this.title = opts.title || '';
    const htmlAttrs = opts.lang ? { lang: opts.lang } : {};
    this.body = new MockElement('body', {}, bodyChildren);
    this.documentElement = new MockElement('html', htmlAttrs, [this.body]);
    this.documentElement.parentNode = this;
    this.childNodes.push(this.documentElement);
  }
}

function el(tag, attrs, children) {
  return new MockElement(tag, attrs, children);
}

test('chunks large pages into bounded engine batches and splits oversized single nodes cleanly', async () => {
  const paragraphs = [];
  for (let i = 0; i < 45; i++) {
    paragraphs.push(el('p', {}, [`Paragraph number ${i} with sample text.`]));
  }
  const bigParagraph = el('p', {}, [
    'First sentence of an oversized block. Second sentence of an oversized block. Third sentence finishes it cleanly.',
  ]);
  paragraphs.push(bigParagraph);

  const doc = new MockDocument(paragraphs, { title: 'Large Article', lang: 'fr' });
  const dom = domTranslator.createTranslator(doc, {
    maxBatchChars: 120,
    maxBatchNodes: 10,
  });

  const observedCalls = [];
  const bridge = bergamotBridge.createBergamotBridge({
    maxChunkChars: 75,
    maxChunkItems: 5,
    engine: {
      async translateBatch(texts, ctx) {
        const totalChars = texts.reduce((acc, s) => acc + s.length, 0);
        observedCalls.push({ count: texts.length, totalChars, from: ctx.from, to: ctx.to });
        assert.ok(texts.length <= 5, `chunk item cap exceeded: ${texts.length}`);
        assert.ok(totalChars <= 75, `chunk char cap exceeded: ${totalChars}`);
        return texts.map((t) => `[EN] ${t}`);
      },
    },
  });

  const res = await bridge.translateDocument(dom, { from: 'fr-FR', to: 'en-US' });
  assert.equal(res.ok, true);
  assert.equal(res.appliedCount, 47); // title + 45 paragraphs + 1 big paragraph
  assert.ok(observedCalls.length >= 12, `expected many bounded chunks, got ${observedCalls.length}`);
  assert.equal(doc.title, '[EN] Large Article');
  // 113-char paragraph splits cleanly into two <=75-char sentence segments.
  assert.equal(
    bigParagraph.textContent,
    '[EN] First sentence of an oversized block. [EN] Second sentence of an oversized block. Third sentence finishes it cleanly.'
  );
  assert.equal(doc.documentElement.getAttribute('lang'), 'en');

  // Revert restores original page losslessly.
  const rev = bridge.revertDocument(dom);
  assert.equal(rev.revertedCount, 47);
  assert.equal(doc.title, 'Large Article');
  assert.equal(doc.documentElement.getAttribute('lang'), 'fr');

  // Verify tighter cap splits into 3 sentence segments and handles unbreakable tokens.
  const tightRes = await bridge.translateItems(
    [
      {
        id: 'three_sent',
        text: 'Alpha sentence one. Beta sentence two. Gamma sentence three.',
      },
      { id: 'long_token', text: 'ABCDEFGHIJKLMNOPQRST' },
    ],
    { from: 'fr', to: 'en', maxChunkChars: 24, maxChunkItems: 2 }
  );
  assert.equal(tightRes.ok, true);
  assert.equal(
    tightRes.translations.three_sent,
    '[EN] Alpha sentence one. [EN] Beta sentence two. [EN] Gamma sentence three.'
  );
  assert.equal(tightRes.translations.long_token, '[EN] ABCDEFGHIJKLMNOPQRST');
});

test('chains 2-hop English pivot translation (ja -> en -> de) and releases hop-1 worker before hop-2', async () => {
  const dict = {
    'ja->en': {
      'こんにちは世界': 'Hello world',
      'プライバシーを守る翻訳': 'Privacy-preserving translation',
    },
    'en->de': {
      'Hello world': 'Hallo Welt',
      'Privacy-preserving translation': 'Datenschutzfreundliche Uebersetzung',
    },
  };

  const lifecycle = [];
  const progressEvents = [];

  const bridge = bergamotBridge.createBergamotBridge({
    engineFactory: async ({ from, to }) => {
      const key = `${from}->${to}`;
      lifecycle.push(`create:${key}`);
      return {
        async translateBatch(texts) {
          return texts.map((t) => (dict[key] && dict[key][t]) || `${key}:${t}`);
        },
        async terminate() {
          lifecycle.push(`terminate:${key}`);
        },
      };
    },
  });

  const p1 = el('p', {}, ['  こんにちは世界  ']);
  const p2 = el('p', {}, ['プライバシーを守る翻訳']);
  const doc = new MockDocument([p1, p2], { lang: 'ja' });
  const dom = domTranslator.createTranslator(doc, { includeTitle: false });

  const res = await bridge.translateDocument(dom, {
    from: 'ja',
    to: 'de',
    pivotViaEnglish: true,
    onProgress: (evt) => progressEvents.push(evt),
  });

  assert.equal(res.ok, true);
  assert.equal(res.metrics.hopsExecuted, 2);
  assert.deepEqual(res.hops, [
    { from: 'ja', to: 'en' },
    { from: 'en', to: 'de' },
  ]);
  assert.equal(p1.textContent, '  Hallo Welt  ');
  assert.equal(p2.textContent, 'Datenschutzfreundliche Uebersetzung');
  assert.equal(doc.documentElement.getAttribute('lang'), 'de');

  // Hop 1 worker MUST be terminated before hop 2 worker is created.
  assert.deepEqual(lifecycle, [
    'create:ja->en',
    'terminate:ja->en',
    'create:en->de',
  ]);
  assert.equal(progressEvents.length, 2);
  assert.equal(progressEvents[0].hopIndex, 0);
  assert.equal(progressEvents[0].percent, 50);
  assert.equal(progressEvents[1].hopIndex, 1);
  assert.equal(progressEvents[1].percent, 100);

  await bridge.dispose();
  assert.equal(lifecycle[lifecycle.length - 1], 'terminate:en->de');
});

test('preserves exact leading, trailing, inline, and multiline whitespace even when engine pads output', async () => {
  const multilineNode = el('p', {}, ['  Primera linea\n\n\tSegunda linea  \n']);
  const inlinePara = el('p', {}, [
    '  Hola ',
    el('strong', {}, ['amigo']),
    '!  ',
  ]);
  const doc = new MockDocument([multilineNode, inlinePara], {
    title: '  Titulo  ',
    lang: 'es',
  });
  const dom = domTranslator.createTranslator(doc);

  const map = {
    Titulo: '  Title  ', // Deliberately padded by MT engine
    'Primera linea': ' First line ',
    'Segunda linea': '  Second line\t',
    Hola: ' Hello ',
    amigo: ' friend ',
    '!': ' ! ',
  };

  const bridge = bergamotBridge.createBergamotBridge({
    engine: {
      async translateBatch(texts) {
        return texts.map((t) => (t in map ? map[t] : ` ${t} `));
      },
    },
  });

  const res = await bridge.translateDocument(dom, { from: 'es', to: 'en' });
  assert.equal(res.ok, true);
  assert.equal(doc.title, '  Title  ');
  assert.equal(multilineNode.textContent, '  First line\n\n\tSecond line  \n');
  assert.equal(inlinePara.childNodes[0].nodeValue, '  Hello ');
  assert.equal(inlinePara.childNodes[1].textContent, 'friend');
  assert.equal(inlinePara.childNodes[2].nodeValue, '!  ');

  // Also test direct translateItems with raw leading/trailing/empty whitespace.
  const direct = await bridge.translateItems(
    [
      { id: 'w1', text: '   \t\n  ' },
      { id: 'w2', text: '\t  Hola\r\n  amigo  ' },
    ],
    { from: 'es', to: 'en' }
  );
  assert.equal(direct.ok, true);
  assert.equal(direct.translations.w1, '   \t\n  ');
  assert.equal(direct.translations.w2, '\t  Hello\r\n  friend  ');
});

test('cancels in-flight translation on navigation and never mutates the DOM afterwards', async () => {
  const p1 = el('p', {}, ['Bonjour']);
  const p2 = el('p', {}, ['Au revoir']);
  const doc = new MockDocument([p1, p2], { lang: 'fr' });
  const dom = domTranslator.createTranslator(doc, { includeTitle: false });

  let resolveSlowChunk;
  let abortedSignals = 0;
  let terminatedWorkers = 0;

  const bridge = bergamotBridge.createBergamotBridge({
    maxChunkItems: 1,
    engineFactory: async ({ signal }) => {
      if (signal) {
        signal.addEventListener('abort', () => {
          abortedSignals += 1;
        });
      }
      return {
        async translateBatch(texts) {
          return new Promise((resolve) => {
            resolveSlowChunk = () => resolve(texts.map((t) => `EN:${t}`));
          });
        },
        async terminate() {
          terminatedWorkers += 1;
        },
      };
    },
  });

  const pending = bridge.translateDocument(dom, { from: 'fr', to: 'en' });
  // Yield once so chunk 0 is in flight.
  await new Promise((r) => setTimeout(r, 15));

  // Simulate top-level navigation!
  const gen = bridge.onNavigation();
  assert.equal(gen, 1);

  const res = await pending;
  // Even if the stale worker resolves late, DOM MUST remain untouched.
  if (resolveSlowChunk) {
    resolveSlowChunk();
  }
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(res.ok, false);
  assert.equal(res.cancelled, true);
  assert.equal(res.errorCode, 'CANCELLED');
  assert.equal(res.appliedCount, 0);
  assert.equal(abortedSignals, 1);
  assert.equal(terminatedWorkers, 1);
  assert.equal(p1.textContent, 'Bonjour');
  assert.equal(p2.textContent, 'Au revoir');
  assert.equal(doc.documentElement.getAttribute('lang'), 'fr');
});

test('disposes late worker and preserves newer job engine if navigation happens during async engineFactory', async () => {
  const doc1 = new MockDocument([el('p', {}, ['Page un'])], { lang: 'fr' });
  const dom1 = domTranslator.createTranslator(doc1, { includeTitle: false });
  const doc2 = new MockDocument([el('p', {}, ['Pagina dos'])], { lang: 'es' });
  const dom2 = domTranslator.createTranslator(doc2, { includeTitle: false });

  let resolveStaleFactory;
  let staleTerminated = 0;
  let freshTerminated = 0;
  let callNum = 0;

  const bridge = bergamotBridge.createBergamotBridge({
    engineFactory: async ({ from, to }) => {
      const id = ++callNum;
      if (id === 1) {
        return new Promise((resolve) => {
          resolveStaleFactory = () =>
            resolve({
              async translateBatch(texts) {
                return texts.map((t) => `STALE(${from}->${to}):${t}`);
              },
              async terminate() {
                staleTerminated += 1;
              },
            });
        });
      }
      return {
        async translateBatch(texts) {
          return texts.map((t) => `FRESH(${from}->${to}):${t}`);
        },
        async terminate() {
          freshTerminated += 1;
        },
      };
    },
  });

  // Job 1 stalls inside async engineFactory.
  const job1Promise = bridge.translateDocument(dom1, { from: 'fr', to: 'en' });
  await new Promise((r) => setTimeout(r, 15));

  // Navigation fires BEFORE engineFactory #1 resolves!
  bridge.onNavigation();
  const res1 = await job1Promise;
  assert.equal(res1.ok, false);
  assert.equal(res1.cancelled, true);
  assert.equal(res1.errorCode, 'CANCELLED');
  assert.equal(doc1.body.textContent, 'Page un');

  // Job 2 starts on the new page with a fresh worker.
  const res2 = await bridge.translateDocument(dom2, { from: 'es', to: 'en' });
  assert.equal(res2.ok, true);
  assert.equal(doc2.body.textContent, 'FRESH(es->en):Pagina dos');

  // Now the stale engineFactory #1 finally resolves: MUST be disposed immediately
  // without leaking or clobbering Job 2's cached engine!
  resolveStaleFactory();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(staleTerminated, 1);
  assert.equal(freshTerminated, 0);

  // Subsequent translation on the new page reuses Job 2's fresh engine (not stale!).
  const res3 = await bridge.translateItems([{ id: 'x', text: 'Hola' }], {
    from: 'es',
    to: 'en',
  });
  assert.equal(res3.ok, true);
  assert.equal(res3.translations.x, 'FRESH(es->en):Hola');

  await bridge.dispose();
  assert.equal(freshTerminated, 1);
});

test('recovers transparently from worker crash and chunk timeout by respawning worker', async () => {
  let spawnCount = 0;
  let terminateCount = 0;

  const bridge = bergamotBridge.createBergamotBridge({
    maxChunkItems: 1,
    chunkTimeoutMs: 35,
    maxRetriesPerChunk: 2,
    engineFactory: async () => {
      const id = ++spawnCount;
      return {
        async translateBatch(texts, ctx) {
          if (id === 1 && ctx.chunkIndex === 0) {
            throw new Error('WASM worker crashed with OOM');
          }
          if (id === 2 && ctx.chunkIndex === 1) {
            // Hang forever -> should trigger chunk timeout and worker respawn!
            return new Promise(() => {});
          }
          return texts.map((t) => `OK(${id}):${t}`);
        },
        async terminate() {
          terminateCount += 1;
        },
      };
    },
  });

  const res = await bridge.translateItems(
    [
      { id: 'n1', text: 'Uno' },
      { id: 'n2', text: 'Dos' },
      { id: 'n3', text: 'Tres' },
    ],
    { from: 'es', to: 'en' }
  );

  assert.equal(res.ok, true);
  assert.equal(spawnCount, 3);
  assert.equal(terminateCount, 2);
  assert.equal(res.metrics.retries, 2);
  assert.equal(res.metrics.workerRestarts, 2);
  assert.equal(res.metrics.crashedChunks, 1);
  assert.equal(res.metrics.timedOutChunks, 1);
  assert.deepEqual(res.translations, {
    n1: 'OK(2):Uno',
    n2: 'OK(3):Dos',
    n3: 'OK(3):Tres',
  });

  await bridge.dispose();
});

test('surfaces clean failure when worker crashes exceed retry budget without corrupting DOM', async () => {
  const p1 = el('p', {}, ['Original German text']);
  const doc = new MockDocument([p1], { lang: 'de' });
  const dom = domTranslator.createTranslator(doc, { includeTitle: false });

  let spawns = 0;
  const bridge = bergamotBridge.createBergamotBridge({
    maxRetriesPerChunk: 1,
    engineFactory: async () => {
      spawns += 1;
      return {
        async translateBatch() {
          throw new Error('persistent wasm trap');
        },
        async terminate() {},
      };
    },
  });

  const res = await bridge.translateDocument(dom, { from: 'de', to: 'en' });
  assert.equal(res.ok, false);
  assert.equal(res.cancelled, false);
  assert.equal(res.errorCode, 'WORKER_CRASH');
  assert.equal(res.appliedCount, 0);
  assert.equal(spawns, 2);
  assert.equal(p1.textContent, 'Original German text');
  assert.equal(doc.documentElement.getAttribute('lang'), 'de');
});

test('loads cleanly inside an isolated VM context alongside dom_translator.js with zero network APIs', async () => {
  const domSrc = fs.readFileSync(path.join(__dirname, 'dom_translator.js'), 'utf8');
  const bridgeSrc = fs.readFileSync(path.join(__dirname, 'bergamot_bridge.js'), 'utf8');

  const sandbox = { setTimeout, clearTimeout, Date, Math, Promise, Array, Object, Error, RegExp, Number, String, Boolean };
  sandbox.globalThis = sandbox;

  vm.runInNewContext(domSrc, sandbox);
  vm.runInNewContext(bridgeSrc, sandbox);

  assert.equal(typeof sandbox.__boringTranslateDom.createTranslator, 'function');
  assert.equal(typeof sandbox.__boringBergamotBridge.createBergamotBridge, 'function');

  const doc = new MockDocument([el('p', {}, ['Ciao mondo'])], { lang: 'it' });
  const dom = sandbox.__boringTranslateDom.createTranslator(doc, { includeTitle: false });
  const bridge = sandbox.__boringBergamotBridge.createBergamotBridge({
    engine: {
      async translateBatch(texts) {
        return texts.map((t) => (t === 'Ciao mondo' ? 'Hello world' : t));
      },
    },
  });

  const res = await bridge.translateDocument(dom, { from: 'it', to: 'en' });
  assert.equal(res.ok, true);
  assert.equal(doc.body.textContent, 'Hello world');
});

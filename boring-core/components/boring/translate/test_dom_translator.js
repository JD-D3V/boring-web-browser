// Copyright 2026 boring. BSD style license.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const domTranslator = require('./dom_translator.js');

// Lightweight standard-DOM stub for zero-dependency offline Node.js testing.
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
  set textContent(v) {
    this.nodeValue = String(v);
  }
}

class MockElement extends MockNode {
  constructor(tagName, attrs = {}, children = [], opts = {}) {
    super(1);
    this.tagName = String(tagName).toUpperCase();
    this.nodeName = this.tagName;
    this.namespaceURI =
      opts.namespaceURI ||
      (this.tagName === 'SVG'
        ? 'http://www.w3.org/2000/svg'
        : 'http://www.w3.org/1999/xhtml');
    this.attributes = new Map();
    for (const [k, v] of Object.entries(attrs)) {
      this.attributes.set(k.toLowerCase(), String(v));
    }
    this.style = Object.assign({}, opts.style || {});
    this.hidden = Boolean(opts.hidden);
    this._computedStyle = opts.computedStyle || null;
    if (typeof opts.isContentEditable === 'boolean') {
      this.isContentEditable = opts.isContentEditable;
    }
    if (typeof opts.translate === 'boolean') {
      this.translate = opts.translate;
    }
    for (const child of children) {
      this.appendChild(child);
    }
  }
  appendChild(child) {
    if (typeof child === 'string') {
      child = new MockText(child);
    }
    if (child.parentNode) {
      const siblings = child.parentNode.childNodes;
      const idx = siblings.indexOf(child);
      if (idx >= 0) {
        siblings.splice(idx, 1);
      }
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
  get classList() {
    const self = this;
    return {
      contains(cls) {
        const raw = self.getAttribute('class') || '';
        return raw.trim().split(/\s+/).includes(cls);
      },
    };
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
    this.defaultView = {
      getComputedStyle(el) {
        return (
          el._computedStyle || {
            display: el.style.display || 'block',
            visibility: el.style.visibility || 'visible',
          }
        );
      },
    };
  }
}

function el(tag, attrs, children, opts) {
  return new MockElement(tag, attrs, children, opts);
}

test('strictly skips code, pre, script, style, noscript, textarea, input, contenteditable, translate=no, notranslate, SVG, and hidden nodes', () => {
  const doc = new MockDocument(
    [
      el('h1', {}, ['Bonjour le monde']),
      el('p', {}, [
        'Ceci est ',
        el('code', {}, ['const x = 42;']),
        ' et ',
        el('span', { translate: 'no' }, ['BoringBrowser']),
        ' avec ',
        el('span', { class: 'badge notranslate extra' }, ['DO_NOT_TOUCH']),
        '.',
      ]),
      el('pre', {}, [el('code', {}, ['function skipMe() { return 1; }'])]),
      el('script', {}, ['window.secret = "never translate";']),
      el('style', {}, ['.body { color: red; }']),
      el('noscript', {}, ['Enable JavaScript']),
      el('textarea', {}, ['User draft text']),
      el('input', { value: 'input value' }, ['Fallback input text']),
      el('div', { contenteditable: 'true' }, ['Editable note']),
      el('div', { contenteditable: '' }, ['Implicit editable note']),
      el('div', { contenteditable: 'plaintext-only' }, ['Plaintext editable']),
      el('div', {}, ['Computed editable'], { isContentEditable: true }),
      el('div', { contenteditable: 'false' }, ['Explicit non-editable visible']),
      el('svg', {}, [
        el('text', {}, ['SVG label'], {
          namespaceURI: 'http://www.w3.org/2000/svg',
        }),
      ]),
      el(
        'g',
        {},
        ['Namespaced SVG child'],
        { namespaceURI: 'http://www.w3.org/2000/svg' }
      ),
      el('p', { hidden: '' }, ['Hidden attribute paragraph']),
      el('p', {}, ['Display none paragraph'], { style: { display: 'none' } }),
      el('p', {}, ['Visibility hidden paragraph'], {
        computedStyle: { display: 'block', visibility: 'hidden' },
      }),
      el('p', {}, ['   \n\t   ']),
      el('p', {}, ['Merci beaucoup']),
    ],
    { title: 'Accueil', lang: 'fr' }
  );

  const tr = domTranslator.createTranslator(doc);
  const extracted = tr.extract();
  const texts = extracted.items.map((item) => item.text);

  assert.deepEqual(texts, [
    'Accueil',
    'Bonjour le monde',
    'Ceci est',
    'et',
    'avec',
    '.',
    'Explicit non-editable visible',
    'Merci beaucoup',
  ]);
});

test('preserves leading/trailing whitespace and inline boundaries across extract -> apply -> revert', () => {
  const strong = el('strong', {}, ['le monde']);
  const link = el('a', { href: 'https://example.org' }, ['ici']);
  const para = el('p', {}, ['  Bonjour ', strong, ', cliquez ', link, '!  ']);
  const doc = new MockDocument([para], { title: '  Page officielle  ', lang: 'fr' });

  const tr = domTranslator.createTranslator(doc);
  const snapshot = tr.extract();
  assert.equal(snapshot.totalNodes, 6);

  const byText = new Map(snapshot.items.map((i) => [i.text, i]));
  assert.equal(byText.get('Bonjour').leadingWhitespace, '  ');
  assert.equal(byText.get('Bonjour').trailingWhitespace, ' ');
  assert.equal(byText.get('le monde').leadingWhitespace, '');
  assert.equal(byText.get('le monde').trailingWhitespace, '');
  assert.equal(byText.get(', cliquez').leadingWhitespace, '');
  assert.equal(byText.get(', cliquez').trailingWhitespace, ' ');
  assert.equal(byText.get('!').trailingWhitespace, '  ');
  // All paragraph inline text nodes share the same blockId.
  const paraBlockIds = new Set(
    snapshot.items.filter((i) => !i.isTitle).map((i) => i.blockId)
  );
  assert.equal(paraBlockIds.size, 1);

  const translatedMap = {
    [byText.get('Page officielle').id]: 'Official page',
    [byText.get('Bonjour').id]: 'Hello',
    [byText.get('le monde').id]: 'world',
    [byText.get(', cliquez').id]: ', click',
    [byText.get('ici').id]: 'here',
    [byText.get('!').id]: '!',
  };

  const applied = tr.apply(translatedMap, {
    updateHtmlLang: true,
    targetLang: 'en',
  });
  assert.equal(applied.state, 'translated');
  assert.equal(applied.appliedCount, 6);
  assert.equal(doc.title, '  Official page  ');
  assert.equal(para.childNodes[0].nodeValue, '  Hello ');
  assert.equal(strong.textContent, 'world');
  assert.equal(para.childNodes[2].nodeValue, ', click ');
  assert.equal(link.textContent, 'here');
  assert.equal(para.childNodes[4].nodeValue, '!  ');
  assert.equal(doc.documentElement.getAttribute('lang'), 'en');

  // Instant lossless "Show original" revert.
  const reverted = tr.revert();
  assert.equal(reverted.state, 'original');
  assert.equal(reverted.revertedCount, 6);
  assert.equal(doc.title, '  Page officielle  ');
  assert.equal(para.childNodes[0].nodeValue, '  Bonjour ');
  assert.equal(strong.textContent, 'le monde');
  assert.equal(para.childNodes[2].nodeValue, ', cliquez ');
  assert.equal(link.textContent, 'ici');
  assert.equal(para.childNodes[4].nodeValue, '!  ');
  assert.equal(doc.documentElement.getAttribute('lang'), 'fr');
});

test('batches visible text nodes respecting maxBatchChars and maxBatchNodes without dropping oversized nodes', () => {
  const doc = new MockDocument(
    [
      el('p', {}, ['Alpha']),
      el('p', {}, ['Beta']),
      el('p', {}, ['Gamma']),
      el('p', {}, ['SuperLongSingleParagraphExceedingBatchLimit']),
      el('p', {}, ['Delta']),
    ],
    { title: '' }
  );

  const tr = domTranslator.createTranslator(doc, {
    maxBatchChars: 10,
    maxBatchNodes: 2,
    includeTitle: false,
  });
  const res = tr.extract();
  assert.equal(res.totalNodes, 5);
  assert.equal(res.batches.length, 4);
  assert.deepEqual(
    res.batches.map((b) => b.items.map((i) => i.text)),
    [
      ['Alpha', 'Beta'],
      ['Gamma'],
      ['SuperLongSingleParagraphExceedingBatchLimit'],
      ['Delta'],
    ]
  );
});

test('handles repeated extract, apply, target-switch, and revert calls idempotently', () => {
  const p1 = el('p', {}, ['Guten Morgen']);
  const p2 = el('p', {}, ['Wie geht es Ihnen?']);
  const doc = new MockDocument([p1, p2], { title: 'Startseite', lang: 'de' });
  const tr = domTranslator.createTranslator(doc);

  // Repeated extract before apply returns identical IDs and original text.
  const ex1 = tr.extract();
  const ex2 = tr.extract();
  assert.deepEqual(ex1.items, ex2.items);

  const idTitle = ex1.items[0].id;
  const id1 = ex1.items[1].id;
  const id2 = ex1.items[2].id;

  // Apply English twice (idempotent).
  const enMap = {
    [idTitle]: 'Home page',
    [id1]: 'Good morning',
    [id2]: 'How are you?',
  };
  tr.apply(enMap);
  const secondApply = tr.apply(enMap);
  assert.equal(secondApply.state, 'translated');
  assert.equal(p1.textContent, 'Good morning');

  // Re-extracting while translated MUST still yield original German source text!
  const exWhileTranslated = tr.extract();
  assert.deepEqual(
    exWhileTranslated.items.map((i) => i.text),
    ['Startseite', 'Guten Morgen', 'Wie geht es Ihnen?']
  );

  // Switching directly to Spanish without reverting first preserves true German original.
  tr.apply({
    [idTitle]: 'Pagina principal',
    [id1]: 'Buenos dias',
    [id2]: 'Como esta?',
  });
  assert.equal(doc.title, 'Pagina principal');
  assert.equal(p1.textContent, 'Buenos dias');

  // First revert restores exact original German; second revert is an idempotent no-op.
  const rev1 = tr.revert();
  assert.equal(rev1.state, 'original');
  assert.equal(rev1.revertedCount, 3);
  assert.equal(doc.title, 'Startseite');
  assert.equal(p1.textContent, 'Guten Morgen');
  assert.equal(p2.textContent, 'Wie geht es Ihnen?');

  const rev2 = tr.revert();
  assert.equal(rev2.state, 'original');
  assert.equal(rev2.revertedCount, 0);

  // Re-applying after revert works cleanly too.
  tr.apply(enMap);
  assert.equal(p1.textContent, 'Good morning');
  tr.revert();
  assert.equal(p1.textContent, 'Guten Morgen');
});

test('handles unknown IDs, disconnected nodes, and isolated-world VM evaluation safely', () => {
  const transient = el('p', {}, ['Temporary notice']);
  const stable = el('p', {}, ['Permanent heading']);
  const doc = new MockDocument([transient, stable], { lang: 'es' });

  // Verify dom_translator.js loads cleanly in a fresh VM sandbox (isolated world).
  const src = fs.readFileSync(path.join(__dirname, 'dom_translator.js'), 'utf8');
  const sandbox = {};
  const vmApi = vm.runInNewContext(src, sandbox);
  assert.equal(typeof vmApi.createTranslator, 'function');

  const tr = vmApi.createTranslator(doc);
  const extracted = tr.extract();
  const idTransient = extracted.items[0].id;
  const idStable = extracted.items[1].id;

  // Remove the transient node before apply.
  doc.body.removeChild(transient);

  const res = tr.apply([
    { id: idTransient, text: 'Should be skipped' },
    { id: idStable, text: 'Updated heading' },
    { id: 'nonexistent_id', text: 'Ignored' },
  ]);
  assert.equal(res.appliedCount, 1);
  assert.equal(res.skippedCount, 2);
  assert.equal(stable.textContent, 'Updated heading');
  assert.equal(transient.textContent, 'Temporary notice');

  const sample = tr.extractLanguageSample(128);
  assert.equal(sample.htmlLang, 'es');
  assert.equal(sample.text, 'Permanent heading');

  const rev = tr.revert();
  assert.equal(rev.revertedCount, 1);
  assert.equal(stable.textContent, 'Permanent heading');
});

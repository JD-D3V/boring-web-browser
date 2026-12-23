// Copyright 2026 boring. BSD style license.
'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');

const extractor = require('./article_extract.js');

// Zero-dependency DOM mock for isolated Node.js testing.
class MockTextNode {
  constructor(value) {
    this.nodeType = 3;
    this.nodeValue = String(value);
    this.parentNode = null;
  }
}

class MockElement {
  constructor(tagName, attrs = {}, children = []) {
    this.nodeType = 1;
    this.tagName = String(tagName).toUpperCase();
    this.attributes = new Map();
    this.childNodes = [];
    this.parentNode = null;
    this.style = {};
    this.hidden = false;
    this.id = '';
    this.className = '';

    for (const [k, v] of Object.entries(attrs)) {
      this.setAttribute(k, v);
    }
    for (const child of children) {
      this.appendChild(child);
    }
  }

  setAttribute(name, value) {
    const key = String(name).toLowerCase();
    const strVal = String(value);
    this.attributes.set(key, strVal);
    if (key === 'id') {
      this.id = strVal;
    } else if (key === 'class') {
      this.className = strVal;
    }
  }

  getAttribute(name) {
    const key = String(name).toLowerCase();
    return this.attributes.has(key) ? this.attributes.get(key) : null;
  }

  appendChild(child) {
    if (typeof child === 'string') {
      const txt = new MockTextNode(child);
      txt.parentNode = this;
      this.childNodes.push(txt);
      return txt;
    }
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  querySelectorAll(selector) {
    const parts = selector.split(',').map((s) => s.trim());
    const results = [];
    const visit = (node) => {
      if (!node || node.nodeType !== 1) {
        return;
      }
      for (const sel of parts) {
        if (matchesSimpleSelector(node, sel)) {
          results.push(node);
          break;
        }
      }
      for (const child of node.childNodes) {
        visit(child);
      }
    };
    for (const child of this.childNodes) {
      visit(child);
    }
    return results;
  }
}

function matchesSimpleSelector(el, sel) {
  if (sel === '[role="main"]') {
    return (el.getAttribute('role') || '').toLowerCase() === 'main';
  }
  return el.tagName.toLowerCase() === sel.toLowerCase();
}

function makeDoc({ title = '', url = 'https://news.example.invalid/story', head = [], body = [] }) {
  const root = new MockElement('html');
  const headEl = new MockElement('head', {}, head);
  const bodyEl = new MockElement('body', {}, body);
  root.appendChild(headEl);
  root.appendChild(bodyEl);
  return {
    title,
    location: { href: url },
    head: headEl,
    body: bodyEl,
    querySelectorAll: (sel) => root.querySelectorAll(sel),
  };
}

function el(tag, attrs, ...children) {
  return new MockElement(tag, attrs || {}, children);
}

test('extracts clean article content from <article> and strips nav/footer/aside/ads', () => {
  const doc = makeDoc({
    title: 'Fallback Page Title',
    url: 'https://journal.example.invalid/2026/offline-reading?utm_source=feed',
    head: [
      el('meta', { property: 'og:title', content: 'Offline Reading Done Right' }),
      el('meta', { name: 'author', content: 'Ada Lovelace' }),
    ],
    body: [
      el('nav', {}, el('a', { href: '/home' }, 'Home'), el('a', { href: '/about' }, 'About')),
      el(
        'article',
        {},
        el('h1', {}, 'Offline Reading Done Right'),
        el(
          'p',
          {},
          'Long-form writing deserves a calm offline archive that preserves ',
          el('strong', {}, 'structure'),
          ' and ',
          el('a', { href: '/docs/spec' }, 'relative links'),
          '.'
        ),
        el('blockquote', {}, el('p', {}, 'Simplicity scales better than bloat.')),
        el('aside', { class: 'related-posts' }, el('p', {}, 'Related clickbait')),
        el('div', { class: 'sponsored-ad-slot' }, el('p', {}, 'Buy widgets now')),
        el('pre', {}, el('code', { class: 'language-js' }, 'const x = 1 + 2;')),
        el(
          'ul',
          {},
          el('li', {}, 'Zero trackers'),
          el('li', {}, 'Zero remote fetches')
        )
      ),
      el('footer', {}, el('p', {}, 'Copyright Footer Noise')),
    ],
  });

  const res = extractor.extractArticle(doc);
  assert.equal(res.ok, true);
  assert.equal(res.title, 'Offline Reading Done Right');
  assert.equal(res.byline, 'Ada Lovelace');
  assert.equal(
    res.url,
    'https://journal.example.invalid/2026/offline-reading?utm_source=feed'
  );
  assert.ok(res.html.includes('<h1>Offline Reading Done Right</h1>'));
  assert.ok(res.html.includes('<strong>structure</strong>'));
  assert.ok(
    res.html.includes('href="https://journal.example.invalid/docs/spec"')
  );
  assert.ok(res.html.includes('Simplicity scales better than bloat.'));
  assert.ok(res.html.includes('<code class="language-js">const x = 1 + 2;</code>'));
  assert.ok(!res.html.includes('Related clickbait'));
  assert.ok(!res.html.includes('Buy widgets now'));
  assert.ok(!res.html.includes('Copyright Footer Noise'));
  assert.ok(!res.html.includes('Home'));
  assert.ok(res.blocks.some((b) => b.type === 'heading' && b.level === 1));
  assert.ok(res.blocks.some((b) => b.type === 'paragraph'));
  assert.ok(res.blocks.some((b) => b.type === 'blockquote'));
  assert.ok(res.blocks.some((b) => b.type === 'code'));
});

test('never reads <input>, <textarea>, or <select> values (trapped getters)', () => {
  let trapHits = 0;

  function trapField(node, label) {
    for (const prop of ['value', 'defaultValue', 'selectedOptions', 'innerHTML', 'outerHTML']) {
      Object.defineProperty(node, prop, {
        configurable: true,
        enumerable: true,
        get() {
          trapHits += 1;
          throw new Error(`PRIVACY VIOLATION: read ${label}.${prop}`);
        },
      });
    }
    return node;
  }

  const pwdInput = trapField(
    el('input', { type: 'password', name: 'pw', value: 'SuperSecret123!' }),
    'input[type=password]'
  );
  const textArea = trapField(
    el('textarea', { name: 'notes' }, 'Private draft note'),
    'textarea'
  );
  const selectEl = trapField(
    el('select', { name: 'card' }, el('option', { value: '4111' }, 'Visa 4111')),
    'select'
  );
  const looseInput = trapField(
    el('input', { type: 'text', name: 'email' }),
    'loose input'
  );

  const doc = makeDoc({
    title: 'Article With Embedded Form',
    url: 'https://docs.example.invalid/security',
    body: [
      el(
        'main',
        {},
        el('h1', {}, 'Security Architecture'),
        el(
          'p',
          {},
          'This paragraph explains how isolated-world clipping stays safe even when forms exist on the page.'
        ),
        el('form', { action: 'https://evil.example.invalid/collect' }, pwdInput, textArea, selectEl),
        looseInput,
        el('script', {}, 'window.__pwned = true;'),
        el('iframe', { src: 'https://evil.example.invalid/frame' }, 'iframe body'),
        el('svg', {}, el('script', {}, 'alert(1)')),
        el('a', { href: 'javascript:alert(1)' }, 'Danger link')
      ),
    ],
  });

  const res = extractor.extractArticle(doc);
  assert.equal(trapHits, 0, 'form/input field getters must NEVER be read');
  assert.equal(res.ok, true);
  assert.ok(res.html.includes('isolated-world clipping stays safe'));
  assert.ok(!res.html.includes('SuperSecret123'));
  assert.ok(!res.html.includes('Private draft note'));
  assert.ok(!res.html.includes('Visa 4111'));
  assert.ok(!res.html.includes('__pwned'));
  assert.ok(!res.html.includes('<script'));
  assert.ok(!res.html.includes('<iframe'));
  assert.ok(!res.html.includes('<form'));
  assert.ok(!res.html.includes('<input'));
  assert.ok(!res.html.includes('<svg'));
  assert.ok(!res.html.includes('javascript:'));
  assert.ok(res.html.includes('Danger link'));
});

test('selects highest-text-density block when no <article> or <main> exists', () => {
  const doc = makeDoc({
    title: 'Density Selection',
    url: 'https://blog.example.invalid/post',
    body: [
      el(
        'div',
        { id: 'link-farm' },
        el('a', { href: 'https://a.example.invalid/1' }, 'Link One Link One Link One'),
        el('a', { href: 'https://a.example.invalid/2' }, 'Link Two Link Two Link Two'),
        el('a', { href: 'https://a.example.invalid/3' }, 'Link Three Link Three Link Three')
      ),
      el(
        'div',
        { id: 'story-body' },
        el('h2', {}, 'Deep Dive Into Density'),
        el(
          'p',
          {},
          'Paragraph one carries substantial prose explaining why dense paragraphs outweigh link clusters when locating primary reading content.'
        ),
        el(
          'p',
          {},
          'Paragraph two reinforces the signal with clean technical writing, clear structure, and no boilerplate wrappers.'
        )
      ),
    ],
  });

  const res = extractor.extractArticle(doc);
  assert.equal(res.ok, true);
  assert.ok(res.html.includes('Deep Dive Into Density'));
  assert.ok(res.html.includes('Paragraph two reinforces'));
  assert.ok(!res.html.includes('Link Three'));
});

test('enforces strict bounds on oversized DOMs and deep nesting', () => {
  const container = el('article', {});
  for (let i = 0; i < 600; i++) {
    container.appendChild(
      el('p', {}, `Paragraph ${i}: ${'Lorem ipsum dolor sit amet '.repeat(12)}`)
    );
  }
  const doc = makeDoc({
    title: 'Huge Article',
    url: 'https://big.example.invalid/huge',
    body: [container],
  });

  const res = extractor.extractArticle(doc, { maxHtmlBytes: 8192, maxNodes: 300 });
  assert.equal(res.ok, true);
  assert.equal(res.truncated, true);
  assert.ok(res.html.length <= 8192);
  assert.ok(res.nodeCount <= 300);

  // Deep nesting beyond MAX_DEPTH must bound cleanly without stack overflow.
  let leaf = el('p', {}, 'Deep leaf text');
  for (let d = 0; d < 120; d++) {
    leaf = el('div', {}, leaf);
  }
  const deepDoc = makeDoc({
    title: 'Deep Nesting',
    url: 'https://deep.example.invalid/nest',
    body: [el('article', {}, leaf)],
  });
  const deepRes = extractor.extractArticle(deepDoc, { maxDepth: 16 });
  assert.equal(deepRes.truncated, true);
});

test('handles empty, hidden-only, and non-HTTP(S) pages gracefully', () => {
  const emptyDoc = makeDoc({
    title: 'Empty',
    url: 'chrome://settings',
    body: [
      el('div', { hidden: 'true' }, el('p', {}, 'Hidden text')),
      el('script', {}, 'console.log("hi")'),
    ],
  });
  emptyDoc.body.childNodes[0].hidden = true;

  const res = extractor.extractArticle(emptyDoc);
  assert.equal(res.ok, false);
  assert.equal(res.url, '');
  assert.equal(res.html, '');
  assert.deepEqual(res.blocks, []);

  // Rejects data:image/svg+xml while permitting safe raster base64 data URIs.
  assert.equal(
    extractor.sanitizeInlineImgDataUri('data:image/svg+xml;base64,PHN2Zy8+'),
    ''
  );
  assert.equal(
    extractor.sanitizeInlineImgDataUri('data:image/png;base64,iVBORw0KGgo='),
    'data:image/png;base64,iVBORw0KGgo='
  );
  assert.equal(
    extractor.resolveSafeHttpUrl('javascript:alert(1)', 'https://a.example.invalid'),
    ''
  );
});

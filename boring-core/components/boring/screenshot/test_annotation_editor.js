// Copyright 2026 boring. BSD style license.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const annotationEditor = require('./annotation_editor.js');

class MockEventTarget {
  constructor() {
    this._listeners = [];
  }

  addEventListener(type, handler, options) {
    this._listeners.push({ type, handler, options: Boolean(options) });
  }

  removeEventListener(type, handler, options) {
    const capture = Boolean(options);
    const idx = this._listeners.findIndex(
      (l) => l.type === type && l.handler === handler && l.options === capture
    );
    if (idx >= 0) {
      this._listeners.splice(idx, 1);
    }
  }

  dispatch(type, props = {}) {
    const ev = Object.assign(
      {
        type,
        target: this,
        defaultPrevented: false,
        propagationStopped: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
        stopPropagation() {
          this.propagationStopped = true;
        },
      },
      props
    );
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

class MockShadowRoot extends MockEventTarget {
  constructor(host, mode) {
    super();
    this.host = host;
    this.mode = mode;
    this.childNodes = [];
    this.adoptedStyleSheets = [];
    this.activeElement = null;
  }

  appendChild(child) {
    if (child.parentNode) {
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

  findByDataPart(part) {
    for (const child of this.childNodes) {
      const hit = child.findByDataPart(part);
      if (hit) {
        return hit;
      }
    }
    return null;
  }

  findAllByDataPart(part, acc = []) {
    for (const child of this.childNodes) {
      child.findAllByDataPart(part, acc);
    }
    return acc;
  }
}

class MockTextNode {
  constructor(text, ownerDocument, clientRectsProvider = null) {
    this.nodeType = 3;
    this.nodeValue = String(text);
    this.textContent = this.nodeValue;
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this._clientRectsProvider = clientRectsProvider;
  }

  get parentElement() {
    return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null;
  }
}

class MockElement extends MockEventTarget {
  constructor(tagName, ownerDocument) {
    super();
    this.nodeType = 1;
    this.tagName = String(tagName).toUpperCase();
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.childNodes = [];
    this.attributes = new Map();
    this.style = { cssText: '' };
    this.className = '';
    this.textContent = '';
    this.hidden = false;
    this.disabled = false;
    this.focused = false;
    this._closedShadow = null;
    this._openShadow = null;
    this._computedStyle = null;
  }

  get parentElement() {
    return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null;
  }

  get shadowRoot() {
    // Matches real DOM: closed shadow roots are strictly null from outside.
    return this._openShadow;
  }

  attachShadow(init) {
    const mode = init && init.mode === 'open' ? 'open' : 'closed';
    const sr = new MockShadowRoot(this, mode);
    if (mode === 'open') {
      this._openShadow = sr;
    } else {
      this._closedShadow = sr;
    }
    return sr;
  }

  get isConnected() {
    let cur = this;
    while (cur.parentNode) {
      cur = cur.parentNode;
    }
    return cur === this.ownerDocument;
  }

  setAttribute(name, value) {
    this.attributes.set(String(name).toLowerCase(), String(value));
  }

  getAttribute(name) {
    const key = String(name).toLowerCase();
    return this.attributes.has(key) ? this.attributes.get(key) : null;
  }

  appendChild(child) {
    if (child.parentNode) {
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

  focus() {
    this.focused = true;
    // Match real closed Shadow DOM focus behavior: shadow.activeElement tracks
    // the inner node while document.activeElement retargets to the shadow host.
    let cur = this;
    while (cur && cur.parentNode) {
      if (cur.parentNode instanceof MockShadowRoot) {
        cur.parentNode.activeElement = this;
        if (this.ownerDocument) {
          this.ownerDocument.activeElement = cur.parentNode.host;
        }
        return;
      }
      cur = cur.parentNode;
    }
    if (this.ownerDocument) {
      this.ownerDocument.activeElement = this;
    }
  }

  findByDataPart(part) {
    if (this.getAttribute('data-part') === part) {
      return this;
    }
    for (const child of this.childNodes) {
      if (typeof child.findByDataPart === 'function') {
        const hit = child.findByDataPart(part);
        if (hit) {
          return hit;
        }
      }
    }
    return null;
  }

  findAllByDataPart(part, acc = []) {
    if (this.getAttribute('data-part') === part) {
      acc.push(this);
    }
    for (const child of this.childNodes) {
      if (typeof child.findAllByDataPart === 'function') {
        child.findAllByDataPart(part, acc);
      }
    }
    return acc;
  }
}

class MockCSSStyleSheet {
  constructor() {
    this.cssText = '';
  }

  replaceSync(text) {
    this.cssText = String(text);
  }
}

function createMockEnvironment(opts = {}) {
  const width = opts.width ?? 1280;
  const height = opts.height ?? 720;
  const dpr = opts.devicePixelRatio ?? 1.5;

  const win = new MockEventTarget();
  win.innerWidth = width;
  win.innerHeight = height;
  win.devicePixelRatio = dpr;
  win.CSSStyleSheet = MockCSSStyleSheet;
  win.getComputedStyle = function (el) {
    return el._computedStyle || el.style || {};
  };

  const doc = new MockEventTarget();
  doc.defaultView = win;
  doc.documentElement = new MockElement('html', doc);
  doc.documentElement.parentNode = doc;
  doc.documentElement.clientWidth = width;
  doc.documentElement.clientHeight = height;
  doc.body = new MockElement('body', doc);
  doc.documentElement.appendChild(doc.body);

  const initialFocus = new MockElement('button', doc);
  doc.body.appendChild(initialFocus);
  doc.activeElement = initialFocus;

  doc.createElement = function (tag) {
    return new MockElement(tag, doc);
  };

  doc.createTextNode = function (text, rectProvider) {
    return new MockTextNode(text, doc, rectProvider);
  };

  doc.createTreeWalker = function (root) {
    const flat = [];
    function walk(node) {
      if (!node) {
        return;
      }
      if (node.nodeType === 3) {
        flat.push(node);
        return;
      }
      for (const ch of node.childNodes || []) {
        walk(ch);
      }
    }
    walk(root);
    let idx = 0;
    return {
      nextNode() {
        return idx < flat.length ? flat[idx++] : null;
      },
    };
  };

  doc.createRange = function () {
    let startNode = null;
    let startOffset = 0;
    let endOffset = 0;
    return {
      setStart(node, offset) {
        startNode = node;
        startOffset = offset;
      },
      setEnd(_node, offset) {
        endOffset = offset;
      },
      getClientRects() {
        if (!startNode) {
          return [];
        }
        if (typeof startNode._clientRectsProvider === 'function') {
          return startNode._clientRectsProvider(startOffset, endOffset);
        }
        return [
          {
            left: 20 + startOffset * 7,
            top: 40,
            right: 20 + endOffset * 7,
            bottom: 58,
            width: Math.max(1, (endOffset - startOffset) * 7),
            height: 18,
          },
        ];
      },
    };
  };

  return { doc, win, initialFocus };
}

test('source invariants: closed Shadow DOM, zero innerHTML, zero external URLs, zero em dashes, zero leaks', () => {
  const srcPath = path.join(__dirname, 'annotation_editor.js');
  const src = fs.readFileSync(srcPath, 'utf8');

  assert.equal(src.includes(String.fromCharCode(0x2014)), false, 'em dash found');
  assert.equal(src.toLowerCase().includes('&' + 'mdash;'), false);
  assert.equal(/\binnerHTML\b/i.test(src), false, 'innerHTML must never be used');
  assert.equal(/\bouterHTML\b/i.test(src), false, 'outerHTML must never be used');
  assert.equal(/insertAdjacentHTML/i.test(src), false, 'insertAdjacentHTML forbidden');
  assert.equal(/\bhttps?:\/\//i.test(src), false, 'external URL found');
  assert.equal(/\bfetch\s*\(/i.test(src), false, 'network fetch found');
  assert.equal(/\bXMLHttpRequest\b/i.test(src), false, 'XHR found');
  assert.equal(/\bWebSocket\b/i.test(src), false, 'WebSocket found');
  assert.equal(/\bsendBeacon\b/i.test(src), false, 'sendBeacon found');
  assert.equal(src.includes("attachShadow({ mode: 'closed' })"), true);
  assert.equal(src.includes(')BORINGJS'), false, 'raw string delimiter collision');

  // Evaluating in a clean VM sandbox leaks zero globals onto window/document.
  const sandbox = { window: {}, document: {} };
  vm.createContext(sandbox);
  const exported = vm.runInContext(src, sandbox);
  assert.equal(typeof exported.createAnnotationEditor, 'function');
  assert.equal(typeof exported.detectPiiSpans, 'function');
  assert.equal(typeof exported.scanDocumentForPiiRects, 'function');
  assert.deepEqual(Object.keys(sandbox.window), []);
  assert.deepEqual(Object.keys(sandbox.document), []);
});

test('closed Shadow DOM isolation and drag-to-blur, blackout, highlight, Undo, Clear, Save lifecycle', async () => {
  const { doc, win, initialFocus } = createMockEnvironment({
    width: 1280,
    height: 720,
    devicePixelRatio: 1.5,
  });

  let confirmedWithDetachedHost = false;
  let confirmedPayload = null;

  const editor = annotationEditor.createAnnotationEditor({
    document: doc,
    window: win,
    onConfirm(payload) {
      const mounted = doc.documentElement.childNodes.some(
        (n) => n.getAttribute(annotationEditor.OVERLAY_ATTR) === 'true'
      );
      confirmedWithDetachedHost = !mounted;
      confirmedPayload = payload;
    },
  });

  // Closed Shadow DOM invariant: host.shadowRoot MUST be null!
  assert.equal(editor.host.shadowRoot, null);
  assert.ok(editor.host._closedShadow, 'closed shadow root must exist internally');
  assert.equal(editor.host._closedShadow.mode, 'closed');
  assert.equal(editor.host._closedShadow.adoptedStyleSheets.length, 1);

  const shadow = editor.host._closedShadow;
  const backdrop = shadow.childNodes[0];

  // 1. Default tool is pixelate (drag-to-blur), inverted drag normalizes cleanly.
  assert.equal(editor.getTool(), 'pixelate');
  backdrop.dispatch('pointerdown', { button: 0, pointerId: 1, clientX: 300, clientY: 220 });
  doc.dispatch('pointermove', { pointerId: 1, clientX: 100, clientY: 120 });
  doc.dispatch('pointerup', { pointerId: 1, clientX: 100, clientY: 120 });

  assert.equal(editor.getAnnotations().length, 1);
  assert.deepEqual(editor.getAnnotations()[0], {
    x: 100,
    y: 120,
    width: 200,
    height: 100,
    physicalX: 150,
    physicalY: 180,
    physicalWidth: 300,
    physicalHeight: 150,
    mode: 'pixelate',
    blockSize: 12,
    borderPx: 3,
    autoDetected: false,
    piiKind: '',
  });

  // 2. Switch to blackout tool via toolbar button and draw solid bar.
  const blackoutBtn = shadow.findByDataPart('tool-blackout');
  blackoutBtn.dispatch('click');
  assert.equal(editor.getTool(), 'blackout');
  assert.equal(blackoutBtn.getAttribute('aria-pressed'), 'true');

  backdrop.dispatch('mousedown', { button: 0, clientX: 400, clientY: 50 });
  doc.dispatch('mousemove', { clientX: 620, clientY: 90 });
  doc.dispatch('mouseup', { clientX: 620, clientY: 90 });
  assert.equal(editor.getAnnotations().length, 2);
  assert.equal(editor.getAnnotations()[1].mode, 'blackout');

  // 3. Switch to highlight via keyboard shortcut '3' and draw callout box.
  doc.dispatch('keydown', { key: '3' });
  assert.equal(editor.getTool(), 'highlight');
  backdrop.dispatch('mousedown', { button: 0, clientX: 10, clientY: 10 });
  doc.dispatch('mouseup', { clientX: 90, clientY: 70 });
  assert.equal(editor.getAnnotations().length, 3);
  assert.equal(editor.getAnnotations()[2].mode, 'highlight');

  // 4. Undo removes only the most recent box (highlight).
  const undoBtn = shadow.findByDataPart('undo-button');
  undoBtn.dispatch('click');
  assert.equal(editor.getAnnotations().length, 2);
  assert.equal(editor.getAnnotations()[1].mode, 'blackout');

  // 5. Clear removes all boxes, then draw one final blackout box and Save.
  const clearBtn = shadow.findByDataPart('clear-button');
  clearBtn.dispatch('click');
  assert.equal(editor.getAnnotations().length, 0);

  backdrop.dispatch('mousedown', { button: 0, clientX: 50, clientY: 60 });
  doc.dispatch('mouseup', { clientX: 250, clientY: 140 });
  assert.equal(editor.getAnnotations().length, 1);

  const confirmBtn = shadow.findByDataPart('confirm-button');
  confirmBtn.dispatch('click');

  assert.equal(confirmedWithDetachedHost, true, 'overlay host must detach BEFORE onConfirm');
  assert.equal(confirmedPayload.annotations.length, 1);
  assert.equal(confirmedPayload.devicePixelRatio, 1.5);

  const resolved = await editor.promise;
  assert.equal(resolved.status, 'confirmed');
  assert.equal(resolved.annotations.length, 1);
  assert.equal(editor.isActive(), false);
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);
  assert.equal(backdrop.listenerCount, 0);
  assert.equal(doc.activeElement, initialFocus);
});

test('1-click Auto-mask PII scans visible DOM text nodes with Range.getClientRects and skips hidden/script nodes', async () => {
  const { doc, win } = createMockEnvironment({ width: 1280, height: 720, devicePixelRatio: 2 });

  const section = doc.createElement('section');
  const pEmail = doc.createElement('p');
  pEmail.appendChild(
    doc.createTextNode('Reach alice.smith@acme-corp.org or call (555) 234-5678 today.', (s, e) => [
      { left: 40 + s * 6, top: 80, right: 40 + e * 6, bottom: 100 },
    ])
  );

  const pBilling = doc.createElement('p');
  pBilling.appendChild(
    doc.createTextNode(
      'Card 4111-1111-1111-1111 SSN 123-45-6789 key sk_live_51AbCdEfGhIjKlMnOpQrSt',
      (s, e) => [{ left: 40 + s * 6, top: 140, right: 40 + e * 6, bottom: 160 }]
    )
  );

  const pTokens = doc.createElement('p');
  pTokens.appendChild(
    doc.createTextNode(
      'Auth: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123456789 AWS AKIAIOSFODNN7EXAMPLE GH ghp_1234567890abcdefghij123456',
      (s, e) => [{ left: 40 + s * 6, top: 200, right: 40 + e * 6, bottom: 220 }]
    )
  );

  // Hidden element and <script> node MUST be skipped!
  const hiddenDiv = doc.createElement('div');
  hiddenDiv.style.display = 'none';
  hiddenDiv.appendChild(
    doc.createTextNode('secret-hidden@acme-corp.org', () => [
      { left: 10, top: 300, right: 200, bottom: 320 },
    ])
  );

  const scriptEl = doc.createElement('script');
  scriptEl.appendChild(
    doc.createTextNode('var x = "script-leak@acme-corp.org";', () => [
      { left: 10, top: 340, right: 200, bottom: 360 },
    ])
  );

  // Benign non-PII text MUST produce zero boxes (Luhn invalid card, Chromium version, date).
  const pBenign = doc.createElement('p');
  pBenign.appendChild(
    doc.createTextNode(
      'Release 159.0.8154.112 on 2026-12-23 order 4111-1111-1111-1112 epoch 1700000000003',
      (s, e) => [{ left: 40 + s * 6, top: 400, right: 40 + e * 6, bottom: 420 }]
    )
  );

  section.appendChild(pEmail);
  section.appendChild(pBilling);
  section.appendChild(pTokens);
  section.appendChild(hiddenDiv);
  section.appendChild(scriptEl);
  section.appendChild(pBenign);
  doc.body.appendChild(section);

  const editor = annotationEditor.createAnnotationEditor({
    document: doc,
    window: win,
  });

  const shadow = editor.host._closedShadow;
  const autoMaskBtn = shadow.findByDataPart('auto-mask-pii');
  autoMaskBtn.dispatch('click');

  const items = editor.getAnnotations();
  const kinds = items.map((a) => a.piiKind).sort();
  assert.deepEqual(kinds, [
    'api_key_or_token',
    'api_key_or_token',
    'api_key_or_token',
    'api_key_or_token',
    'email',
    'payment_card',
    'phone',
    'ssn',
  ]);
  for (const item of items) {
    assert.equal(item.autoDetected, true);
    assert.equal(item.mode, 'pixelate');
    assert.ok(item.width >= 2 && item.height >= 2);
  }

  // Live region announces count WITHOUT leaking any raw PII text!
  const live = shadow.findByDataPart('live-region');
  assert.match(live.textContent, /Masked 8 sensitive items\./);
  assert.equal(live.textContent.includes('alice.smith'), false);
  assert.equal(live.textContent.includes('4111'), false);
  assert.equal(live.textContent.includes('sk_live_'), false);

  // Single Ctrl+Z undo reverses the entire Auto-mask PII batch cleanly!
  doc.dispatch('keydown', { key: 'z', ctrlKey: true });
  assert.equal(editor.getAnnotations().length, 0);

  // Escape cancels cleanly with zero leaked listeners.
  doc.dispatch('keydown', { key: 'Escape' });
  const outcome = await editor.promise;
  assert.equal(outcome.status, 'cancelled');
  assert.equal(outcome.reason, 'escape');
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);
});

test('Escape cancel and single-instance guard clean up with zero leaks', async () => {
  const { doc, win } = createMockEnvironment({ width: 1000, height: 600 });
  const first = annotationEditor.createAnnotationEditor({ document: doc, window: win });
  const second = annotationEditor.createAnnotationEditor({ document: doc, window: win });

  assert.equal(first.isActive(), false);
  assert.equal(second.isActive(), true);
  const firstRes = await first.promise;
  assert.equal(firstRes.status, 'cancelled');
  assert.equal(firstRes.reason, 'replaced');

  const hosts = doc.documentElement.childNodes.filter(
    (n) => n.getAttribute(annotationEditor.OVERLAY_ATTR) === 'true'
  );
  assert.equal(hosts.length, 1);

  second.cancel('done');
  const secondRes = await second.promise;
  assert.equal(secondRes.status, 'cancelled');
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);
});

test('annotation count cap strictly enforces <= 256 rects', () => {
  const { doc, win } = createMockEnvironment({ width: 1200, height: 900 });
  const editor = annotationEditor.createAnnotationEditor({ document: doc, window: win });
  const backdrop = editor.host._closedShadow.childNodes[0];

  for (let i = 0; i < 270; i++) {
    const x = (i % 20) * 50;
    const y = Math.floor(i / 20) * 50;
    backdrop.dispatch('mousedown', { button: 0, clientX: x, clientY: y });
    doc.dispatch('mouseup', { clientX: x + 30, clientY: y + 30 });
  }
  assert.equal(editor.getAnnotations().length, 256);
  editor.cancel('done');
  assert.equal(doc.listenerCount, 0);
});

test('detectPiiSpans runs in strictly linear time on hostile ReDoS-like input', () => {
  const hostile =
    'a'.repeat(40000) +
    '@' +
    'b.'.repeat(10000) +
    ' ' +
    'Bearer ' +
    ' '.repeat(5000) +
    '1-'.repeat(10000) +
    ' alice@example.org';
  const t0 = Date.now();
  const spans = annotationEditor.detectPiiSpans(hostile);
  const elapsedMs = Date.now() - t0;
  assert.ok(elapsedMs < 500, 'linear scan took too long: ' + elapsedMs + 'ms');
  assert.ok(
    spans.some(
      (s) =>
        s.kind === 'email' &&
        hostile.slice(s.start, s.start + s.length) === 'alice@example.org'
    )
  );
});

test('Enter with closed Shadow DOM retargeting (ev.target === host) activates focused toolbar control instead of confirming', async () => {
  const { doc, win } = createMockEnvironment({ width: 1280, height: 720 });
  const p = doc.createElement('p');
  p.appendChild(
    doc.createTextNode('Contact bob@example.org for details.', (s, e) => [
      { left: 20 + s * 6, top: 60, right: 20 + e * 6, bottom: 80 },
    ])
  );
  doc.body.appendChild(p);

  let confirmedCount = 0;
  let cancelReason = null;

  const editor = annotationEditor.createAnnotationEditor({
    document: doc,
    window: win,
    onConfirm() {
      confirmedCount += 1;
    },
    onCancel(info) {
      cancelReason = info.reason;
    },
  });

  const shadow = editor.host._closedShadow;
  const blackoutBtn = shadow.findByDataPart('tool-blackout');
  const highlightBtn = shadow.findByDataPart('tool-highlight');
  const blurBtn = shadow.findByDataPart('tool-pixelate');
  const autoMaskBtn = shadow.findByDataPart('auto-mask-pii');
  const undoBtn = shadow.findByDataPart('undo-button');
  const clearBtn = shadow.findByDataPart('clear-button');
  const cancelBtn = shadow.findByDataPart('cancel-button');

  // Focusing toolbar buttons inside closed shadow retargets ev.target to host.
  blackoutBtn.focus();
  assert.equal(shadow.activeElement, blackoutBtn);
  assert.equal(doc.activeElement, editor.host);
  doc.dispatch('keydown', { key: 'Enter', target: editor.host });
  assert.equal(editor.getTool(), 'blackout');
  assert.equal(confirmedCount, 0);

  highlightBtn.focus();
  doc.dispatch('keydown', { key: 'Enter', target: editor.host });
  assert.equal(editor.getTool(), 'highlight');
  assert.equal(confirmedCount, 0);

  blurBtn.focus();
  doc.dispatch('keydown', { key: 'Enter', target: editor.host });
  assert.equal(editor.getTool(), 'pixelate');
  assert.equal(confirmedCount, 0);

  autoMaskBtn.focus();
  doc.dispatch('keydown', { key: 'Enter', target: editor.host });
  assert.equal(editor.getAnnotations().length, 1);
  assert.equal(confirmedCount, 0);

  undoBtn.focus();
  doc.dispatch('keydown', { key: 'Enter', target: editor.host });
  assert.equal(editor.getAnnotations().length, 0);
  assert.equal(confirmedCount, 0);

  autoMaskBtn.focus();
  doc.dispatch('keydown', { key: 'Enter', target: editor.host });
  assert.equal(editor.getAnnotations().length, 1);
  clearBtn.focus();
  doc.dispatch('keydown', { key: 'Enter', target: editor.host });
  assert.equal(editor.getAnnotations().length, 0);
  assert.equal(confirmedCount, 0);

  // Pressing Enter while Cancel button is focused MUST cancel, NOT confirm.
  cancelBtn.focus();
  assert.equal(shadow.activeElement, cancelBtn);
  doc.dispatch('keydown', { key: 'Enter', target: editor.host });
  assert.equal(confirmedCount, 0, 'Enter on focused Cancel must never confirm');
  assert.equal(cancelReason, 'button');
  assert.equal(editor.isActive(), false);
  assert.equal(doc.listenerCount, 0);

  const outcome = await editor.promise;
  assert.equal(outcome.status, 'cancelled');
  assert.equal(outcome.reason, 'button');
});

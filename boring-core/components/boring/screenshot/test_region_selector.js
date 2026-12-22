// Copyright 2026 boring. BSD style license.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const regionSelector = require('./region_selector.js');

// Lightweight, zero-dependency DOM & event target stub that tracks every
// attached/removed listener and every DOM node to prove 100% clean teardown.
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
    // Copy list because handlers may unregister listeners during confirm/cancel.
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

class MockElement extends MockEventTarget {
  constructor(tagName, ownerDocument) {
    super();
    this.tagName = String(tagName).toUpperCase();
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.childNodes = [];
    this.attributes = new Map();
    this.style = {};
    this.textContent = '';
    this.focused = false;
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
    if (this.ownerDocument) {
      this.ownerDocument.activeElement = this;
    }
  }

  findByDataPart(part) {
    if (this.getAttribute('data-part') === part) {
      return this;
    }
    for (const child of this.childNodes) {
      const hit = child.findByDataPart(part);
      if (hit) {
        return hit;
      }
    }
    return null;
  }
}

function createMockEnvironment(opts = {}) {
  const width = opts.width ?? 1280;
  const height = opts.height ?? 720;
  const dpr = opts.devicePixelRatio ?? 1;

  const win = new MockEventTarget();
  win.innerWidth = width;
  win.innerHeight = height;
  win.devicePixelRatio = dpr;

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

  return { doc, win, initialFocus };
}

test('source invariants: zero em dashes, zero external assets, isolated-world safe', () => {
  const srcPath = path.join(__dirname, 'region_selector.js');
  const src = fs.readFileSync(srcPath, 'utf8');

  assert.equal(
    src.includes(String.fromCharCode(0x2014)),
    false,
    'em dash found in region_selector.js'
  );
  assert.equal(src.toLowerCase().includes('&' + 'mdash;'), false);
  assert.equal(/\bhttps?:\/\//i.test(src), false, 'external URL found');
  assert.equal(/\bfetch\s*\(/i.test(src), false, 'network fetch found');
  assert.equal(/\bXMLHttpRequest\b/i.test(src), false, 'XHR found');

  // Evaluating inside a clean VM sandbox must leak zero properties onto globalThis.
  const sandbox = { window: {}, document: {} };
  vm.createContext(sandbox);
  const exported = vm.runInContext(src, sandbox);
  assert.equal(typeof exported.createRegionSelector, 'function');
  assert.deepEqual(Object.keys(sandbox.window), []);
  assert.deepEqual(Object.keys(sandbox.document), []);
});

test('normal mouse drag + Enter confirms normalized rect and cleans up DOM/listeners BEFORE callback', async () => {
  const { doc, win, initialFocus } = createMockEnvironment({
    width: 1280,
    height: 720,
    devicePixelRatio: 1.5,
  });

  let confirmedDuringCleanDom = false;
  let confirmedPayload = null;
  const changes = [];

  const selector = regionSelector.createRegionSelector({
    document: doc,
    window: win,
    onChange(sel) {
      changes.push(sel);
    },
    onConfirm(sel) {
      // Overlay MUST already be detached when onConfirm fires so CopyFromSurface
      // does not capture the overlay UI.
      const overlayStillMounted = doc.documentElement.childNodes.some(
        (n) => n.getAttribute(regionSelector.OVERLAY_ATTR) === 'true'
      );
      confirmedDuringCleanDom = !overlayStillMounted;
      confirmedPayload = sel;
    },
  });

  assert.equal(selector.isActive(), true);
  assert.equal(selector.overlay.getAttribute('role'), 'dialog');
  assert.equal(selector.overlay.getAttribute('aria-modal'), 'true');
  assert.equal(selector.overlay.focused, true);

  const readout = selector.overlay.findByDataPart('readout');
  const live = selector.overlay.findByDataPart('live-region');
  assert.ok(readout, 'readout element must exist');
  assert.ok(live, 'aria-live region must exist');
  assert.equal(live.getAttribute('role'), 'status');
  assert.equal(live.getAttribute('aria-live'), 'polite');

  // Drag from (100, 80) to (420, 260) -> 320 x 180 DIP (480 x 270 px @ 150%).
  const downEv = selector.overlay.dispatch('mousedown', { button: 0, clientX: 100, clientY: 80 });
  assert.equal(downEv.defaultPrevented, true);
  assert.equal(downEv.propagationStopped, true);

  doc.dispatch('mousemove', { clientX: 420, clientY: 260 });
  doc.dispatch('mouseup', { clientX: 420, clientY: 260 });

  assert.ok(changes.length >= 2);
  assert.match(readout.textContent, /320 x 180/);
  assert.match(readout.textContent, /480 x 270 px @ 150%/);

  const box = selector.overlay.findByDataPart('selection-box');
  assert.equal(box.style.display, 'block');
  assert.equal(box.style.left, '100px');
  assert.equal(box.style.top, '80px');
  assert.equal(box.style.width, '320px');
  assert.equal(box.style.height, '180px');

  const keyEv = doc.dispatch('keydown', { key: 'Enter' });
  assert.equal(keyEv.defaultPrevented, true);
  assert.equal(confirmedDuringCleanDom, true, 'overlay must be removed before onConfirm');
  assert.deepEqual(confirmedPayload, {
    x: 100,
    y: 80,
    width: 320,
    height: 180,
    viewportWidth: 1280,
    viewportHeight: 720,
    devicePixelRatio: 1.5,
    physicalWidth: 480,
    physicalHeight: 270,
  });

  const resolved = await selector.promise;
  assert.equal(resolved.status, 'confirmed');
  assert.deepEqual(resolved.selection, confirmedPayload);

  // Zero leaked DOM nodes or event listeners; focus restored.
  assert.equal(selector.isActive(), false);
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);
  assert.equal(selector.overlay.listenerCount, 0);
  assert.equal(doc.activeElement, initialFocus);
});

test('inverted and out-of-bounds pointer drag normalizes and clamps strictly to viewport', async () => {
  const { doc, win } = createMockEnvironment({
    width: 800,
    height: 600,
    devicePixelRatio: 2,
  });

  const selector = regionSelector.createRegionSelector({
    document: doc,
    window: win,
  });

  // Start outside bottom-right (950, 720), drag inverted to negative (-40, -25).
  selector.overlay.dispatch('pointerdown', {
    button: 0,
    pointerId: 7,
    clientX: 950,
    clientY: 720,
  });
  doc.dispatch('pointermove', { pointerId: 7, clientX: -40, clientY: -25 });
  doc.dispatch('pointerup', { pointerId: 7, clientX: -40, clientY: -25 });

  assert.deepEqual(selector.getSelection(), {
    x: 0,
    y: 0,
    width: 800,
    height: 600,
    viewportWidth: 800,
    viewportHeight: 600,
    devicePixelRatio: 2,
    physicalWidth: 1600,
    physicalHeight: 1200,
  });

  // Second inverted drag inside viewport: (500, 400) -> (200, 150).
  selector.overlay.dispatch('pointerdown', {
    button: 0,
    pointerId: 8,
    clientX: 500,
    clientY: 400,
  });
  doc.dispatch('pointermove', { pointerId: 8, clientX: 200, clientY: 150 });
  doc.dispatch('pointerup', { pointerId: 8, clientX: 200, clientY: 150 });

  assert.deepEqual(selector.getSelection(), {
    x: 200,
    y: 150,
    width: 300,
    height: 250,
    viewportWidth: 800,
    viewportHeight: 600,
    devicePixelRatio: 2,
    physicalWidth: 600,
    physicalHeight: 500,
  });

  selector.confirm();
  const res = await selector.promise;
  assert.equal(res.status, 'confirmed');
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);
});

test('keyboard-only flow: arrow nudge (1px), Shift+Arrow (10px), Alt+Arrow resize, clamping, Enter confirm', async () => {
  const { doc, win } = createMockEnvironment({
    width: 500,
    height: 400,
    devicePixelRatio: 1.25,
  });

  const selector = regionSelector.createRegionSelector({
    document: doc,
    window: win,
  });

  // Pressing ArrowRight with no selection creates centered 320x200 box at (90, 100),
  // then nudges right by 1px to (91, 100).
  doc.dispatch('keydown', { key: 'ArrowRight' });
  let sel = selector.getSelection();
  assert.equal(sel.x, 91);
  assert.equal(sel.y, 100);
  assert.equal(sel.width, 320);
  assert.equal(sel.height, 200);

  // Shift+ArrowDown nudges down by 10px to (91, 110).
  doc.dispatch('keydown', { key: 'ArrowDown', shiftKey: true });
  sel = selector.getSelection();
  assert.equal(sel.x, 91);
  assert.equal(sel.y, 110);

  // Nudge repeatedly past left/top edge -> clamps at 0 without shrinking width/height.
  for (let i = 0; i < 20; i++) {
    doc.dispatch('keydown', { key: 'ArrowLeft', shiftKey: true });
    doc.dispatch('keydown', { key: 'ArrowUp', shiftKey: true });
  }
  sel = selector.getSelection();
  assert.equal(sel.x, 0);
  assert.equal(sel.y, 0);
  assert.equal(sel.width, 320);
  assert.equal(sel.height, 200);

  // Alt+Shift+ArrowRight resizes width +10, Alt+ArrowDown resizes height +1.
  doc.dispatch('keydown', { key: 'ArrowRight', altKey: true, shiftKey: true });
  doc.dispatch('keydown', { key: 'ArrowDown', altKey: true });
  sel = selector.getSelection();
  assert.equal(sel.width, 330);
  assert.equal(sel.height, 201);
  assert.equal(sel.physicalWidth, 413); // Math.round(330 * 1.25) = 413
  assert.equal(sel.physicalHeight, 251); // Math.round(201 * 1.25) = 251

  // Confirm with Enter.
  doc.dispatch('keydown', { key: 'Enter' });
  const outcome = await selector.promise;
  assert.equal(outcome.status, 'confirmed');
  assert.equal(outcome.selection.width, 330);
  assert.equal(outcome.selection.height, 201);
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);
});

test('Escape cancels cleanly with zero leaked DOM nodes or listeners and idempotent teardown', async () => {
  const { doc, win } = createMockEnvironment({ width: 1024, height: 768 });
  let cancelCount = 0;
  let cancelReason = null;

  const selector = regionSelector.createRegionSelector({
    document: doc,
    window: win,
    onCancel(info) {
      cancelCount += 1;
      cancelReason = info.reason;
    },
  });

  // Start a drag and hit Escape mid-drag.
  selector.overlay.dispatch('mousedown', { button: 0, clientX: 50, clientY: 50 });
  doc.dispatch('mousemove', { clientX: 250, clientY: 200 });
  const escEv = doc.dispatch('keydown', { key: 'Escape' });

  assert.equal(escEv.defaultPrevented, true);
  assert.equal(cancelCount, 1);
  assert.equal(cancelReason, 'escape');
  assert.equal(selector.isActive(), false);

  const hasOverlayNode = doc.documentElement.childNodes.some(
    (n) => n.getAttribute(regionSelector.OVERLAY_ATTR) === 'true'
  );
  assert.equal(hasOverlayNode, false);
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);
  assert.equal(selector.overlay.listenerCount, 0);

  // Calling cancel/destroy/confirm again must be safe no-ops.
  assert.equal(selector.cancel('again'), false);
  assert.equal(selector.destroy('again'), false);
  assert.equal(selector.confirm(), false);
  assert.equal(cancelCount, 1);

  const outcome = await selector.promise;
  assert.equal(outcome.status, 'cancelled');
  assert.equal(outcome.reason, 'escape');
});

test('empty click without drag does not confirm on Enter, and action buttons work cleanly', async () => {
  const { doc, win } = createMockEnvironment({ width: 1000, height: 800 });
  let confirmed = 0;
  let cancelled = 0;

  const selector = regionSelector.createRegionSelector({
    document: doc,
    window: win,
    minSide: 4,
    onConfirm() {
      confirmed += 1;
    },
    onCancel() {
      cancelled += 1;
    },
  });

  // Zero-area click (2px drag < minSide=4).
  selector.overlay.dispatch('mousedown', { button: 0, clientX: 100, clientY: 100 });
  doc.dispatch('mouseup', { clientX: 102, clientY: 101 });
  assert.equal(selector.getSelection(), null);

  // Enter with no valid selection must NOT close or confirm.
  doc.dispatch('keydown', { key: 'Enter' });
  assert.equal(selector.isActive(), true);
  assert.equal(confirmed, 0);

  // Valid drag then click Cancel button.
  selector.overlay.dispatch('mousedown', { button: 0, clientX: 100, clientY: 100 });
  doc.dispatch('mouseup', { clientX: 250, clientY: 220 });
  const cancelBtn = selector.overlay.findByDataPart('cancel-button');
  cancelBtn.dispatch('click');

  assert.equal(selector.isActive(), false);
  assert.equal(cancelled, 1);
  assert.equal(doc.listenerCount, 0);
});

test('single-instance guard cleanly replaces prior active overlay on same document', async () => {
  const { doc, win } = createMockEnvironment({ width: 1200, height: 800 });
  const first = regionSelector.createRegionSelector({ document: doc, window: win });
  const second = regionSelector.createRegionSelector({ document: doc, window: win });

  assert.equal(first.isActive(), false);
  assert.equal(second.isActive(), true);

  const overlays = doc.documentElement.childNodes.filter(
    (n) => n.getAttribute(regionSelector.OVERLAY_ATTR) === 'true'
  );
  assert.equal(overlays.length, 1);

  const firstRes = await first.promise;
  assert.equal(firstRes.status, 'cancelled');
  assert.equal(firstRes.reason, 'replaced');

  second.cancel('done');
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);
});

test('pointercancel resets active drag cleanly without stranding overlay or listeners', async () => {
  const { doc, win } = createMockEnvironment({ width: 1000, height: 700 });
  const selector = regionSelector.createRegionSelector({ document: doc, window: win });

  selector.overlay.dispatch('pointerdown', {
    button: 0,
    pointerId: 12,
    clientX: 40,
    clientY: 40,
  });
  doc.dispatch('pointermove', { pointerId: 12, clientX: 240, clientY: 190 });
  doc.dispatch('pointercancel', { pointerId: 12 });

  // Overlay remains active and ready for a fresh mouse drag or Escape cancel.
  assert.equal(selector.isActive(), true);
  selector.overlay.dispatch('mousedown', { button: 0, clientX: 10, clientY: 20 });
  doc.dispatch('mouseup', { clientX: 110, clientY: 120 });
  assert.deepEqual(selector.getSelection(), {
    x: 10,
    y: 20,
    width: 100,
    height: 100,
    viewportWidth: 1000,
    viewportHeight: 700,
    devicePixelRatio: 1,
    physicalWidth: 100,
    physicalHeight: 100,
  });

  doc.dispatch('keydown', { key: 'Escape' });
  const res = await selector.promise;
  assert.equal(res.status, 'cancelled');
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);
});

test('pressing Enter while Cancel button is focused cancels instead of confirming', async () => {
  const { doc, win } = createMockEnvironment({ width: 1000, height: 700 });
  let confirmed = 0;
  let cancelReason = null;

  const selector = regionSelector.createRegionSelector({
    document: doc,
    window: win,
    onConfirm() {
      confirmed += 1;
    },
    onCancel(info) {
      cancelReason = info.reason;
    },
  });

  // Draw a valid selection so both Confirm and Cancel buttons are visible.
  selector.overlay.dispatch('mousedown', { button: 0, clientX: 50, clientY: 60 });
  doc.dispatch('mouseup', { clientX: 350, clientY: 260 });
  assert.ok(selector.getSelection());

  // Keyboard user tabs focus onto Cancel button and presses Enter.
  const cancelBtn = selector.overlay.findByDataPart('cancel-button');
  assert.ok(cancelBtn, 'cancel button must exist');
  cancelBtn.focus();
  assert.equal(doc.activeElement, cancelBtn);

  const keyEv = doc.dispatch('keydown', { key: 'Enter', target: cancelBtn });
  assert.equal(keyEv.defaultPrevented, true);
  assert.equal(confirmed, 0, 'Enter on focused Cancel button must not confirm');
  assert.equal(cancelReason, 'button');
  assert.equal(selector.isActive(), false);
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);

  const outcome = await selector.promise;
  assert.equal(outcome.status, 'cancelled');
  assert.equal(outcome.reason, 'button');
});

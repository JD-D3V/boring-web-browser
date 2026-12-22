// Copyright 2026 boring. BSD style license.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const helper = require('./high_contrast_helper.js');

// Zero-dependency DOM & EventTarget mock for isolated Node.js testing.
class MockEventTarget {
  constructor() {
    this._listeners = [];
  }

  addEventListener(type, handler, options) {
    this._listeners.push({
      type,
      handler,
      capture: Boolean(options),
    });
  }

  removeEventListener(type, handler, options) {
    const capture = Boolean(options);
    const idx = this._listeners.findIndex(
      (l) => l.type === type && l.handler === handler && l.capture === capture
    );
    if (idx >= 0) {
      this._listeners.splice(idx, 1);
    }
  }

  dispatch(type, eventObj = {}) {
    let defaultPrevented = false;
    let propagationStopped = false;
    const ev = Object.assign(
      {
        type,
        target: this,
        preventDefault() {
          defaultPrevented = true;
        },
        stopPropagation() {
          propagationStopped = true;
        },
        get defaultPrevented() {
          return defaultPrevented;
        },
        get propagationStopped() {
          return propagationStopped;
        },
      },
      eventObj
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
    this.hidden = false;
    this.disabled = false;
    this.open = false;
    this.id = '';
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
    } else if (key === 'hidden') {
      this.hidden = true;
    } else if (key === 'disabled') {
      this.disabled = true;
    } else if (key === 'open') {
      this.open = true;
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
    } else if (key === 'disabled') {
      this.disabled = false;
    } else if (key === 'open') {
      this.open = false;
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

  focus() {
    const prev = this.ownerDocument.activeElement;
    if (prev && prev !== this) {
      prev.dispatch('blur');
    }
    this.ownerDocument.activeElement = this;
    this.dispatch('focus');
  }
}

class MockDocument extends MockEventTarget {
  constructor(opts = {}) {
    super();
    this.defaultView = opts.window || new MockEventTarget();
    this.documentElement = new MockElement('html', this);
    this.head = new MockElement('head', this);
    this.body = new MockElement('body', this);
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
    this.activeElement = this.body;
  }

  createElement(tag) {
    return new MockElement(tag, this);
  }
}

function createManualScheduler() {
  let nextId = 1;
  const tasks = new Map();
  return {
    schedule(fn) {
      const id = nextId++;
      tasks.set(id, fn);
      return id;
    },
    cancel(id) {
      tasks.delete(id);
    },
    flush() {
      const pending = Array.from(tasks.entries());
      tasks.clear();
      for (const [, fn] of pending) {
        fn();
      }
    },
    get pendingCount() {
      return tasks.size;
    },
  };
}

test('source invariants: zero em dashes, zero external assets/network, isolated-world safe', () => {
  const src = fs.readFileSync(
    path.join(__dirname, 'high_contrast_helper.js'),
    'utf8'
  );
  assert.equal(src.includes(String.fromCharCode(0x2014)), false);
  assert.equal(src.toLowerCase().includes('&' + 'mdash;'), false);
  assert.equal(/\bhttps?:\/\//i.test(src), false, 'unexpected URL literal');
  assert.equal(/@import\b/i.test(src), false, 'unexpected @import');
  assert.equal(/\burl\s*\(/i.test(src), false, 'unexpected CSS url()');
  assert.equal(/\bfetch\s*\(/i.test(src), false, 'unexpected fetch()');
  assert.equal(/\bXMLHttpRequest\b/i.test(src), false, 'unexpected XHR');
  assert.equal(/\bWebSocket\b/i.test(src), false, 'unexpected WebSocket');

  // Running inside a clean VM sandbox must leak zero globals onto window or document.
  const sandbox = { window: {}, document: {} };
  vm.createContext(sandbox);
  const exported = vm.runInContext(src, sandbox);
  assert.equal(typeof exported, 'object');
  assert.equal(typeof exported.attachAccessibilityHelper, 'function');
  assert.deepEqual(Object.keys(sandbox.window), []);
  assert.deepEqual(Object.keys(sandbox.document), []);
});

test('stylesheet injection and removal never clobber existing page styles', () => {
  const doc = new MockDocument();
  const pageStyle = new MockElement('style', doc, { id: 'site-theme' }, 'body { color: navy; }');
  const pageLink = new MockElement('link', doc, { rel: 'stylesheet', id: 'site-link' });
  doc.head.appendChild(pageStyle);
  doc.head.appendChild(pageLink);

  const ctrl = helper.attachAccessibilityHelper(doc, { window: doc.defaultView });
  assert.equal(ctrl.getState().hasStyleElement, false);
  assert.equal(doc.head.childNodes.length, 2);

  // Apply focus ring + reduced motion + link underlines.
  const css = ctrl.applyStyles({
    alwaysShowFocusRing: true,
    forceReducedMotion: true,
    underlineAllLinks: true,
    highLegibilityFont: true,
    minFontSizePx: 16,
  });
  assert.equal(ctrl.getState().hasStyleElement, true);
  assert.equal(doc.head.childNodes.length, 3);
  assert.ok(css.includes(':focus-visible'));
  assert.ok(css.includes('outline: 3px solid var(--boring-a11y-focus-ring) !important;'));
  assert.ok(css.includes('animation-duration: 0.001ms !important;'));
  assert.ok(css.includes('scroll-behavior: auto !important;'));
  assert.ok(css.includes('text-decoration-line: underline !important;'));
  assert.ok(css.includes('"Atkinson Hyperlegible"'));
  assert.ok(css.includes('--boring-a11y-min-font-size: 16px;'));
  assert.equal(css.includes('http://'), false);
  assert.equal(css.includes('https://'), false);
  assert.equal(css.includes('@import'), false);
  assert.equal(css.includes('url('), false);

  // Page's own <style> and <link> remain 100% untouched.
  assert.equal(doc.head.childNodes[0], pageStyle);
  assert.equal(pageStyle.textContent, 'body { color: navy; }');
  assert.equal(doc.head.childNodes[1], pageLink);

  // Re-applying updates the dedicated <style> node in place (never duplicates).
  ctrl.applyStyles({ alwaysShowFocusRing: true, forceReducedMotion: false });
  assert.equal(doc.head.childNodes.length, 3);
  assert.equal(
    doc.head.childNodes[2].textContent.includes('animation-duration'),
    false
  );

  // Removing styles removes ONLY our dedicated <style> element.
  ctrl.removeStyles();
  assert.equal(ctrl.getState().hasStyleElement, false);
  assert.equal(doc.head.childNodes.length, 2);
  assert.equal(doc.head.childNodes[0], pageStyle);
  assert.equal(pageStyle.textContent, 'body { color: navy; }');

  // Applying Standard preset keeps style element removed.
  const std = ctrl.applyPreset('standard');
  assert.equal(std.preset, 'standard');
  assert.equal(ctrl.getState().hasStyleElement, false);
  assert.equal(ctrl.getState().lastAnnouncement, 'Comfort preset reset to Standard.');

  ctrl.detach();
});

test('single-element focus trap detection and Alt+Escape move focus to main landmark', () => {
  const sched = createManualScheduler();
  const win = new MockEventTarget();
  const doc = new MockDocument({ window: win });

  const mainEl = new MockElement('main', doc, { id: 'primary-main' });
  const trapDiv = new MockElement('div', doc, { id: 'stuck-widget' });
  const stuckInput = new MockElement('input', doc, { type: 'text', id: 'stuck-input' });
  trapDiv.appendChild(stuckInput);
  doc.body.appendChild(mainEl);
  doc.body.appendChild(trapDiv);

  const trapEvents = [];
  const escapeEvents = [];
  const ctrl = helper.attachAccessibilityHelper(doc, {
    window: win,
    scheduleCheck: sched.schedule,
    cancelCheck: sched.cancel,
    onTrapDetected: (t) => trapEvents.push(t),
    onEscape: (e) => escapeEvents.push(e),
  });

  // Focus starts on stuckInput; broken widget prevents Tab from moving focus.
  stuckInput.focus();
  assert.equal(doc.activeElement, stuckInput);

  doc.dispatch('keydown', { key: 'Tab', shiftKey: false });
  sched.flush();
  assert.equal(ctrl.getState().trap.trapped, false);
  assert.equal(ctrl.getState().stuckSingleCount, 1);

  // Second consecutive Tab stuck on same element -> single_element trap detected!
  doc.dispatch('keydown', { key: 'Tab', shiftKey: false });
  sched.flush();
  assert.equal(ctrl.getState().trap.trapped, true);
  assert.equal(ctrl.getState().trap.kind, 'single_element');
  assert.equal(ctrl.getState().trap.element, stuckInput);
  assert.equal(trapEvents.length, 1);
  assert.ok(ctrl.getState().lastAnnouncement.includes('Alt+Escape'));

  // Press Alt+Escape -> escapes cleanly to <main>, adds temporary tabindex="-1",
  // and announces destination in plain language.
  const escEv = doc.dispatch('keydown', { key: 'Escape', altKey: true });
  assert.equal(escEv.defaultPrevented, true);
  assert.equal(escEv.propagationStopped, true);
  assert.equal(doc.activeElement, mainEl);
  assert.equal(mainEl.getAttribute('tabindex'), '-1');
  assert.equal(mainEl.getAttribute(helper.TEMP_TABINDEX_ATTR), 'true');
  assert.equal(ctrl.getState().trap.trapped, false);
  assert.equal(escapeEvents.length, 1);
  assert.equal(escapeEvents[0].trigger, 'alt_escape');
  assert.equal(escapeEvents[0].destinationLabel, 'main content');
  assert.equal(
    ctrl.getState().lastAnnouncement,
    'Escaped keyboard focus trap. Focus moved to main content.'
  );

  // Moving focus away from mainEl removes the temporary tabindex cleanly.
  const otherBtn = new MockElement('button', doc, { id: 'next-btn' }, 'Next');
  mainEl.appendChild(otherBtn);
  otherBtn.focus();
  assert.equal(mainEl.getAttribute('tabindex'), null);
  assert.equal(mainEl.getAttribute(helper.TEMP_TABINDEX_ATTR), null);

  ctrl.detach();
});

test('non-dialog container loop detection and double-Escape escape while ignoring legitimate modal dialogs', () => {
  const sched = createManualScheduler();
  let fakeNow = 1000;
  const win = new MockEventTarget();
  const doc = new MockDocument({ window: win });

  const navEl = new MockElement('nav', doc, { id: 'site-nav' });
  const navLink = new MockElement('a', doc, { href: '#home' }, 'Home');
  navEl.appendChild(navLink);

  // Non-dialog widget container trapping focus between two buttons.
  const banner = new MockElement('div', doc, { id: 'sticky-banner' });
  const btnA = new MockElement('button', doc, { id: 'btn-a' }, 'Accept');
  const btnB = new MockElement('button', doc, { id: 'btn-b' }, 'Options');
  banner.appendChild(btnA);
  banner.appendChild(btnB);

  // Legitimate modal dialog (aria-modal="true") and native <dialog open> MUST NOT false-positive.
  const modal = new MockElement('div', doc, {
    role: 'dialog',
    'aria-modal': 'true',
    id: 'real-modal',
  });
  const mBtn1 = new MockElement('button', doc, { id: 'm1' }, 'Confirm');
  const mBtn2 = new MockElement('button', doc, { id: 'm2' }, 'Cancel');
  modal.appendChild(mBtn1);
  modal.appendChild(mBtn2);

  const nativeDialog = new MockElement('dialog', doc, { open: '', id: 'native-dialog' });
  const dBtn1 = new MockElement('button', doc, { id: 'd1' }, 'OK');
  const dBtn2 = new MockElement('button', doc, { id: 'd2' }, 'Close');
  nativeDialog.appendChild(dBtn1);
  nativeDialog.appendChild(dBtn2);

  // Non-modal role="dialog" (no aria-modal="true") 3-element container loop MUST be detected.
  const nonModalBox = new MockElement('div', doc, { role: 'dialog', id: 'non-modal-loop' });
  const nBtn1 = new MockElement('button', doc, { id: 'n1' }, 'One');
  const nBtn2 = new MockElement('button', doc, { id: 'n2' }, 'Two');
  const nBtn3 = new MockElement('button', doc, { id: 'n3' }, 'Three');
  nonModalBox.appendChild(nBtn1);
  nonModalBox.appendChild(nBtn2);
  nonModalBox.appendChild(nBtn3);

  doc.body.appendChild(navEl);
  doc.body.appendChild(banner);
  doc.body.appendChild(modal);
  doc.body.appendChild(nativeDialog);
  doc.body.appendChild(nonModalBox);

  const ctrl = helper.attachAccessibilityHelper(doc, {
    window: win,
    now: () => fakeNow,
    scheduleCheck: sched.schedule,
    cancelCheck: sched.cancel,
    doubleEscapeWindowMs: 500,
  });

  // 1a. Cycling inside legitimate aria-modal="true" dialog does NOT trigger trap detection.
  mBtn1.focus();
  for (let i = 0; i < 6; i++) {
    doc.dispatch('keydown', { key: 'Tab', shiftKey: false });
    (i % 2 === 0 ? mBtn2 : mBtn1).focus();
    sched.flush();
  }
  assert.equal(ctrl.getState().trap.trapped, false);

  // 1b. Cycling inside native <dialog open> also does NOT trigger trap detection.
  dBtn1.focus();
  for (let i = 0; i < 6; i++) {
    doc.dispatch('keydown', { key: 'Tab', shiftKey: false });
    (i % 2 === 0 ? dBtn2 : dBtn1).focus();
    sched.flush();
  }
  assert.equal(ctrl.getState().trap.trapped, false);

  // 1c. 3-element loop inside non-modal role="dialog" (missing aria-modal) IS detected.
  nBtn1.focus();
  for (const nextEl of [nBtn2, nBtn3, nBtn1, nBtn2, nBtn3]) {
    doc.dispatch('keydown', { key: 'Tab', shiftKey: false });
    nextEl.focus();
    sched.flush();
  }
  assert.equal(ctrl.getState().trap.trapped, true);
  assert.equal(ctrl.getState().trap.kind, 'container_loop');
  assert.equal(ctrl.getState().trap.container, nonModalBox);
  ctrl.escapeFocusTrap({ trigger: 'alt_escape' });
  assert.equal(doc.activeElement, navEl);

  // 2. Cycling inside non-dialog banner (Shift+Tab loop) triggers container_loop detection.
  btnA.focus();
  doc.dispatch('keydown', { key: 'Tab', shiftKey: true });
  btnB.focus();
  sched.flush();
  doc.dispatch('keydown', { key: 'Tab', shiftKey: true });
  btnA.focus();
  sched.flush();
  doc.dispatch('keydown', { key: 'Tab', shiftKey: true });
  btnB.focus();
  sched.flush();

  assert.equal(ctrl.getState().trap.trapped, true);
  assert.equal(ctrl.getState().trap.kind, 'container_loop');
  assert.equal(ctrl.getState().trap.container, banner);

  // 3. Two Escape presses too far apart (700ms > 500ms) do NOT escape.
  doc.dispatch('keydown', { key: 'Escape' });
  fakeNow += 700;
  doc.dispatch('keydown', { key: 'Escape' });
  assert.equal(doc.activeElement, btnB);
  assert.equal(ctrl.getState().trap.trapped, true);

  // 4. Second Escape within 300ms (<= 500ms) escapes safely to <nav> landmark!
  fakeNow += 300;
  const secondEsc = doc.dispatch('keydown', { key: 'Escape' });
  assert.equal(secondEsc.defaultPrevented, true);
  assert.equal(doc.activeElement, navEl);
  assert.equal(ctrl.getState().trap.trapped, false);
  assert.equal(
    ctrl.getState().lastAnnouncement,
    'Escaped keyboard focus trap. Focus moved to navigation landmark.'
  );

  ctrl.detach();
});

test('escape falls back cleanly to top of page when no landmarks or outside controls exist', () => {
  const doc = new MockDocument();
  const soloBtn = new MockElement('button', doc, { id: 'solo' }, 'Solo');
  doc.body.appendChild(soloBtn);

  const ctrl = helper.attachAccessibilityHelper(doc, { window: doc.defaultView });
  soloBtn.focus();

  const res = ctrl.escapeFocusTrap({ trigger: 'alt_escape' });
  assert.equal(res.escaped, true);
  assert.equal(res.target, doc.body);
  assert.equal(doc.activeElement, doc.body);
  assert.equal(res.destinationLabel, 'top of page');
  assert.equal(
    res.announcement,
    'Escaped keyboard focus trap. Focus moved to top of page.'
  );

  ctrl.detach();
  // Temporary tabindex on body MUST be restored on detach().
  assert.equal(doc.body.getAttribute('tabindex'), null);
  assert.equal(doc.body.getAttribute(helper.TEMP_TABINDEX_ATTR), null);
});

test('plain-language ARIA live announcements for presets and zoom changes', () => {
  const doc = new MockDocument();
  const announcements = [];
  const ctrl = helper.attachAccessibilityHelper(doc, {
    window: doc.defaultView,
    onAnnounce: (msg) => announcements.push(msg),
  });

  ctrl.applyPreset('large_print');
  ctrl.applyPreset('calm_motion');
  ctrl.applyPreset('high_contrast_focus');
  ctrl.resetToStandard();
  ctrl.announceZoom(150, 'docs.example.invalid');
  ctrl.announceZoom(999);

  assert.equal(announcements.length, 6);
  assert.ok(announcements[0].includes('Large Print'));
  assert.ok(announcements[1].includes('Calm Motion'));
  assert.ok(announcements[2].includes('High-Contrast Focus'));
  assert.equal(announcements[3], 'Comfort preset reset to Standard.');
  assert.equal(announcements[4], 'Zoom set to 150% for docs.example.invalid.');
  assert.equal(announcements[5], 'Default zoom set to 300%.');

  for (const msg of announcements) {
    assert.equal(msg.includes(String.fromCharCode(0x2014)), false);
  }

  // Live region holds latest plain-language announcement using textContent.
  const liveNodes = doc.body.childNodes.filter(
    (n) => n.getAttribute && n.getAttribute(helper.LIVE_ATTR) === 'true'
  );
  assert.equal(liveNodes.length, 1);
  assert.equal(liveNodes[0].getAttribute('role'), 'status');
  assert.equal(liveNodes[0].getAttribute('aria-live'), 'polite');
  assert.equal(liveNodes[0].textContent, 'Default zoom set to 300%.');

  ctrl.detach();
});

test('100% listener, timer, and DOM teardown on detach(), re-attach, and pagehide unload', () => {
  const sched = createManualScheduler();
  const win = new MockEventTarget();
  const doc = new MockDocument({ window: win });
  const mainEl = new MockElement('main', doc, { id: 'main' });
  const btn = new MockElement('button', doc, { id: 'btn' }, 'Go');
  doc.body.appendChild(mainEl);
  doc.body.appendChild(btn);

  const ctrl1 = helper.attachAccessibilityHelper(doc, {
    window: win,
    scheduleCheck: sched.schedule,
    cancelCheck: sched.cancel,
    initialPreset: 'large_print',
  });
  ctrl1.announceZoom(125);
  btn.focus();
  doc.dispatch('keydown', { key: 'Tab' }); // queues pending timer
  assert.equal(sched.pendingCount, 1);
  assert.ok(doc.listenerCount > 0);
  assert.ok(win.listenerCount > 0);

  // Escape to <main> so a temporary tabindex + blur listener exist.
  ctrl1.escapeFocusTrap({ trigger: 'alt_escape' });
  assert.equal(mainEl.getAttribute('tabindex'), '-1');
  assert.ok(mainEl.listenerCount > 0);

  // Detach must clear 100% of listeners, timers, <style>, live region, and temp tabindex.
  ctrl1.detach();
  assert.equal(ctrl1.getState().detached, true);
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);
  assert.equal(mainEl.listenerCount, 0);
  assert.equal(sched.pendingCount, 0);
  assert.equal(mainEl.getAttribute('tabindex'), null);
  assert.equal(mainEl.getAttribute(helper.TEMP_TABINDEX_ATTR), null);
  assert.equal(
    doc.head.childNodes.filter((n) => n.hasAttribute(helper.STYLE_ATTR)).length,
    0
  );
  assert.equal(
    doc.body.childNodes.filter((n) => n.hasAttribute(helper.LIVE_ATTR)).length,
    0
  );

  // Calling detach() twice and calling methods post-detach are safe no-ops.
  ctrl1.detach();
  assert.equal(ctrl1.applyStyles({ alwaysShowFocusRing: true }), '');
  assert.equal(ctrl1.escapeFocusTrap().escaped, false);
  assert.equal(doc.head.childNodes.length, 0);

  // Re-attaching on same document tears down prior instance cleanly, and
  // window 'pagehide' tears down 100% automatically.
  const ctrl2 = helper.attachAccessibilityHelper(doc, {
    window: win,
    initialPreset: 'calm_motion',
  });
  const ctrl3 = helper.attachAccessibilityHelper(doc, {
    window: win,
    initialPreset: 'high_contrast_focus',
  });
  assert.equal(ctrl2.getState().detached, true);
  assert.equal(ctrl3.getState().detached, false);
  assert.equal(
    doc.head.childNodes.filter((n) => n.hasAttribute(helper.STYLE_ATTR)).length,
    1
  );

  win.dispatch('pagehide');
  assert.equal(ctrl3.getState().detached, true);
  assert.equal(doc.listenerCount, 0);
  assert.equal(win.listenerCount, 0);
  assert.equal(doc.head.childNodes.length, 0);
  assert.equal(
    doc.body.childNodes.filter((n) => n.hasAttribute(helper.LIVE_ATTR)).length,
    0
  );
});

// Copyright 2026 boring. BSD style license.

// Node.js burst-stress and regression tests for cosmetic_filters.js.
// Covers MutationObserver burst disconnect/re-observe, scanAll short-circuit,
// leaf-node childElementCount guard, permanent disconnect at MAX_SEEN_NAMES,
// and zero-adblock-regression hiding during and after DOM mutation bursts.
//
// Usage: node --test test_cosmetic_filters.js

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {test} = require('node:test');

const PROCEDURAL_SRC = fs.readFileSync(
    path.join(__dirname, 'procedural_filters.js'), 'utf8');
const COSMETIC_SRC = fs.readFileSync(
    path.join(__dirname, 'cosmetic_filters.js'), 'utf8');

function loadWithClock(clock) {
  const fakeDate = {now: () => clock.now};
  return new Function(
      'Date',
      PROCEDURAL_SRC + '\n' + COSMETIC_SRC +
      '\nreturn {proceduralFilters, startCosmeticFilters};')(fakeDate);
}

function createHarness({startNow = 1000} = {}) {
  const clock = {now: startNow};
  const {proceduralFilters, startCosmeticFilters} = loadWithClock(clock);

  let pendingRecords = [];
  const activeObservers = [];
  const observerStats = {
    observeCalls: 0,
    disconnectCalls: 0,
    callbackInvocations: 0,
    lastObserver: null,
  };
  const qsaStats = {
    totalCalls: 0,
    leafCalls: 0,
    containerCalls: 0,
  };

  function queueRecord(record) {
    if (activeObservers.length > 0 && record.target && record.target.isConnected) {
      pendingRecords.push(record);
    }
  }

  function parseCompound(text) {
    const parts = [];
    const re = /^(?:([a-zA-Z*][\w-]*)|#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:([\^*]?=)"?([^"\]]*)"?)?\])/;
    let rest = text;
    while (rest) {
      const m = re.exec(rest);
      if (!m) {
        throw new SyntaxError('unsupported selector: ' + text);
      }
      parts.push(m);
      rest = rest.slice(m[0].length);
    }
    return (el) => parts.every((m) => {
      if (m[1]) {
        return m[1] === '*' || el.tagName === m[1].toUpperCase();
      }
      if (m[2]) {
        return el.id === m[2];
      }
      if (m[3]) {
        return el.classList.contains(m[3]);
      }
      const value = el.getAttribute(m[4]);
      if (value === null) {
        return false;
      }
      if (!m[5]) {
        return true;
      }
      if (m[5] === '=') {
        return value === m[6];
      }
      if (m[5] === '^=') {
        return value.startsWith(m[6]);
      }
      return value.includes(m[6]);
    });
  }

  function parseSelector(text) {
    if (text.includes(',')) {
      const each = text.split(',').map((s) => parseSelector(s.trim()));
      return (el) => each.some((fn) => fn(el));
    }
    const fn = parseCompound(text.trim());
    return (el) => fn(el);
  }

  class ClassList {
    constructor(el) {
      this.el = el;
    }
    get names() {
      return (this.el.getAttribute('class') || '').split(/\s+/).filter(Boolean);
    }
    contains(name) {
      return this.names.includes(name);
    }
    remove(name) {
      this.el.setAttribute(
          'class', this.names.filter((c) => c !== name).join(' '));
    }
    [Symbol.iterator]() {
      return this.names[Symbol.iterator]();
    }
  }

  class Node {
    constructor(nodeType) {
      this.nodeType = nodeType;
      this.parentNode = null;
      this.childNodes = [];
    }
    get parentElement() {
      return this.parentNode && this.parentNode.nodeType === 1 ?
          this.parentNode : null;
    }
    get children() {
      return this.childNodes.filter((n) => n.nodeType === 1);
    }
    get childElementCount() {
      let count = 0;
      for (const n of this.childNodes) {
        if (n.nodeType === 1) {
          count++;
        }
      }
      return count;
    }
    get textContent() {
      return this.childNodes.map((n) => n.textContent).join('');
    }
    get isConnected() {
      let top = this;
      while (top.parentNode) {
        top = top.parentNode;
      }
      return top.nodeType === 9;
    }
    *descendants() {
      for (const child of this.childNodes) {
        if (child.nodeType === 1) {
          yield child;
          yield* child.descendants();
        }
      }
    }
    querySelectorAll(selector) {
      qsaStats.totalCalls++;
      if (this.childElementCount === 0) {
        qsaStats.leafCalls++;
      } else {
        qsaStats.containerCalls++;
      }
      const match = parseSelector(selector);
      const out = [];
      for (const el of this.descendants()) {
        if (match(el)) {
          out.push(el);
        }
      }
      return out;
    }
    appendChild(child) {
      child.parentNode = this;
      this.childNodes.push(child);
      queueRecord({type: 'childList', target: this, addedNodes: [child]});
      return child;
    }
    appendBatch(children) {
      for (const child of children) {
        child.parentNode = this;
        this.childNodes.push(child);
      }
      queueRecord({type: 'childList', target: this, addedNodes: children});
    }
  }

  class Text extends Node {
    constructor(text) {
      super(3);
      this.text = text;
    }
    get textContent() {
      return this.text;
    }
  }

  class Element extends Node {
    constructor(tag, attrs = {}) {
      super(1);
      this.tagName = tag.toUpperCase();
      this.attrMap = new Map(Object.entries(attrs));
      this.classList = new ClassList(this);
      this.style = {};
    }
    get id() {
      return this.getAttribute('id') || '';
    }
    get attributes() {
      return [...this.attrMap].map(([name, value]) => ({name, value}));
    }
    getAttribute(name) {
      return this.attrMap.has(name) ? this.attrMap.get(name) : null;
    }
    hasAttribute(name) {
      return this.attrMap.has(name);
    }
    setAttribute(name, value) {
      this.attrMap.set(name, String(value));
      if (name === 'class' || name === 'id') {
        queueRecord({type: 'attributes', target: this, attributeName: name});
      }
    }
    removeAttribute(name) {
      if (this.attrMap.delete(name) && (name === 'class' || name === 'id')) {
        queueRecord({type: 'attributes', target: this, attributeName: name});
      }
    }
    matches(selector) {
      return parseSelector(selector)(this);
    }
    remove() {
      if (this.parentNode) {
        const list = this.parentNode.childNodes;
        const idx = list.indexOf(this);
        if (idx !== -1) {
          list.splice(idx, 1);
        }
        this.parentNode = null;
      }
    }
  }

  class Document extends Node {
    constructor() {
      super(9);
    }
    get documentElement() {
      return this.children[0] || null;
    }
  }

  function h(tag, attrs, ...children) {
    const el = new Element(tag, attrs || {});
    for (const child of children) {
      if (typeof child === 'string') {
        el.appendChild(new Text(child));
      } else {
        el.appendChild(child);
      }
    }
    return el;
  }

  const timers = [];
  let nextTimerId = 1;
  const win = {
    location: {pathname: '/', search: ''},
    setTimeout(fn, delay) {
      const id = nextTimerId++;
      timers.push({id, at: clock.now + (delay || 0), delay: delay || 0, fn});
      return id;
    },
    MutationObserver: class {
      constructor(callback) {
        this.callback = callback;
        this.connected = false;
        observerStats.lastObserver = this;
      }
      observe(target, options) {
        observerStats.observeCalls++;
        this.lastTarget = target;
        this.lastOptions = options;
        if (!this.connected) {
          this.connected = true;
          activeObservers.push(this);
        }
      }
      disconnect() {
        observerStats.disconnectCalls++;
        this.connected = false;
        const idx = activeObservers.indexOf(this);
        if (idx !== -1) {
          activeObservers.splice(idx, 1);
        }
      }
    },
  };

  function deliverMutations() {
    const records = pendingRecords;
    pendingRecords = [];
    if (!records.length) {
      return 0;
    }
    const snapshot = activeObservers.slice();
    for (const obs of snapshot) {
      observerStats.callbackInvocations++;
      obs.callback(records);
    }
    return records.length;
  }

  function advanceTime(ms) {
    const target = clock.now + ms;
    while (true) {
      timers.sort((a, b) => a.at - b.at);
      if (!timers.length || timers[0].at > target) {
        break;
      }
      const next = timers.shift();
      clock.now = Math.max(clock.now, next.at);
      next.fn();
    }
    clock.now = target;
  }

  const body = h('body');
  const doc = new Document();
  doc.appendChild(h('html', null, body));
  pendingRecords = [];

  return {
    clock,
    doc,
    body,
    win,
    h,
    timers,
    activeObservers,
    observerStats,
    qsaStats,
    deliverMutations,
    advanceTime,
    proceduralFilters,
    startCosmeticFilters,
  };
}

test('burst of >= 16 records disconnects observer, re-observes within 100ms, and hides ads', () => {
  const env = createHarness();
  const sentClasses = new Set();
  const sentIds = new Set();
  const css = (arg) => ({type: 'css-selector', arg});
  const op = (type, arg) => ({type, arg});

  env.startCosmeticFilters(
      (classes, ids) => {
        for (const c of classes) sentClasses.add(c);
        for (const id of ids) sentIds.add(id);
      },
      {
        generic: true,
        filters: [
          {selector: [css('div'), op('has-text', 'Sponsored')], attr: 'bb-ad'},
        ],
      },
      env.doc,
      env.win);

  // Initial pass drains document_start scanAll.
  assert.equal(env.observerStats.observeCalls, 1);
  assert.equal(env.activeObservers.length, 1);
  env.advanceTime(0);
  assert.equal(env.activeObservers.length, 1);

  // Burst #1: 20 individual mutations (>= 16 records) in one turn.
  for (let i = 0; i < 20; i++) {
    env.body.appendChild(env.h('div', {class: `todo-item-${i}`}));
  }
  const delivered = env.deliverMutations();
  assert.equal(delivered, 20);

  // Observer MUST have disconnected immediately to restore Blink fast path.
  assert.equal(env.observerStats.disconnectCalls, 1);
  assert.equal(env.activeObservers.length, 0);
  assert.equal(env.timers.length, 1);
  assert.ok(env.timers[0].delay <= 100, `expected delay <= 100ms, got ${env.timers[0].delay}`);

  // Mutations happening WHILE disconnected produce zero MutationObserver callbacks,
  // including a newly inserted ad element and procedural sponsored card.
  const callbacksDuringBurstBefore = env.observerStats.callbackInvocations;
  const midBurstAd = env.body.appendChild(
      env.h('div', {class: 'ad-banner-mid', id: 'mid-ad-slot'}, 'Sponsored deal'));
  for (let i = 0; i < 50; i++) {
    env.body.appendChild(env.h('span', {class: `burst-leaf-${i}`}));
  }
  assert.equal(env.deliverMutations(), 0);
  assert.equal(env.observerStats.callbackInvocations, callbacksDuringBurstBefore);

  // Advance <= 100ms: run() drains the burst via full scan and re-attaches observer!
  env.advanceTime(100);
  assert.equal(env.observerStats.observeCalls, 2);
  assert.equal(env.activeObservers.length, 1);
  assert.ok(sentClasses.has('ad-banner-mid'), 'mid-burst ad class must be sent');
  assert.ok(sentIds.has('mid-ad-slot'), 'mid-burst ad id must be sent');
  assert.ok(midBurstAd.hasAttribute('bb-ad'), 'mid-burst procedural ad must be hidden');
  assert.ok(sentClasses.has('todo-item-19'));
  assert.ok(sentClasses.has('burst-leaf-49'));

  // Post-burst ad inserted AFTER re-observe MUST be caught and hidden!
  const postBurstAd = env.body.appendChild(
      env.h('div', {class: 'post-burst-ad', id: 'post-ad-1'}, 'Sponsored post'));
  assert.equal(env.deliverMutations(), 1);
  env.advanceTime(100);
  assert.ok(sentClasses.has('post-burst-ad'), 'post-burst ad class must be sent');
  assert.ok(sentIds.has('post-ad-1'), 'post-burst ad id must be sent');
  assert.ok(postBurstAd.hasAttribute('bb-ad'), 'post-burst procedural ad must be hidden');
});

test('burst of > 64 pending roots in < 16 records triggers disconnect and re-observe', () => {
  const env = createHarness();
  const sentClasses = new Set();

  env.startCosmeticFilters(
      (classes) => {
        for (const c of classes) sentClasses.add(c);
      },
      {generic: true, filters: []},
      env.doc,
      env.win);
  env.advanceTime(0);

  // Single mutation record carrying 70 added elements (> 64 pending threshold).
  const batch = [];
  for (let i = 0; i < 70; i++) {
    batch.push(env.h('li', {class: `row-${i}`}));
  }
  batch.push(env.h('div', {class: 'ad-unit-batch'}));
  env.body.appendBatch(batch);

  assert.equal(env.deliverMutations(), 1);
  assert.equal(env.observerStats.disconnectCalls, 1);
  assert.equal(env.activeObservers.length, 0);

  env.advanceTime(100);
  assert.equal(env.observerStats.observeCalls, 2);
  assert.equal(env.activeObservers.length, 1);
  assert.ok(sentClasses.has('ad-unit-batch'));
  assert.ok(sentClasses.has('row-69'));

  // Follow-up single ad insertion after re-observe is detected.
  env.body.appendChild(env.h('aside', {class: 'late-ad-box'}));
  assert.equal(env.deliverMutations(), 1);
  env.advanceTime(100);
  assert.ok(sentClasses.has('late-ad-box'));
});

test('callback short-circuits immediately when scanAll is already true', () => {
  const env = createHarness();
  const sentClasses = new Set();

  env.startCosmeticFilters(
      (classes) => {
        for (const c of classes) sentClasses.add(c);
      },
      {generic: true, filters: []},
      env.doc,
      env.win);

  // Before initial run(), scanAll is already true.
  // A 2-record batch should short-circuit without disconnecting; a 20-record
  // batch during initial load disconnects immediately to stay fast.
  env.body.appendChild(env.h('div', {class: 'early-a'}));
  env.body.appendChild(env.h('div', {class: 'early-b'}));
  env.deliverMutations();
  assert.equal(env.observerStats.disconnectCalls, 0);

  for (let i = 0; i < 18; i++) {
    env.body.appendChild(env.h('div', {class: `init-burst-${i}`}));
  }
  env.deliverMutations();
  assert.equal(env.observerStats.disconnectCalls, 1);
  assert.equal(env.activeObservers.length, 0);

  env.advanceTime(0);
  assert.equal(env.activeObservers.length, 1);
  assert.ok(sentClasses.has('early-a'));
  assert.ok(sentClasses.has('init-burst-17'));
});

test('noteSubtree skips querySelectorAll on leaf elements (childElementCount === 0)', () => {
  const env = createHarness();
  const sentClasses = new Set();
  const sentIds = new Set();

  env.startCosmeticFilters(
      (classes, ids) => {
        for (const c of classes) sentClasses.add(c);
        for (const id of ids) sentIds.add(id);
      },
      {generic: true, filters: []},
      env.doc,
      env.win);
  env.advanceTime(0);

  // Reset QSA counters after initial document_start scan.
  env.qsaStats.totalCalls = 0;
  env.qsaStats.leafCalls = 0;
  env.qsaStats.containerCalls = 0;

  // Insert 10 leaf elements (each has text child only -> childElementCount === 0)
  // and 1 container element with 2 child elements.
  for (let i = 0; i < 10; i++) {
    env.body.appendChild(env.h('span', {class: `leaf-cls-${i}`, id: `leaf-id-${i}`}, 'text'));
  }
  const box = env.h(
      'section',
      {class: 'container-cls'},
      env.h('div', {class: 'nested-ad', id: 'nested-id'}, 'inner'));
  env.body.appendChild(box);

  env.deliverMutations();
  env.advanceTime(100);

  assert.equal(env.qsaStats.leafCalls, 0, 'leaf nodes must NEVER call querySelectorAll');
  assert.equal(env.qsaStats.containerCalls, 1, 'only the container with child elements calls querySelectorAll');
  for (let i = 0; i < 10; i++) {
    assert.ok(sentClasses.has(`leaf-cls-${i}`));
    assert.ok(sentIds.has(`leaf-id-${i}`));
  }
  assert.ok(sentClasses.has('container-cls'));
  assert.ok(sentClasses.has('nested-ad'));
  assert.ok(sentIds.has('nested-id'));
});

test('permanently disconnects observer when seenClasses + seenIds > MAX_SEEN_NAMES and filters.length === 0', () => {
  const env = createHarness();
  let totalSent = 0;

  // Populate 20,050 unique classes on a single container before initial run().
  const container = env.h('div', {class: 'root-box'});
  for (let i = 0; i < 20050; i++) {
    container.appendChild(env.h('span', {class: `dyn-c-${i}`}));
  }
  env.body.appendChild(container);

  env.startCosmeticFilters(
      (classes, ids) => {
        totalSent += classes.length + ids.length;
      },
      {generic: true, filters: []},
      env.doc,
      env.win);

  env.advanceTime(0);
  assert.ok(totalSent > 20000);
  assert.equal(env.activeObservers.length, 0, 'observer must permanently disconnect past MAX_SEEN_NAMES');
  assert.equal(env.observerStats.disconnectCalls, 1);

  // Subsequent DOM mutations must NOT re-attach the observer.
  env.body.appendChild(env.h('div', {class: 'after-cap'}));
  assert.equal(env.deliverMutations(), 0);
  env.advanceTime(200);
  assert.equal(env.activeObservers.length, 0);
  assert.equal(env.observerStats.observeCalls, 1);
});

test('keeps observer active past MAX_SEEN_NAMES when procedural filters exist', () => {
  const env = createHarness();
  const css = (arg) => ({type: 'css-selector', arg});
  const op = (type, arg) => ({type, arg});

  const container = env.h('div', {class: 'root-box'});
  for (let i = 0; i < 20050; i++) {
    container.appendChild(env.h('span', {class: `dyn-p-${i}`}));
  }
  env.body.appendChild(container);

  env.startCosmeticFilters(
      () => {},
      {
        generic: true,
        filters: [
          {selector: [css('div'), op('has-text', 'Promoted')], attr: 'bb-promo'},
        ],
      },
      env.doc,
      env.win);

  env.advanceTime(0);
  assert.equal(env.activeObservers.length, 1, 'procedural filters must keep observer connected');

  const latePromo = env.body.appendChild(env.h('div', {class: 'late-card'}, 'Promoted item'));
  assert.equal(env.deliverMutations(), 1);
  env.advanceTime(100);
  assert.ok(latePromo.hasAttribute('bb-promo'));
});

test('6600-mutation DOM stress loop stays disconnected during burst and catches post-burst ads', () => {
  const env = createHarness();
  const sentClasses = new Set();

  env.startCosmeticFilters(
      (classes) => {
        for (const c of classes) sentClasses.add(c);
      },
      {generic: true, filters: []},
      env.doc,
      env.win);
  env.advanceTime(0);

  // Simulate runDomTodoRound: 300 batches x 22 mutations = 6,600 mutations
  // within a single 50ms frame burst, with an ad inserted mid-burst.
  const list = env.body.appendChild(env.h('ul', {class: 'todo-list'}));
  env.deliverMutations();

  for (let batch = 0; batch < 300; batch++) {
    for (let j = 0; j < 22; j++) {
      const idx = batch * 22 + j;
      list.appendChild(env.h('li', {class: idx % 2 === 0 ? 'todo-item' : 'todo-item done'}));
    }
    if (batch === 150) {
      env.body.appendChild(env.h('div', {class: 'injected-ad-mid-stress'}));
    }
    env.deliverMutations();
  }

  // Only the very first 22-record batch should have invoked the callback after
  // the list append; all remaining 299 batches ran with observer disconnected!
  assert.equal(env.observerStats.disconnectCalls, 1);
  assert.equal(env.activeObservers.length, 0);
  assert.ok(env.observerStats.callbackInvocations <= 3,
      `expected <= 3 callbacks during 6600-mutation burst, got ${env.observerStats.callbackInvocations}`);

  // Once the burst drains (100ms), full scan catches the mid-burst ad and re-observes.
  env.advanceTime(100);
  assert.equal(env.activeObservers.length, 1);
  assert.ok(sentClasses.has('injected-ad-mid-stress'));
  assert.ok(sentClasses.has('todo-item'));
  assert.ok(sentClasses.has('done'));

  // A new ad inserted after the stress test is still caught immediately on next tick.
  env.body.appendChild(env.h('div', {class: 'ad-after-stress'}));
  assert.equal(env.deliverMutations(), 1);
  env.advanceTime(100);
  assert.ok(sentClasses.has('ad-after-stress'));
});

test('consecutive burst disconnects back off 100ms -> 250ms -> 500ms -> 1000ms and reset on quiet frames', () => {
  const env = createHarness();
  const sentClasses = new Set();
  const css = (arg) => ({type: 'css-selector', arg});
  const op = (type, arg) => ({type, arg});

  env.startCosmeticFilters(
      (classes) => {
        for (const c of classes) sentClasses.add(c);
      },
      {
        generic: true,
        filters: [
          {selector: [css('div'), op('has-text', 'Sponsored')], attr: 'bb-ad'},
        ],
      },
      env.doc,
      env.win);
  env.advanceTime(0);

  function triggerBurst(tag) {
    for (let i = 0; i < 20; i++) {
      env.body.appendChild(env.h('span', {class: `${tag}-row-${i}`}));
    }
    env.deliverMutations();
    assert.equal(env.activeObservers.length, 0);
    assert.equal(env.timers.length, 1);
    return env.timers[0].delay;
  }

  // Consecutive bursts step up cleanly: 100 -> 250 -> 500 -> 1000 -> 1000.
  assert.equal(triggerBurst('b1'), 100);
  env.advanceTime(100);

  assert.equal(triggerBurst('b2'), 250);
  const midBackoffAd = env.body.appendChild(
      env.h('div', {class: 'ad-during-250ms-backoff'}, 'Sponsored card'));
  env.advanceTime(250);
  assert.ok(sentClasses.has('ad-during-250ms-backoff'));
  assert.ok(midBackoffAd.hasAttribute('bb-ad'));

  assert.equal(triggerBurst('b3'), 500);
  env.advanceTime(500);

  assert.equal(triggerBurst('b4'), 1000);
  const maxBackoffAd = env.body.appendChild(
      env.h('div', {class: 'ad-during-1000ms-backoff'}, 'Sponsored max'));
  env.advanceTime(1000);
  assert.ok(sentClasses.has('ad-during-1000ms-backoff'));
  assert.ok(maxBackoffAd.hasAttribute('bb-ad'));

  // Further consecutive bursts stay capped at 1000ms.
  assert.equal(triggerBurst('b5'), 1000);
  env.advanceTime(1000);

  // Quiet frame (non-burst single mutation) resets backoff back to 100ms!
  const quietAd = env.body.appendChild(
      env.h('div', {class: 'quiet-frame-ad'}, 'Sponsored quiet'));
  assert.equal(env.deliverMutations(), 1);
  assert.equal(env.timers.length, 1);
  assert.equal(env.timers[0].delay, 100);
  env.advanceTime(100);
  assert.ok(sentClasses.has('quiet-frame-ad'));
  assert.ok(quietAd.hasAttribute('bb-ad'));

  // Next burst after quiet reset starts fresh at 100ms.
  assert.equal(triggerBurst('b6'), 100);
  env.advanceTime(100);

  // Quiet elapsed time (>= currentIntervalMs) without any mutation also resets:
  // after 300ms quiet (>= 250ms), b8 resets to 100ms window so wait is 0ms
  // (would have been 200ms if escalated to 500ms), and immediate b9 steps to 250ms.
  assert.equal(triggerBurst('b7'), 250);
  env.advanceTime(250);
  env.advanceTime(300);  // Quiet gap >= 250ms.
  assert.equal(triggerBurst('b8'), 0);
  env.advanceTime(0);
  assert.equal(triggerBurst('b9'), 250);
  env.advanceTime(250);
});

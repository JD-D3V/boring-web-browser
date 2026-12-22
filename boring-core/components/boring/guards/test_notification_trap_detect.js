// Copyright 2026 boring. BSD style license.

// Node.js unit tests for notification_trap_detect.js (Wave 15 Track 15A).
// Usage: node --test boring-core/components/boring/guards/test_notification_trap_detect.js

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');

const source = fs.readFileSync(
    path.join(__dirname, 'notification_trap_detect.js'), 'utf8');
const detect = vm.runInNewContext(source, {});

function textNode(text) {
  return {nodeType: 3, nodeValue: text};
}

function makeEl(spec) {
  const attrs = Object.assign({}, spec.attrs || {});
  const el = {
    nodeType: 1,
    tagName: (spec.tag || 'div').toUpperCase(),
    hidden: !!spec.hidden,
    childNodes: spec.children || (spec.text ? [textNode(spec.text)] : []),
    _style: Object.assign(
        {display: 'block', visibility: 'visible', opacity: '1', position: 'static', zIndex: 'auto'},
        spec.style || {}),
    _rect: spec.rect || {width: 400, height: 240},
    _matches: spec.matches || false,
    _queries: spec.queries || {},
    getAttribute(name) {
      const key = Object.keys(attrs).find(
          (k) => k.toLowerCase() === name.toLowerCase());
      return key === undefined ? null : attrs[key];
    },
    getBoundingClientRect() {
      return this._rect;
    },
    matches() {
      return !!this._matches;
    },
    querySelectorAll(sel) {
      return this._queries[sel] || [];
    },
  };
  if (spec.trapInputRead) {
    Object.defineProperty(el, 'value', {
      get() {
        throw new Error('Privacy violation: input field content must never be read');
      },
    });
  }
  return el;
}

function makeWin() {
  return {
    innerWidth: 1280,
    innerHeight: 720,
    getComputedStyle(el) {
      return el._style || {display: 'block', visibility: 'visible', opacity: '1'};
    },
  };
}

test('detector is frozen, leaves no globals, has no delimiter/em-dash/input value access', () => {
  assert.ok(Object.isFrozen(detect));
  const ctx = vm.createContext({});
  vm.runInContext(source, ctx);
  assert.deepEqual(Object.keys(ctx), []);
  assert.equal(source.includes(')BORINGJS'), false);
  assert.equal(source.includes(String.fromCharCode(0x2014)), false);
  assert.equal(source.includes('.value'), false);
  assert.equal(source.includes('FormData'), false);
});

test('prioritizes visible fake-CAPTCHA overlay and extracts headline', () => {
  const heading = makeEl({tag: 'h2', text: 'Human Verification Required'});
  const prompt = makeEl({
    tag: 'p',
    text: 'Click Allow to verify you are human and continue.',
  });
  const overlay = makeEl({
    tag: 'div',
    style: {position: 'fixed', zIndex: '9999'},
    rect: {width: 500, height: 300},
    matches: true,
    children: [heading, prompt],
    queries: {
      'h1, h2, h3, [role="heading"]': [heading],
      'a[href]': [],
    },
  });
  const body = makeEl({tag: 'body', children: [overlay]});
  const doc = {
    title: 'Robot Check',
    body,
    querySelectorAll(sel) {
      if (sel.includes('dialog')) return [overlay];
      if (sel.startsWith('h1,')) return [heading];
      return [];
    },
  };

  const out = detect.extractTrapText(doc, makeWin());
  assert.equal(out.hasOverlay, true);
  assert.equal(out.headline, 'Human Verification Required');
  assert.ok(out.text.includes('Click Allow to verify you are human'));
  assert.ok(out.text.length <= 16 * 1024);
});

test('skips hidden nodes, scripts, styles, and never reads input elements', () => {
  const secretInput = makeEl({
    tag: 'input',
    attrs: {type: 'password'},
    text: 'SUPER_SECRET_PASSWORD',
    trapInputRead: true,
  });
  const secretArea = makeEl({
    tag: 'textarea',
    text: 'PRIVATE_NOTES',
    trapInputRead: true,
  });
  const hiddenTrap = makeEl({
    tag: 'div',
    style: {display: 'none'},
    text: 'Click Allow to verify you are human',
  });
  const ariaHiddenTrap = makeEl({
    tag: 'div',
    attrs: {'aria-hidden': 'true'},
    text: 'Press Allow to remove virus',
  });
  const scriptNode = makeEl({
    tag: 'script',
    text: 'Click Allow to verify you are human',
  });
  const visibleNode = makeEl({
    tag: 'p',
    text: 'Welcome to the documentation portal.',
  });
  const body = makeEl({
    tag: 'body',
    children: [secretInput, secretArea, hiddenTrap, ariaHiddenTrap, scriptNode, visibleNode],
  });
  const doc = {
    title: 'Docs',
    body,
    querySelectorAll: () => [],
  };

  const out = detect.extractTrapText(doc, makeWin());
  assert.equal(out.hasOverlay, false);
  assert.equal(out.headline, 'Docs');
  assert.equal(out.text, 'Welcome to the documentation portal.');
  assert.equal(out.text.includes('SUPER_SECRET_PASSWORD'), false);
  assert.equal(out.text.includes('PRIVATE_NOTES'), false);
  assert.equal(out.text.includes('Click Allow'), false);
});

test('strictly bounds extracted text to <= 16 KiB and headline to <= 512 chars', () => {
  const hugeTitle = 'H'.repeat(1200);
  const hugeBody = makeEl({
    tag: 'body',
    children: [makeEl({tag: 'p', text: 'word '.repeat(20000)})],
  });
  const doc = {
    title: hugeTitle,
    body: hugeBody,
    querySelectorAll: () => [],
  };

  const out = detect.extractTrapText(doc, makeWin());
  assert.ok(out.text.length <= 16 * 1024);
  assert.ok(out.headline.length <= 512);
});

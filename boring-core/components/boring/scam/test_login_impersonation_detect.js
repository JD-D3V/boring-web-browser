// Copyright 2026 boring. BSD style license.

// Node.js unit tests for login_impersonation_detect.js (Wave 15 Track 15A).
// Usage: node --test boring-core/components/boring/scam/test_login_impersonation_detect.js

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');

const source = fs.readFileSync(
    path.join(__dirname, 'login_impersonation_detect.js'), 'utf8');
const detect = vm.runInNewContext(source, {});

function makeEl(spec) {
  const attrs = Object.assign({}, spec.attrs || {});
  const el = {
    tagName: (spec.tag || 'div').toUpperCase(),
    textContent: spec.textContent || '',
    hidden: !!spec.hidden,
    _style: Object.assign(
        {display: 'block', visibility: 'visible', opacity: '1'},
        spec.style || {}),
    _rect: spec.rect || {width: 200, height: 32},
    _closest: spec.closest || {},
    getAttribute(name) {
      const key = Object.keys(attrs).find(
          (k) => k.toLowerCase() === name.toLowerCase());
      return key === undefined ? null : attrs[key];
    },
    getBoundingClientRect() {
      return this._rect;
    },
    closest(selector) {
      for (const [k, v] of Object.entries(this._closest)) {
        if (selector.includes(k)) return v;
      }
      return null;
    },
    querySelectorAll(selector) {
      return (spec.children && spec.children[selector]) || [];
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

function makeDoc(opts) {
  const inputs = opts.inputs || [];
  const headings = opts.headings || [];
  const buttons = opts.buttons || [];
  const images = opts.images || [];
  const labels = opts.labels || {};
  const ogMeta = opts.ogSiteName ?
      makeEl({tag: 'meta', attrs: {property: 'og:site_name', content: opts.ogSiteName}}) :
      null;
  const doc = {
    title: opts.title || '',
    querySelector(sel) {
      if (sel.includes('og:site_name')) return ogMeta;
      const m = /label\[for="([^"]+)"\]/.exec(sel);
      if (m && labels[m[1]]) return labels[m[1]];
      return null;
    },
    querySelectorAll(sel) {
      if (sel === 'input') return inputs;
      if (sel.startsWith('h1,')) return headings;
      if (sel.startsWith('button,')) return buttons;
      if (sel.startsWith('img[alt]')) return images;
      return [];
    },
  };
  const win = {
    getComputedStyle(el) {
      return el._style || {display: 'block', visibility: 'visible', opacity: '1'};
    },
  };
  return {doc, win};
}

test('detector is frozen, leaves no globals, and has no embed delimiter or em dash', () => {
  assert.ok(Object.isFrozen(detect));
  const ctx = vm.createContext({});
  vm.runInContext(source, ctx);
  assert.deepEqual(Object.keys(ctx), []);
  assert.equal(source.includes(')BORINGJS'), false);
  assert.equal(source.includes(String.fromCharCode(0x2014)), false);
  assert.equal(source.includes('.value'), false);
  assert.equal(source.includes('FormData'), false);
});

test('never reads <input> values even when trapped', () => {
  const pwd = makeEl({
    tag: 'input',
    attrs: {type: 'password', name: 'passwd', autocomplete: 'current-password'},
    trapInputRead: true,
  });
  const email = makeEl({
    tag: 'input',
    attrs: {type: 'email', name: 'email', placeholder: 'Email address'},
    trapInputRead: true,
  });
  const {doc, win} = makeDoc({
    title: 'PayPal: Log in to your account',
    ogSiteName: 'PayPal',
    inputs: [email, pwd],
    headings: [makeEl({tag: 'h1', textContent: 'Log in to PayPal'})],
    buttons: [makeEl({tag: 'button', textContent: 'Log In'})],
    images: [makeEl({tag: 'img', attrs: {alt: 'PayPal Logo'}})],
  });

  const sig = detect.extractSignals(doc, win);
  assert.equal(sig.hasPasswordField, true);
  assert.equal(sig.hasPaymentField, false);
  assert.equal(sig.hasLoginSubmit, true);
  assert.equal(sig.title, 'PayPal: Log in to your account');
  assert.equal(sig.ogSiteName, 'PayPal');
  assert.equal(sig.primaryHeading, 'Log in to PayPal');
  assert.deepEqual(Array.from(sig.logoAlts), ['PayPal Logo']);
});

test('extracts payment card form signals without reading values', () => {
  const card = makeEl({
    tag: 'input',
    attrs: {type: 'text', name: 'ccnum', autocomplete: 'cc-number'},
    trapInputRead: true,
  });
  const cvv = makeEl({
    tag: 'input',
    attrs: {type: 'text', name: 'cvv', autocomplete: 'cc-csc'},
    trapInputRead: true,
  });
  const {doc, win} = makeDoc({
    title: 'USPS Package Redelivery',
    inputs: [card, cvv],
    headings: [makeEl({tag: 'h1', textContent: 'USPS Redelivery Fee'})],
    buttons: [makeEl({tag: 'button', textContent: 'Pay Now'})],
  });

  const sig = detect.extractSignals(doc, win);
  assert.equal(sig.hasPasswordField, false);
  assert.equal(sig.hasPaymentField, true);
  assert.equal(sig.hasLoginSubmit, true);
  assert.equal(sig.submitText, 'Pay Now');
});

test('detects card inputs from paired structural labels when autocomplete is omitted', () => {
  const num = makeEl({
    tag: 'input',
    attrs: {type: 'text', id: 'f1', placeholder: 'Card Number'},
    trapInputRead: true,
  });
  const exp = makeEl({
    tag: 'input',
    attrs: {type: 'text', id: 'f2', placeholder: 'MM / YY'},
    trapInputRead: true,
  });
  const {doc, win} = makeDoc({
    title: 'Royal Mail - Reschedule Delivery',
    inputs: [num, exp],
  });

  const sig = detect.extractSignals(doc, win);
  assert.equal(sig.hasPaymentField, true);
});

test('ordinary page with no password or payment field short-circuits cleanly', () => {
  const search = makeEl({
    tag: 'input',
    attrs: {type: 'search', placeholder: 'Search PayPal news'},
  });
  const {doc, win} = makeDoc({
    title: 'PayPal Q4 Earnings News',
    inputs: [search],
    headings: [makeEl({tag: 'h1', textContent: 'PayPal News'})],
  });

  const sig = detect.extractSignals(doc, win);
  assert.equal(sig.hasPasswordField, false);
  assert.equal(sig.hasPaymentField, false);
  assert.equal(sig.title, '');
  assert.deepEqual(Array.from(sig.logoAlts), []);
});

test('hidden password input is ignored', () => {
  const hiddenPwd = makeEl({
    tag: 'input',
    attrs: {type: 'password'},
    style: {display: 'none'},
  });
  const {doc, win} = makeDoc({
    title: 'Chase Bank Article',
    inputs: [hiddenPwd],
  });

  const sig = detect.extractSignals(doc, win);
  assert.equal(sig.hasPasswordField, false);
});

test('filters out third-party OAuth buttons, footer badges, and counts payment badges', () => {
  const pwd = makeEl({tag: 'input', attrs: {type: 'password'}});
  const ssoBtn = makeEl({tag: 'button', textContent: 'Sign in with Google'});
  const googleIcon = makeEl({
    tag: 'img',
    attrs: {alt: 'Google'},
    closest: {button: ssoBtn},
  });
  const footer = makeEl({tag: 'footer'});
  const visaBadge = makeEl({
    tag: 'img',
    attrs: {alt: 'Visa'},
    closest: {footer},
  });
  const mcBadge = makeEl({
    tag: 'img',
    attrs: {alt: 'Mastercard'},
    closest: {footer},
  });
  const siteLogo = makeEl({
    tag: 'img',
    attrs: {alt: 'Acme Bakery'},
  });

  const {doc, win} = makeDoc({
    title: 'Sign in - Acme Bakery',
    inputs: [pwd],
    headings: [makeEl({tag: 'h1', textContent: 'Acme Bakery Account'})],
    buttons: [ssoBtn, makeEl({tag: 'button', textContent: 'Sign in'})],
    images: [googleIcon, visaBadge, mcBadge, siteLogo],
  });

  const sig = detect.extractSignals(doc, win);
  assert.equal(sig.hasPasswordField, true);
  assert.equal(sig.submitText, 'Sign in');
  assert.deepEqual(Array.from(sig.logoAlts), ['Acme Bakery']);
  assert.equal(sig.distinctPaymentBrandBadges, 2);
});

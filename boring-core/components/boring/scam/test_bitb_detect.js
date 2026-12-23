// Copyright 2026 boring. BSD style license.

// Offline Node.js unit tests for bitb_detect.js (Wave 22D: Browser-in-the-
// Browser fake login popup structural DOM detector).
//
// Usage: node --test boring-core/components/boring/scam/test_bitb_detect.js

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');

const source = fs.readFileSync(path.join(__dirname, 'bitb_detect.js'), 'utf8');
const detect = vm.runInNewContext(source, {});

function makeEl(spec) {
  const attrs = Object.assign({}, spec.attrs || {});
  const descendants = spec.descendants || [];
  const el = {
    tagName: (spec.tag || 'div').toUpperCase(),
    textContent: spec.textContent || '',
    hidden: !!spec.hidden,
    _style: Object.assign(
        {
          display: 'block',
          visibility: 'visible',
          opacity: '1',
          position: 'static',
          zIndex: '0',
        },
        spec.style || {}),
    _rect: spec.rect || {width: 460, height: 520},
    _closest: spec.closest || {},
    _matches: spec.matches || '',
    getAttribute(name) {
      const key = Object.keys(attrs).find(
          (k) => k.toLowerCase() === name.toLowerCase());
      return key === undefined ? null : attrs[key];
    },
    getBoundingClientRect() {
      return this._rect;
    },
    matches(sel) {
      if (!this._matches) return false;
      return sel.includes(this._matches);
    },
    closest(selector) {
      for (const [k, v] of Object.entries(this._closest)) {
        if (selector.includes(k)) return v;
      }
      return null;
    },
    querySelectorAll(sel) {
      const want = sel.split(',').map((s) => s.trim().toLowerCase());
      return descendants.filter((child) => {
        const tag = String(child.tagName || '').toLowerCase();
        return want.some((w) => w === tag);
      });
    },
  };
  if (spec.trapInputRead) {
    Object.defineProperty(el, 'value', {
      get() {
        throw new Error('Privacy violation: input field value must never be read');
      },
    });
  }
  return el;
}

function makeDoc(opts) {
  const divs = opts.divs || [];
  const dialogs = opts.dialogs || [];
  const inputs = opts.inputs || [];
  const iframes = opts.iframes || [];
  const doc = {
    location: {hostname: opts.host || 'untrusted-shop.example.invalid'},
    querySelectorAll(sel) {
      if (sel === 'input') return inputs;
      if (sel === 'iframe') return iframes;
      if (sel.includes('aria-modal')) return dialogs;
      if (sel.startsWith('div,')) return divs;
      return [];
    },
  };
  const win = {
    location: {hostname: opts.host || 'untrusted-shop.example.invalid'},
    getComputedStyle(el) {
      return el._style || {
        display: 'block',
        visibility: 'visible',
        opacity: '1',
        position: 'static',
        zIndex: '0',
      };
    },
  };
  return {doc, win};
}

function buildBitbOverlay(opts) {
  const titleBar = makeEl({
    tag: 'div',
    attrs: {class: 'window-titlebar'},
    textContent: opts.titleText || 'Sign in - Google Accounts',
    rect: {width: 460, height: 32},
  });
  const minBtn = makeEl({
    tag: 'button',
    attrs: {'aria-label': 'Minimize'},
    textContent: '\u2212',
    rect: {width: 24, height: 24},
  });
  const maxBtn = makeEl({
    tag: 'button',
    attrs: {'aria-label': 'Maximize'},
    textContent: '\u25a1',
    rect: {width: 24, height: 24},
  });
  const closeBtn = makeEl({
    tag: 'button',
    attrs: {'aria-label': 'Close'},
    textContent: '\u00d7',
    rect: {width: 24, height: 24},
  });
  const lockIcon = makeEl({
    tag: 'span',
    attrs: {class: 'padlock-icon', 'aria-label': 'Secure'},
    textContent: '\ud83d\udd12',
    rect: {width: 16, height: 16},
  });
  const addrBar = makeEl({
    tag: 'div',
    attrs: {class: 'fake-address-bar'},
    textContent: opts.urlText || 'https://accounts.google.com/v3/signin',
    rect: {width: 420, height: 28},
  });

  const descendants = [titleBar, minBtn, maxBtn, closeBtn, lockIcon, addrBar];
  const inputs = [];
  const iframes = [];

  if (opts.withPasswordInput !== false) {
    const pwd = makeEl({
      tag: 'input',
      attrs: {type: 'password', autocomplete: 'current-password', placeholder: 'Enter your password'},
      rect: {width: 320, height: 38},
      trapInputRead: true,
    });
    descendants.push(pwd);
    inputs.push(pwd);
  }
  if (opts.withIframe) {
    const frame = makeEl({
      tag: 'iframe',
      attrs: {src: '/fake-login-frame.html'},
      rect: {width: 440, height: 420},
    });
    descendants.push(frame);
    iframes.push(frame);
  }

  const overlay = makeEl({
    tag: opts.tag || 'div',
    style: Object.assign({position: 'fixed', zIndex: '9999'}, opts.style || {}),
    rect: opts.rect || {width: 480, height: 560},
    matches: opts.matches || '',
    closest: opts.closest || {},
    textContent:
        (opts.titleText || 'Sign in - Google Accounts') + ' ' +
        (opts.urlText || 'https://accounts.google.com/v3/signin'),
    descendants,
  });
  return {overlay, inputs, iframes};
}

test('detector is frozen, leaves no globals, has no embed delimiter, em dash, or .value access', () => {
  assert.ok(Object.isFrozen(detect));
  const ctx = vm.createContext({});
  vm.runInContext(source, ctx);
  assert.deepEqual(Object.keys(ctx), []);
  assert.equal(source.includes(')BORINGJS'), false);
  assert.equal(source.includes(String.fromCharCode(0x2014)), false);
  assert.equal(source.includes('.value'), false);
  assert.equal(source.includes('FormData'), false);
  assert.equal(source.includes('fetch('), false);
});

test('detects BitB fake Google popup on untrusted host without ever reading input values', () => {
  const {overlay, inputs, iframes} = buildBitbOverlay({
    urlText: 'https://accounts.google.com/v3/signin/identifier',
    titleText: 'Sign in - Google Accounts',
  });
  const {doc, win} = makeDoc({
    host: 'prize-claim.example.invalid',
    divs: [overlay],
    inputs,
    iframes,
  });

  const res = detect.scanDocument(doc, win);
  assert.equal(res.suspicious, true);
  assert.equal(res.hasFloatingOverlay, true);
  assert.equal(res.hasTitlebar, true);
  assert.equal(res.hasWindowControls, true);
  assert.equal(res.hasFakeAddressBar, true);
  assert.equal(res.hasFakeHttpsLock, true);
  assert.equal(res.hasSigninSurface, true);
  assert.ok(res.spoofedUrlText.includes('accounts.google.com'));
});

test('detects BitB Microsoft, Apple, Okta, GitHub, and PayPal fake iframe popups', () => {
  const cases = [
    {
      name: 'Microsoft Entra iframe BitB',
      urlText: 'https://login.microsoftonline.com/common/oauth2/authorize',
      titleText: 'Sign in to your Microsoft account',
    },
    {
      name: 'Apple ID iframe BitB',
      urlText: 'https://appleid.apple.com/auth/authorize',
      titleText: 'Sign in with Apple ID',
    },
    {
      name: 'Okta tenant iframe BitB',
      urlText: 'https://acme-corp.okta.com/login/login.htm',
      titleText: 'Acme Corp - Sign In',
    },
    {
      name: 'GitHub login BitB',
      urlText: 'https://github.com/login?client_id=123',
      titleText: 'Sign in to GitHub',
    },
    {
      name: 'PayPal signin BitB',
      urlText: 'https://www.paypal.com/signin',
      titleText: 'Log in to your PayPal account',
    },
  ];
  for (const tc of cases) {
    const {overlay, inputs, iframes} = buildBitbOverlay({
      urlText: tc.urlText,
      titleText: tc.titleText,
      withPasswordInput: false,
      withIframe: true,
    });
    const {doc, win} = makeDoc({
      host: 'sso-verify.example.invalid',
      divs: [overlay],
      inputs,
      iframes,
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.suspicious, true, tc.name);
    assert.equal(res.hasSigninIframe, true, tc.name);
  }
});

test('detects body-appended BitB overlay past element #700 via head+tail DOM scan', () => {
  const fillers = [];
  for (let i = 0; i < 750; i++) {
    fillers.push(makeEl({
      tag: 'div',
      style: {position: 'static', zIndex: '0'},
      textContent: 'Regular content card ' + i,
    }));
  }
  const {overlay, inputs, iframes} = buildBitbOverlay({
    urlText: 'https://accounts.google.com/o/oauth2/v2/auth',
  });
  const {doc, win} = makeDoc({
    host: 'large-compromised-blog.example.invalid',
    divs: [...fillers, overlay],
    inputs,
    iframes,
  });

  const res = detect.scanDocument(doc, win);
  assert.equal(res.suspicious, true);
  assert.equal(res.hasFloatingOverlay, true);
});

test('detects macOS traffic-light style BitB popup inside semantic dialog', () => {
  const dots = [
    makeEl({tag: 'span', attrs: {class: 'mac-dot traffic-light dot-red'}, rect: {width: 12, height: 12}}),
    makeEl({tag: 'span', attrs: {class: 'mac-dot traffic-light dot-yellow'}, rect: {width: 12, height: 12}}),
    makeEl({tag: 'span', attrs: {class: 'mac-dot traffic-light dot-green'}, rect: {width: 12, height: 12}}),
  ];
  const addrBar = makeEl({
    tag: 'div',
    attrs: {class: 'url-bar'},
    textContent: '\ud83d\udd12 login.microsoftonline.com/common/oauth2',
    rect: {width: 380, height: 24},
  });
  const email = makeEl({
    tag: 'input',
    attrs: {type: 'email', placeholder: 'Email, phone, or Skype'},
    rect: {width: 320, height: 36},
    trapInputRead: true,
  });
  const dialog = makeEl({
    tag: 'dialog',
    style: {position: 'fixed', zIndex: '500'},
    matches: 'dialog',
    textContent: 'Sign in login.microsoftonline.com/common/oauth2',
    descendants: [...dots, addrBar, email],
  });
  const {doc, win} = makeDoc({
    host: 'hr-bonus.example.invalid',
    dialogs: [dialog],
    inputs: [email],
  });

  const res = detect.scanDocument(doc, win);
  assert.equal(res.suspicious, true);
  assert.equal(res.hasWindowControls, true);
  assert.equal(res.hasFakeAddressBar, true);
  assert.equal(res.hasFakeHttpsLock, true);
  assert.equal(res.hasSigninSurface, true);
});

test('strictly ignores legitimate IdP hosts (Google, Microsoft, Apple, Okta, GitHub, PayPal)', () => {
  const legitHosts = [
    'accounts.google.com',
    'login.microsoftonline.com',
    'appleid.apple.com',
    'acme.okta.com',
    'github.com',
    'www.paypal.com',
    'localhost',
    '127.0.0.1',
    'sso.agency.gov',
    'portal.university.edu',
  ];
  for (const host of legitHosts) {
    assert.equal(detect.isLegitimateIdpHost(host), true, host);
    const {overlay, inputs, iframes} = buildBitbOverlay({});
    const {doc, win} = makeDoc({host, divs: [overlay], inputs, iframes});
    const res = detect.scanDocument(doc, win);
    assert.equal(res.suspicious, false, host);
    assert.equal(res.hasFloatingOverlay, false, host);
  }
});

test('zero false positives on ordinary login modals without fake browser address bar', () => {
  const closeBtn = makeEl({tag: 'button', attrs: {'aria-label': 'Close'}, textContent: '\u00d7'});
  const heading = makeEl({tag: 'div', textContent: 'Sign in to Acme Shop'});
  const ssoBtn = makeEl({tag: 'button', textContent: 'Continue with Google'});
  const pwd = makeEl({tag: 'input', attrs: {type: 'password', placeholder: 'Password'}});
  const modal = makeEl({
    tag: 'div',
    style: {position: 'fixed', zIndex: '1000'},
    textContent: 'Sign in to Acme Shop Continue with Google',
    descendants: [closeBtn, heading, ssoBtn, pwd],
  });
  const {doc, win} = makeDoc({
    host: 'acme-shop.example.invalid',
    divs: [modal],
    inputs: [pwd],
  });

  const res = detect.scanDocument(doc, win);
  assert.equal(res.suspicious, false);
  assert.equal(res.hasFakeAddressBar, false);
});

test('zero false positives on security blog / CSS tutorial demos without live login form or inside article/code', () => {
  // Case 1: Security blog static mockup (no input/iframe).
  const {overlay: staticDemo} = buildBitbOverlay({
    withPasswordInput: false,
    withIframe: false,
  });
  const {doc: doc1, win: win1} = makeDoc({
    host: 'infosec-blog.example.invalid',
    divs: [staticDemo],
    inputs: [],
    iframes: [],
  });
  assert.equal(detect.scanDocument(doc1, win1).suspicious, false);

  // Case 2: Demo box nested inside <article> with position: absolute (not fixed viewport overlay).
  const articleEl = makeEl({tag: 'article'});
  const {overlay: articleDemo, inputs: demoInputs} = buildBitbOverlay({
    style: {position: 'absolute', zIndex: '100'},
    closest: {article: articleEl},
  });
  const {doc: doc2, win: win2} = makeDoc({
    host: 'frontend-tutorial.example.invalid',
    divs: [articleDemo],
    inputs: demoInputs,
  });
  const res2 = detect.scanDocument(doc2, win2);
  assert.equal(res2.isCodeOrArticleContext, true);
  assert.equal(res2.suspicious, false);
});

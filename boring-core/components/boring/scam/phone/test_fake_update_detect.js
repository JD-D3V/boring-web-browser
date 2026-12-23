// Copyright 2026 boring. BSD style license.

// Offline Node.js unit tests for fake_update_detect.js (ClearFake / SocGholish
// fake browser update overlay detector). Verifies high recall across fake
// update overlays and zero false positives on legitimate vendor domains,
// release pages, developer docs, security blogs, and official browser-upgrade
// notices.
//
// Usage: node --test test_fake_update_detect.js

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');

const source = fs.readFileSync(
    path.join(__dirname, 'fake_update_detect.js'), 'utf8');
const detect = vm.runInNewContext(source, {});

test('detector is frozen, leaves no globals, and avoids raw-string delimiter', () => {
  assert.ok(Object.isFrozen(detect));
  const ctx = vm.createContext({});
  vm.runInContext(source, ctx);
  assert.deepEqual(Object.keys(ctx), []);
  assert.equal(source.includes(')BORINGJS'), false);
  assert.equal(source.includes(String.fromCharCode(0x2014)), false);
  assert.equal(source.includes('.value'), false);
  assert.equal(source.includes('fetch('), false);
});

test('legitimate vendor domains are strictly ignored', () => {
  const vendorHosts = [
    'google.com',
    'www.google.com',
    'support.google.com',
    'chrome.com',
    'www.chrome.com',
    'chromium.org',
    'mozilla.org',
    'www.mozilla.org',
    'support.mozilla.org',
    'firefox.com',
    'microsoft.com',
    'www.microsoft.com',
    'edge.microsoft.com',
    'apple.com',
    'support.apple.com',
    'github.com',
    'objects.githubusercontent.com',
    'boringbrowser.com',
    'dl.boringbrowser.org',
    'boringbrowser.dev',
    'localhost',
    '127.0.0.1',
    'updates.agency.gov',
    'it.university.edu',
  ];
  for (const host of vendorHosts) {
    assert.equal(detect.isLegitimateVendorHost(host), true, host);
    const res = detect.analyse({
      host,
      text: 'Update Chrome now. Your browser is out of date. Download Update.exe.',
      links: [{href: '/ChromeUpdate.exe', download: 'ChromeUpdate.exe', text: 'Update Chrome'}],
      buttons: ['Update Chrome'],
      layout: {overlay: true, fullscreen: true, bare: true},
    });
    assert.equal(res.lure, false, host);
  }

  const untrustedHosts = [
    'google-update-chrome.invalid',
    'chrome-security-patch.example.invalid',
    'notgoogle.example.invalid',
    'local-bakery-blog.example.invalid',
    'cdn-assets-42.example.invalid',
  ];
  for (const host of untrustedHosts) {
    assert.equal(detect.isLegitimateVendorHost(host), false, host);
  }
});

test('catches ClearFake and SocGholish fake browser update overlays without a phone number', () => {
  const lures = [
    {
      name: 'ClearFake ChromeUpdate.zip overlay',
      host: 'compromised-news.example.invalid',
      text: 'Google Chrome is out of date. To view this page properly, ' +
          'download and install the latest Chrome update. Open ChromeUpdate.zip ' +
          'and run the installer.',
      links: [{href: '/dl/ChromeUpdate.zip', download: 'ChromeUpdate.zip', text: 'Update Chrome'}],
      buttons: [],
      layout: {overlay: true},
    },
    {
      name: 'SocGholish Update.js blob download overlay',
      host: 'small-business-site.example.invalid',
      text: 'Critical browser update required. Your version of Chrome is no ' +
          'longer supported. Click Update Now to continue browsing.',
      links: [{href: 'blob:null/1234', download: 'Update.js', text: 'Update Now'}],
      buttons: ['Update Now'],
      layout: {overlay: true},
    },
    {
      name: 'Fake Edge Update.exe bare interstitial',
      host: 'verify-browser-update.example.invalid',
      text: 'Microsoft Edge could not update automatically. Important security ' +
          'update available. Download Update.exe and click Keep if warned.',
      links: [{href: '/files/Update.exe', download: '', text: 'Download Update'}],
      buttons: [],
      layout: {bare: true},
    },
    {
      name: 'Fake Firefox update modal with JS button CTA only',
      host: 'hacked-restaurant.example.invalid',
      text: 'Your Firefox browser is severely out of date. Critical browser ' +
          'update required to view this page.',
      links: [],
      buttons: ['Update Firefox'],
      layout: {overlay: true},
    },
    {
      name: 'ClearFake PowerShell / root certificate lure',
      host: 'compromised-blog.example.invalid',
      text: 'Root certificate update required. Your web browser is outdated ' +
          'and cannot display this page properly. Install update via PowerShell ' +
          'and press Win + R.',
      links: [],
      buttons: ['Install Update'],
      layout: {overlay: true},
    },
    {
      name: 'Fullscreen fake Chrome .msi update lure',
      host: 'media-stream-site.example.invalid',
      text: 'Chrome Update Available. Your browser needs to be updated. ' +
          'Install BrowserUpdate.msi now.',
      links: [{href: '/BrowserUpdate.msi', download: '', text: 'Install Update'}],
      buttons: [],
      layout: {fullscreen: true},
    },
  ];

  for (const tc of lures) {
    const res = detect.analyse(tc, false);
    assert.equal(res.lure, true, tc.name + ': ' + JSON.stringify(res));
  }
});

test('zero false positives on ordinary release notes, docs, blogs, and official upgrade banners', () => {
  const benign = [
    {
      name: 'Security blog analyzing ClearFake and SocGholish',
      host: 'threat-research-blog.example.invalid',
      text: 'Threat Analysis: How ClearFake and SocGholish use fake Update Chrome ' +
          'overlays claiming your browser is out of date and tricking victims ' +
          'into running ChromeUpdate.zip or Update.js.',
      links: [{href: '/articles/clearfake', download: '', text: 'Read more'}],
      buttons: ['Subscribe'],
      layout: {overlay: false, fullscreen: false, bare: false},
    },
    {
      name: 'Ordinary software release changelog page (not a browser update)',
      host: 'indie-audio-tool.example.invalid',
      text: 'AudioForge v4.2.0 Critical Update Available. Your AudioForge ' +
          'installation is out of date. Download AudioForgeSetup.exe below.',
      links: [{href: '/releases/AudioForgeSetup.exe', download: '', text: 'Download Installer'}],
      buttons: ['Download Installer'],
      layout: {overlay: true},
    },
    {
      name: 'Legitimate web app unsupported-browser modal linking to official vendor',
      host: 'accounting-portal.example.invalid',
      text: 'Your browser is out of date. This app requires a modern version ' +
          'of Google Chrome or Mozilla Firefox. Please visit the official ' +
          'website to update Chrome.',
      links: [
        {href: 'https://www.google.com/chrome/', download: '', text: 'Update Chrome'},
        {href: 'https://www.mozilla.org/firefox/', download: '', text: 'Get Firefox'},
      ],
      buttons: ['Dismiss'],
      layout: {overlay: true},
    },
    {
      name: 'Normal browser documentation page mentioning updates',
      host: 'webdev-guide.example.invalid',
      text: 'Checking if your browser is out of date in enterprise environments. ' +
          'Automatic update policies for Chrome and Edge.',
      links: [{href: '/docs/policies', download: '', text: 'Policy Guide'}],
      buttons: [],
      layout: {overlay: false, fullscreen: false, bare: false},
    },
    {
      name: 'Cookie consent banner on ordinary site',
      host: 'shop-example.example.invalid',
      text: 'We use cookies to improve your browser experience. Manage your ' +
          'privacy preferences or accept all.',
      links: [{href: '/privacy', download: '', text: 'Privacy Policy'}],
      buttons: ['Accept all', 'Reject all'],
      layout: {overlay: true},
    },
  ];

  for (const tc of benign) {
    const res = detect.analyse(tc, false);
    assert.equal(res.lure, false, tc.name + ': ' + JSON.stringify(res));
  }
});

test('scanDocument detects live fake-update overlay and ignores normal articles', () => {
  const overlayEl = {
    textContent: 'Google Chrome is out of date. Critical browser update required. ' +
        'Download ChromeUpdate.zip to continue browsing.',
    innerText: 'Google Chrome is out of date. Critical browser update required. ' +
        'Download ChromeUpdate.zip to continue browsing.',
    matches: (sel) => sel.includes('dialog'),
    getBoundingClientRect: () => ({width: 640, height: 420}),
    querySelectorAll: (sel) => {
      if (sel.includes('a[')) {
        return [{
          getAttribute: (name) => name === 'href' ? '/ChromeUpdate.zip' :
              (name === 'download' ? 'ChromeUpdate.zip' : ''),
          hasAttribute: (name) => name === 'download',
          textContent: 'Update Chrome',
        }];
      }
      if (sel.includes('button')) {
        return [{textContent: 'Update Chrome', getAttribute: () => ''}];
      }
      return [];
    },
  };

  const scamDoc = {
    location: {hostname: 'hacked-blog.example.invalid'},
    fullscreenElement: null,
    body: {
      innerText: 'Welcome to our blog. Google Chrome is out of date. ' +
          'Critical browser update required. Download ChromeUpdate.zip.',
    },
    querySelectorAll: (sel) => sel.startsWith('div') ? [overlayEl] : [],
  };
  const win = {
    innerWidth: 1280,
    innerHeight: 800,
    getComputedStyle: () => ({
      display: 'block',
      visibility: 'visible',
      opacity: '1',
      position: 'fixed',
      zIndex: '99999',
    }),
  };

  const caught = detect.scanDocument(scamDoc, win, false);
  assert.equal(caught.lure, true);
  assert.ok(caught.layout.includes('overlay'));

  // Same overlay on google.com is strictly ignored.
  const vendorDoc = Object.assign({}, scamDoc, {
    location: {hostname: 'www.google.com'},
  });
  assert.equal(detect.scanDocument(vendorDoc, win, false).lure, false);

  // Normal long article without overlay stays quiet.
  const articleDoc = {
    location: {hostname: 'security-news.example.invalid'},
    fullscreenElement: null,
    body: {
      innerText: 'Security Report: ClearFake campaigns show "Google Chrome is ' +
          'out of date" popups distributing ChromeUpdate.zip. ' +
          'Detailed technical write-up follows. '.repeat(80),
    },
    querySelectorAll: (sel) => {
      if (sel.includes('nav')) return [{}, {}];
      return [];
    },
  };
  assert.equal(detect.scanDocument(articleDoc, win, false).lure, false);
});

test('scanDocument catches body-appended ClearFake overlay after 700 benign divs', () => {
  const benignDivs = Array.from({length: 700}, (_, i) => ({
    textContent: 'Article paragraph block ' + i,
    innerText: 'Article paragraph block ' + i,
    matches: () => false,
    getBoundingClientRect: () => ({width: 800, height: 40}),
    querySelectorAll: () => [],
  }));
  const appendedOverlay = {
    textContent: 'Google Chrome is out of date. Critical browser update required. ' +
        'Download ChromeUpdate.zip to view this page.',
    innerText: 'Google Chrome is out of date. Critical browser update required. ' +
        'Download ChromeUpdate.zip to view this page.',
    matches: () => false,
    getBoundingClientRect: () => ({width: 720, height: 480}),
    querySelectorAll: (sel) => {
      if (sel.includes('a[')) {
        return [{
          getAttribute: (name) => name === 'href' ? '/ChromeUpdate.zip' :
              (name === 'download' ? 'ChromeUpdate.zip' : ''),
          hasAttribute: (name) => name === 'download',
          textContent: 'Update Chrome',
        }];
      }
      if (sel.includes('button')) {
        return [{textContent: 'Update Chrome', getAttribute: () => ''}];
      }
      return [];
    },
  };
  const allDivs = benignDivs.concat([appendedOverlay]);

  const doc = {
    location: {hostname: 'wordpress-news-site.example.invalid'},
    fullscreenElement: null,
    body: {
      innerText: 'News article text. '.repeat(200) + appendedOverlay.innerText,
    },
    querySelectorAll: (sel) => {
      if (sel.startsWith('div')) return allDivs;
      return [];
    },
  };
  const win = {
    innerWidth: 1280,
    innerHeight: 800,
    getComputedStyle: (el) => ({
      display: 'block',
      visibility: 'visible',
      opacity: '1',
      position: el === appendedOverlay ? 'fixed' : 'static',
      zIndex: el === appendedOverlay ? '2147483647' : 'auto',
    }),
  };

  const result = detect.scanDocument(doc, win, false);
  assert.equal(result.lure, true);
  assert.ok(result.layout.includes('overlay'));
});

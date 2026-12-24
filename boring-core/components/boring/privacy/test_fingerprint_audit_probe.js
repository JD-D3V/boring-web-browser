// Copyright 2026 boring. BSD style license.

// Offline Node.js unit tests for fingerprint_audit_probe.js (Wave 25A:
// Offline Fingerprint & Privacy Self-Audit client-side probe).
//
// Usage:
//   node --test boring-core/components/boring/privacy/test_fingerprint_audit_probe.js

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');

const EM_DASH_CHAR = String.fromCharCode(0x2014);

const PROBE_PATH = path.join(__dirname, 'fingerprint_audit_probe.js');
const PROBE_SRC = fs.readFileSync(PROBE_PATH, 'utf8');
const probe = vm.runInNewContext(PROBE_SRC, {URL});

function makeMockCanvas(opts) {
  let readCount = 0;
  let measureCount = 0;
  return {
    width: 0,
    height: 0,
    getContext(kind) {
      if (kind === '2d') {
        if (opts.noCanvas2d) return null;
        if (opts.throwCanvas2d) throw new Error('canvas2d denied');
        return {
          fillStyle: '',
          font: '',
          clearRect() {},
          fillRect() {},
          fillText() {},
          getImageData() {
            if (opts.blockReadback) throw new Error('readback blocked');
            readCount++;
            const data = new Uint8Array(16 * 16 * 4);
            data[0] = opts.canvasNoise ? (readCount * 17) & 0xff : 42;
            data[1] = 99;
            return {data};
          },
          measureText() {
            measureCount++;
            if (opts.fontMeasureNoise) {
              return {width: 80 + (measureCount % 2) * 0.25};
            }
            if (opts.manyDistinctFonts) {
              return {width: 60 + measureCount * 5};
            }
            return {width: 84};
          },
        };
      }
      if (kind === 'webgl' || kind === 'experimental-webgl') {
        if (opts.noWebGl) return null;
        if (opts.throwWebGl) throw new Error('webgl denied');
        return {
          getExtension(name) {
            if (name === 'WEBGL_debug_renderer_info' && !opts.noDebugExt) {
              return {
                UNMASKED_VENDOR_WEBGL: 0x9245,
                UNMASKED_RENDERER_WEBGL: 0x9246,
              };
            }
            return null;
          },
          getParameter(p) {
            if (p === 0x9245 || p === 0x1f00) return opts.webglVendor;
            if (p === 0x9246 || p === 0x1f01) return opts.webglRenderer;
            return '';
          },
        };
      }
      return null;
    },
    toDataURL() {
      return 'data:image/png;base64,AAAA';
    },
  };
}

function makeEnv(opts) {
  const doc = {
    location: {hostname: opts.host || 'example.org'},
    referrer: opts.referrer || '',
    createElement(tag) {
      if (tag === 'canvas') {
        return makeMockCanvas(opts);
      }
      return null;
    },
  };
  const win = {
    location: {hostname: opts.host || 'example.org'},
    navigator: {
      hardwareConcurrency: opts.hardwareConcurrency,
      maxTouchPoints: opts.maxTouchPoints,
      gpu: opts.webgpu === false
          ? undefined
          : {
              adapterInfo: opts.webgpuSyncInfo || undefined,
              requestAdapter: opts.webgpuAsyncInfo
                  ? async () => ({info: opts.webgpuAsyncInfo})
                  : undefined,
            },
    },
    screen: opts.screen,
    OfflineAudioContext: opts.noAudio ? undefined : function OfflineAudio() {},
    RTCPeerConnection: opts.noWebRtc ? undefined : function PeerConn() {},
    queryLocalFonts: opts.exposeLocalFonts ? async () => [] : undefined,
  };
  return {doc, win};
}

test('uniform hardened surface snapshot matches Boring defaults', () => {
  const {doc, win} = makeEnv({
    host: 'app.example.org',
    referrer: 'https://news.example.net/',
    canvasNoise: true,
    fontMeasureNoise: true,
    webglVendor: 'Google Inc.',
    webglRenderer: 'ANGLE (generic)',
    webgpuSyncInfo: {vendor: '', architecture: ''},
    hardwareConcurrency: 8,
    maxTouchPoints: 0,
    screen: {
      width: 1920,
      height: 1080,
      availWidth: 1920,
      availHeight: 1080,
      colorDepth: 24,
    },
  });

  const snap = probe.collectSnapshot(doc, win);
  assert.equal(snap.canvasAvailable, true);
  assert.equal(snap.canvasProbeRan, true);
  assert.equal(snap.canvasNoiseDetected, true);
  assert.equal(snap.canvasReadbackBlocked, false);
  assert.equal(snap.webglAvailable, true);
  assert.equal(snap.webglVendor, 'Google Inc.');
  assert.equal(snap.webglRenderer, 'ANGLE (generic)');
  assert.equal(snap.webgpuAvailable, true);
  assert.equal(snap.webgpuInfoResolved, true);
  assert.equal(snap.webgpuVendor, '');
  assert.equal(snap.webgpuArchitecture, '');
  assert.equal(snap.audioAvailable, true);
  assert.equal(snap.fontMeasureNoiseDetected, true);
  assert.equal(snap.localFontAccessExposed, false);
  assert.equal(snap.hardwareConcurrency, 8);
  assert.equal(snap.maxTouchPoints, 0);
  assert.equal(snap.screenWidth, 1920);
  assert.equal(snap.screenHeight, 1080);
  assert.equal(snap.screenAvailWidth, 1920);
  assert.equal(snap.screenAvailHeight, 1080);
  assert.equal(snap.webrtcLocalIpLeaked, false);
  assert.equal(snap.refererPresent, true);
  assert.equal(snap.refererCrossSiteHasPathOrQuery, false);

  const json1 = probe.collectSnapshotJson(doc, win);
  const parsed = JSON.parse(json1);
  assert.equal(parsed.webglRenderer, 'ANGLE (generic)');
});

test('exposed raw surface snapshot captures GPU, hardware, font, WebRTC, and referrer leaks without PII', () => {
  const secretRef = 'https://partner.example.net/account/private?token=SECRET123';
  const {doc, win} = makeEnv({
    host: 'tracker.example.org',
    referrer: secretRef,
    canvasNoise: false,
    manyDistinctFonts: true,
    exposeLocalFonts: true,
    webglVendor: 'Google Inc. (NVIDIA)',
    webglRenderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11)',
    webgpuSyncInfo: {vendor: 'nvidia', architecture: 'ada'},
    hardwareConcurrency: 16,
    maxTouchPoints: 10,
    screen: {
      width: 1728,
      height: 1117,
      availWidth: 1728,
      availHeight: 1077,
      colorDepth: 30,
    },
  });

  const opts = {
    localIceCandidates: [
      'candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host',
    ],
  };
  const snap = probe.collectSnapshot(doc, win, opts);
  assert.equal(snap.canvasNoiseDetected, false);
  assert.equal(snap.webglVendor, 'Google Inc. (NVIDIA)');
  assert.ok(snap.webglRenderer.includes('RTX 4090'));
  assert.equal(snap.webgpuVendor, 'nvidia');
  assert.equal(snap.webgpuArchitecture, 'ada');
  assert.equal(snap.localFontAccessExposed, true);
  assert.ok(snap.distinctFontMetricCount > 4);
  assert.equal(snap.hardwareConcurrency, 16);
  assert.equal(snap.maxTouchPoints, 10);
  assert.equal(snap.screenAvailHeight, 1077);
  assert.equal(snap.webrtcLocalIpLeaked, true);
  assert.equal(snap.refererPresent, true);
  assert.equal(snap.refererCrossSiteHasPathOrQuery, true);

  // Strict zero-PII check: referrer URL/token must NEVER appear in JSON output.
  const serialized = probe.collectSnapshotJson(doc, win, opts);
  assert.equal(serialized.includes('SECRET123'), false);
  assert.equal(serialized.includes('partner.example.net'), false);
  assert.equal(serialized.includes('192.168.1.42'), false);
});

test('strict zero network, zero storage/cookie, and zero DOM-input access (trapped getters)', async () => {
  const failTrap = (name) => () => {
    throw new Error(`Forbidden access to ${name}`);
  };

  const {doc, win} = makeEnv({
    host: 'bank.example.org',
    canvasNoise: true,
    webglVendor: 'Google Inc.',
    webglRenderer: 'ANGLE (generic)',
    webgpuAsyncInfo: {vendor: '', architecture: ''},
    hardwareConcurrency: 8,
    maxTouchPoints: 0,
    screen: {
      width: 1920,
      height: 1080,
      availWidth: 1920,
      availHeight: 1080,
      colorDepth: 24,
    },
  });

  // Trap cookies, DOM queries, inputs, storage, and every network API.
  Object.defineProperty(doc, 'cookie', {get: failTrap('document.cookie')});
  doc.querySelector = failTrap('document.querySelector');
  doc.querySelectorAll = failTrap('document.querySelectorAll');
  doc.forms = {
    get length() {
      throw new Error('Forbidden access to document.forms');
    },
  };
  win.fetch = failTrap('window.fetch');
  win.XMLHttpRequest = failTrap('window.XMLHttpRequest');
  win.WebSocket = failTrap('window.WebSocket');
  win.EventSource = failTrap('window.EventSource');
  win.navigator.sendBeacon = failTrap('navigator.sendBeacon');
  Object.defineProperty(win, 'localStorage', {get: failTrap('localStorage')});
  Object.defineProperty(win, 'sessionStorage', {
    get: failTrap('sessionStorage'),
  });
  Object.defineProperty(win, 'indexedDB', {get: failTrap('indexedDB')});
  Object.defineProperty(win, 'caches', {get: failTrap('caches')});

  // Also ensure RTCPeerConnection constructor is never instantiated.
  win.RTCPeerConnection = function TrappedPeerConnection() {
    throw new Error('Must never construct RTCPeerConnection');
  };

  const syncSnap = probe.collectSnapshot(doc, win);
  assert.equal(syncSnap.webrtcApiPresent, true);
  assert.equal(syncSnap.canvasNoiseDetected, true);

  const asyncSnap = await probe.collectSnapshotAsync(doc, win);
  assert.equal(asyncSnap.webgpuInfoResolved, true);
  assert.equal(asyncSnap.webgpuVendor, '');
  assert.equal(asyncSnap.webgpuArchitecture, '');
});

test('malformed, missing, and throwing API fallbacks never throw', () => {
  // 1. Completely null / undefined environments.
  const emptySnap = probe.collectSnapshot(null, undefined);
  assert.equal(emptySnap.canvasAvailable, false);
  assert.equal(emptySnap.webglAvailable, false);
  assert.equal(emptySnap.webgpuAvailable, false);
  assert.equal(emptySnap.audioAvailable, false);
  assert.equal(emptySnap.hardwareConcurrency, -1);
  assert.equal(emptySnap.maxTouchPoints, -1);
  assert.equal(emptySnap.screenWidth, 0);

  // 2. Throwing getters, NaN/negative/huge values, oversized/control strings.
  const badDoc = {
    get referrer() {
      throw new Error('referrer blocked');
    },
    get location() {
      throw new Error('location blocked');
    },
    createElement() {
      return {
        getContext(kind) {
          if (kind === 'webgl') {
            return {
              getExtension() {
                throw new Error('ext blocked');
              },
              getParameter() {
                return 'X'.repeat(500) + '\x00\r\n' + EM_DASH_CHAR + 'bad';
              },
            };
          }
          throw new Error('2d blocked');
        },
      };
    },
  };
  const badWin = {
    navigator: {
      hardwareConcurrency: Number.NaN,
      maxTouchPoints: -50,
      gpu: {
        adapterInfo: {
          get vendor() {
            throw new Error('vendor blocked');
          },
          architecture: 'arch\x07\x00' + 'A'.repeat(300),
        },
      },
    },
    screen: {
      width: -10,
      height: Number.POSITIVE_INFINITY,
      availWidth: 99999999,
      availHeight: 'not-a-number',
      colorDepth: 24,
    },
  };

  const snap = probe.collectSnapshot(badDoc, badWin);
  assert.equal(snap.canvasAvailable, false);
  assert.equal(snap.webglAvailable, true);
  assert.ok(snap.webglRenderer.length <= 128);
  assert.equal(snap.webglRenderer.includes('\x00'), false);
  assert.equal(snap.webglRenderer.includes(EM_DASH_CHAR), false);
  assert.equal(snap.webgpuVendor, '');
  assert.ok(snap.webgpuArchitecture.length <= 128);
  assert.equal(snap.hardwareConcurrency, -1);
  assert.equal(snap.maxTouchPoints, -1);
  assert.equal(snap.screenWidth, 0);
  assert.equal(snap.screenHeight, 0);
  assert.equal(snap.screenAvailWidth, 0);
  assert.equal(snap.screenAvailHeight, 0);
  assert.equal(snap.screenColorDepth, 24);
});

test('static privacy audit: probe source contains zero network, storage, or input-value APIs', () => {
  const forbidden = [
    'fetch(',
    'XMLHttpRequest',
    'WebSocket',
    'sendBeacon',
    'EventSource',
    '.cookie',
    'localStorage',
    'sessionStorage',
    'indexedDB',
    'FormData',
    '.value',
    EM_DASH_CHAR,
  ];
  for (const token of forbidden) {
    assert.equal(
        PROBE_SRC.includes(token),
        false,
        `Forbidden token found in fingerprint_audit_probe.js: ${token}`);
  }
});

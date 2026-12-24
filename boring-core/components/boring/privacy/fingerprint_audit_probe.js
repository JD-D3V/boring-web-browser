// Copyright 2026 boring. BSD style license.

// Pure local client-side Fingerprint & Privacy Self-Audit probe.
//
// Strict privacy and safety guarantees:
//   - Zero network calls (never opens HTTP, socket, beacon, event-stream, or
//     STUN/TURN connections).
//   - Zero storage, cookie, cache, or DOM form-input reads.
//   - Strictly bounded synchronous execution across client-side API surfaces.
//   - Returns a small deterministic JSON snapshot consumed by
//     boring::privacy::ParseProbeSnapshotJson() with zero PII.

(function() {
  'use strict';

  const MAX_TEXT_LEN = 128;
  const MAX_ICE_CANDIDATES = 32;
  const PROBE_FONTS = [
    '14px monospace',
    '14px sans-serif',
    '14px serif',
    '14px Arial, sans-serif',
    '14px "Courier New", monospace',
    '14px Georgia, serif',
    '14px "Times New Roman", serif',
    '14px Verdana, sans-serif',
  ];

  function safeStr(val, maxLen) {
    if (typeof val !== 'string') {
      return '';
    }
    const limit = maxLen || MAX_TEXT_LEN;
    let out = '';
    for (let i = 0; i < val.length && out.length < limit; i++) {
      const code = val.charCodeAt(i);
      if (code === 0x2014) {
        out += '-';
      } else if (code >= 0x20 && code !== 0x7f) {
        out += val[i];
      } else if (out.length > 0 && out[out.length - 1] !== ' ') {
        out += ' ';
      }
    }
    return out.trim();
  }

  function safeBoundedInt(val, minVal, maxVal, fallback) {
    if (typeof val !== 'number' || !Number.isFinite(val)) {
      return fallback;
    }
    const n = Math.trunc(val);
    if (n < minVal || n > maxVal) {
      return fallback;
    }
    return n;
  }

  function hashBytes(arr) {
    if (!arr || typeof arr.length !== 'number') {
      return 0;
    }
    const len = Math.min(arr.length, 4096);
    let h = 2166136261 >>> 0;
    for (let i = 0; i < len; i++) {
      h ^= (arr[i] & 0xff);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return h >>> 0;
  }

  function isPrivateOrLinkLocalIp(ip) {
    const s = safeStr(ip, 64).toLowerCase();
    if (!s) {
      return false;
    }
    // IPv4 dotted-quad check for RFC 1918, loopback, link-local, CGNAT.
    const parts = s.split('.');
    if (parts.length === 4) {
      const nums = [];
      for (let i = 0; i < 4; i++) {
        if (!/^\d{1,3}$/.test(parts[i])) {
          return false;
        }
        const n = Number(parts[i]);
        if (n < 0 || n > 255) {
          return false;
        }
        nums.push(n);
      }
      if (nums[0] === 10 || nums[0] === 127) {
        return true;
      }
      if (nums[0] === 192 && nums[1] === 168) {
        return true;
      }
      if (nums[0] === 172 && nums[1] >= 16 && nums[1] <= 31) {
        return true;
      }
      if (nums[0] === 169 && nums[1] === 254) {
        return true;
      }
      if (nums[0] === 100 && nums[1] >= 64 && nums[1] <= 127) {
        return true;
      }
      return false;
    }
    // IPv6 loopback, link-local (fe80::/10), ULA (fc00::/7).
    if (s.includes(':')) {
      if (s === '::1' || s.startsWith('fe80:') || s.startsWith('fc') ||
          s.startsWith('fd')) {
        return true;
      }
    }
    return false;
  }

  function candidateHasPrivateIp(candidateText) {
    const s = safeStr(candidateText, 256);
    if (!s) {
      return false;
    }
    // RFC 5245 candidate format tokens separated by whitespace.
    const tokens = s.split(/\s+/);
    const limit = Math.min(tokens.length, 16);
    for (let i = 0; i < limit; i++) {
      if (isPrivateOrLinkLocalIp(tokens[i])) {
        return true;
      }
    }
    return false;
  }

  function probeCanvasAndFonts(doc, out) {
    out.canvasProbeRan = true;
    out.fontProbeRan = true;
    if (!doc || typeof doc.createElement !== 'function') {
      return;
    }
    let canvas = null;
    let ctx = null;
    try {
      canvas = doc.createElement('canvas');
      if (!canvas || typeof canvas.getContext !== 'function') {
        return;
      }
      canvas.width = 16;
      canvas.height = 16;
      ctx = canvas.getContext('2d');
    } catch (_) {
      return;
    }
    if (!ctx) {
      return;
    }
    out.canvasAvailable = true;

    // 1. Offscreen 16x16 Canvas 2D readback check (2 bounded draws).
    try {
      const readOnce = function() {
        if (typeof ctx.clearRect === 'function') {
          ctx.clearRect(0, 0, 16, 16);
        }
        if (typeof ctx.fillRect === 'function') {
          ctx.fillStyle = '#336699';
          ctx.fillRect(1, 1, 14, 14);
        }
        if (typeof ctx.fillText === 'function') {
          ctx.fillStyle = '#ffffff';
          ctx.fillText('B', 3, 12);
        }
        if (typeof ctx.getImageData === 'function') {
          const img = ctx.getImageData(0, 0, 16, 16);
          if (img && img.data) {
            return 'img:' + hashBytes(img.data);
          }
        }
        if (typeof canvas.toDataURL === 'function') {
          return 'url:' + safeStr(canvas.toDataURL(), 128);
        }
        return null;
      };
      const first = readOnce();
      const second = readOnce();
      if (first === null || second === null) {
        out.canvasReadbackBlocked = true;
      } else if (first !== second) {
        out.canvasNoiseDetected = true;
      }
    } catch (_) {
      out.canvasReadbackBlocked = true;
    }

    // 2. Bounded offscreen Canvas measureText font probe (8 fixed families).
    if (typeof ctx.measureText === 'function') {
      try {
        const distinct = new Set();
        let noiseSeen = false;
        const sample = 'mmmmmmmmmmlli0123';
        for (let i = 0; i < PROBE_FONTS.length; i++) {
          ctx.font = PROBE_FONTS[i];
          const m1 = ctx.measureText(sample);
          const m2 = ctx.measureText(sample);
          const w1 = m1 && typeof m1.width === 'number' &&
                  Number.isFinite(m1.width)
              ? m1.width
              : -1;
          const w2 = m2 && typeof m2.width === 'number' &&
                  Number.isFinite(m2.width)
              ? m2.width
              : -1;
          if (w1 >= 0 && w2 >= 0) {
            if (Math.abs(w1 - w2) > 1e-6) {
              noiseSeen = true;
            }
            distinct.add(Math.round(w1 * 100));
          }
        }
        out.fontMeasureNoiseDetected = noiseSeen;
        out.distinctFontMetricCount = distinct.size;
      } catch (_) {
        // Keep conservative defaults on throwing canvas font API.
      }
    }
  }

  function probeWebGl(doc, out) {
    out.webglProbeRan = true;
    if (!doc || typeof doc.createElement !== 'function') {
      return;
    }
    try {
      const canvas = doc.createElement('canvas');
      if (!canvas || typeof canvas.getContext !== 'function') {
        return;
      }
      const gl = canvas.getContext('webgl') ||
          canvas.getContext('experimental-webgl');
      if (!gl || typeof gl.getParameter !== 'function') {
        return;
      }
      out.webglAvailable = true;
      let ext = null;
      if (typeof gl.getExtension === 'function') {
        try {
          ext = gl.getExtension('WEBGL_debug_renderer_info');
        } catch (_) {
          ext = null;
        }
      }
      const vendorParam = (ext && typeof ext.UNMASKED_VENDOR_WEBGL === 'number')
          ? ext.UNMASKED_VENDOR_WEBGL
          : 0x1f00;
      const rendererParam =
          (ext && typeof ext.UNMASKED_RENDERER_WEBGL === 'number')
          ? ext.UNMASKED_RENDERER_WEBGL
          : 0x1f01;
      out.webglVendor = safeStr(gl.getParameter(vendorParam), MAX_TEXT_LEN);
      out.webglRenderer = safeStr(gl.getParameter(rendererParam), MAX_TEXT_LEN);
    } catch (_) {
      // Malformed or blocked WebGL context fails closed cleanly.
    }
  }

  function probeWebGpuSync(win, opts, out) {
    let nav = null;
    try {
      nav = win ? win.navigator : null;
    } catch (_) {
      nav = null;
    }
    const gpu = nav && typeof nav.gpu === 'object' ? nav.gpu : null;
    out.webgpuAvailable = !!gpu;

    const info = (opts && opts.webgpuAdapterInfo &&
                  typeof opts.webgpuAdapterInfo === 'object')
        ? opts.webgpuAdapterInfo
        : (gpu && gpu.adapterInfo && typeof gpu.adapterInfo === 'object'
               ? gpu.adapterInfo
               : null);
    if (info) {
      out.webgpuAvailable = true;
      out.webgpuInfoResolved = true;
      try {
        out.webgpuVendor = safeStr(info.vendor, MAX_TEXT_LEN);
      } catch (_) {
        out.webgpuVendor = '';
      }
      try {
        out.webgpuArchitecture = safeStr(info.architecture, MAX_TEXT_LEN);
      } catch (_) {
        out.webgpuArchitecture = '';
      }
    }
  }

  function probeAudio(win, opts, out) {
    out.audioProbeRan = true;
    let ctor = null;
    try {
      ctor = win
          ? (win.OfflineAudioContext || win.webkitOfflineAudioContext ||
             win.AudioContext || null)
          : null;
    } catch (_) {
      ctor = null;
    }
    out.audioAvailable = typeof ctor === 'function';
    if (opts && typeof opts.audioNoiseDetected === 'boolean') {
      out.audioNoiseDetected = opts.audioNoiseDetected;
    }
  }

  function probeHardwareAndScreen(win, out) {
    out.hardwareProbeRan = true;
    if (!win) {
      return;
    }
    try {
      const nav = win.navigator;
      if (nav) {
        out.hardwareConcurrency =
            safeBoundedInt(nav.hardwareConcurrency, 0, 1024, -1);
        out.maxTouchPoints = safeBoundedInt(nav.maxTouchPoints, 0, 256, -1);
      }
    } catch (_) {
      // Keep sentinel defaults (-1).
    }
    try {
      const scr = win.screen;
      if (scr) {
        out.screenWidth = safeBoundedInt(scr.width, 0, 65535, 0);
        out.screenHeight = safeBoundedInt(scr.height, 0, 65535, 0);
        out.screenAvailWidth = safeBoundedInt(scr.availWidth, 0, 65535, 0);
        out.screenAvailHeight = safeBoundedInt(scr.availHeight, 0, 65535, 0);
        out.screenColorDepth = safeBoundedInt(scr.colorDepth, 0, 128, 0);
      }
    } catch (_) {
      // Keep zero defaults on throwing screen object.
    }
    try {
      out.localFontAccessExposed = typeof win.queryLocalFonts === 'function';
    } catch (_) {
      out.localFontAccessExposed = false;
    }
  }

  function probeWebRtcLocalOnly(win, opts, out) {
    out.webrtcProbeRan = true;
    try {
      out.webrtcApiPresent = !!(win &&
          (typeof win.RTCPeerConnection === 'function' ||
           typeof win.webkitRTCPeerConnection === 'function'));
    } catch (_) {
      out.webrtcApiPresent = false;
    }
    // Strictly zero network calls: only inspect caller-supplied candidate
    // strings if provided by a local harness.
    const candidates = (opts && Array.isArray(opts.localIceCandidates))
        ? opts.localIceCandidates
        : [];
    const limit = Math.min(candidates.length, MAX_ICE_CANDIDATES);
    for (let i = 0; i < limit; i++) {
      if (candidateHasPrivateIp(candidates[i])) {
        out.webrtcLocalIpLeaked = true;
        break;
      }
    }
  }

  function probeRefererStructureOnly(doc, win, out) {
    out.refererProbeRan = true;
    let rawRef = '';
    let pageHost = '';
    try {
      rawRef = (doc && typeof doc.referrer === 'string') ? doc.referrer : '';
    } catch (_) {
      rawRef = '';
    }
    try {
      const loc = (doc && doc.location) || (win && win.location) || null;
      pageHost = loc && typeof loc.hostname === 'string'
          ? loc.hostname.toLowerCase()
          : '';
    } catch (_) {
      pageHost = '';
    }
    if (!rawRef) {
      return;
    }
    out.refererPresent = true;
    try {
      const parsed = new URL(rawRef);
      const refHost = (parsed.hostname || '').toLowerCase();
      const crossSite = !!refHost && !!pageHost && refHost !== pageHost;
      const hasPathOrQuery =
          (parsed.pathname && parsed.pathname !== '/') || !!parsed.search;
      if (crossSite && hasPathOrQuery) {
        out.refererCrossSiteHasPathOrQuery = true;
      }
    } catch (_) {
      // Malformed referrer string ignored without ever echoing its value.
    }
  }

  function collectSnapshot(doc, win, opts) {
    const out = {
      canvasAvailable: false,
      canvasProbeRan: false,
      canvasReadbackBlocked: false,
      canvasNoiseDetected: false,
      webglAvailable: false,
      webglProbeRan: false,
      webglVendor: '',
      webglRenderer: '',
      webgpuAvailable: false,
      webgpuInfoResolved: false,
      webgpuVendor: '',
      webgpuArchitecture: '',
      audioAvailable: false,
      audioProbeRan: false,
      audioNoiseDetected: false,
      fontProbeRan: false,
      fontMeasureNoiseDetected: false,
      localFontAccessExposed: false,
      distinctFontMetricCount: -1,
      hardwareProbeRan: false,
      hardwareConcurrency: -1,
      maxTouchPoints: -1,
      screenWidth: 0,
      screenHeight: 0,
      screenAvailWidth: 0,
      screenAvailHeight: 0,
      screenColorDepth: 0,
      webrtcProbeRan: false,
      webrtcApiPresent: false,
      webrtcLocalIpLeaked: false,
      refererProbeRan: false,
      refererPresent: false,
      refererCrossSiteHasPathOrQuery: false,
    };

    const safeOpts = (opts && typeof opts === 'object') ? opts : null;
    probeCanvasAndFonts(doc, out);
    probeWebGl(doc, out);
    probeWebGpuSync(win, safeOpts, out);
    probeAudio(win, safeOpts, out);
    probeHardwareAndScreen(win, out);
    probeWebRtcLocalOnly(win, safeOpts, out);
    probeRefererStructureOnly(doc, win, out);
    return out;
  }

  function collectSnapshotJson(doc, win, opts) {
    return JSON.stringify(collectSnapshot(doc, win, opts));
  }

  async function collectSnapshotAsync(doc, win, opts) {
    const snap = collectSnapshot(doc, win, opts);
    if (snap.webgpuAvailable && !snap.webgpuInfoResolved && win &&
        win.navigator && win.navigator.gpu &&
        typeof win.navigator.gpu.requestAdapter === 'function') {
      try {
        const adapter = await win.navigator.gpu.requestAdapter();
        if (adapter && adapter.info && typeof adapter.info === 'object') {
          snap.webgpuInfoResolved = true;
          snap.webgpuVendor = safeStr(adapter.info.vendor, MAX_TEXT_LEN);
          snap.webgpuArchitecture =
              safeStr(adapter.info.architecture, MAX_TEXT_LEN);
        }
      } catch (_) {
        // Keep synchronous fallback cleanly.
      }
    }
    return snap;
  }

  return {
    collectSnapshot,
    collectSnapshotJson,
    collectSnapshotAsync,
  };
})();

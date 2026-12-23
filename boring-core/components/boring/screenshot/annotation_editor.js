// Copyright 2026 boring. BSD style license.
// Zero-dependency closed Shadow DOM isolated-world quick annotation and
// privacy redaction overlay for Boring Browser's built-in screenshot tool.
//
// Design and security invariants:
//   - Strictly closed Shadow DOM (attachShadow({ mode: 'closed' })) on a plain
//     div host so page scripts and page stylesheets cannot inspect, tamper
//     with, or style the overlay.
//   - Builds all UI nodes with createElement + textContent and styles with a
//     constructed CSSStyleSheet (no HTML string injection or style tags) so
//     strict page CSP and Trusted Types policies never break or block the
//     editor.
//   - Zero external URLs, zero network calls, zero global window/document
//     pollution.
//   - Strictly offline linear PII scanner (zero backtracking regexes) for
//     1-click "Auto-mask PII" using Range.getClientRects() over visible DOM
//     text nodes without leaking any sensitive text outside the browser.
//   - Removes the overlay host and all tracked listeners BEFORE invoking
//     onConfirm / onCancel so CopyFromSurface captures clean page pixels and
//     leaves zero leaked DOM nodes or listeners behind.
(function () {
  'use strict';

  const OVERLAY_ATTR = 'data-boring-annotation-overlay';
  const MAX_ANNOTATIONS = 256;
  const MAX_PII_SCAN_BYTES = 256 * 1024;
  const MAX_PII_SPANS = 1024;
  const MAX_TEXT_NODES = 4000;
  const MAX_NODE_TEXT_LENGTH = 16384;
  const DEFAULT_MIN_SIDE = 4;
  const DEFAULT_BLOCK_SIZE = 12;
  const DEFAULT_BORDER_PX = 3;
  const PII_RECT_PAD_PX = 2;
  const MIN_DPR = 0.25;
  const MAX_DPR = 8.0;

  const MODES = Object.freeze({
    PIXELATE: 'pixelate',
    BLACKOUT: 'blackout',
    HIGHLIGHT: 'highlight',
  });

  const SKIP_TAGS = new Set([
    'SCRIPT',
    'STYLE',
    'NOSCRIPT',
    'TEMPLATE',
    'HEAD',
    'TITLE',
    'META',
    'LINK',
    'IFRAME',
    'OBJECT',
    'EMBED',
    'TEXTAREA',
    'OPTION',
  ]);

  const SECRET_PREFIXES = [
    { prefix: 'github_pat_', minBody: 20 },
    { prefix: 'sk_live_', minBody: 12 },
    { prefix: 'sk_test_', minBody: 12 },
    { prefix: 'pk_live_', minBody: 12 },
    { prefix: 'rk_live_', minBody: 12 },
    { prefix: 'sk-proj-', minBody: 16 },
    { prefix: 'sk-ant-', minBody: 16 },
    { prefix: 'glpat-', minBody: 16 },
    { prefix: 'xoxb-', minBody: 12 },
    { prefix: 'xoxp-', minBody: 12 },
    { prefix: 'xoxa-', minBody: 12 },
    { prefix: 'xoxr-', minBody: 12 },
    { prefix: 'xoxs-', minBody: 12 },
    { prefix: 'ghp_', minBody: 20 },
    { prefix: 'gho_', minBody: 20 },
    { prefix: 'ghu_', minBody: 20 },
    { prefix: 'ghs_', minBody: 20 },
    { prefix: 'ghr_', minBody: 20 },
    { prefix: 'npm_', minBody: 24 },
  ];

  // Strictly closure-private per-document active editor registry.
  const activeEditors = typeof WeakMap === 'function' ? new WeakMap() : null;

  const SHADOW_STYLES = `
    :host {
      all: initial;
    }
    .backdrop {
      position: fixed;
      inset: 0;
      width: 100vw;
      height: 100vh;
      cursor: crosshair;
      user-select: none;
      touch-action: none;
      box-sizing: border-box;
      background: rgba(15, 23, 42, 0.14);
      font-family: system-ui, -apple-system, Segoe UI, sans-serif;
    }
    .layer {
      position: fixed;
      inset: 0;
      pointer-events: none;
      box-sizing: border-box;
    }
    .box {
      position: fixed;
      pointer-events: none;
      box-sizing: border-box;
    }
    .box-pixelate {
      background: repeating-conic-gradient(
        rgba(15, 23, 42, 0.78) 0% 25%,
        rgba(148, 163, 184, 0.72) 0% 50%
      ) 0 0 / 12px 12px;
      border: 2px solid #38bdf8;
      box-shadow: 0 0 0 1px rgba(15, 23, 42, 0.75);
    }
    .box-blackout {
      background: #0f172a;
      border: 2px solid #f8fafc;
      box-shadow: 0 0 0 1px rgba(15, 23, 42, 0.85);
    }
    .box-highlight {
      background: rgba(245, 158, 11, 0.08);
      border: 3px solid #f59e0b;
      box-shadow: 0 0 0 1px rgba(15, 23, 42, 0.7);
    }
    .box-draft {
      border-style: dashed;
    }
    .toolbar {
      position: fixed;
      top: 16px;
      left: 50%;
      transform: translateX(-50%);
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      padding: 8px 10px;
      border-radius: 10px;
      background: #0f172a;
      color: #f8fafc;
      border: 1px solid #475569;
      box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45);
      pointer-events: auto;
      box-sizing: border-box;
      max-width: calc(100vw - 24px);
    }
    .sep {
      width: 1px;
      height: 22px;
      background: #334155;
      margin: 0 2px;
    }
    button {
      font: 600 12px/1.2 system-ui, -apple-system, Segoe UI, sans-serif;
      padding: 6px 10px;
      border-radius: 6px;
      border: 1px solid #475569;
      background: #1e293b;
      color: #f8fafc;
      cursor: pointer;
      white-space: nowrap;
    }
    button:hover:not(:disabled) {
      background: #334155;
    }
    button[aria-pressed="true"] {
      background: #0284c7;
      border-color: #38bdf8;
      color: #ffffff;
    }
    button.pii-btn {
      background: #0f766e;
      border-color: #2dd4bf;
      color: #ffffff;
    }
    button.pii-btn:hover:not(:disabled) {
      background: #0d9488;
    }
    button.confirm-btn {
      background: #0284c7;
      border-color: #7dd3fc;
      color: #ffffff;
    }
    button.confirm-btn:hover:not(:disabled) {
      background: #0369a1;
    }
    button:disabled {
      opacity: 0.45;
      cursor: default;
    }
    button:focus-visible {
      outline: 2px solid #38bdf8;
      outline-offset: 2px;
    }
    .counter {
      font: 600 12px/1.2 ui-monospace, Consolas, monospace;
      color: #cbd5e1;
      padding: 0 4px;
      white-space: nowrap;
    }
    .sr-only {
      position: fixed;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip: rect(0px, 0px, 0px, 0px);
      white-space: nowrap;
      border: 0;
      padding: 0;
      margin: -1px;
    }
  `;

  function clampNumber(value, min, max) {
    if (!Number.isFinite(value)) {
      return min;
    }
    if (value < min) {
      return min;
    }
    if (value > max) {
      return max;
    }
    return value;
  }

  function sanitizeDpr(dpr) {
    if (!Number.isFinite(dpr) || dpr <= 0) {
      return 1;
    }
    return clampNumber(dpr, MIN_DPR, MAX_DPR);
  }

  function sanitizeMode(mode) {
    if (
      mode === MODES.PIXELATE ||
      mode === MODES.BLACKOUT ||
      mode === MODES.HIGHLIGHT
    ) {
      return mode;
    }
    return MODES.PIXELATE;
  }

  function getViewportSize(doc, win) {
    const docEl = doc && doc.documentElement ? doc.documentElement : null;
    const rawW =
      win && Number.isFinite(win.innerWidth) && win.innerWidth > 0
        ? win.innerWidth
        : docEl && Number.isFinite(docEl.clientWidth)
          ? docEl.clientWidth
          : 0;
    const rawH =
      win && Number.isFinite(win.innerHeight) && win.innerHeight > 0
        ? win.innerHeight
        : docEl && Number.isFinite(docEl.clientHeight)
          ? docEl.clientHeight
          : 0;
    return {
      width: Math.max(0, Math.round(rawW)),
      height: Math.max(0, Math.round(rawH)),
    };
  }

  function normalizeAndClampRect(
    startX,
    startY,
    endX,
    endY,
    viewportWidth,
    viewportHeight,
    minSide
  ) {
    const effectiveMin = Math.max(1, Math.round(Number(minSide) || DEFAULT_MIN_SIDE));
    const maxW = Math.max(0, Math.round(Number(viewportWidth) || 0));
    const maxH = Math.max(0, Math.round(Number(viewportHeight) || 0));
    if (
      maxW <= 0 ||
      maxH <= 0 ||
      !Number.isFinite(startX) ||
      !Number.isFinite(startY) ||
      !Number.isFinite(endX) ||
      !Number.isFinite(endY)
    ) {
      return null;
    }
    const left = Math.round(clampNumber(Math.min(startX, endX), 0, maxW));
    const right = Math.round(clampNumber(Math.max(startX, endX), 0, maxW));
    const top = Math.round(clampNumber(Math.min(startY, endY), 0, maxH));
    const bottom = Math.round(clampNumber(Math.max(startY, endY), 0, maxH));
    const width = Math.max(0, right - left);
    const height = Math.max(0, bottom - top);
    if (width < effectiveMin || height < effectiveMin) {
      return null;
    }
    return { x: left, y: top, width, height };
  }

  function computePhysicalRect(rect, dpr) {
    const scale = sanitizeDpr(dpr);
    const left = Math.round(rect.x * scale);
    const top = Math.round(rect.y * scale);
    const right = Math.max(left + 1, Math.round((rect.x + rect.width) * scale));
    const bottom = Math.max(top + 1, Math.round((rect.y + rect.height) * scale));
    return {
      physicalX: left,
      physicalY: top,
      physicalWidth: right - left,
      physicalHeight: bottom - top,
    };
  }

  // ---- Linear deterministic offline PII scanner (zero backtracking regex) ----

  function isAsciiDigitCode(c) {
    return c >= 48 && c <= 57;
  }

  function isAsciiUpperCode(c) {
    return c >= 65 && c <= 90;
  }

  function isAsciiLowerCode(c) {
    return c >= 97 && c <= 122;
  }

  function isAsciiAlphaCode(c) {
    return isAsciiUpperCode(c) || isAsciiLowerCode(c);
  }

  function isAsciiAlnumCode(c) {
    return isAsciiAlphaCode(c) || isAsciiDigitCode(c);
  }

  function isUpperOrDigitCode(c) {
    return isAsciiUpperCode(c) || isAsciiDigitCode(c);
  }

  function isEmailLocalCode(c) {
    return (
      isAsciiAlnumCode(c) ||
      c === 46 || // .
      c === 95 || // _
      c === 37 || // %
      c === 43 || // +
      c === 45 // -
    );
  }

  function isDomainCode(c) {
    return isAsciiAlnumCode(c) || c === 46 || c === 45;
  }

  function isTokenCode(c) {
    return (
      isAsciiAlnumCode(c) ||
      c === 46 || // .
      c === 95 || // _
      c === 45 || // -
      c === 126 || // ~
      c === 43 || // +
      c === 47 || // /
      c === 61 // =
    );
  }

  function isKeyBodyCode(c) {
    return isAsciiAlnumCode(c) || c === 95 || c === 45;
  }

  function hasWordLeftBoundary(text, pos) {
    if (pos === 0) {
      return true;
    }
    const prev = text.charCodeAt(pos - 1);
    return !isAsciiAlnumCode(prev) && prev !== 95;
  }

  function hasNumericLeftBoundary(text, pos) {
    if (pos === 0) {
      return true;
    }
    const prev = text.charCodeAt(pos - 1);
    return (
      !isAsciiAlnumCode(prev) &&
      prev !== 95 &&
      prev !== 46 &&
      prev !== 45 &&
      prev !== 47
    );
  }

  function hasNumericRightBoundary(text, endPos) {
    if (endPos >= text.length) {
      return true;
    }
    const next = text.charCodeAt(endPos);
    if (next === 46) {
      // Allow sentence-ending period while rejecting versions/IPv4/decimals.
      return (
        endPos + 1 >= text.length || !isAsciiAlnumCode(text.charCodeAt(endPos + 1))
      );
    }
    return (
      !isAsciiAlnumCode(next) && next !== 95 && next !== 45 && next !== 47
    );
  }

  function passesLuhnCheck(candidate) {
    if (typeof candidate !== 'string' || candidate.length === 0) {
      return false;
    }
    const digits = [];
    let anyNonZero = false;
    let prevSep = true;
    for (let i = 0; i < candidate.length; i++) {
      const c = candidate.charCodeAt(i);
      if (isAsciiDigitCode(c)) {
        if (digits.length >= 19) {
          return false;
        }
        const d = c - 48;
        if (d !== 0) {
          anyNonZero = true;
        }
        digits.push(d);
        prevSep = false;
      } else if (c === 32 || c === 45) {
        if (prevSep) {
          return false;
        }
        prevSep = true;
      } else {
        return false;
      }
    }
    if (prevSep || digits.length < 13 || digits.length > 19 || !anyNonZero) {
      return false;
    }
    let sum = 0;
    let doubleNext = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = digits[i];
      if (doubleNext) {
        d *= 2;
        if (d > 9) {
          d -= 9;
        }
      }
      sum += d;
      doubleNext = !doubleNext;
    }
    return sum % 10 === 0;
  }

  function hasPlausibleCardPrefix(firstDigitCode, digitCount) {
    if (digitCount < 13 || digitCount > 19) {
      return false;
    }
    if (digitCount === 13) {
      return firstDigitCode === 52; // '4'
    }
    return firstDigitCode >= 50 && firstDigitCode <= 54; // '2'..'6'
  }

  function isValidDomain(domain) {
    if (domain.length < 4 || domain.length > 253) {
      return false;
    }
    let labelStart = 0;
    let dotCount = 0;
    let lastStart = 0;
    let lastLen = 0;
    for (let i = 0; i <= domain.length; i++) {
      if (i === domain.length || domain.charCodeAt(i) === 46) {
        const len = i - labelStart;
        if (len === 0 || len > 63) {
          return false;
        }
        if (
          !isAsciiAlnumCode(domain.charCodeAt(labelStart)) ||
          !isAsciiAlnumCode(domain.charCodeAt(i - 1))
        ) {
          return false;
        }
        if (i < domain.length) {
          dotCount += 1;
        } else {
          lastStart = labelStart;
          lastLen = len;
        }
        labelStart = i + 1;
      }
    }
    if (dotCount < 1 || lastLen < 2 || lastLen > 24) {
      return false;
    }
    for (let i = lastStart; i < lastStart + lastLen; i++) {
      if (!isAsciiAlphaCode(domain.charCodeAt(i))) {
        return false;
      }
    }
    return true;
  }

  function startsWithCaseInsensitive(text, pos, lowerPrefix) {
    if (pos + lowerPrefix.length > text.length) {
      return false;
    }
    for (let i = 0; i < lowerPrefix.length; i++) {
      let c = text.charCodeAt(pos + i);
      if (c >= 65 && c <= 90) {
        c += 32;
      }
      if (c !== lowerPrefix.charCodeAt(i)) {
        return false;
      }
    }
    return true;
  }

  function scanApiKeysAndTokens(text, out) {
    const n = text.length;
    let i = 0;
    while (i < n) {
      if (!hasWordLeftBoundary(text, i)) {
        i += 1;
        continue;
      }

      const ch = text.charCodeAt(i);
      // Bearer <token>
      if ((ch === 66 || ch === 98) && startsWithCaseInsensitive(text, i, 'bearer')) {
        let j = i + 6;
        let ws = 0;
        while (j < n && (text.charCodeAt(j) === 32 || text.charCodeAt(j) === 9)) {
          j += 1;
          ws += 1;
        }
        if (ws >= 1 && j < n) {
          const tokStart = j;
          while (j < n && isTokenCode(text.charCodeAt(j))) {
            j += 1;
          }
          while (
            j > tokStart &&
            (text.charCodeAt(j - 1) === 46 ||
              text.charCodeAt(j - 1) === 44 ||
              text.charCodeAt(j - 1) === 59)
          ) {
            j -= 1;
          }
          if (j - tokStart >= 12) {
            out.push({ kind: 'api_key_or_token', start: i, length: j - i });
            i = j;
            continue;
          }
        }
      }

      // AWS Access Key ID: AKIA / ASIA + 16 uppercase alnum
      if (
        (text.startsWith('AKIA', i) || text.startsWith('ASIA', i)) &&
        i + 20 <= n
      ) {
        let ok = true;
        for (let k = i + 4; k < i + 20; k++) {
          if (!isUpperOrDigitCode(text.charCodeAt(k))) {
            ok = false;
            break;
          }
        }
        if (ok && (i + 20 === n || !isKeyBodyCode(text.charCodeAt(i + 20)))) {
          out.push({ kind: 'api_key_or_token', start: i, length: 20 });
          i += 20;
          continue;
        }
      }

      // Google API key: AIza + 35 base64url chars
      if (text.startsWith('AIza', i) && i + 39 <= n) {
        let ok = true;
        for (let k = i + 4; k < i + 39; k++) {
          if (!isKeyBodyCode(text.charCodeAt(k))) {
            ok = false;
            break;
          }
        }
        if (ok && (i + 39 === n || !isKeyBodyCode(text.charCodeAt(i + 39)))) {
          out.push({ kind: 'api_key_or_token', start: i, length: 39 });
          i += 39;
          continue;
        }
      }

      let matched = false;
      for (let s = 0; s < SECRET_PREFIXES.length; s++) {
        const spec = SECRET_PREFIXES[s];
        if (text.startsWith(spec.prefix, i)) {
          let j = i + spec.prefix.length;
          const bodyStart = j;
          while (j < n && isKeyBodyCode(text.charCodeAt(j))) {
            j += 1;
          }
          if (j - bodyStart >= spec.minBody) {
            out.push({ kind: 'api_key_or_token', start: i, length: j - i });
            i = j;
            matched = true;
            break;
          }
        }
      }
      if (matched) {
        continue;
      }

      // Legacy OpenAI sk-<20+ chars>
      if (text.startsWith('sk-', i)) {
        let j = i + 3;
        while (j < n && isKeyBodyCode(text.charCodeAt(j))) {
          j += 1;
        }
        if (j - (i + 3) >= 20) {
          out.push({ kind: 'api_key_or_token', start: i, length: j - i });
          i = j;
          continue;
        }
      }

      // Compact JWT eyJ<hdr>.<payload>.<sig>
      if (text.startsWith('eyJ', i)) {
        let j = i;
        while (j < n && isKeyBodyCode(text.charCodeAt(j))) {
          j += 1;
        }
        const seg1End = j;
        if (seg1End - i >= 10 && j < n && text.charCodeAt(j) === 46) {
          j += 1;
          const seg2Start = j;
          while (j < n && isKeyBodyCode(text.charCodeAt(j))) {
            j += 1;
          }
          const seg2End = j;
          if (seg2End - seg2Start >= 10 && j < n && text.charCodeAt(j) === 46) {
            j += 1;
            const seg3Start = j;
            while (j < n && isKeyBodyCode(text.charCodeAt(j))) {
              j += 1;
            }
            if (
              j - seg3Start >= 8 &&
              j - i >= 36 &&
              (j === n || !isKeyBodyCode(text.charCodeAt(j)))
            ) {
              out.push({ kind: 'api_key_or_token', start: i, length: j - i });
              i = j;
              continue;
            }
          }
        }
      }

      i += 1;
    }
  }

  function scanEmails(text, out) {
    const n = text.length;
    let lastEnd = 0;
    for (let at = 1; at + 4 < n; at++) {
      if (text.charCodeAt(at) !== 64) {
        continue;
      }
      let left = at;
      const leftLimit = Math.max(lastEnd, at > 64 ? at - 64 : 0);
      while (left > leftLimit && isEmailLocalCode(text.charCodeAt(left - 1))) {
        left -= 1;
      }
      while (left < at && text.charCodeAt(left) === 46) {
        left += 1;
      }
      if (left === at || text.charCodeAt(at - 1) === 46) {
        continue;
      }
      if (left > 0 && text.charCodeAt(left - 1) === 64) {
        continue;
      }
      let badLocal = false;
      for (let k = left; k + 1 < at; k++) {
        if (text.charCodeAt(k) === 46 && text.charCodeAt(k + 1) === 46) {
          badLocal = true;
          break;
        }
      }
      if (badLocal) {
        continue;
      }

      let right = at + 1;
      const rightLimit = Math.min(n, at + 1 + 253);
      while (right < rightLimit && isDomainCode(text.charCodeAt(right))) {
        right += 1;
      }
      while (
        right > at + 1 &&
        (text.charCodeAt(right - 1) === 46 || text.charCodeAt(right - 1) === 45)
      ) {
        right -= 1;
      }
      if (right <= at + 1) {
        continue;
      }
      if (right < n && text.charCodeAt(right) === 64) {
        continue;
      }
      const domain = text.slice(at + 1, right);
      if (!isValidDomain(domain)) {
        continue;
      }
      out.push({ kind: 'email', start: left, length: right - left });
      lastEnd = right;
      at = right - 1;
    }
  }

  function scanSsns(text, out) {
    const n = text.length;
    if (n < 11) {
      return;
    }
    for (let i = 0; i + 11 <= n; i++) {
      if (!isAsciiDigitCode(text.charCodeAt(i)) || !hasNumericLeftBoundary(text, i)) {
        continue;
      }
      if (
        isAsciiDigitCode(text.charCodeAt(i + 1)) &&
        isAsciiDigitCode(text.charCodeAt(i + 2)) &&
        text.charCodeAt(i + 3) === 45 &&
        isAsciiDigitCode(text.charCodeAt(i + 4)) &&
        isAsciiDigitCode(text.charCodeAt(i + 5)) &&
        text.charCodeAt(i + 6) === 45 &&
        isAsciiDigitCode(text.charCodeAt(i + 7)) &&
        isAsciiDigitCode(text.charCodeAt(i + 8)) &&
        isAsciiDigitCode(text.charCodeAt(i + 9)) &&
        isAsciiDigitCode(text.charCodeAt(i + 10)) &&
        hasNumericRightBoundary(text, i + 11)
      ) {
        const area =
          (text.charCodeAt(i) - 48) * 100 +
          (text.charCodeAt(i + 1) - 48) * 10 +
          (text.charCodeAt(i + 2) - 48);
        const group =
          (text.charCodeAt(i + 4) - 48) * 10 + (text.charCodeAt(i + 5) - 48);
        const serial =
          (text.charCodeAt(i + 7) - 48) * 1000 +
          (text.charCodeAt(i + 8) - 48) * 100 +
          (text.charCodeAt(i + 9) - 48) * 10 +
          (text.charCodeAt(i + 10) - 48);
        if (area !== 0 && area !== 666 && area < 900 && group !== 0 && serial !== 0) {
          out.push({ kind: 'ssn', start: i, length: 11 });
          i += 10;
        }
      }
    }
  }

  function scanPaymentCards(text, out) {
    const n = text.length;
    let i = 0;
    while (i < n) {
      if (!isAsciiDigitCode(text.charCodeAt(i)) || !hasNumericLeftBoundary(text, i)) {
        i += 1;
        continue;
      }

      let g0End = i;
      while (g0End < n && isAsciiDigitCode(text.charCodeAt(g0End))) {
        g0End += 1;
      }
      const g0Len = g0End - i;

      if (g0Len >= 13 && g0Len <= 19) {
        if (
          hasNumericRightBoundary(text, g0End) &&
          hasPlausibleCardPrefix(text.charCodeAt(i), g0Len)
        ) {
          const cand = text.slice(i, g0End);
          if (passesLuhnCheck(cand)) {
            out.push({ kind: 'payment_card', start: i, length: g0Len });
            i = g0End;
            continue;
          }
        }
        i = g0End;
        continue;
      }

      if (
        g0Len !== 4 ||
        g0End >= n ||
        (text.charCodeAt(g0End) !== 32 && text.charCodeAt(g0End) !== 45)
      ) {
        i = g0End;
        continue;
      }

      const sepCode = text.charCodeAt(g0End);
      const groups = [{ endPos: g0End, totalDigits: g0Len }];
      let totalDigits = g0Len;
      let j = g0End;
      let hyphenOverflow = false;

      while (j < n && text.charCodeAt(j) === sepCode && groups.length < 5) {
        const nextStart = j + 1;
        if (nextStart >= n || !isAsciiDigitCode(text.charCodeAt(nextStart))) {
          break;
        }
        let nextEnd = nextStart;
        while (nextEnd < n && isAsciiDigitCode(text.charCodeAt(nextEnd))) {
          nextEnd += 1;
        }
        const glen = nextEnd - nextStart;
        if (totalDigits + glen > 19) {
          if (sepCode === 45) {
            hyphenOverflow = true;
            j = nextEnd;
            while (
              j < n &&
              (isAsciiDigitCode(text.charCodeAt(j)) || text.charCodeAt(j) === 45)
            ) {
              j += 1;
            }
          }
          break;
        }
        totalDigits += glen;
        groups.push({ endPos: nextEnd, totalDigits });
        j = nextEnd;
      }

      if (
        !hyphenOverflow &&
        sepCode === 45 &&
        j < n &&
        text.charCodeAt(j) === 45 &&
        j + 1 < n &&
        isAsciiDigitCode(text.charCodeAt(j + 1))
      ) {
        hyphenOverflow = true;
        while (
          j < n &&
          (isAsciiDigitCode(text.charCodeAt(j)) || text.charCodeAt(j) === 45)
        ) {
          j += 1;
        }
      }

      if (hyphenOverflow) {
        i = Math.max(g0End, j);
        continue;
      }

      let matched = false;
      const minGroupIdx = sepCode === 45 ? groups.length - 1 : 1;
      for (let g = groups.length - 1; g >= minGroupIdx; g--) {
        const candDigits = groups[g].totalDigits;
        const candEnd = groups[g].endPos;
        if (candDigits < 13 || candDigits > 19) {
          continue;
        }
        if (
          !hasNumericRightBoundary(text, candEnd) ||
          !hasPlausibleCardPrefix(text.charCodeAt(i), candDigits)
        ) {
          continue;
        }
        const cand = text.slice(i, candEnd);
        if (passesLuhnCheck(cand)) {
          out.push({ kind: 'payment_card', start: i, length: candEnd - i });
          i = candEnd;
          matched = true;
          break;
        }
      }

      if (!matched) {
        i = g0End;
      }
    }
  }

  function scanPhones(text, out) {
    const n = text.length;
    let i = 0;
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c !== 43 && c !== 40 && !isAsciiDigitCode(c)) {
        i += 1;
        continue;
      }

      if (i > 0) {
        const prev = text.charCodeAt(i - 1);
        if (isAsciiAlnumCode(prev) || prev === 95 || prev === 46 || prev === 47) {
          i += 1;
          continue;
        }
        if (c !== 43 && prev === 45) {
          i += 1;
          continue;
        }
      }

      const hasPlus = c === 43;
      let j = i;
      let digitCount = 0;
      let dotCount = 0;
      const groupLens = [];
      let currentGroupLen = 0;
      let hasParens = false;
      let openParen = false;
      let parenClosed = false;
      let hasSep = false;
      let prevSep = false;
      let invalidSyntax = false;
      let lastValidEnd = i;

      if (hasPlus) {
        j += 1;
        if (j >= n || !isAsciiDigitCode(text.charCodeAt(j))) {
          i += 1;
          continue;
        }
      }

      while (j < n && j - i < 28) {
        const ch = text.charCodeAt(j);
        if (isAsciiDigitCode(ch)) {
          if (digitCount >= 16) {
            invalidSyntax = true;
            break;
          }
          digitCount += 1;
          currentGroupLen += 1;
          prevSep = false;
          lastValidEnd = j + 1;
          j += 1;
        } else if (ch === 40) {
          if (openParen || parenClosed || currentGroupLen > 0 || digitCount > 3) {
            break;
          }
          hasParens = true;
          openParen = true;
          prevSep = true;
          j += 1;
        } else if (ch === 41) {
          if (!openParen || currentGroupLen < 2 || currentGroupLen > 4) {
            break;
          }
          groupLens.push(currentGroupLen);
          currentGroupLen = 0;
          openParen = false;
          parenClosed = true;
          hasSep = true;
          prevSep = false;
          lastValidEnd = j + 1;
          j += 1;
        } else if (ch === 45 || ch === 46 || ch === 32) {
          if (openParen || prevSep) {
            break;
          }
          if (ch === 46 && (j + 1 >= n || !isAsciiDigitCode(text.charCodeAt(j + 1)))) {
            break;
          }
          if (currentGroupLen > 0) {
            groupLens.push(currentGroupLen);
            currentGroupLen = 0;
          }
          if (ch === 46) {
            dotCount += 1;
          }
          hasSep = true;
          prevSep = true;
          j += 1;
        } else {
          break;
        }
      }

      if (currentGroupLen > 0) {
        groupLens.push(currentGroupLen);
      }

      if (openParen || invalidSyntax || lastValidEnd <= i) {
        i += 1;
        continue;
      }
      while (lastValidEnd > i && !isAsciiDigitCode(text.charCodeAt(lastValidEnd - 1))) {
        lastValidEnd -= 1;
      }
      if (lastValidEnd <= i || !hasNumericRightBoundary(text, lastValidEnd)) {
        i += 1;
        continue;
      }

      let validPhone = false;
      if (hasPlus) {
        if (digitCount >= 7 && digitCount <= 15 && dotCount < 3) {
          validPhone = true;
        }
      } else if (hasParens) {
        if (digitCount === 10 || (digitCount === 11 && text.charCodeAt(i) === 49)) {
          validPhone = true;
        }
      } else if (hasSep && dotCount < 3) {
        if (
          digitCount === 10 &&
          groupLens.length === 3 &&
          groupLens[0] === 3 &&
          groupLens[1] === 3 &&
          groupLens[2] === 4
        ) {
          validPhone = true;
        } else if (
          digitCount === 11 &&
          text.charCodeAt(i) === 49 &&
          groupLens.length === 4 &&
          groupLens[0] === 1 &&
          groupLens[1] === 3 &&
          groupLens[2] === 3 &&
          groupLens[3] === 4
        ) {
          validPhone = true;
        }
      }

      if (validPhone) {
        out.push({ kind: 'phone', start: i, length: lastValidEnd - i });
        i = lastValidEnd;
      } else {
        i += 1;
      }
    }
  }

  function piiPriority(kind) {
    switch (kind) {
      case 'api_key_or_token':
        return 5;
      case 'email':
        return 4;
      case 'payment_card':
        return 3;
      case 'ssn':
        return 2;
      case 'phone':
        return 1;
      default:
        return 0;
    }
  }

  function detectPiiSpans(rawText) {
    if (typeof rawText !== 'string' || rawText.length === 0) {
      return [];
    }
    const text =
      rawText.length > MAX_PII_SCAN_BYTES
        ? rawText.slice(0, MAX_PII_SCAN_BYTES)
        : rawText;

    const candidates = [];
    scanApiKeysAndTokens(text, candidates);
    scanEmails(text, candidates);
    scanPaymentCards(text, candidates);
    scanSsns(text, candidates);
    scanPhones(text, candidates);

    if (candidates.length === 0) {
      return [];
    }

    candidates.sort(function (a, b) {
      const pa = piiPriority(a.kind);
      const pb = piiPriority(b.kind);
      if (pa !== pb) {
        return pb - pa;
      }
      if (a.length !== b.length) {
        return b.length - a.length;
      }
      return a.start - b.start;
    });

    const accepted = [];
    for (let i = 0; i < candidates.length && accepted.length < MAX_PII_SPANS; i++) {
      const cand = candidates[i];
      if (cand.length <= 0 || cand.start + cand.length > text.length) {
        continue;
      }
      let overlaps = false;
      for (let j = 0; j < accepted.length; j++) {
        const cur = accepted[j];
        if (cand.start < cur.start + cur.length && cur.start < cand.start + cand.length) {
          overlaps = true;
          break;
        }
      }
      if (!overlaps) {
        accepted.push(cand);
      }
    }

    accepted.sort(function (a, b) {
      return a.start - b.start;
    });
    return accepted;
  }

  // ---- Visible DOM text node PII scanner using Range.getClientRects() ----

  function isElementVisible(el, win) {
    let cur = el;
    let depth = 0;
    while (cur && depth < 32) {
      if (cur.nodeType === 1) {
        const tag = typeof cur.tagName === 'string' ? cur.tagName.toUpperCase() : '';
        if (SKIP_TAGS.has(tag)) {
          return false;
        }
        if (cur.hidden === true) {
          return false;
        }
        if (typeof cur.getAttribute === 'function') {
          if (cur.getAttribute(OVERLAY_ATTR) === 'true') {
            return false;
          }
          if (cur.getAttribute('aria-hidden') === 'true') {
            return false;
          }
        }
        if (win && typeof win.getComputedStyle === 'function') {
          try {
            const style = win.getComputedStyle(cur);
            if (style) {
              if (
                style.display === 'none' ||
                style.visibility === 'hidden' ||
                style.visibility === 'collapse' ||
                style.opacity === '0'
              ) {
                return false;
              }
            }
          } catch (_err) {
            // Ignore computed style errors on detached or stub nodes.
          }
        } else if (cur.style) {
          if (
            cur.style.display === 'none' ||
            cur.style.visibility === 'hidden' ||
            cur.style.opacity === '0'
          ) {
            return false;
          }
        }
      }
      cur = cur.parentElement || cur.parentNode || null;
      depth += 1;
    }
    return true;
  }

  function collectTextNodes(doc, rootNode, excludeHost) {
    const nodes = [];
    if (!rootNode) {
      return nodes;
    }

    if (doc && typeof doc.createTreeWalker === 'function') {
      const SHOW_TEXT =
        typeof NodeFilter !== 'undefined' && NodeFilter.SHOW_TEXT
          ? NodeFilter.SHOW_TEXT
          : 4;
      const walker = doc.createTreeWalker(rootNode, SHOW_TEXT);
      let cur = walker.nextNode();
      while (cur && nodes.length < MAX_TEXT_NODES) {
        let insideExcluded = false;
        if (excludeHost) {
          let anc = cur.parentNode;
          while (anc) {
            if (anc === excludeHost) {
              insideExcluded = true;
              break;
            }
            anc = anc.parentNode;
          }
        }
        if (!insideExcluded) {
          nodes.push(cur);
        }
        cur = walker.nextNode();
      }
      return nodes;
    }

    // Iterative stack traversal fallback for minimal DOM environments.
    const stack = [rootNode];
    while (stack.length > 0 && nodes.length < MAX_TEXT_NODES) {
      const node = stack.pop();
      if (!node || node === excludeHost) {
        continue;
      }
      if (node.nodeType === 3) {
        nodes.push(node);
        continue;
      }
      const tag = typeof node.tagName === 'string' ? node.tagName.toUpperCase() : '';
      if (SKIP_TAGS.has(tag)) {
        continue;
      }
      const children = node.childNodes;
      if (children && children.length) {
        for (let i = children.length - 1; i >= 0; i--) {
          stack.push(children[i]);
        }
      }
    }
    return nodes;
  }

  function scanDocumentForPiiRects(doc, win, options) {
    const opts = options || {};
    const excludeHost = opts.excludeHost || null;
    const maxRects = Math.min(
      MAX_ANNOTATIONS,
      Math.max(1, Math.round(Number(opts.maxRects) || MAX_ANNOTATIONS))
    );
    const padPx = Math.max(0, Math.round(Number(opts.padPx ?? PII_RECT_PAD_PX)));
    const mode = sanitizeMode(opts.mode || MODES.PIXELATE);

    if (!doc || typeof doc.createRange !== 'function') {
      return [];
    }
    const vp = getViewportSize(doc, win);
    if (vp.width <= 0 || vp.height <= 0) {
      return [];
    }

    const rootNode = doc.body || doc.documentElement;
    const textNodes = collectTextNodes(doc, rootNode, excludeHost);
    const results = [];
    const seenKeys = new Set();

    for (let i = 0; i < textNodes.length && results.length < maxRects; i++) {
      const node = textNodes[i];
      const raw = typeof node.nodeValue === 'string' ? node.nodeValue : node.textContent;
      if (typeof raw !== 'string' || raw.length < 6) {
        continue;
      }
      const parentEl = node.parentElement || node.parentNode;
      if (parentEl && !isElementVisible(parentEl, win)) {
        continue;
      }

      const text =
        raw.length > MAX_NODE_TEXT_LENGTH ? raw.slice(0, MAX_NODE_TEXT_LENGTH) : raw;
      const spans = detectPiiSpans(text);
      if (spans.length === 0) {
        continue;
      }

      for (let s = 0; s < spans.length && results.length < maxRects; s++) {
        const span = spans[s];
        let clientRects = null;
        try {
          const range = doc.createRange();
          range.setStart(node, span.start);
          range.setEnd(node, span.start + span.length);
          if (typeof range.getClientRects === 'function') {
            clientRects = range.getClientRects();
          }
          if ((!clientRects || clientRects.length === 0) &&
              typeof range.getBoundingClientRect === 'function') {
            const single = range.getBoundingClientRect();
            clientRects = single ? [single] : [];
          }
        } catch (_err) {
          continue;
        }
        if (!clientRects || clientRects.length === 0) {
          continue;
        }

        for (let r = 0; r < clientRects.length && results.length < maxRects; r++) {
          const cr = clientRects[r];
          if (!cr) {
            continue;
          }
          const left = Number(cr.left);
          const top = Number(cr.top);
          const right = Number.isFinite(Number(cr.right))
            ? Number(cr.right)
            : left + Number(cr.width);
          const bottom = Number.isFinite(Number(cr.bottom))
            ? Number(cr.bottom)
            : top + Number(cr.height);
          if (
            !Number.isFinite(left) ||
            !Number.isFinite(top) ||
            !Number.isFinite(right) ||
            !Number.isFinite(bottom)
          ) {
            continue;
          }
          if (right <= 0 || bottom <= 0 || left >= vp.width || top >= vp.height) {
            continue;
          }
          if (right - left < 1 || bottom - top < 1) {
            continue;
          }

          const clamped = normalizeAndClampRect(
            left - padPx,
            top - padPx,
            right + padPx,
            bottom + padPx,
            vp.width,
            vp.height,
            2
          );
          if (!clamped) {
            continue;
          }
          const key =
            clamped.x + ':' + clamped.y + ':' + clamped.width + ':' + clamped.height;
          if (seenKeys.has(key)) {
            continue;
          }
          seenKeys.add(key);
          results.push({
            x: clamped.x,
            y: clamped.y,
            width: clamped.width,
            height: clamped.height,
            mode,
            blockSize: DEFAULT_BLOCK_SIZE,
            borderPx: DEFAULT_BORDER_PX,
            autoDetected: true,
            piiKind: span.kind,
          });
        }
      }
    }

    return results;
  }

  // ---- Closed Shadow DOM Interactive Annotation & Redaction Overlay ----

  function createEl(doc, tag, className, text) {
    const el = doc.createElement(tag);
    if (className) {
      el.className = className;
    }
    if (text) {
      el.textContent = text;
    }
    return el;
  }

  function createAnnotationEditor(options) {
    const opts = options || {};
    const doc = opts.document || (typeof document !== 'undefined' ? document : null);
    const win =
      opts.window ||
      (doc && doc.defaultView ? doc.defaultView : typeof window !== 'undefined' ? window : null);

    if (!doc || typeof doc.createElement !== 'function') {
      throw new Error('createAnnotationEditor requires a valid DOM document');
    }
    const mountTarget = doc.documentElement || doc.body;
    if (!mountTarget || typeof mountTarget.appendChild !== 'function') {
      throw new Error('Document has no mountable root element');
    }

    if (activeEditors && activeEditors.has(doc)) {
      const prev = activeEditors.get(doc);
      if (prev && typeof prev.destroy === 'function') {
        prev.destroy('replaced');
      }
    }

    const minSide = Math.max(1, Math.round(Number(opts.minSide) || DEFAULT_MIN_SIDE));
    const blockSize = clampNumber(
      Math.round(Number(opts.blockSize) || DEFAULT_BLOCK_SIZE),
      2,
      256
    );
    const borderPx = clampNumber(
      Math.round(Number(opts.borderPx) || DEFAULT_BORDER_PX),
      1,
      64
    );
    const autoMaskMode = sanitizeMode(opts.autoMaskMode || MODES.PIXELATE);
    const onConfirm = typeof opts.onConfirm === 'function' ? opts.onConfirm : null;
    const onCancel = typeof opts.onCancel === 'function' ? opts.onCancel : null;
    const onChange = typeof opts.onChange === 'function' ? opts.onChange : null;

    const previouslyFocused = doc.activeElement || null;
    const registeredListeners = [];

    let destroyed = false;
    let activeTool = sanitizeMode(opts.initialTool || MODES.PIXELATE);
    let dragging = false;
    let activeInputKind = null;
    let activePointerId = null;
    let dragStartX = 0;
    let dragStartY = 0;
    let draftRect = null;

    // Ordered list of annotations plus undo history (each entry is a count of
    // items pushed by one user action or one Auto-mask PII click).
    const annotations = [];
    const undoBatches = [];

    let resolvePromise = null;
    const donePromise = new Promise(function (resolve) {
      resolvePromise = resolve;
    });

    function addTrackedListener(target, type, handler, listenerOpts) {
      if (!target || typeof target.addEventListener !== 'function') {
        return;
      }
      target.addEventListener(type, handler, listenerOpts);
      registeredListeners.push({ target, type, handler, options: listenerOpts });
    }

    function removeAllTrackedListeners() {
      for (let i = registeredListeners.length - 1; i >= 0; i--) {
        const entry = registeredListeners[i];
        if (entry.target && typeof entry.target.removeEventListener === 'function') {
          entry.target.removeEventListener(entry.type, entry.handler, entry.options);
        }
      }
      registeredListeners.length = 0;
    }

    // Plain div host with strictly CLOSED Shadow DOM.
    const host = doc.createElement('div');
    host.setAttribute(OVERLAY_ATTR, 'true');
    host.style.cssText =
      'all: initial !important; position: fixed !important; inset: 0 !important;' +
      ' z-index: 2147483647 !important; display: block !important;';

    if (typeof host.attachShadow !== 'function') {
      throw new Error('createAnnotationEditor requires closed Shadow DOM support');
    }
    const shadow = host.attachShadow({ mode: 'closed' });

    if (win && typeof win.CSSStyleSheet === 'function') {
      try {
        const sheet = new win.CSSStyleSheet();
        if (typeof sheet.replaceSync === 'function') {
          sheet.replaceSync(SHADOW_STYLES);
          shadow.adoptedStyleSheets = [sheet];
        }
      } catch (_err) {
        // Inline fallback styles on critical layout nodes remain active.
      }
    }

    const backdrop = createEl(doc, 'div', 'backdrop');
    backdrop.setAttribute('role', 'dialog');
    backdrop.setAttribute('aria-modal', 'true');
    backdrop.setAttribute('aria-label', 'Annotate and redact screenshot');
    backdrop.setAttribute('tabindex', '-1');
    backdrop.style.position = 'fixed';
    backdrop.style.inset = '0px';

    const boxLayer = createEl(doc, 'div', 'layer');
    boxLayer.setAttribute('data-part', 'box-layer');

    const draftEl = createEl(doc, 'div', 'box box-draft');
    draftEl.setAttribute('data-part', 'draft-box');
    draftEl.style.display = 'none';

    const toolbar = createEl(doc, 'div', 'toolbar');
    toolbar.setAttribute('role', 'toolbar');
    toolbar.setAttribute('aria-label', 'Annotation tools');
    toolbar.setAttribute('data-part', 'toolbar');

    const blurBtn = createEl(doc, 'button', '', 'Blur');
    blurBtn.type = 'button';
    blurBtn.setAttribute('data-part', 'tool-pixelate');
    blurBtn.setAttribute('aria-label', 'Drag to blur (pixelate)');

    const blackoutBtn = createEl(doc, 'button', '', 'Blackout');
    blackoutBtn.type = 'button';
    blackoutBtn.setAttribute('data-part', 'tool-blackout');
    blackoutBtn.setAttribute('aria-label', 'Solid blackout bar');

    const highlightBtn = createEl(doc, 'button', '', 'Highlight');
    highlightBtn.type = 'button';
    highlightBtn.setAttribute('data-part', 'tool-highlight');
    highlightBtn.setAttribute('aria-label', 'Highlight callout box');

    const sep1 = createEl(doc, 'div', 'sep');
    sep1.setAttribute('aria-hidden', 'true');

    const autoMaskBtn = createEl(doc, 'button', 'pii-btn', 'Auto-mask PII');
    autoMaskBtn.type = 'button';
    autoMaskBtn.setAttribute('data-part', 'auto-mask-pii');
    autoMaskBtn.setAttribute(
      'aria-label',
      'Auto-mask emails, phone numbers, cards, SSNs, and API keys'
    );

    const undoBtn = createEl(doc, 'button', '', 'Undo');
    undoBtn.type = 'button';
    undoBtn.setAttribute('data-part', 'undo-button');

    const clearBtn = createEl(doc, 'button', '', 'Clear');
    clearBtn.type = 'button';
    clearBtn.setAttribute('data-part', 'clear-button');

    const counter = createEl(doc, 'span', 'counter', '0');
    counter.setAttribute('data-part', 'annotation-count');

    const sep2 = createEl(doc, 'div', 'sep');
    sep2.setAttribute('aria-hidden', 'true');

    const confirmBtn = createEl(doc, 'button', 'confirm-btn', 'Save');
    confirmBtn.type = 'button';
    confirmBtn.setAttribute('data-part', 'confirm-button');

    const cancelBtn = createEl(doc, 'button', '', 'Cancel');
    cancelBtn.type = 'button';
    cancelBtn.setAttribute('data-part', 'cancel-button');

    const liveRegion = createEl(doc, 'div', 'sr-only');
    liveRegion.setAttribute('data-part', 'live-region');
    liveRegion.setAttribute('role', 'status');
    liveRegion.setAttribute('aria-live', 'polite');
    liveRegion.setAttribute('aria-atomic', 'true');

    toolbar.appendChild(blurBtn);
    toolbar.appendChild(blackoutBtn);
    toolbar.appendChild(highlightBtn);
    toolbar.appendChild(sep1);
    toolbar.appendChild(autoMaskBtn);
    toolbar.appendChild(undoBtn);
    toolbar.appendChild(clearBtn);
    toolbar.appendChild(counter);
    toolbar.appendChild(sep2);
    toolbar.appendChild(confirmBtn);
    toolbar.appendChild(cancelBtn);

    backdrop.appendChild(boxLayer);
    backdrop.appendChild(draftEl);
    backdrop.appendChild(toolbar);
    backdrop.appendChild(liveRegion);
    shadow.appendChild(backdrop);

    function currentDpr() {
      return sanitizeDpr(win ? win.devicePixelRatio : 1);
    }

    function announce(msg) {
      liveRegion.textContent = String(msg);
    }

    function exportAnnotation(item, dpr) {
      const phys = computePhysicalRect(item, dpr);
      return {
        x: item.x,
        y: item.y,
        width: item.width,
        height: item.height,
        physicalX: phys.physicalX,
        physicalY: phys.physicalY,
        physicalWidth: phys.physicalWidth,
        physicalHeight: phys.physicalHeight,
        mode: item.mode,
        blockSize: item.blockSize,
        borderPx: item.borderPx,
        autoDetected: Boolean(item.autoDetected),
        piiKind: item.piiKind ? String(item.piiKind) : '',
      };
    }

    function buildPayload() {
      const vp = getViewportSize(doc, win);
      const dpr = currentDpr();
      const exported = [];
      for (let i = 0; i < annotations.length; i++) {
        exported.push(exportAnnotation(annotations[i], dpr));
      }
      return {
        viewportWidth: vp.width,
        viewportHeight: vp.height,
        devicePixelRatio: dpr,
        annotations: exported,
      };
    }

    function modeClassName(mode) {
      if (mode === MODES.BLACKOUT) {
        return 'box box-blackout';
      }
      if (mode === MODES.HIGHLIGHT) {
        return 'box box-highlight';
      }
      return 'box box-pixelate';
    }

    function renderAnnotations() {
      while (boxLayer.childNodes.length > 0) {
        boxLayer.removeChild(boxLayer.childNodes[boxLayer.childNodes.length - 1]);
      }
      for (let i = 0; i < annotations.length; i++) {
        const item = annotations[i];
        const el = createEl(doc, 'div', modeClassName(item.mode));
        el.setAttribute('data-part', 'annotation-box');
        el.setAttribute('data-mode', item.mode);
        if (item.autoDetected) {
          el.setAttribute('data-auto-pii', 'true');
        }
        el.style.left = item.x + 'px';
        el.style.top = item.y + 'px';
        el.style.width = item.width + 'px';
        el.style.height = item.height + 'px';
        boxLayer.appendChild(el);
      }
      counter.textContent = String(annotations.length);
      undoBtn.disabled = undoBatches.length === 0;
      clearBtn.disabled = annotations.length === 0;
    }

    function renderDraft() {
      if (!draftRect) {
        draftEl.style.display = 'none';
        return;
      }
      draftEl.className = modeClassName(activeTool) + ' box-draft';
      draftEl.style.display = 'block';
      draftEl.style.left = draftRect.x + 'px';
      draftEl.style.top = draftRect.y + 'px';
      draftEl.style.width = draftRect.width + 'px';
      draftEl.style.height = draftRect.height + 'px';
    }

    function syncToolButtons() {
      blurBtn.setAttribute('aria-pressed', activeTool === MODES.PIXELATE ? 'true' : 'false');
      blackoutBtn.setAttribute(
        'aria-pressed',
        activeTool === MODES.BLACKOUT ? 'true' : 'false'
      );
      highlightBtn.setAttribute(
        'aria-pressed',
        activeTool === MODES.HIGHLIGHT ? 'true' : 'false'
      );
    }

    function notifyChange() {
      if (onChange) {
        onChange(buildPayload());
      }
    }

    function setTool(nextTool) {
      if (destroyed) {
        return activeTool;
      }
      activeTool = sanitizeMode(nextTool);
      syncToolButtons();
      renderDraft();
      announce('Tool set to ' + activeTool + '.');
      return activeTool;
    }

    function addAnnotation(rect, mode, extra) {
      if (destroyed || !rect || annotations.length >= MAX_ANNOTATIONS) {
        return false;
      }
      annotations.push({
        x: rect.x,
        y: rect.y,
        width: rect.width,
        height: rect.height,
        mode: sanitizeMode(mode),
        blockSize,
        borderPx,
        autoDetected: Boolean(extra && extra.autoDetected),
        piiKind: extra && extra.piiKind ? String(extra.piiKind) : '',
      });
      undoBatches.push(1);
      renderAnnotations();
      notifyChange();
      return true;
    }

    function undoLast() {
      if (destroyed || undoBatches.length === 0) {
        return 0;
      }
      const batchSize = undoBatches.pop();
      const removeCount = Math.min(batchSize, annotations.length);
      if (removeCount > 0) {
        annotations.splice(annotations.length - removeCount, removeCount);
      }
      renderAnnotations();
      announce('Undid ' + removeCount + ' annotation' + (removeCount === 1 ? '' : 's') + '.');
      notifyChange();
      return removeCount;
    }

    function clearAll() {
      if (destroyed || annotations.length === 0) {
        return 0;
      }
      const removed = annotations.length;
      annotations.length = 0;
      undoBatches.length = 0;
      renderAnnotations();
      announce('Cleared all annotations.');
      notifyChange();
      return removed;
    }

    function autoMaskPii() {
      if (destroyed) {
        return 0;
      }
      const remaining = MAX_ANNOTATIONS - annotations.length;
      if (remaining <= 0) {
        announce('Annotation limit reached.');
        return 0;
      }
      const found = scanDocumentForPiiRects(doc, win, {
        excludeHost: host,
        maxRects: remaining,
        mode: autoMaskMode,
      });
      const existingKeys = new Set();
      for (let i = 0; i < annotations.length; i++) {
        const a = annotations[i];
        existingKeys.add(a.x + ':' + a.y + ':' + a.width + ':' + a.height);
      }
      let added = 0;
      for (let i = 0; i < found.length && annotations.length < MAX_ANNOTATIONS; i++) {
        const item = found[i];
        const key = item.x + ':' + item.y + ':' + item.width + ':' + item.height;
        if (existingKeys.has(key)) {
          continue;
        }
        existingKeys.add(key);
        annotations.push({
          x: item.x,
          y: item.y,
          width: item.width,
          height: item.height,
          mode: item.mode,
          blockSize,
          borderPx,
          autoDetected: true,
          piiKind: item.piiKind,
        });
        added += 1;
      }
      if (added > 0) {
        undoBatches.push(added);
        renderAnnotations();
        announce(
          'Masked ' + added + ' sensitive item' + (added === 1 ? '' : 's') + '.'
        );
        notifyChange();
      } else {
        announce('No sensitive text detected.');
      }
      return added;
    }

    function cleanupDomAndListeners() {
      if (destroyed) {
        return false;
      }
      destroyed = true;
      dragging = false;
      activeInputKind = null;
      activePointerId = null;
      draftRect = null;

      removeAllTrackedListeners();

      if (host.parentNode && typeof host.parentNode.removeChild === 'function') {
        host.parentNode.removeChild(host);
      }
      if (activeEditors && activeEditors.get(doc) === controller) {
        activeEditors.delete(doc);
      }

      if (
        previouslyFocused &&
        previouslyFocused !== host &&
        previouslyFocused.isConnected !== false &&
        typeof previouslyFocused.focus === 'function'
      ) {
        try {
          previouslyFocused.focus();
        } catch (_err) {
          // Ignore focus restore errors if target became unfocusable.
        }
      }
      return true;
    }

    function confirmAnnotations() {
      if (destroyed) {
        return false;
      }
      const payload = buildPayload();
      // Critical: detach closed Shadow DOM host & all listeners BEFORE
      // invoking onConfirm so CopyFromSurface never captures overlay UI.
      cleanupDomAndListeners();
      if (onConfirm) {
        onConfirm(payload);
      }
      if (resolvePromise) {
        resolvePromise(Object.assign({ status: 'confirmed' }, payload));
        resolvePromise = null;
      }
      return true;
    }

    function cancelAnnotations(reason) {
      if (destroyed) {
        return false;
      }
      const cancelReason =
        typeof reason === 'string' && reason ? reason : 'cancelled';
      cleanupDomAndListeners();
      const info = { reason: cancelReason };
      if (onCancel) {
        onCancel(info);
      }
      if (resolvePromise) {
        resolvePromise({
          status: 'cancelled',
          reason: cancelReason,
          annotations: [],
        });
        resolvePromise = null;
      }
      return true;
    }

    function stopEvent(ev) {
      if (ev && typeof ev.preventDefault === 'function') {
        ev.preventDefault();
      }
      if (ev && typeof ev.stopPropagation === 'function') {
        ev.stopPropagation();
      }
    }

    function isToolbarTarget(target) {
      let cur = target;
      while (cur) {
        if (cur === toolbar) {
          return true;
        }
        cur = cur.parentNode || null;
      }
      return false;
    }

    function beginDrag(kind, ev) {
      if (destroyed || isToolbarTarget(ev.target)) {
        return;
      }
      if (typeof ev.button === 'number' && ev.button !== 0) {
        return;
      }
      if (dragging && activeInputKind && activeInputKind !== kind) {
        return;
      }
      stopEvent(ev);
      activeInputKind = kind;
      activePointerId = typeof ev.pointerId === 'number' ? ev.pointerId : null;
      dragging = true;
      dragStartX = Number(ev.clientX);
      dragStartY = Number(ev.clientY);
      draftRect = null;
      renderDraft();
    }

    function moveDrag(kind, ev) {
      if (destroyed || !dragging) {
        return;
      }
      if (activeInputKind && activeInputKind !== kind) {
        return;
      }
      if (
        kind === 'pointer' &&
        activePointerId !== null &&
        typeof ev.pointerId === 'number' &&
        ev.pointerId !== activePointerId
      ) {
        return;
      }
      stopEvent(ev);
      const vp = getViewportSize(doc, win);
      draftRect = normalizeAndClampRect(
        dragStartX,
        dragStartY,
        Number(ev.clientX),
        Number(ev.clientY),
        vp.width,
        vp.height,
        minSide
      );
      renderDraft();
    }

    function endDrag(kind, ev) {
      if (destroyed || !dragging) {
        return;
      }
      if (activeInputKind && activeInputKind !== kind) {
        return;
      }
      if (
        kind === 'pointer' &&
        activePointerId !== null &&
        typeof ev.pointerId === 'number' &&
        ev.pointerId !== activePointerId
      ) {
        return;
      }
      stopEvent(ev);
      const vp = getViewportSize(doc, win);
      const endX = Number.isFinite(Number(ev.clientX)) ? Number(ev.clientX) : dragStartX;
      const endY = Number.isFinite(Number(ev.clientY)) ? Number(ev.clientY) : dragStartY;
      const rect = normalizeAndClampRect(
        dragStartX,
        dragStartY,
        endX,
        endY,
        vp.width,
        vp.height,
        minSide
      );
      dragging = false;
      activeInputKind = null;
      activePointerId = null;
      draftRect = null;
      renderDraft();
      if (rect) {
        if (addAnnotation(rect, activeTool, null)) {
          announce('Added ' + activeTool + ' box.');
        } else {
          announce('Annotation limit reached.');
        }
      }
    }

    function onPointerCancel(ev) {
      if (destroyed || !dragging || activeInputKind !== 'pointer') {
        return;
      }
      if (
        activePointerId !== null &&
        typeof ev.pointerId === 'number' &&
        ev.pointerId !== activePointerId
      ) {
        return;
      }
      dragging = false;
      activeInputKind = null;
      activePointerId = null;
      draftRect = null;
      renderDraft();
    }

    function handleKeyDown(ev) {
      if (destroyed) {
        return;
      }
      const key = ev.key;
      if (key === 'Escape' || key === 'Esc') {
        stopEvent(ev);
        cancelAnnotations('escape');
        return;
      }
      if ((ev.ctrlKey || ev.metaKey) && (key === 'z' || key === 'Z')) {
        stopEvent(ev);
        undoLast();
        return;
      }
      if (key === 'Enter') {
        stopEvent(ev);
        // Because this listener is attached to `doc` outside our closed Shadow
        // DOM, Chromium retargets `ev.target` to `host` whenever a toolbar
        // button inside `shadow` is focused. Inspect `shadow.activeElement`
        // first so Enter activates the focused toolbar control instead of
        // falling through to confirmAnnotations().
        let target = null;
        if (
          shadow.activeElement &&
          shadow.activeElement !== backdrop &&
          shadow.activeElement !== host
        ) {
          target = shadow.activeElement;
        } else if (ev.target && ev.target !== host && ev.target !== backdrop) {
          target = ev.target;
        } else if (
          doc.activeElement &&
          doc.activeElement !== host &&
          doc.activeElement !== backdrop
        ) {
          target = doc.activeElement;
        }

        if (target === cancelBtn) {
          cancelAnnotations('button');
        } else if (target === undoBtn) {
          undoLast();
        } else if (target === clearBtn) {
          clearAll();
        } else if (target === autoMaskBtn) {
          autoMaskPii();
        } else if (target === blurBtn) {
          setTool(MODES.PIXELATE);
        } else if (target === blackoutBtn) {
          setTool(MODES.BLACKOUT);
        } else if (target === highlightBtn) {
          setTool(MODES.HIGHLIGHT);
        } else {
          confirmAnnotations();
        }
        return;
      }
      if (!ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        if (key === '1' || key === 'b' || key === 'B') {
          stopEvent(ev);
          setTool(MODES.PIXELATE);
        } else if (key === '2' || key === 'k' || key === 'K') {
          stopEvent(ev);
          setTool(MODES.BLACKOUT);
        } else if (key === '3' || key === 'h' || key === 'H') {
          stopEvent(ev);
          setTool(MODES.HIGHLIGHT);
        }
      }
    }

    function onPointerDown(ev) {
      beginDrag('pointer', ev);
    }
    function onPointerMove(ev) {
      moveDrag('pointer', ev);
    }
    function onPointerUp(ev) {
      endDrag('pointer', ev);
    }
    function onMouseDown(ev) {
      beginDrag('mouse', ev);
    }
    function onMouseMove(ev) {
      moveDrag('mouse', ev);
    }
    function onMouseUp(ev) {
      endDrag('mouse', ev);
    }

    addTrackedListener(backdrop, 'pointerdown', onPointerDown, true);
    addTrackedListener(doc, 'pointermove', onPointerMove, true);
    addTrackedListener(doc, 'pointerup', onPointerUp, true);
    addTrackedListener(doc, 'pointercancel', onPointerCancel, true);
    addTrackedListener(backdrop, 'mousedown', onMouseDown, true);
    addTrackedListener(doc, 'mousemove', onMouseMove, true);
    addTrackedListener(doc, 'mouseup', onMouseUp, true);
    addTrackedListener(doc, 'keydown', handleKeyDown, true);

    addTrackedListener(blurBtn, 'click', function (ev) {
      stopEvent(ev);
      setTool(MODES.PIXELATE);
    });
    addTrackedListener(blackoutBtn, 'click', function (ev) {
      stopEvent(ev);
      setTool(MODES.BLACKOUT);
    });
    addTrackedListener(highlightBtn, 'click', function (ev) {
      stopEvent(ev);
      setTool(MODES.HIGHLIGHT);
    });
    addTrackedListener(autoMaskBtn, 'click', function (ev) {
      stopEvent(ev);
      autoMaskPii();
    });
    addTrackedListener(undoBtn, 'click', function (ev) {
      stopEvent(ev);
      undoLast();
    });
    addTrackedListener(clearBtn, 'click', function (ev) {
      stopEvent(ev);
      clearAll();
    });
    addTrackedListener(confirmBtn, 'click', function (ev) {
      stopEvent(ev);
      confirmAnnotations();
    });
    addTrackedListener(cancelBtn, 'click', function (ev) {
      stopEvent(ev);
      cancelAnnotations('button');
    });

    mountTarget.appendChild(host);
    syncToolButtons();
    renderAnnotations();
    announce(
      'Screenshot redaction editor active. Drag to blur or redact, press Auto-mask PII, Enter to save, or Escape to cancel.'
    );
    if (typeof backdrop.focus === 'function') {
      try {
        backdrop.focus();
      } catch (_err) {
        // Ignore in headless/stub environments.
      }
    }

    const controller = {
      host,
      promise: donePromise,
      isActive: function () {
        return !destroyed;
      },
      getTool: function () {
        return activeTool;
      },
      setTool,
      getAnnotations: function () {
        return buildPayload().annotations;
      },
      autoMaskPii,
      undo: undoLast,
      clear: clearAll,
      confirm: confirmAnnotations,
      cancel: cancelAnnotations,
      destroy: function (reason) {
        return cancelAnnotations(reason || 'destroyed');
      },
    };

    if (activeEditors) {
      activeEditors.set(doc, controller);
    }

    return controller;
  }

  const api = Object.freeze({
    OVERLAY_ATTR,
    MODES,
    MAX_ANNOTATIONS,
    DEFAULT_BLOCK_SIZE,
    DEFAULT_BORDER_PX,
    passesLuhnCheck,
    detectPiiSpans,
    scanDocumentForPiiRects,
    createAnnotationEditor,
  });

  if (typeof module !== 'undefined' && module && module.exports) {
    module.exports = api;
  }

  return api;
})();

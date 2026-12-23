// Copyright 2026 boring. BSD style license.
// Structural DOM detector for Browser-in-the-Browser (BitB) fake login popups.
// Runs in an isolated world (PhoneScamTabHelper) inside
// globalThis.__boringScamBundle with zero extra IPCs, and evaluates to a
// frozen plain object so Node.js can test it directly (test_bitb_detect.js).
//
// Privacy invariant: NEVER reads <input> values, passwords, or form data.
// Inspects ONLY structural attributes (type, autocomplete, name, id,
// placeholder, aria-label, className, role), computed layout styles
// (position, zIndex, display, visibility, opacity), bounding rects, and
// fake window-chrome / fake address-bar text.
(() => {
  'use strict';

  const MAX_ELEMENTS = 600;
  const MAX_DESCENDANTS = 240;
  const MAX_FIELD_LEN = 256;

  // Bare domain suffixes only (no URL schemes).
  const LEGITIMATE_IDP_DOMAINS = [
    'google.com',
    'googleapis.com',
    'microsoftonline.com',
    'microsoft.com',
    'live.com',
    'windows.net',
    'apple.com',
    'icloud.com',
    'okta.com',
    'oktapreview.com',
    'okta-emea.com',
    'github.com',
    'paypal.com',
    'auth0.com',
    'onelogin.com',
    'duosecurity.com',
    'salesforce.com',
    'amazon.com',
    'awsapps.com',
    'yahoo.com',
    'proton.me',
    'facebook.com',
    'steamcommunity.com',
    'linkedin.com',
    'discord.com',
    'dropbox.com',
    'stripe.com',
    'coinbase.com',
    'slack.com',
  ];

  // Known identity-provider host patterns spoofed in fake BitB address bars.
  const SPOOFED_IDP_EXACT_HOSTS = [
    'accounts.google.com',
    'myaccount.google.com',
    'oauth2.googleapis.com',
    'login.microsoftonline.com',
    'login.live.com',
    'login.microsoft.com',
    'account.microsoft.com',
    'appleid.apple.com',
    'idmsa.apple.com',
    'account.apple.com',
    'login.salesforce.com',
    'signin.aws.amazon.com',
    'login.yahoo.com',
    'account.proton.me',
    'dashboard.stripe.com',
    'login.coinbase.com',
  ];

  const SPOOFED_IDP_SUBDOMAIN_PARENTS = [
    'okta.com',
    'oktapreview.com',
    'okta-emea.com',
    'auth0.com',
    'onelogin.com',
    'duosecurity.com',
    'awsapps.com',
  ];

  const SPOOFED_IDP_PATH_TARGETS = [
    {domain: 'github.com', paths: ['/login', '/session']},
    {domain: 'paypal.com', paths: ['/signin', '/login']},
    {domain: 'facebook.com', paths: ['/login']},
    {domain: 'steamcommunity.com', paths: ['/openid', '/login']},
    {domain: 'linkedin.com', paths: ['/login']},
    {domain: 'discord.com', paths: ['/login']},
    {domain: 'dropbox.com', paths: ['/login']},
    {domain: 'slack.com', paths: ['/signin']},
  ];

  const BORING_DOMAIN_RE = /^(?:[a-z0-9-]+\.)*boringbrowser\.[a-z]{2,10}$/;
  const SAFE_LOCAL_OR_GOV_RE =
      /^(?:localhost|127\.0\.0\.1|::1|(?:\S+\.)?(?:local|localhost|internal|lan|gov|edu|mil))$/;

  const DIALOG_SELECTOR =
      'dialog, [role="dialog"], [role="alertdialog"], [aria-modal="true"]';

  const TITLEBAR_HINT_RE =
      /\b(?:title[-_]?bar|window[-_]?(?:header|top|bar|head)|browser[-_]?(?:header|bar|top)|popup[-_]?(?:header|bar|top)|chrome[-_]?bar|modal[-_]?window[-_]?bar)\b/i;

  const URLBAR_HINT_RE =
      /\b(?:url[-_]?bar|address[-_]?bar|addressbar|omnibox|location[-_]?bar|domain[-_]?bar|ssl[-_]?bar|fake[-_]?url|browser[-_]?url)\b/i;

  const LOCK_HINT_RE =
      /\b(?:lock|padlock|https[-_]?icon|ssl[-_]?icon|secure[-_]?icon|security[-_]?icon)\b/i;

  const MINIMIZE_HINT_RE = /\b(?:minimize|minimise|win[-_]?min|btn[-_]?min|dot[-_]?yellow)\b/i;
  const MAXIMIZE_HINT_RE = /\b(?:maximize|maximise|restore|win[-_]?max|btn[-_]?max|dot[-_]?green)\b/i;
  const CLOSE_HINT_RE = /\b(?:close|dismiss|win[-_]?close|btn[-_]?close|dot[-_]?red)\b/i;
  const TRAFFIC_LIGHT_RE = /\b(?:traffic[-_]?light|mac[-_]?(?:btn|dot|control)|window[-_]?dot)\b/i;

  const LOGIN_INPUT_HINT_RE =
      /\b(?:email|e[-_]?mail|user(?:name)?|login|account|identifier|passwd|password|passcode|otp|verification|phone)\b/i;

  const SIGNIN_TITLE_RE =
      /\b(?:sign\s*in|log\s*in|login|google\s+accounts|microsoft|apple\s*id|okta|github|paypal|verify\s+your\s+identity|single\s+sign[- ]on)\b/i;

  function cleanText(raw, limit) {
    const cap = limit || MAX_FIELD_LEN;
    return String(raw || '')
        .replace(/[\u200B-\u200D\u2060\uFEFF]/g, '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, cap);
  }

  function attrOf(el, name) {
    if (!el || typeof el.getAttribute !== 'function') return '';
    return cleanText(el.getAttribute(name), MAX_FIELD_LEN);
  }

  function cleanHost(rawHost) {
    let host = String(rawHost || '').trim().toLowerCase();
    if (!host) return '';
    const schemeIdx = host.indexOf('://');
    if (schemeIdx !== -1) host = host.slice(schemeIdx + 3);
    const slashIdx = host.search(/[/?#\\]/);
    if (slashIdx !== -1) host = host.slice(0, slashIdx);
    const atIdx = host.lastIndexOf('@');
    if (atIdx !== -1) host = host.slice(atIdx + 1);
    if (host.startsWith('[')) {
      const end = host.indexOf(']');
      host = end !== -1 ? host.slice(1, end) : host.slice(1);
    } else {
      const colonIdx = host.lastIndexOf(':');
      if (colonIdx !== -1 && /^\d+$/.test(host.slice(colonIdx + 1))) {
        host = host.slice(0, colonIdx);
      }
    }
    while (host.endsWith('.')) host = host.slice(0, -1);
    return host;
  }

  function hostMatchesDomain(host, domain) {
    return host === domain || host.endsWith('.' + domain);
  }

  function isLegitimateIdpHost(rawHost) {
    const host = cleanHost(rawHost);
    if (!host) return false;
    if (SAFE_LOCAL_OR_GOV_RE.test(host) || BORING_DOMAIN_RE.test(host)) {
      return true;
    }
    for (const d of LEGITIMATE_IDP_DOMAINS) {
      if (hostMatchesDomain(host, d)) return true;
    }
    return false;
  }

  function visibleStyle(win, el) {
    if (!el || el.hidden) return null;
    if (attrOf(el, 'aria-hidden').toLowerCase() === 'true') return null;
    if (win && typeof win.getComputedStyle === 'function') {
      const style = win.getComputedStyle(el);
      if (!style) return null;
      if (style.display === 'none' || style.visibility === 'hidden' ||
          parseFloat(style.opacity) < 0.05) {
        return null;
      }
      return style;
    }
    return {display: 'block', visibility: 'visible', opacity: '1', position: 'static', zIndex: '0'};
  }

  function hasNonZeroRect(el, minW, minH) {
    if (typeof el.getBoundingClientRect !== 'function') return true;
    const rect = el.getBoundingClientRect();
    if (!rect) return true;
    if (rect.width === 0 && rect.height === 0) return false;
    if (minW && rect.width < minW) return false;
    if (minH && rect.height < minH) return false;
    return true;
  }

  function extractIdpMention(text, requireSchemeOrBar) {
    const cleaned = cleanText(text, MAX_FIELD_LEN);
    if (!cleaned) return null;
    const lower = cleaned.toLowerCase();
    const hasHttpsPrefix = lower.includes('https://') || lower.includes('http://');
    if (!hasHttpsPrefix && !requireSchemeOrBar) {
      return null;
    }

    // Extract candidate host+path tokens linearly.
    const tokens = lower.split(/[\s|[\]()<>"'`]+/).filter(Boolean);
    for (let tok of tokens) {
      const hadScheme = tok.startsWith('https://') || tok.startsWith('http://');
      if (hadScheme) {
        tok = tok.slice(tok.indexOf('://') + 3);
      } else if (!requireSchemeOrBar) {
        continue;
      }
      if (!tok.includes('.')) continue;
      const slashIdx = tok.indexOf('/');
      const rawHost = slashIdx === -1 ? tok : tok.slice(0, slashIdx);
      let path = slashIdx === -1 ? '/' : tok.slice(slashIdx);
      const qIdx = path.indexOf('?');
      if (qIdx !== -1) path = path.slice(0, qIdx);
      const host = cleanHost(rawHost);
      if (!host) continue;

      if (SPOOFED_IDP_EXACT_HOSTS.includes(host)) {
        return {host, urlText: cleaned, hasHttpsPrefix: hadScheme || hasHttpsPrefix};
      }
      for (const parent of SPOOFED_IDP_SUBDOMAIN_PARENTS) {
        if (host.endsWith('.' + parent) && host.length > parent.length + 1) {
          return {host, urlText: cleaned, hasHttpsPrefix: hadScheme || hasHttpsPrefix};
        }
      }
      for (const target of SPOOFED_IDP_PATH_TARGETS) {
        if (hostMatchesDomain(host, target.domain)) {
          for (const pfx of target.paths) {
            if (path.startsWith(pfx)) {
              return {host, urlText: cleaned, hasHttpsPrefix: hadScheme || hasHttpsPrefix};
            }
          }
        }
      }
    }
    return null;
  }

  function elementMeta(el) {
    return [
      attrOf(el, 'class'),
      attrOf(el, 'id'),
      attrOf(el, 'aria-label'),
      attrOf(el, 'title'),
      attrOf(el, 'role'),
      attrOf(el, 'alt'),
    ].filter(Boolean).join(' ');
  }

  function detectWindowControls(overlay, win) {
    if (!overlay || typeof overlay.querySelectorAll !== 'function') {
      return {hasWindowControls: false, hasTitlebar: false, fakeTitleText: ''};
    }
    const nodes = overlay.querySelectorAll('button, span, div, a, svg, header');
    const limit = Math.min(nodes.length, MAX_DESCENDANTS);
    let hasMin = false;
    let hasMax = false;
    let hasClose = false;
    let trafficDots = 0;
    let hasTitlebar = false;
    let fakeTitleText = '';

    for (let i = 0; i < limit; i++) {
      const el = nodes[i];
      const style = visibleStyle(win, el);
      if (!style) continue;
      const meta = elementMeta(el);
      const ownText = cleanText(el.textContent, 80);

      if (!hasTitlebar && TITLEBAR_HINT_RE.test(meta)) {
        hasTitlebar = true;
        if (!fakeTitleText && ownText.length >= 3 && ownText.length <= 120) {
          fakeTitleText = ownText;
        }
      }
      if (!fakeTitleText && ownText.length >= 4 && ownText.length <= 90 &&
          SIGNIN_TITLE_RE.test(ownText)) {
        fakeTitleText = ownText;
      }

      if (TRAFFIC_LIGHT_RE.test(meta)) {
        trafficDots++;
      }

      // Check control button symbols only on compact leaf-like controls.
      const compactText = ownText.length <= 4 ? ownText : '';
      if (MINIMIZE_HINT_RE.test(meta) ||
          compactText === '-' || compactText === '\u2212' ||
          compactText === '\u2013' || compactText === '_') {
        hasMin = true;
      }
      if (MAXIMIZE_HINT_RE.test(meta) ||
          compactText === '\u25a1' || compactText === '\u25a2' ||
          compactText === '\u2750' || compactText === '\u25fb' ||
          compactText === '\u2b1c') {
        hasMax = true;
      }
      if (CLOSE_HINT_RE.test(meta) ||
          compactText === '\u00d7' || compactText === '\u2715' ||
          compactText === '\u2716' || compactText === 'X' ||
          compactText === 'x') {
        hasClose = true;
      }
    }

    const controlCount = (hasMin ? 1 : 0) + (hasMax ? 1 : 0) + (hasClose ? 1 : 0);
    const hasWindowControls = controlCount >= 2 || trafficDots >= 3;
    if (!hasTitlebar && hasWindowControls && fakeTitleText) {
      hasTitlebar = true;
    }
    return {hasWindowControls, hasTitlebar, fakeTitleText};
  }

  function detectFakeAddressBar(overlay, win) {
    if (!overlay || typeof overlay.querySelectorAll !== 'function') {
      return {hasFakeAddressBar: false, hasFakeHttpsLock: false, spoofedUrlText: ''};
    }
    const nodes = overlay.querySelectorAll(
        'div, span, p, input, header, svg, img');
    const limit = Math.min(nodes.length, MAX_DESCENDANTS);
    let hasFakeAddressBar = false;
    let hasFakeHttpsLock = false;
    let spoofedUrlText = '';

    for (let i = 0; i < limit; i++) {
      const el = nodes[i];
      if (!visibleStyle(win, el)) continue;
      const meta = elementMeta(el);
      const tag = String(el.tagName || '').toLowerCase();

      if (LOCK_HINT_RE.test(meta)) {
        hasFakeHttpsLock = true;
      }

      // Privacy invariant: NEVER read input field contents; inspect structural
      // attributes (placeholder, aria-label, title) and non-input textContent.
      const candidateText = tag === 'input' ?
          cleanText(
              attrOf(el, 'placeholder') || attrOf(el, 'aria-label') ||
                  attrOf(el, 'title'),
              MAX_FIELD_LEN) :
          cleanText(el.textContent, MAX_FIELD_LEN);

      if (!candidateText) continue;
      if (candidateText.includes('\ud83d\udd12') ||
          candidateText.includes('\ud83d\udd10')) {
        hasFakeHttpsLock = true;
      }

      const looksLikeBar = URLBAR_HINT_RE.test(meta);
      // Avoid matching huge parent containers that contain the entire form.
      if (candidateText.length > 220) continue;

      const hit = extractIdpMention(candidateText, looksLikeBar);
      if (hit) {
        hasFakeAddressBar = true;
        spoofedUrlText = hit.urlText;
        if (hit.hasHttpsPrefix) {
          hasFakeHttpsLock = true;
        }
        break;
      }
    }

    return {hasFakeAddressBar, hasFakeHttpsLock, spoofedUrlText};
  }

  function detectSigninSurface(overlay, win) {
    if (!overlay || typeof overlay.querySelectorAll !== 'function') {
      return {hasSigninSurface: false, hasSigninIframe: false};
    }
    let hasSigninSurface = false;
    let hasSigninIframe = false;

    const iframes = overlay.querySelectorAll('iframe');
    for (let i = 0; i < Math.min(iframes.length, 10); i++) {
      const frame = iframes[i];
      if (!visibleStyle(win, frame)) continue;
      if (hasNonZeroRect(frame, 180, 120)) {
        hasSigninIframe = true;
        break;
      }
    }

    const inputs = overlay.querySelectorAll('input');
    for (let i = 0; i < Math.min(inputs.length, 60); i++) {
      const input = inputs[i];
      const type = attrOf(input, 'type').toLowerCase() || 'text';
      if (type === 'hidden' || type === 'submit' || type === 'button' ||
          type === 'checkbox' || type === 'radio') {
        continue;
      }
      if (!visibleStyle(win, input)) continue;
      if (!hasNonZeroRect(input, 0, 0)) continue;
      // Skip readonly fake URL bars rendered as <input readonly>.
      if (attrOf(input, 'readonly') !== '' ||
          URLBAR_HINT_RE.test(elementMeta(input))) {
        continue;
      }

      const ac = attrOf(input, 'autocomplete').toLowerCase();
      if (type === 'password' || type === 'email' ||
          ac.includes('password') || ac.includes('username') ||
          ac.includes('email') || ac.includes('one-time-code')) {
        hasSigninSurface = true;
        break;
      }
      const meta = [
        attrOf(input, 'name'),
        attrOf(input, 'id'),
        attrOf(input, 'placeholder'),
        attrOf(input, 'aria-label'),
      ].join(' ');
      if (LOGIN_INPUT_HINT_RE.test(meta)) {
        hasSigninSurface = true;
        break;
      }
    }

    return {hasSigninSurface, hasSigninIframe};
  }

  function isInsideCodeOrArticle(el, style) {
    if (!el || typeof el.closest !== 'function') return false;
    try {
      if (el.closest('pre, code')) return true;
      if (style && style.position !== 'fixed' && el.closest('article')) {
        return true;
      }
    } catch (_e) {}
    return false;
  }

  function inspectOverlayCandidate(el, win) {
    const style = visibleStyle(win, el);
    if (!style) return null;
    if (!hasNonZeroRect(el, 220, 160)) return null;

    const isDialog = typeof el.matches === 'function' &&
        el.matches(DIALOG_SELECTOR);
    const zIndex = parseInt(style.zIndex, 10) || 0;
    const isFloating = style.position === 'fixed' ||
        (style.position === 'absolute' && zIndex >= 50) ||
        (isDialog && (style.position === 'fixed' || zIndex >= 10));
    if (!isFloating) return null;

    // Cheap text pre-filter: must mention a dot (hostname) and not be massive.
    const rawText = el.textContent || '';
    if (rawText.length < 18 || rawText.length > 12000 ||
        !rawText.includes('.')) {
      return null;
    }

    const addr = detectFakeAddressBar(el, win);
    if (!addr.hasFakeAddressBar) return null;

    const controls = detectWindowControls(el, win);
    if (!controls.hasWindowControls) return null;

    const surface = detectSigninSurface(el, win);
    const isCodeOrArticle = isInsideCodeOrArticle(el, style);

    return {
      hasFloatingOverlay: true,
      hasTitlebar: controls.hasTitlebar,
      hasWindowControls: controls.hasWindowControls,
      hasFakeAddressBar: addr.hasFakeAddressBar,
      hasFakeHttpsLock: addr.hasFakeHttpsLock,
      hasSigninSurface: surface.hasSigninSurface,
      hasSigninIframe: surface.hasSigninIframe,
      isCodeOrArticleContext: isCodeOrArticle,
      spoofedUrlText: addr.spoofedUrlText,
      fakeTitleText: controls.fakeTitleText,
      overlayZIndex: zIndex,
    };
  }

  function emptySignals() {
    return {
      hasFloatingOverlay: false,
      hasTitlebar: false,
      hasWindowControls: false,
      hasFakeAddressBar: false,
      hasFakeHttpsLock: false,
      hasSigninSurface: false,
      hasSigninIframe: false,
      isCodeOrArticleContext: false,
      spoofedUrlText: '',
      fakeTitleText: '',
      overlayZIndex: 0,
    };
  }

  function extractSignals(doc, win) {
    if (!doc || typeof doc.querySelectorAll !== 'function') {
      return emptySignals();
    }
    const host = (doc.location && doc.location.hostname) ||
        (win && win.location && win.location.hostname) || '';
    if (host && isLegitimateIdpHost(host)) {
      return emptySignals();
    }

    // Cheap fast-path: a live BitB popup must contain an <input> or <iframe>.
    const inputs = doc.querySelectorAll('input');
    const iframes = doc.querySelectorAll('iframe');
    if (inputs.length === 0 && iframes.length === 0) {
      return emptySignals();
    }

    const seen = new Set();

    // 1. Semantic dialogs/modals first regardless of DOM depth.
    const dialogs = doc.querySelectorAll(DIALOG_SELECTOR);
    for (let i = 0; i < Math.min(dialogs.length, MAX_ELEMENTS); i++) {
      const el = dialogs[i];
      if (!el || seen.has(el)) continue;
      seen.add(el);
      const hit = inspectOverlayCandidate(el, win);
      if (hit) return hit;
    }

    // 2. Bounded head + tail scan of generic containers (handles body-appended
    //    BitB overlays on large DOMs without unbounded traversal).
    const candidates = doc.querySelectorAll('div, section, aside, dialog');
    const total = candidates.length;
    if (total <= MAX_ELEMENTS) {
      for (let i = 0; i < total; i++) {
        const el = candidates[i];
        if (!el || seen.has(el)) continue;
        seen.add(el);
        const hit = inspectOverlayCandidate(el, win);
        if (hit) return hit;
      }
      return emptySignals();
    }

    const headCount = Math.floor(MAX_ELEMENTS / 2);
    const tailStart = total - (MAX_ELEMENTS - headCount);
    for (let i = 0; i < headCount; i++) {
      const el = candidates[i];
      if (!el || seen.has(el)) continue;
      seen.add(el);
      const hit = inspectOverlayCandidate(el, win);
      if (hit) return hit;
    }
    for (let i = tailStart; i < total; i++) {
      const el = candidates[i];
      if (!el || seen.has(el)) continue;
      seen.add(el);
      const hit = inspectOverlayCandidate(el, win);
      if (hit) return hit;
    }
    return emptySignals();
  }

  function scanDocument(doc, win) {
    const signals = extractSignals(doc, win);
    const suspicious = !!(
        signals.hasFloatingOverlay &&
        signals.hasFakeAddressBar &&
        signals.hasWindowControls &&
        (signals.hasTitlebar || signals.hasFakeHttpsLock) &&
        (signals.hasSigninSurface || signals.hasSigninIframe) &&
        !signals.isCodeOrArticleContext);
    return Object.assign({suspicious}, signals);
  }

  return Object.freeze({
    isLegitimateIdpHost,
    extractSignals,
    scanDocument,
  });
})();

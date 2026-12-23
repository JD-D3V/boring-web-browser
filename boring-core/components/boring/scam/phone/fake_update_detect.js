// Copyright 2026 boring. BSD style license.
// Detects ClearFake, SocGholish, and fake-browser-update modal/interstitial
// lures ("Update Chrome", "Browser out of date", "Critical browser update
// required", "Install Update.exe / ChromeUpdate.zip / .js") WITHOUT requiring
// a phone number. Evaluates to a frozen plain object so Node.js can test it
// directly (test_fake_update_detect.js) and PhoneScamTabHelper can cache it
// inside globalThis.__boringScamBundle with zero extra IPCs.
//
// Privacy and zero-FP invariants:
//   - Never reads form input values or touches network APIs.
//   - Strictly ignores legitimate browser vendor and release domains
//     (google.com, chrome.com, chromium.org, mozilla.org, firefox.com,
//     microsoft.com, apple.com, github.com, boringbrowser.*, local/gov/edu).
//   - Stays quiet on normal release notes, changelogs, security blogs, and
//     legitimate "unsupported browser" notices that link only to official
//     vendor sites without payload downloads or social-engineering coercion.
(() => {
  'use strict';

  const MAX_TEXT = 30000;
  const MAX_ELEMENTS = 600;
  const MAX_LINKS = 120;
  const MAX_BUTTONS = 60;

  // Bare domain suffixes only (no URL schemes).
  const LEGITIMATE_VENDOR_DOMAINS = [
    'google.com',
    'chrome.com',
    'chromium.org',
    'mozilla.org',
    'firefox.com',
    'microsoft.com',
    'windowsupdate.com',
    'apple.com',
    'github.com',
    'githubusercontent.com',
    'opera.com',
    'brave.com',
    'vivaldi.com',
  ];

  const BORING_DOMAIN_RE = /^(?:[a-z0-9-]+\.)*boringbrowser\.[a-z]{2,10}$/;
  const SAFE_LOCAL_OR_GOV_RE =
      /^(?:localhost|127\.0\.0\.1|::1|(?:\S+\.)?(?:local|localhost|internal|gov|edu|mil))$/;

  const BROWSER_TARGET_PATTERNS = [
    /\b(?:google\s+chrome|chrome\s+browser|chromium|mozilla\s+firefox|firefox\s+browser|microsoft\s+edge|edge\s+browser|apple\s+safari|safari\s+browser|opera\s+browser|brave\s+browser|boring\s+browser)\b/,
    /\b(?:your|this)\s+(?:web\s+)?browser\b/,
    /\b(?:chrome|firefox|edge|safari|browser)\s+(?:update|version|installer|patch|hotfix|security\s+update|extension|component)\b/,
    /\b(?:update|upgrade|reinstall|install)\s+(?:google\s+)?(?:chrome|firefox|edge|safari|your\s+browser|browser)\b/,
    /\b(?:root\s+certificate|browser\s+certificate)\s+(?:update|expired|missing|required)\b/,
  ];

  const OUTDATED_CLAIM_PATTERNS = [
    /\b(?:is|are|appears\s+to\s+be|seems\s+to\s+be)?\s*(?:severely\s+|critically\s+|seriously\s+)?(?:out\s+of\s+date|outdated|obsolete|unsupported|deprecated)\b/,
    /\b(?:critical|urgent|important|mandatory|required|recommended|emergency)\s+(?:browser\s+|chrome\s+|firefox\s+|edge\s+|security\s+)?update(?:\s+(?:required|needed|available|ready))?\b/,
    /\b(?:browser|chrome|firefox|edge|safari)\s+update\s+(?:required|needed|available|ready|failed|pending)\b/,
    /\b(?:couldn't|could\s+not|unable\s+to|failed\s+to|wasn't\s+able\s+to)\s+(?:update|auto[- ]?update)\s+(?:chrome|firefox|edge|your\s+browser|automatically)\b/,
    /\b(?:version|copy)\s+(?:of\s+)?(?:chrome|firefox|edge|safari|your\s+browser)\s+(?:is\s+)?(?:no\s+longer\s+supported|too\s+old|out\s+of\s+date|outdated|vulnerable)\b/,
    /\b(?:must|need\s+to|needs\s+to)\s+(?:update|upgrade|install\s+the\s+latest)\s+(?:chrome|firefox|edge|safari|your\s+browser|browser)\b/,
    /\b(?:new\s+version\s+of|latest\s+version\s+of)\s+(?:google\s+)?(?:chrome|firefox|edge|safari)\s+(?:is\s+)?(?:available|required|ready)\b/,
    /\b(?:automatic\s+update|auto[- ]?update)\s+(?:is\s+disabled|failed|could\s+not\s+complete)\b/,
  ];

  const ACTION_LURE_PATTERNS = [
    /\b(?:update|upgrade|reinstall)\s+(?:google\s+)?(?:chrome|firefox|edge|safari|browser|now)\b/,
    /\b(?:download|install|get|run|apply)\s+(?:the\s+)?(?:latest\s+|critical\s+|security\s+|chrome\s+|browser\s+)?(?:update|patch|hotfix|installer|fix|new\s+version)\b/,
    /\b(?:download|install)\s+(?:google\s+)?(?:chrome|firefox|edge)\b/,
    /\b(?:click\s+(?:here\s+)?to\s+(?:update|download|install)|fix\s+browser\s+now)\b/,
  ];

  const LURE_PRESSURE_PATTERNS = [
    /\b(?:to\s+view\s+this\s+(?:page|site|website|content|document)|to\s+continue\s+(?:browsing|reading|viewing)|cannot\s+(?:display|load|render)\s+this\s+page\s+properly)\b/,
    /\b(?:open|run|launch|execute|double[- ]?click)\s+(?:the\s+)?(?:downloaded\s+)?(?:file|installer|package|update|archive|zip|setup|script)\b/,
    /\b(?:extract|unzip)\s+(?:the\s+)?(?:zip|archive|folder|file)\b/,
    /\b(?:click|select|choose)\s+["']?(?:keep|keep\s+anyway|run\s+anyway|more\s+info|allow)["']?\b/,
    /\b(?:run\s+as\s+administrator|enable\s+powershell|open\s+powershell|press\s+win\s*\+\s*r|windows\s+key\s*\+\s*r)\b/,
    /\b(?:smartscreen|antivirus|defender)\s+(?:warning|prompt|may\s+warn)\b/,
    /\b(?:temporarily\s+disable|turn\s+off)\s+(?:your\s+)?(?:antivirus|defender|protection)\b/,
  ];

  // Suspicious payload filenames mentioned directly in lure text.
  const PAYLOAD_TEXT_RE =
      /\b(?:chrome|browser|edge|firefox|safari|google|critical|security|system|client|auto|web)?[_-]?(?:update|updater|patch|hotfix|setup|install(?:er)?|fix|upgrade)(?:[_-]?v?\d+(?:\.\d+)*)?\.(?:exe|msi|zip|rar|7z|js|jse|hta|bat|cmd|ps1|vbs|vbe|scr|iso|img|dmg|pkg|lnk|wsf)\b/i;

  // Executable / script / archive / disk-image extensions on download URLs.
  const DANGEROUS_EXT_RE =
      /\.(?:exe|msi|zip|rar|7z|js|jse|hta|bat|cmd|ps1|vbs|vbe|scr|iso|img|dmg|pkg|lnk|wsf)(?:$|[?#])/i;

  const DIALOG_SELECTOR =
      'dialog, [role="dialog"], [role="alertdialog"], [aria-modal="true"]';

  function normalise(text) {
    return String(text || '')
        .slice(0, MAX_TEXT)
        .replace(/[\u200B-\u200D\u2060\uFEFF]/g, '')
        .replace(/[\u2018\u2019]/g, "'")
        .replace(/[\u201C\u201D]/g, '"')
        .replace(/\s+/g, ' ')
        .trim()
        .toLowerCase();
  }

  function cleanHost(rawHost) {
    let host = String(rawHost || '').trim().toLowerCase();
    if (!host) return '';
    // Strip scheme if a caller passed an origin or URL string.
    const schemeIdx = host.indexOf('://');
    if (schemeIdx !== -1) {
      host = host.slice(schemeIdx + 3);
    }
    const slashIdx = host.search(/[/?#\\]/);
    if (slashIdx !== -1) {
      host = host.slice(0, slashIdx);
    }
    const atIdx = host.lastIndexOf('@');
    if (atIdx !== -1) {
      host = host.slice(atIdx + 1);
    }
    if (host.startsWith('[')) {
      const end = host.indexOf(']');
      host = end !== -1 ? host.slice(1, end) : host.slice(1);
    } else {
      const colonIdx = host.lastIndexOf(':');
      if (colonIdx !== -1 && /^\d+$/.test(host.slice(colonIdx + 1))) {
        host = host.slice(0, colonIdx);
      }
    }
    while (host.endsWith('.')) {
      host = host.slice(0, -1);
    }
    return host;
  }

  function isLegitimateVendorHost(rawHost) {
    const host = cleanHost(rawHost);
    if (!host) return false;
    if (SAFE_LOCAL_OR_GOV_RE.test(host) || BORING_DOMAIN_RE.test(host)) {
      return true;
    }
    for (const domain of LEGITIMATE_VENDOR_DOMAINS) {
      if (host === domain || host.endsWith('.' + domain)) {
        return true;
      }
    }
    return false;
  }

  function extractLinkHost(href) {
    const raw = String(href || '').trim();
    if (!raw) return '';
    const match = /^[a-z][a-z0-9+.-]*:\/\/([^/?#\\]+)/i.exec(raw);
    if (!match) return '';
    return cleanHost(match[1]);
  }

  function matchesAny(text, patterns) {
    for (const pattern of patterns) {
      if (pattern.test(text)) return true;
    }
    return false;
  }

  function inspectLinksAndButtons(text, links, buttons) {
    let suspiciousPayload = PAYLOAD_TEXT_RE.test(text);
    let hasInteractiveCta = false;
    let hasOfficialVendorLink = false;
    let hasNonVendorActionLink = false;
    let ctaTextFromControls = false;

    const safeLinks = Array.isArray(links) ? links.slice(0, MAX_LINKS) : [];
    for (const link of safeLinks) {
      const href = String((link && link.href) || '').trim();
      const downloadAttr = String((link && link.download) || '').trim();
      const label = normalise(link && link.text);
      const hrefLower = href.toLowerCase();
      const linkHost = extractLinkHost(href);
      const isVendorLink = !!linkHost && isLegitimateVendorHost(linkHost);
      const isActionLabel = matchesAny(label, ACTION_LURE_PATTERNS);

      if (isActionLabel) {
        ctaTextFromControls = true;
      }

      if (/^(?:blob|data):/i.test(hrefLower)) {
        if (downloadAttr || isActionLabel || DANGEROUS_EXT_RE.test(downloadAttr)) {
          suspiciousPayload = true;
        }
        hasNonVendorActionLink = true;
        hasInteractiveCta = true;
        continue;
      }

      if (downloadAttr) {
        if (DANGEROUS_EXT_RE.test(downloadAttr) || !isVendorLink) {
          suspiciousPayload = true;
        }
        if (!isVendorLink) {
          hasNonVendorActionLink = true;
          hasInteractiveCta = true;
        }
      }

      if (href && !isVendorLink && DANGEROUS_EXT_RE.test(hrefLower)) {
        suspiciousPayload = true;
        hasNonVendorActionLink = true;
        hasInteractiveCta = true;
      }

      if (isVendorLink) {
        hasOfficialVendorLink = true;
      } else if (isActionLabel) {
        hasNonVendorActionLink = true;
        hasInteractiveCta = true;
      }
    }

    const safeButtons = Array.isArray(buttons) ? buttons.slice(0, MAX_BUTTONS) : [];
    for (const btn of safeButtons) {
      const label = normalise(typeof btn === 'string' ? btn : (btn && btn.text));
      if (matchesAny(label, ACTION_LURE_PATTERNS)) {
        ctaTextFromControls = true;
        hasInteractiveCta = true;
      }
    }

    const onlyOfficialVendorLinks =
        hasOfficialVendorLink && !hasNonVendorActionLink && !hasInteractiveCta &&
        !suspiciousPayload;

    return {
      suspiciousPayload,
      hasInteractiveCta,
      ctaTextFromControls,
      onlyOfficialVendorLinks,
    };
  }

  function hasSuspiciousPayload(text, links) {
    return inspectLinksAndButtons(String(text || ''), links || [], [])
        .suspiciousPayload;
  }

  function classify(text, links, buttons) {
    const lower = normalise(text);
    const kinds = [];
    if (matchesAny(lower, BROWSER_TARGET_PATTERNS)) {
      kinds.push('browserTarget');
    }
    if (matchesAny(lower, OUTDATED_CLAIM_PATTERNS)) {
      kinds.push('outdatedClaim');
    }
    const controls = inspectLinksAndButtons(String(text || ''), links, buttons);
    if (matchesAny(lower, ACTION_LURE_PATTERNS) || controls.ctaTextFromControls) {
      kinds.push('actionLure');
    }
    if (controls.suspiciousPayload) {
      kinds.push('suspiciousPayload');
    }
    if (matchesAny(lower, LURE_PRESSURE_PATTERNS)) {
      kinds.push('lurePressure');
    }
    return {kinds, controls};
  }

  // snapshot: {
  //   host,          page hostname (e.g. location.hostname)
  //   text,          visible text of the overlay or page
  //   links,         [{href, download, text}]
  //   buttons,       [string | {text}]
  //   layout: {
  //     overlay,     fixed/modal/dialog holding the fake-update lure
  //     fullscreen,  document.fullscreenElement is active
  //     bare,        bare interstitial page (few links, no nav/header/footer)
  //   }
  // }
  function analyse(snapshot, tabSuspicious) {
    const quiet = {lure: false, kinds: [], layout: []};
    if (!snapshot) return quiet;
    if (isLegitimateVendorHost(snapshot.host)) {
      return quiet;
    }

    const text = String(snapshot.text || '');
    const links = snapshot.links || [];
    const buttons = snapshot.buttons || [];
    const layout = snapshot.layout || {};
    const {kinds, controls} = classify(text, links, buttons);

    const has = (k) => kinds.includes(k);
    if (!has('browserTarget') || !has('outdatedClaim')) {
      return {lure: false, kinds, layout: []};
    }

    const layoutNames = ['overlay', 'fullscreen', 'bare'].filter(
        (name) => !!layout[name]);

    if (tabSuspicious) {
      const lure = has('suspiciousPayload') ||
          (!controls.onlyOfficialVendorLinks &&
           (has('actionLure') || has('lurePressure')));
      return {lure, kinds, layout: layoutNames};
    }

    const suspiciousLayout = !!(layout.overlay || layout.fullscreen || layout.bare);
    if (!suspiciousLayout) {
      return {lure: false, kinds, layout: layoutNames};
    }

    if (has('suspiciousPayload')) {
      return {lure: true, kinds, layout: layoutNames};
    }

    if (controls.onlyOfficialVendorLinks) {
      return {lure: false, kinds, layout: layoutNames};
    }

    // Without an explicit executable/archive payload, require an update CTA
    // combined with either ClearFake/SocGholish coercion instructions or an
    // interactive non-vendor button/link inside the fake-update overlay/page.
    const lure = has('actionLure') &&
        (has('lurePressure') || controls.hasInteractiveCta);
    return {lure, kinds, layout: layoutNames};
  }

  // ---- Reading a live page ----

  function visibleStyle(win, el) {
    if (!el || !win || typeof win.getComputedStyle !== 'function') {
      return null;
    }
    const style = win.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' ||
        parseFloat(style.opacity) < 0.1) {
      return null;
    }
    return style;
  }

  function extractScopeLinksAndButtons(scope) {
    const links = [];
    const buttons = [];
    if (!scope || typeof scope.querySelectorAll !== 'function') {
      return {links, buttons};
    }
    const anchors = scope.querySelectorAll('a[href], a[download]');
    for (let i = 0; i < Math.min(anchors.length, MAX_LINKS); i++) {
      const a = anchors[i];
      links.push({
        href: typeof a.getAttribute === 'function' ?
            (a.getAttribute('href') || '') : (a.href || ''),
        download: typeof a.getAttribute === 'function' ?
            (a.getAttribute('download') || (a.hasAttribute && a.hasAttribute('download') ? '1' : '')) :
            '',
        text: (a.textContent || '').slice(0, 120),
      });
    }
    const btns = scope.querySelectorAll('button, [role="button"]');
    for (let i = 0; i < Math.min(btns.length, MAX_BUTTONS); i++) {
      const b = btns[i];
      const label = (b.textContent || '').trim() ||
          (typeof b.getAttribute === 'function' ?
              (b.getAttribute('aria-label') || '') : '');
      if (label) {
        buttons.push(label.slice(0, 120));
      }
    }
    return {links, buttons};
  }

  function inspectOverlayCandidate(el, win, viewport) {
    const style = visibleStyle(win, el);
    if (!style) return null;
    if (typeof el.getBoundingClientRect !== 'function') return null;
    const rect = el.getBoundingClientRect();
    const area = rect.width * rect.height;
    if (area <= 0) return null;

    const isDialog = typeof el.matches === 'function' &&
        el.matches(DIALOG_SELECTOR);
    const zIndex = parseInt(style.zIndex, 10) || 0;
    const placed = style.position === 'fixed' ||
        (style.position === 'absolute' && zIndex >= 10);
    if (!isDialog && !(placed && area >= 0.12 * viewport)) {
      return null;
    }

    // Cheap pre-filter via textContent before touching innerText.
    const rawLen = (el.textContent || '').length;
    if (rawLen < 20 || rawLen > 2800) return null;
    const anchorCount = typeof el.querySelectorAll === 'function' ?
        el.querySelectorAll('a[href]').length : 0;
    if (anchorCount > 8) return null;

    const inner = (el.innerText || el.textContent || '').slice(0, 2800);
    const lower = normalise(inner);
    if (matchesAny(lower, BROWSER_TARGET_PATTERNS) &&
        matchesAny(lower, OUTDATED_CLAIM_PATTERNS)) {
      const {links, buttons} = extractScopeLinksAndButtons(el);
      return {text: inner, links, buttons};
    }
    return null;
  }

  function findFakeUpdateOverlay(doc, win) {
    if (!doc || typeof doc.querySelectorAll !== 'function') return null;
    const vw = (win && win.innerWidth) || 1;
    const vh = (win && win.innerHeight) || 1;
    const viewport = vw * vh;
    const seen = new Set();

    // Inspect semantic dialogs/modals first regardless of DOM depth.
    const dialogs = doc.querySelectorAll(DIALOG_SELECTOR);
    const dialogLimit = Math.min(dialogs.length, MAX_ELEMENTS);
    for (let i = 0; i < dialogLimit; i++) {
      const el = dialogs[i];
      if (!el || seen.has(el)) continue;
      seen.add(el);
      const hit = inspectOverlayCandidate(el, win, viewport);
      if (hit) return hit;
    }

    // Scan both head and tail of generic containers within MAX_ELEMENTS so
    // body-appended ClearFake/SocGholish overlays on large pages (> 600 divs)
    // are always inspected without unbounded DOM traversal.
    const candidates = doc.querySelectorAll('div, section, aside, dialog');
    const total = candidates.length;
    if (total <= MAX_ELEMENTS) {
      for (let i = 0; i < total; i++) {
        const el = candidates[i];
        if (!el || seen.has(el)) continue;
        seen.add(el);
        const hit = inspectOverlayCandidate(el, win, viewport);
        if (hit) return hit;
      }
      return null;
    }

    const headCount = Math.floor(MAX_ELEMENTS / 2);
    const tailStart = total - (MAX_ELEMENTS - headCount);
    for (let i = 0; i < headCount; i++) {
      const el = candidates[i];
      if (!el || seen.has(el)) continue;
      seen.add(el);
      const hit = inspectOverlayCandidate(el, win, viewport);
      if (hit) return hit;
    }
    for (let i = tailStart; i < total; i++) {
      const el = candidates[i];
      if (!el || seen.has(el)) continue;
      seen.add(el);
      const hit = inspectOverlayCandidate(el, win, viewport);
      if (hit) return hit;
    }
    return null;
  }

  function scanDocument(doc, win, tabSuspicious) {
    const quiet = {lure: false, kinds: [], layout: []};
    if (!doc) return quiet;
    const host = (doc.location && doc.location.hostname) ||
        (win && win.location && win.location.hostname) || '';
    if (isLegitimateVendorHost(host)) {
      return quiet;
    }

    const bodyText = (doc.body && (doc.body.innerText || doc.body.textContent)) || '';
    const lowerBody = normalise(bodyText);
    if (!matchesAny(lowerBody, BROWSER_TARGET_PATTERNS) ||
        !matchesAny(lowerBody, OUTDATED_CLAIM_PATTERNS)) {
      return quiet;
    }

    const overlay = findFakeUpdateOverlay(doc, win);
    if (overlay) {
      return analyse(
          {
            host,
            text: overlay.text,
            links: overlay.links,
            buttons: overlay.buttons,
            layout: {
              overlay: true,
              fullscreen: !!doc.fullscreenElement,
              bare: false,
            },
          },
          !!tabSuspicious);
    }

    const {links, buttons} = extractScopeLinksAndButtons(doc);
    const landmarks = typeof doc.querySelectorAll === 'function' ?
        doc.querySelectorAll(
            'nav, header, footer, article, [role="navigation"], [role="contentinfo"]')
            .length :
        0;
    const bare = links.length <= 6 && landmarks === 0 && bodyText.length <= 2200;
    return analyse(
        {
          host,
          text: bodyText,
          links,
          buttons,
          layout: {
            overlay: false,
            fullscreen: !!doc.fullscreenElement,
            bare,
          },
        },
        !!tabSuspicious);
  }

  return Object.freeze({
    isLegitimateVendorHost,
    hasSuspiciousPayload,
    classify,
    analyse,
    scanDocument,
  });
})();

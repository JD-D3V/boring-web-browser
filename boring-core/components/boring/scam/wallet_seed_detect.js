// Copyright 2026 boring. BSD style license.
// Structural DOM detector for Crypto-Wallet Seed-Phrase Phishing and Web3
// Drainer lures (Scam Shield v5A). Runs in an isolated world
// (PhoneScamTabHelper) inside globalThis.__boringScamBundle with zero extra
// IPCs, and evaluates to a frozen plain object so Node.js can test it directly
// (test_wallet_seed_detect.js).
//
// Privacy invariant: NEVER reads form input contents, typed seed words,
// textarea contents, or select state; NEVER uses network APIs. Inspects ONLY
// structural attributes (type, name, id, placeholder, aria-label, title, class,
// role, autocomplete, data-testid), visible headings, button/label text, image
// alt text, and computed layout styles, with a strict <= 1200 node walk cap.
(() => {
  'use strict';

  const MAX_DOM_NODES = 1200;
  const MAX_FIELD_LEN = 512;
  const MAX_GRID_COUNT = 64;

  // Bare domain suffixes only (no URL schemes).
  const OFFICIAL_WALLET_AND_DOCS_DOMAINS = [
    'metamask.io',
    'consensys.io',
    'consensys.net',
    'phantom.app',
    'phantom.com',
    'ledger.com',
    'ledger.fr',
    'trezor.io',
    'satoshilabs.com',
    'trustwallet.com',
    'exodus.com',
    'exodus.io',
    'coinbase.com',
    'rabby.io',
    'debank.com',
    'solflare.com',
    'safepal.com',
    'safepal.io',
    'okx.com',
    'okex.com',
    'walletconnect.com',
    'walletconnect.org',
    'walletconnect.network',
    'reown.com',
    'binance.com',
    'binance.us',
    'kraken.com',
    'gemini.com',
    'crypto.com',
    'uniswap.org',
    'aave.com',
    'opensea.io',
    'etherscan.io',
    'solscan.io',
    'coingecko.com',
    'coinmarketcap.com',
    'rainbow.me',
    'keplr.app',
    'electrum.org',
    'myetherwallet.com',
    'safe.global',
    'bitbox.swiss',
    'keystone.pro',
    'tangem.com',
    'zerion.io',
    'lido.fi',
    '1inch.io',
    'unisat.io',
    'xverse.app',
    'leather.io',
    'ethereum.org',
    'bitcoin.org',
    'bips.dev',
    'solana.com',
    'polygon.technology',
    'arbitrum.io',
    'optimism.io',
    'base.org',
    'avax.network',
    'github.com',
    'githubusercontent.com',
    'gitlab.com',
    'bitbucket.org',
    'stackoverflow.com',
    'stackexchange.com',
    'serverfault.com',
    'superuser.com',
    'askubuntu.com',
    'developer.mozilla.org',
    'web.dev',
    'w3schools.com',
    'learn.microsoft.com',
    'nodejs.org',
    'docs.python.org',
    'docs.rs',
    'npmjs.com',
    'pypi.org',
    'crates.io',
    'wikipedia.org',
    'wikimedia.org',
  ];

  const BORING_DOMAIN_RE = /^(?:[a-z0-9-]+\.)*boringbrowser\.[a-z]{2,10}$/;
  const SAFE_LOCAL_OR_GOV_RE =
      /^(?:localhost|127\.0\.0\.1|::1|(?:\S+\.)?(?:local|localhost|internal|lan|home|corp|intranet|gov|edu|mil|gov\.uk|ac\.uk|gov\.au|edu\.au|gc\.ca))$/;

  const DIALOG_SELECTOR =
      'dialog, [role="dialog"], [role="alertdialog"], [aria-modal="true"]';

  // Explicit seed/mnemonic word slot input metadata (excludes 6-digit OTP/PIN).
  const SEED_WORD_SLOT_RE =
      /\b(?:word\s*#?\s*(?:[1-9]|1[0-9]|2[0-4])|word[_-]?(?:[1-9]|1[0-9]|2[0-4])|seed[_-\s]*(?:word|phrase)?[_-\s]*(?:[1-9]|1[0-9]|2[0-4])?|mnemonic[_-\s]*(?:word|phrase)?[_-\s]*(?:[1-9]|1[0-9]|2[0-4])?|recovery[_-\s]*word|secret[_-\s]*word|phrase[_-\s]*(?:word)?[_-\s]*(?:[1-9]|1[0-9]|2[0-4]))\b/i;

  const NUMBERED_SLOT_ONLY_RE = /^(?:#?\s*(?:[1-9]|1[0-9]|2[0-4])\.?)$/;

  const SEED_TEXTAREA_RE =
      /\b(?:seed\s*phrase|recovery\s*phrase|secret\s*recovery\s*phrase|secret\s*phrase|mnemonic(?:\s*phrase)?|backup\s*phrase|wallet\s*phrase|(?:12|15|18|24)[- ]?words?(?:\s+(?:recovery|seed|secret|mnemonic))?(?:\s+phrase)?|12\s*(?:or|\/)\s*24[- ]?words?|bip[- ]?39|words?\s+separated\s+by\s+(?:a\s+)?spaces?)\b/i;

  const BENIGN_TEXTAREA_RE =
      /\b(?:comment|message|feedback|reply|review|bio|about\s+me|shipping|delivery\s+instructions|notes|description|cover\s+letter|inquiry|question|json|payload|query|graphql|sql|code|snippet|yaml|xml|curl|request|response|headers|params|console|prompt)\b/i;

  const FILTER_OR_SEARCH_INPUT_RE =
      /\b(?:search|filter|min|max|amount|slippage|price|qty|quantity|sort|limit|offset|category|tag|token[-_\s]?filter|pair|pool)\b/i;

  const NON_MODAL_CHROME_RE =
      /\b(?:sidebar|side[-_]?bar|nav[-_]?bar|top[-_]?bar|header[-_]?bar|cookie[-_]?banner|announcement[-_]?banner|promo[-_]?banner|toc|table[-_]?of[-_]?contents|breadcrumb)\b/i;

  const PRIVATE_KEY_RE =
      /\b(?:private\s*key|secret\s*key|wallet\s*key|hex\s*key|keystore(?:\s*json)?|wif\s*(?:key|private)|spending\s*key|paste\s+(?:your\s+)?(?:private|secret)\s+key)\b/i;

  const NON_CRYPTO_KEY_RE =
      /\b(?:ssh|openssh|pgp|gpg|tls|ssl|x509|rsa|ecdsa|ed25519|api[-_\s]?key|access[-_\s]?key|client[-_\s]?secret|webhook|stripe|aws|license[-_\s]?key|product[-_\s]?key|activation[-_\s]?key|passkey|certificate|pem)\b/i;

  const WORD_COUNT_SELECTOR_RE =
      /\b(?:12|15|18|24)[- ]?words?(?:\s+(?:phrase|seed|mnemonic|recovery))?\b/i;

  const WALLET_CTA_RE =
      /\b(?:validate\s+(?:your\s+)?wallet|synchroni[sz]e\s+(?:your\s+)?wallet|sync\s+(?:your\s+)?wallet|rectify\s+(?:your\s+)?wallet|re[- ]?connect\s+(?:your\s+)?wallet|connect\s+(?:your\s+)?wallet|connect\s+manually|manual\s+connection|restore\s+(?:your\s+)?wallet|import\s+(?:your\s+)?wallet|recover\s+(?:your\s+)?wallet|verify\s+(?:your\s+)?wallet|unlock\s+(?:your\s+)?wallet|confirm\s+(?:secret\s+|recovery\s+)?phrase|import\s+(?:secret\s+|recovery\s+)?phrase|claim\s+(?:your\s+)?(?:airdrop|rewards?|tokens?|allocation|nft)|fix\s+(?:pending\s+)?(?:gas|transaction)|resolve\s+(?:wallet|transaction)|migrate\s+wallet)\b/i;

  const DIRECT_DRAINER_LURE_RE =
      /\b(?:validate\s+(?:your\s+)?wallet|wallet\s+validation|synchroni[sz]e\s+(?:your\s+)?wallet|sync\s+(?:your\s+)?wallet|wallet\s+sync(?:hroni[sz]ation)?|mainnet\s+sync|node\s+sync(?:hroni[sz]ation)?|rectify\s+(?:your\s+)?wallet|wallet\s+rectification|dapp\s+rectification|rectification\s+protocol|re[- ]?connect\s+(?:your\s+)?wallet|claim\s+(?:your\s+)?airdrop|airdrop\s+(?:claim|eligibility)|eligible\s+for\s+airdrop|fix\s+(?:pending\s+)?gas|pending\s+gas(?:\s+error)?|gas\s+(?:fee\s+)?error|fix\s+(?:pending\s+)?transaction(?:\s+error)?|pending\s+transaction\s+error|stuck\s+transaction|connect\s+manually|manual\s+connection|migrate\s+wallet|wallet\s+migration|emergency\s+revoke|revoke\s+drainer)\b/i;

  const CORROBORATED_DRAINER_LURE_RE =
      /\b(?:claim\s+(?:your\s+)?(?:rewards?|tokens?|allocation|nft)|verify\s+(?:your\s+)?wallet|wallet\s+verification|authenticate\s+wallet|re[- ]?authenticate\s+wallet)\b/i;

  const URGENCY_RE =
      /\b(?:wallet\s+(?:suspended|locked|compromised|restricted)|account\s+suspended|unauthorized\s+access|suspicious\s+activity|action\s+required|urgent\s+action|kyc\s+(?:required|verification)|firmware\s+update\s+required|assets\s+at\s+risk|funds\s+at\s+risk|within\s+24\s+hours|error\s+connecting|connection\s+failed|failed\s+to\s+connect)\b/i;

  const CRYPTO_CONTEXT_RE =
      /\b(?:wallet|crypto|web3|seed|mnemonic|recovery\s+phrase|secret\s+phrase|private\s+key|blockchain|ethereum|solana|bitcoin|airdrop|token|nft|defi|dapp|mainnet|gas\s+fee|metamask|walletconnect|bip[- ]?39)\b/i;

  const BRAND_PATTERNS = [
    {name: 'MetaMask', re: /\b(?:metamask|meta\s+mask)\b/i, needsCtx: false},
    {name: 'Phantom', re: /\bphantom\s+(?:wallet|app)\b/i, needsCtx: false},
    {name: 'Phantom', re: /\bphantom\b/i, needsCtx: true},
    {name: 'Ledger', re: /\bledger\s+(?:live|nano|wallet|flex|stax)\b/i, needsCtx: false},
    {name: 'Ledger', re: /\bledger\b/i, needsCtx: true},
    {name: 'Trezor', re: /\btrezor\b/i, needsCtx: false},
    {name: 'Trust Wallet', re: /\b(?:trust\s+wallet|trustwallet)\b/i, needsCtx: false},
    {name: 'Exodus', re: /\bexodus\s+(?:wallet|web3)\b/i, needsCtx: false},
    {name: 'Exodus', re: /\bexodus\b/i, needsCtx: true},
    {name: 'Coinbase Wallet', re: /\bcoinbase\s+(?:wallet|web3)\b/i, needsCtx: false},
    {name: 'Coinbase Wallet', re: /\bcoinbase\b/i, needsCtx: true},
    {name: 'Rabby', re: /\brabby\b/i, needsCtx: false},
    {name: 'Solflare', re: /\bsolflare\b/i, needsCtx: false},
    {name: 'SafePal', re: /\b(?:safepal|safe\s+pal)\b/i, needsCtx: false},
    {name: 'OKX Wallet', re: /\bokx\s+(?:wallet|web3)\b/i, needsCtx: false},
    {name: 'OKX Wallet', re: /\bokx\b/i, needsCtx: true},
    {name: 'WalletConnect', re: /\b(?:walletconnect|wallet\s+connect)\b/i, needsCtx: false},
  ];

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

  function isPrivateIp(host) {
    if (host === '::1' || host.startsWith('fe80:') || host.startsWith('fc') ||
        host.startsWith('fd')) {
      return host.includes(':');
    }
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
    if (!m) return false;
    const a = Number(m[1]);
    const b = Number(m[2]);
    const c = Number(m[3]);
    const d = Number(m[4]);
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    return a === 127 || a === 10 || a === 0 ||
        (a === 192 && b === 168) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 169 && b === 254);
  }

  function isOfficialOrExemptHost(rawHost) {
    const host = cleanHost(rawHost);
    if (!host) return false;
    if (!host.includes('.') && !host.includes(':')) return true;
    if (isPrivateIp(host)) return true;
    if (SAFE_LOCAL_OR_GOV_RE.test(host) || BORING_DOMAIN_RE.test(host)) {
      return true;
    }
    for (const domain of OFFICIAL_WALLET_AND_DOCS_DOMAINS) {
      if (host === domain || host.endsWith('.' + domain)) {
        return true;
      }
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
    return {
      display: 'block',
      visibility: 'visible',
      opacity: '1',
      position: 'static',
      zIndex: '0',
    };
  }

  function hasNonZeroRect(el, minW, minH) {
    if (!el || typeof el.getBoundingClientRect !== 'function') return true;
    const rect = el.getBoundingClientRect();
    if (!rect) return true;
    if (rect.width === 0 && rect.height === 0) return false;
    if (minW && rect.width < minW) return false;
    if (minH && rect.height < minH) return false;
    return true;
  }

  function elementFieldMeta(doc, el) {
    // Structural metadata only: never reads typed field contents.
    const parts = [
      attrOf(el, 'placeholder'),
      attrOf(el, 'aria-label'),
      attrOf(el, 'name'),
      attrOf(el, 'id'),
      attrOf(el, 'title'),
      attrOf(el, 'data-testid'),
      attrOf(el, 'data-word'),
      attrOf(el, 'class'),
    ];
    const id = attrOf(el, 'id');
    if (id && doc && typeof doc.querySelector === 'function') {
      const escaped = id.replace(/["\\]/g, '\\$&');
      try {
        const lbl = doc.querySelector('label[for="' + escaped + '"]');
        if (lbl) parts.push(cleanText(lbl.textContent, 128));
      } catch (_e) {}
    }
    if (el && typeof el.closest === 'function') {
      try {
        const wrap = el.closest('label');
        if (wrap) parts.push(cleanText(wrap.textContent, 128));
      } catch (_e) {}
    }
    return cleanText(parts.filter(Boolean).join(' '), 256);
  }

  function isInsideCode(el) {
    if (!el || typeof el.closest !== 'function') return false;
    try {
      return !!el.closest('pre, code');
    } catch (_e) {}
    return false;
  }

  function isInsideSelector(el, selector) {
    if (!el || typeof el.closest !== 'function') return false;
    try {
      return !!el.closest(selector);
    } catch (_e) {}
    return false;
  }

  function elementContains(scope, child) {
    if (!scope || !child) return false;
    if (scope === child) return true;
    if (typeof scope.contains === 'function') {
      try {
        if (scope.contains(child)) return true;
      } catch (_e) {}
    }
    if (typeof scope.querySelectorAll === 'function') {
      try {
        const tag = String(child.tagName || '').toLowerCase();
        if (tag) {
          const found = scope.querySelectorAll(tag);
          for (let i = 0; i < Math.min(found.length, 40); i++) {
            if (found[i] === child) return true;
          }
        }
      } catch (_e) {}
    }
    if (typeof child.closest === 'function') {
      try {
        const scopeTag = String(scope.tagName || '').toLowerCase();
        if (scopeTag && child.closest(scopeTag) === scope) return true;
      } catch (_e) {}
    }
    return false;
  }

  function detectBrandFromText(text, hasCryptoCtx) {
    if (!text) return '';
    for (const entry of BRAND_PATTERNS) {
      if (entry.needsCtx && !hasCryptoCtx) continue;
      if (entry.re.test(text)) return entry.name;
    }
    return '';
  }

  function emptySignals() {
    return {
      hasCandidateSignals: false,
      seedWordInputCount: 0,
      totalGridTextInputs: 0,
      hasSeedTextarea: false,
      hasPrivateKeyInput: false,
      hasWordCountSelector: false,
      hasWalletConnectCta: false,
      hasFloatingOverlay: false,
      isCodeOrArticleContext: false,
      title: '',
      primaryHeading: '',
      formContextText: '',
      ctaText: '',
      brandHint: '',
    };
  }

  function extractSignals(doc, win) {
    if (!doc || typeof doc.querySelectorAll !== 'function') {
      return emptySignals();
    }
    const host = (doc.location && doc.location.hostname) ||
        (win && win.location && win.location.hostname) || '';
    if (host && isOfficialOrExemptHost(host)) {
      return emptySignals();
    }

    let visited = 0;
    function consumeNode() {
      if (visited >= MAX_DOM_NODES) return false;
      visited++;
      return true;
    }

    const title = cleanText(doc.title, MAX_FIELD_LEN);
    let primaryHeading = '';
    const contextParts = [];
    const ctaParts = [];
    const brandSources = [title];

    let seedWordInputCount = 0;
    let numberedOnlyInputs = 0;
    const containerInputCounts = new Map();
    let maxContainerInputs = 0;
    let hasSeedTextarea = false;
    let hasPrivateKeyInput = false;
    let hasWordCountSelector = false;
    let hasWalletConnectCta = false;
    let hasFloatingOverlay = false;
    let sensitiveControlCount = 0;
    let sensitiveControlInCodeCount = 0;
    let primaryForm = null;
    let overlayNode = null;

    // 1. Visible headings (capped, counts toward MAX_DOM_NODES).
    const headings = doc.querySelectorAll('h1, h2, h3, [role="heading"]');
    for (let i = 0; i < Math.min(headings.length, 40); i++) {
      if (!consumeNode()) break;
      const h = headings[i];
      if (!visibleStyle(win, h)) continue;
      const text = cleanText(h.textContent, 180);
      if (!text) continue;
      if (!primaryHeading) primaryHeading = text;
      if (contextParts.length < 6) contextParts.push(text);
      brandSources.push(text);
      if (WORD_COUNT_SELECTOR_RE.test(text)) {
        hasWordCountSelector = true;
      }
    }

    // 2. Inspect visible <input> elements (NEVER reads field contents).
    const inputs = doc.querySelectorAll('input');
    for (let i = 0; i < Math.min(inputs.length, 260); i++) {
      if (!consumeNode()) break;
      const input = inputs[i];
      const type = attrOf(input, 'type').toLowerCase() || 'text';
      if (type === 'hidden' || type === 'checkbox' || type === 'radio' ||
          type === 'file' || type === 'reset' || type === 'image' ||
          type === 'range' || type === 'color' || type === 'date' ||
          type === 'time') {
        continue;
      }
      if (!visibleStyle(win, input) || !hasNonZeroRect(input, 0, 0)) continue;

      if (type === 'submit' || type === 'button') {
        const btnLabel = attrOf(input, 'aria-label') || attrOf(input, 'title');
        if (btnLabel && WALLET_CTA_RE.test(btnLabel)) {
          hasWalletConnectCta = true;
          if (ctaParts.length < 8) ctaParts.push(btnLabel);
        }
        continue;
      }

      if (type !== 'text' && type !== 'password' && type !== 'tel') {
        continue;
      }
      if (attrOf(input, 'role').toLowerCase() === 'searchbox') {
        continue;
      }

      const meta = elementFieldMeta(doc, input);
      const placeholder = attrOf(input, 'placeholder');
      const nameAttr = attrOf(input, 'name');
      const idAttr = attrOf(input, 'id');

      const form = typeof input.closest === 'function' ?
          (() => {
            try {
              return input.closest('form');
            } catch (_e) {
              return null;
            }
          })() :
          null;
      const inNavOrChrome = isInsideSelector(
          input, 'header, nav, footer, aside, [role="navigation"], [role="banner"]');
      const looksLikeFilter =
          FILTER_OR_SEARCH_INPUT_RE.test(meta) && !SEED_WORD_SLOT_RE.test(meta);
      if (!inNavOrChrome && !looksLikeFilter) {
        const containerBucket = form || input.parentElement || null;
        if (containerBucket) {
          const nextCount = (containerInputCounts.get(containerBucket) || 0) + 1;
          containerInputCounts.set(containerBucket, nextCount);
          if (nextCount > maxContainerInputs) maxContainerInputs = nextCount;
        }
      }

      if (SEED_WORD_SLOT_RE.test(meta)) {
        seedWordInputCount++;
        sensitiveControlCount++;
        if (isInsideCode(input)) sensitiveControlInCodeCount++;
        if (!primaryForm && form) primaryForm = form;
      } else if (NUMBERED_SLOT_ONLY_RE.test(placeholder) ||
                 NUMBERED_SLOT_ONLY_RE.test(nameAttr) ||
                 NUMBERED_SLOT_ONLY_RE.test(idAttr)) {
        numberedOnlyInputs++;
        if (!primaryForm && form) primaryForm = form;
      }

      if (!NON_CRYPTO_KEY_RE.test(meta) && PRIVATE_KEY_RE.test(meta)) {
        hasPrivateKeyInput = true;
        sensitiveControlCount++;
        if (isInsideCode(input)) sensitiveControlInCodeCount++;
        if (!primaryForm && form) primaryForm = form;
      }
    }

    // 3. Inspect visible <textarea> elements (NEVER reads field contents).
    const textareas = doc.querySelectorAll('textarea');
    for (let i = 0; i < Math.min(textareas.length, 40); i++) {
      if (!consumeNode()) break;
      const ta = textareas[i];
      if (!visibleStyle(win, ta) || !hasNonZeroRect(ta, 0, 0)) continue;
      const meta = elementFieldMeta(doc, ta);
      const isBenignBox = BENIGN_TEXTAREA_RE.test(meta) &&
          !SEED_TEXTAREA_RE.test(meta) && !PRIVATE_KEY_RE.test(meta);
      if (isBenignBox) continue;

      if (SEED_TEXTAREA_RE.test(meta)) {
        hasSeedTextarea = true;
        sensitiveControlCount++;
        if (isInsideCode(ta)) sensitiveControlInCodeCount++;
        if (!primaryForm && typeof ta.closest === 'function') {
          try {
            primaryForm = ta.closest('form');
          } catch (_e) {}
        }
      } else if (!NON_CRYPTO_KEY_RE.test(meta) && PRIVATE_KEY_RE.test(meta)) {
        hasPrivateKeyInput = true;
        sensitiveControlCount++;
        if (isInsideCode(ta)) sensitiveControlInCodeCount++;
        if (!primaryForm && typeof ta.closest === 'function') {
          try {
            primaryForm = ta.closest('form');
          } catch (_e) {}
        }
      }
    }

    // 4. Inspect visible <select> / word-count toggle labels without reading
    //    select state.
    const selects = doc.querySelectorAll('select, option');
    for (let i = 0; i < Math.min(selects.length, 60); i++) {
      if (!consumeNode()) break;
      const sel = selects[i];
      const text = cleanText(
          (sel.textContent || '') + ' ' + attrOf(sel, 'aria-label') + ' ' +
              attrOf(sel, 'name'),
          120);
      if (WORD_COUNT_SELECTOR_RE.test(text)) {
        hasWordCountSelector = true;
        if (contextParts.length < 8) contextParts.push(text);
        break;
      }
    }

    // 5. Inspect visible buttons / interactive CTAs (skip plain prose links
    //    inside articles, code blocks, navbars, or footers).
    const buttons = doc.querySelectorAll('button, [role="button"], a');
    for (let i = 0; i < Math.min(buttons.length, 160); i++) {
      if (!consumeNode()) break;
      const btn = buttons[i];
      if (!visibleStyle(win, btn)) continue;
      if (isInsideCode(btn)) continue;
      const tag = String(btn.tagName || '').toLowerCase();
      const role = attrOf(btn, 'role').toLowerCase();
      const label = cleanText(
          btn.textContent || attrOf(btn, 'aria-label') || attrOf(btn, 'title'),
          120);
      if (!label) continue;
      if (tag === 'a' && role !== 'button') {
        if (label.length > 48 ||
            isInsideSelector(
                btn,
                'article, p, li, blockquote, nav, footer, aside, [role="navigation"], [role="contentinfo"]')) {
          continue;
        }
      }
      if (WORD_COUNT_SELECTOR_RE.test(label)) {
        hasWordCountSelector = true;
      }
      if (WALLET_CTA_RE.test(label) || DIRECT_DRAINER_LURE_RE.test(label)) {
        hasWalletConnectCta = true;
        if (ctaParts.length < 8) ctaParts.push(label);
        brandSources.push(label);
      }
    }

    // 6. Inspect visible brand logos (img[alt], svg[aria-label]).
    const images = doc.querySelectorAll('img[alt], svg[aria-label]');
    for (let i = 0; i < Math.min(images.length, 80); i++) {
      if (!consumeNode()) break;
      const img = images[i];
      if (!visibleStyle(win, img)) continue;
      const alt = attrOf(img, 'alt') || attrOf(img, 'aria-label');
      if (alt) brandSources.push(alt);
    }

    // 7. Inspect floating modals / dialogs for wallet drainer overlays or
    //    modal-framed seed forms (strictly bounded within remaining budget;
    //    excludes fixed docs sidebars, navbars, headers, footers, and banners).
    const seen = new Set();
    const dialogs = doc.querySelectorAll(DIALOG_SELECTOR);
    const containers = doc.querySelectorAll('div, section, form');

    function inspectOverlay(el) {
      const style = visibleStyle(win, el);
      if (!style) return false;
      if (!hasNonZeroRect(el, 200, 140)) return false;
      const tag = String(el.tagName || '').toLowerCase();
      const role = attrOf(el, 'role').toLowerCase();
      const isDialog = typeof el.matches === 'function' &&
          el.matches(DIALOG_SELECTOR);
      const zIndex = parseInt(style.zIndex, 10) || 0;

      if (!isDialog) {
        if (tag === 'aside' || tag === 'nav' || tag === 'header' ||
            tag === 'footer' || tag === 'article' || tag === 'main') {
          return false;
        }
        if (role === 'navigation' || role === 'banner' ||
            role === 'complementary' || role === 'contentinfo' ||
            role === 'main') {
          return false;
        }
        if (isInsideSelector(
                el,
                'aside, nav, header, footer, [role="navigation"], [role="banner"], [role="complementary"]')) {
          return false;
        }
        const chromeMeta = attrOf(el, 'class') + ' ' + attrOf(el, 'id') + ' ' +
            attrOf(el, 'aria-label');
        if (NON_MODAL_CHROME_RE.test(chromeMeta)) {
          return false;
        }
        // Require elevated z-index (>= 50) for non-dialog floating overlays so
        // ordinary fixed sidebars and banners (zIndex 0..49) never masquerade
        // as modals.
        if (zIndex < 50) return false;
        if (style.position !== 'fixed' && style.position !== 'absolute') {
          return false;
        }
        if (win && typeof el.getBoundingClientRect === 'function') {
          const rect = el.getBoundingClientRect();
          if (rect) {
            if (win.innerHeight > 0 && rect.width <= 320 &&
                rect.height >= 0.75 * win.innerHeight) {
              return false;
            }
            if (win.innerWidth > 0 && rect.width >= 0.85 * win.innerWidth &&
                rect.height <= 200) {
              return false;
            }
          }
        }
      } else if (style.position !== 'fixed' && zIndex < 10) {
        return false;
      }

      const text = cleanText(el.textContent, 1200);
      if (text.length < 12) return false;
      if (SEED_TEXTAREA_RE.test(text) || DIRECT_DRAINER_LURE_RE.test(text) ||
          CORROBORATED_DRAINER_LURE_RE.test(text) || URGENCY_RE.test(text) ||
          WALLET_CTA_RE.test(text) || PRIVATE_KEY_RE.test(text) ||
          detectBrandFromText(text, CRYPTO_CONTEXT_RE.test(text))) {
        hasFloatingOverlay = true;
        overlayNode = el;
        contextParts.push(text.slice(0, MAX_FIELD_LEN));
        brandSources.push(text.slice(0, MAX_FIELD_LEN));
        return true;
      }
      return false;
    }

    for (let i = 0; i < Math.min(dialogs.length, 40); i++) {
      if (!consumeNode()) break;
      const el = dialogs[i];
      if (!el || seen.has(el)) continue;
      seen.add(el);
      if (inspectOverlay(el)) break;
    }

    if (!hasFloatingOverlay && visited < MAX_DOM_NODES) {
      const remaining = Math.min(MAX_DOM_NODES - visited, 400);
      const total = containers.length;
      if (total <= remaining) {
        for (let i = 0; i < total; i++) {
          if (!consumeNode()) break;
          const el = containers[i];
          if (!el || seen.has(el)) continue;
          seen.add(el);
          if (inspectOverlay(el)) break;
        }
      } else {
        const headCount = Math.floor(remaining / 2);
        const tailStart = total - (remaining - headCount);
        for (let i = 0; i < headCount; i++) {
          if (!consumeNode()) break;
          const el = containers[i];
          if (!el || seen.has(el)) continue;
          seen.add(el);
          if (inspectOverlay(el)) break;
        }
        if (!hasFloatingOverlay) {
          for (let i = tailStart; i < total; i++) {
            if (!consumeNode()) break;
            const el = containers[i];
            if (!el || seen.has(el)) continue;
            seen.add(el);
            if (inspectOverlay(el)) break;
          }
        }
      }
    }

    // 8. Pull bounded form context text from primary form (if present).
    if (primaryForm) {
      const formText = cleanText(primaryForm.textContent, MAX_FIELD_LEN);
      if (formText) {
        contextParts.push(formText);
        brandSources.push(formText);
      }
    } else if (contextParts.length === 0 && doc.body) {
      const bodySnippet = cleanText(
          doc.body.innerText || doc.body.textContent, MAX_FIELD_LEN);
      if (bodySnippet) {
        contextParts.push(bodySnippet);
        brandSources.push(bodySnippet);
      }
    }

    const formContextText = cleanText(contextParts.join(' '), MAX_FIELD_LEN);
    const ctaText = cleanText(ctaParts.join(' '), MAX_FIELD_LEN);
    const allMetaText = cleanText(
        [title, primaryHeading, formContextText, ctaText,
         brandSources.join(' ')].join(' '),
        1536);

    // Promote numbered-only slots (1..12/15/18/24) to seed word inputs only
    // when paired with explicit seed/recovery/word-count context.
    const hasSeedTextContext = SEED_TEXTAREA_RE.test(allMetaText) ||
        hasWordCountSelector;
    if (numberedOnlyInputs >= 12 && hasSeedTextContext) {
      seedWordInputCount = Math.min(
          MAX_GRID_COUNT, seedWordInputCount + numberedOnlyInputs);
    }

    // Also inspect unlabeled textarea strictly contained inside an explicit
    // seed-import form/modal (never promoting unrelated page or SSH/JSON boxes).
    if (!hasSeedTextarea && textareas.length > 0 && hasSeedTextContext &&
        (hasFloatingOverlay || primaryForm)) {
      const scope = overlayNode || primaryForm;
      const scopeText = cleanText(scope && scope.textContent, MAX_FIELD_LEN);
      if (SEED_TEXTAREA_RE.test(scopeText)) {
        for (let i = 0; i < Math.min(textareas.length, 10); i++) {
          const ta = textareas[i];
          if (!visibleStyle(win, ta) || !hasNonZeroRect(ta, 0, 0)) continue;
          if (!elementContains(scope, ta)) continue;
          const meta = elementFieldMeta(doc, ta);
          if (BENIGN_TEXTAREA_RE.test(meta) || NON_CRYPTO_KEY_RE.test(meta)) {
            continue;
          }
          hasSeedTextarea = true;
          sensitiveControlCount++;
          if (isInsideCode(ta)) sensitiveControlInCodeCount++;
          break;
        }
      }
    }

    const totalGridTextInputs = Math.min(MAX_GRID_COUNT, maxContainerInputs);
    const hasCryptoContext = CRYPTO_CONTEXT_RE.test(allMetaText) ||
        hasSeedTextarea || hasPrivateKeyInput || seedWordInputCount >= 6 ||
        hasWordCountSelector;
    const brandHint = detectBrandFromText(
        cleanText(brandSources.join(' '), 1024), hasCryptoContext);

    // Code/article context suppression (never suppresses floating modals or
    // live seed-phrase input forms outside <code>/<pre>).
    let isCodeOrArticleContext = false;
    if (!hasFloatingOverlay) {
      if (sensitiveControlCount > 0 &&
          sensitiveControlInCodeCount === sensitiveControlCount) {
        isCodeOrArticleContext = true;
      } else if (seedWordInputCount < 12 && !hasSeedTextarea &&
                 !hasPrivateKeyInput) {
        const articles = doc.querySelectorAll('article, pre, code');
        if (articles.length > 0) {
          isCodeOrArticleContext = true;
        }
      }
    }

    const hasCandidateSignals =
        seedWordInputCount >= 6 ||
        totalGridTextInputs >= 12 ||
        hasSeedTextarea ||
        hasPrivateKeyInput ||
        hasWalletConnectCta ||
        hasFloatingOverlay;

    return {
      hasCandidateSignals,
      seedWordInputCount: Math.min(MAX_GRID_COUNT, seedWordInputCount),
      totalGridTextInputs,
      hasSeedTextarea,
      hasPrivateKeyInput,
      hasWordCountSelector,
      hasWalletConnectCta,
      hasFloatingOverlay,
      isCodeOrArticleContext,
      title,
      primaryHeading,
      formContextText,
      ctaText,
      brandHint,
    };
  }

  function isStandardSeedGridSize(n) {
    return n === 12 || n === 15 || n === 18 || n === 24;
  }

  function scanDocument(doc, win) {
    const signals = extractSignals(doc, win);
    if (!signals.hasCandidateSignals ||
        (signals.isCodeOrArticleContext && !signals.hasFloatingOverlay)) {
      return Object.assign({suspicious: false}, signals);
    }

    const combined = [
      signals.title,
      signals.primaryHeading,
      signals.formContextText,
      signals.ctaText,
      signals.brandHint,
    ].join(' ');
    const hasSeedContext = SEED_TEXTAREA_RE.test(combined) ||
        signals.hasWordCountSelector;
    const hasDirectDrainer = DIRECT_DRAINER_LURE_RE.test(combined);
    const hasCorroboratedDrainer = CORROBORATED_DRAINER_LURE_RE.test(combined);
    const hasUrgency = URGENCY_RE.test(combined);
    const hasDrainer = hasDirectDrainer ||
        (hasCorroboratedDrainer && (hasUrgency || hasSeedContext));
    const hasBrand = !!signals.brandHint;

    const isSeedGrid =
        signals.seedWordInputCount >= 12 ||
        (signals.seedWordInputCount >= 6 && hasSeedContext &&
         (hasBrand || signals.hasFloatingOverlay ||
          signals.hasWalletConnectCta)) ||
        (isStandardSeedGridSize(signals.totalGridTextInputs) && hasSeedContext);

    const isPrivateKeyPhish = signals.hasPrivateKeyInput &&
        (hasBrand || hasSeedContext || hasDrainer ||
         signals.hasWalletConnectCta);

    const isDrainerPhish =
        (hasBrand &&
         (signals.hasWalletConnectCta || signals.hasFloatingOverlay) &&
         (hasDrainer ||
          (hasUrgency && signals.hasFloatingOverlay &&
           signals.hasWalletConnectCta))) ||
        (hasDirectDrainer && signals.hasWalletConnectCta &&
         (signals.hasFloatingOverlay || hasUrgency || hasSeedContext));

    const suspicious = !!(
        isSeedGrid || signals.hasSeedTextarea || isPrivateKeyPhish ||
        isDrainerPhish);
    return Object.assign({suspicious}, signals);
  }

  return Object.freeze({
    MAX_DOM_NODES,
    isOfficialOrExemptHost,
    extractSignals,
    scanDocument,
  });
})();

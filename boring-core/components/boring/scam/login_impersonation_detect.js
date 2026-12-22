// Copyright 2026 boring. BSD style license.
// Structural DOM signal extractor for login and payment-form brand
// impersonation detection. Runs in an isolated world (PhoneScamTabHelper) and
// evaluates to a frozen plain object so Node.js can test it directly
// (test_login_impersonation_detect.js).
//
// Privacy invariant: NEVER reads form input contents, typed text, or field
// data. Inspects ONLY structural attributes (type, autocomplete, name, id,
// placeholder, aria-label), page title, og:site_name, visible headings, submit
// button labels, and logo image alt text.
(() => {
  'use strict';

  const MAX_FIELD_LEN = 256;
  const MAX_INPUTS = 200;
  const MAX_IMAGES = 120;
  const MAX_LOGOS = 12;

  const THIRD_PARTY_BUTTON_RE =
      /\b(?:sign\s*in\s+with|log\s*in\s+with|continue\s+with|connect\s+with|pay\s+with|checkout\s+with|powered\s+by|secured\s+by|protected\s+by|download\s+on|get\s+it\s+on)\b/i;

  const PAYMENT_BADGE_PATTERNS = [
    ['visa', /\bvisa\b/i],
    ['mastercard', /\bmaster\s*card\b/i],
    ['amex', /\b(?:american\s+express|amex)\b/i],
    ['discover', /\bdiscover\b/i],
    ['paypal', /\bpaypal\b/i],
    ['klarna', /\bklarna\b/i],
    ['afterpay', /\bafterpay\b/i],
    ['stripe', /\bstripe\b/i],
    ['applepay', /\bapple\s*pay\b/i],
    ['googlepay', /\bgoogle\s*pay\b/i],
    ['alipay', /\balipay\b/i],
    ['wechatpay', /\bwechat\s*pay\b/i],
  ];

  const STRONG_CARD_NUM_RE =
      /\b(?:card\s*number|credit\s*card\s*(?:number|num)?|debit\s*card\s*(?:number|num)?|cc[-_\s]?num(?:ber)?|cardnumber|card[-_\s]?no)\b/i;
  const SECONDARY_CARD_RE =
      /\b(?:cvv|cvc|csc|security\s*code|expir(?:y|ation)\s*(?:date|month|year)?|mm\s*\/\s*yy|cardholder|name\s+on\s+card|billing\s+zip)\b/i;
  const LOGIN_SUBMIT_RE =
      /\b(?:sign\s*in|log\s*in|login|continue|next|verify|confirm|unlock|pay\s*now|submit\s*payment|reschedule)\b/i;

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

  function isVisible(win, el) {
    if (!el) return false;
    if (el.hidden) return false;
    const ariaHidden = attrOf(el, 'aria-hidden');
    if (ariaHidden && ariaHidden.toLowerCase() === 'true') return false;
    if (win && typeof win.getComputedStyle === 'function') {
      const style = win.getComputedStyle(el);
      if (style) {
        if (style.display === 'none' || style.visibility === 'hidden' ||
            parseFloat(style.opacity) < 0.05) {
          return false;
        }
      }
    }
    if (typeof el.getBoundingClientRect === 'function') {
      const rect = el.getBoundingClientRect();
      if (rect && rect.width === 0 && rect.height === 0) {
        return false;
      }
    }
    return true;
  }

  function tokensOf(text) {
    return cleanText(text).toLowerCase().split(/\s+/).filter(Boolean);
  }

  function elementLabelText(doc, input) {
    const parts = [
      attrOf(input, 'name'),
      attrOf(input, 'id'),
      attrOf(input, 'placeholder'),
      attrOf(input, 'aria-label'),
    ];
    const id = attrOf(input, 'id');
    if (id && doc && typeof doc.querySelector === 'function') {
      // Safe attribute lookup without selector injection on arbitrary IDs.
      const escaped = id.replace(/["\\]/g, '\\$&');
      try {
        const lbl = doc.querySelector('label[for="' + escaped + '"]');
        if (lbl) parts.push(cleanText(lbl.textContent));
      } catch (_e) {}
    }
    if (input && typeof input.closest === 'function') {
      try {
        const wrapping = input.closest('label');
        if (wrapping) parts.push(cleanText(wrapping.textContent));
      } catch (_e) {}
    }
    return cleanText(parts.filter(Boolean).join(' '));
  }

  function inspectInputs(doc, win) {
    const inputs = doc && typeof doc.querySelectorAll === 'function' ?
        doc.querySelectorAll('input') :
        [];
    const limit = Math.min(inputs.length, MAX_INPUTS);
    let hasPasswordField = false;
    let hasPaymentField = false;
    let cardNumberHint = false;
    let secondaryCardHint = false;
    let primaryForm = null;

    for (let i = 0; i < limit; i++) {
      const input = inputs[i];
      const type = attrOf(input, 'type').toLowerCase() || 'text';
      if (type === 'hidden' || type === 'submit' || type === 'button' ||
          type === 'checkbox' || type === 'radio' || type === 'file' ||
          type === 'reset' || type === 'image') {
        continue;
      }
      if (!isVisible(win, input)) continue;

      const acTokens = tokensOf(attrOf(input, 'autocomplete'));
      const isPassword = type === 'password' ||
          acTokens.includes('current-password') ||
          acTokens.includes('new-password');
      if (isPassword) {
        hasPasswordField = true;
        if (!primaryForm && typeof input.closest === 'function') {
          primaryForm = input.closest('form');
        }
      }

      const isAcCard = acTokens.includes('cc-number') ||
          acTokens.includes('cc-csc');
      if (isAcCard) {
        hasPaymentField = true;
        if (!primaryForm && typeof input.closest === 'function') {
          primaryForm = input.closest('form');
        }
        continue;
      }
      if (acTokens.includes('cc-exp') || acTokens.includes('cc-exp-month') ||
          acTokens.includes('cc-exp-year') || acTokens.includes('cc-name')) {
        secondaryCardHint = true;
      }

      if (type === 'text' || type === 'tel' || type === 'number' ||
          type === '') {
        const meta = elementLabelText(doc, input);
        if (STRONG_CARD_NUM_RE.test(meta)) {
          cardNumberHint = true;
          if (!primaryForm && typeof input.closest === 'function') {
            primaryForm = input.closest('form');
          }
        } else if (SECONDARY_CARD_RE.test(meta)) {
          secondaryCardHint = true;
        }
      }
    }

    if (cardNumberHint && secondaryCardHint) {
      hasPaymentField = true;
    }

    return {hasPasswordField, hasPaymentField, primaryForm};
  }

  function findPrimaryHeading(doc, win) {
    if (!doc || typeof doc.querySelectorAll !== 'function') return '';
    const headings = doc.querySelectorAll('h1, h2, [role="heading"]');
    const limit = Math.min(headings.length, 30);
    for (let i = 0; i < limit; i++) {
      const h = headings[i];
      if (!isVisible(win, h)) continue;
      const text = cleanText(h.textContent);
      if (text.length >= 2) return text;
    }
    return '';
  }

  function findFormHeadingAndSubmit(doc, win, primaryForm) {
    let formHeading = '';
    let submitText = '';
    let hasLoginSubmit = false;
    const scope = primaryForm || doc;
    if (!scope || typeof scope.querySelectorAll !== 'function') {
      return {formHeading, submitText, hasLoginSubmit};
    }

    if (primaryForm) {
      const fHeads = primaryForm.querySelectorAll(
          'legend, h1, h2, h3, [role="heading"]');
      for (let i = 0; i < Math.min(fHeads.length, 10); i++) {
        if (!isVisible(win, fHeads[i])) continue;
        const text = cleanText(fHeads[i].textContent);
        if (text.length >= 2) {
          formHeading = text;
          break;
        }
      }
      if (!formHeading) {
        formHeading = attrOf(primaryForm, 'aria-label');
      }
    }

    const buttons = scope.querySelectorAll(
        'button, input[type="submit" i], [role="button"]');
    const btnLimit = Math.min(buttons.length, 30);
    for (let i = 0; i < btnLimit; i++) {
      const btn = buttons[i];
      if (!isVisible(win, btn)) continue;
      const tag = String(btn.tagName || '').toLowerCase();
      // For <input type="submit">, inspect structural aria-label/title only
      // (never read input form data).
      const label = tag === 'input' ?
          (attrOf(btn, 'aria-label') || attrOf(btn, 'title')) :
          cleanText(btn.textContent || attrOf(btn, 'aria-label'));
      if (!label || THIRD_PARTY_BUTTON_RE.test(label)) continue;
      if (!submitText) {
        submitText = label;
      }
      if (LOGIN_SUBMIT_RE.test(label)) {
        submitText = label;
        hasLoginSubmit = true;
        break;
      }
    }

    return {formHeading, submitText, hasLoginSubmit};
  }

  function findOgSiteName(doc) {
    if (!doc || typeof doc.querySelector !== 'function') return '';
    const meta = doc.querySelector(
        'meta[property="og:site_name" i], meta[name="application-name" i]');
    return meta ? attrOf(meta, 'content') : '';
  }

  function collectLogoAltsAndPaymentBadges(doc, win) {
    const logoAlts = [];
    const seenAlts = new Set();
    const paymentBadges = new Set();
    if (!doc || typeof doc.querySelectorAll !== 'function') {
      return {logoAlts, distinctPaymentBrandBadges: 0};
    }

    const images = doc.querySelectorAll('img[alt], svg[aria-label]');
    const limit = Math.min(images.length, MAX_IMAGES);
    for (let i = 0; i < limit; i++) {
      const el = images[i];
      if (!isVisible(win, el)) continue;
      const alt = attrOf(el, 'alt') || attrOf(el, 'aria-label');
      if (!alt || alt.length < 2) continue;

      for (const [key, pattern] of PAYMENT_BADGE_PATTERNS) {
        if (pattern.test(alt)) {
          paymentBadges.add(key);
        }
      }

      if (THIRD_PARTY_BUTTON_RE.test(alt)) continue;

      // Skip icons nested inside third-party SSO/payment buttons or footers.
      if (typeof el.closest === 'function') {
        try {
          const footer = el.closest('footer, [role="contentinfo"]');
          if (footer) continue;
          const btn = el.closest('button, a, [role="button"]');
          if (btn && THIRD_PARTY_BUTTON_RE.test(cleanText(btn.textContent))) {
            continue;
          }
        } catch (_e) {}
      }

      const key = alt.toLowerCase();
      if (!seenAlts.has(key) && logoAlts.length < MAX_LOGOS) {
        seenAlts.add(key);
        logoAlts.push(alt);
      }
    }

    return {
      logoAlts,
      distinctPaymentBrandBadges: paymentBadges.size,
    };
  }

  function extractSignals(doc, win) {
    const empty = {
      hasPasswordField: false,
      hasPaymentField: false,
      hasLoginSubmit: false,
      distinctPaymentBrandBadges: 0,
      title: '',
      ogSiteName: '',
      primaryHeading: '',
      formHeading: '',
      submitText: '',
      logoAlts: [],
    };
    if (!doc) return empty;

    const {hasPasswordField, hasPaymentField, primaryForm} =
        inspectInputs(doc, win);
    if (!hasPasswordField && !hasPaymentField) {
      return empty;
    }

    const title = cleanText(doc.title);
    const ogSiteName = findOgSiteName(doc);
    const primaryHeading = findPrimaryHeading(doc, win);
    const {formHeading, submitText, hasLoginSubmit} =
        findFormHeadingAndSubmit(doc, win, primaryForm);
    const {logoAlts, distinctPaymentBrandBadges} =
        collectLogoAltsAndPaymentBadges(doc, win);

    return {
      hasPasswordField,
      hasPaymentField,
      hasLoginSubmit,
      distinctPaymentBrandBadges,
      title,
      ogSiteName,
      primaryHeading,
      formHeading,
      submitText,
      logoAlts,
    };
  }

  return Object.freeze({extractSignals});
})();

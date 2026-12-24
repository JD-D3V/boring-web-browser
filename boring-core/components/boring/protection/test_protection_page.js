// Copyright 2026 boring. BSD style license.
// Native Node.js test suite for protection_page.js (zero external deps).
//
// Usage:
//   node --test boring-core/components/boring/protection/test_protection_page.js

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const PROT_DIR = __dirname;
const HTML_PATH = path.join(PROT_DIR, 'protection_page.html');
const CSS_PATH = path.join(PROT_DIR, 'protection_page.css');
const JS_PATH = process.env.BORING_PROTECTION_JS ||
    path.join(PROT_DIR, 'protection_page.js');

const RAW_HTML = fs.readFileSync(HTML_PATH, 'utf8');
const RAW_CSS = fs.readFileSync(CSS_PATH, 'utf8');
const RAW_JS = fs.readFileSync(JS_PATH, 'utf8');

function stripJs(js) {
  const kept = [];
  for (const rawLine of js.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('//')) {
      continue;
    }
    kept.push(line);
  }
  return kept.join('\n') + '\n';
}

function createFakeDomHarness(i18nMap) {
  const byId = new Map();
  const sent = [];

  class FakeClassList {
    constructor(el) {
      this._el = el;
    }
    _tokens() {
      return (this._el.className || '').trim().split(/\s+/).filter(Boolean);
    }
    add(...names) {
      const s = new Set(this._tokens());
      for (const n of names) { s.add(n); }
      this._el.className = Array.from(s).join(' ');
    }
    remove(...names) {
      const s = new Set(this._tokens());
      for (const n of names) { s.delete(n); }
      this._el.className = Array.from(s).join(' ');
    }
    toggle(name, force) {
      const s = new Set(this._tokens());
      const on = force === undefined ? !s.has(name) : !!force;
      if (on) { s.add(name); } else { s.delete(name); }
      this._el.className = Array.from(s).join(' ');
      return on;
    }
    contains(name) {
      return this._tokens().includes(name);
    }
  }

  class FakeElement {
    constructor(tagName, id) {
      this.tagName = String(tagName || 'div').toUpperCase();
      this._id = '';
      this.className = '';
      this.type = '';
      this.name = '';
      this.href = '';
      this.htmlFor = '';
      this.value = '';
      this.checked = false;
      this.disabled = false;
      this.hidden = false;
      this.dataset = {};
      this.style = {};
      this.attrs = {};
      this.children = [];
      this.parentNode = null;
      this.listeners = {};
      this._text = '';
      this.classList = new FakeClassList(this);
      if (id) { this.id = id; }
    }

    get id() { return this._id; }
    set id(val) {
      if (this._id && byId.get(this._id) === this) {
        byId.delete(this._id);
      }
      this._id = String(val || '');
      if (this._id) {
        byId.set(this._id, this);
      }
    }

    get firstChild() {
      return this.children.length ? this.children[0] : null;
    }

    get textContent() {
      if (this.children.length === 0) { return this._text; }
      return this.children.map((c) => (typeof c === 'string' ? c : c.textContent)).join('');
    }
    set textContent(val) {
      for (const c of this.children) {
        if (c && typeof c === 'object') { c.parentNode = null; }
      }
      this.children = [];
      this._text = val === null || val === undefined ? '' : String(val);
    }

    set innerHTML(_val) {
      throw new Error('SECURITY VIOLATION: innerHTML sink must never be written');
    }
    set outerHTML(_val) {
      throw new Error('SECURITY VIOLATION: outerHTML sink must never be written');
    }
    insertAdjacentHTML() {
      throw new Error('SECURITY VIOLATION: insertAdjacentHTML sink must never be called');
    }

    setAttribute(k, v) {
      const str = String(v);
      this.attrs[k] = str;
      if (k === 'id') { this.id = str; }
      if (k === 'class') { this.className = str; }
      if (k === 'hidden') { this.hidden = true; }
    }
    getAttribute(k) {
      return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
    }
    removeAttribute(k) {
      delete this.attrs[k];
      if (k === 'hidden') { this.hidden = false; }
    }

    append(...nodes) {
      for (const n of nodes) {
        if (n === null || n === undefined) { continue; }
        if (typeof n === 'string') {
          this.children.push(n);
        } else {
          n.parentNode = this;
          this.children.push(n);
        }
      }
    }
    appendChild(n) {
      this.append(n);
      return n;
    }
    prepend(...nodes) {
      for (let i = nodes.length - 1; i >= 0; i--) {
        const n = nodes[i];
        if (n === null || n === undefined) { continue; }
        if (typeof n === 'string') {
          this.children.unshift(n);
        } else {
          n.parentNode = this;
          this.children.unshift(n);
        }
      }
    }
    contains(target) {
      let cur = target;
      while (cur) {
        if (cur === this) { return true; }
        cur = cur.parentNode;
      }
      return false;
    }
    addEventListener(type, fn) {
      if (!this.listeners[type]) { this.listeners[type] = []; }
      this.listeners[type].push(fn);
    }
    dispatchEvent(type, extra) {
      const list = this.listeners[type] || [];
      for (const fn of list) {
        fn(Object.assign({ target: this, preventDefault() {} }, extra || {}));
      }
    }
    click() {
      if (this.disabled) { return; }
      this.dispatchEvent('click');
    }
    focus() {
      doc.activeElement = this;
    }
    _walk(out) {
      for (const c of this.children) {
        if (c && typeof c === 'object') {
          out.push(c);
          c._walk(out);
        }
      }
    }
    querySelectorAll(sel) {
      const all = [];
      this._walk(all);
      if (sel === '[data-i18n]') {
        return all.filter((n) => n.getAttribute('data-i18n'));
      }
      if (/^[a-z]+$/i.test(sel)) {
        const tag = sel.toUpperCase();
        return all.filter((n) => n.tagName === tag);
      }
      if (sel.startsWith('.')) {
        const cls = sel.slice(1);
        return all.filter((n) => n.classList.contains(cls));
      }
      if (sel === '#ai-assistant-row a') {
        const row = byId.get('ai-assistant-row');
        return row ? row.querySelectorAll('a') : [];
      }
      return [];
    }
    querySelector(sel) {
      const found = this.querySelectorAll(sel);
      return found.length ? found[0] : null;
    }
  }

  const root = new FakeElement('div', 'root');

  const staticIds = [
    ['div', 'session-recovery-box'],
    ['span', 'scam-state'], ['p', 'scam-desc'],
    ['span', 'ads-state'], ['p', 'ads-desc'],
    ['span', 'off-sites-state'], ['p', 'off-sites-desc'], ['ul', 'off-sites'],
    ['span', 'https-state'], ['p', 'https-desc'],
    ['span', 'webrtc-state'], ['p', 'webrtc-desc'],
    ['div', 'webrtc-policy-box'], ['div', 'doh-ech-box'],
    ['span', 'webstore-state'], ['p', 'webstore-desc'],
    ['span', 'lists-state'], ['p', 'lists-age'],
    ['input', 'scriptlet-updates'], ['p', 'scriptlet-updates-desc'],
    ['div', 'scriptlet-status-row'], ['span', 'scriptlet-state'], ['p', 'scriptlet-desc'],
    ['input', 'hide-cookies'],
    ['fieldset', 'regional'], ['div', 'regional-lists'],
    ['fieldset', 'level-choice'], ['input', 'level-standard'], ['input', 'level-aggressive'],
    ['textarea', 'my-filters'], ['button', 'save-filters'], ['p', 'my-filters-status'],
    ['div', 'filter-problems'], ['strong', 'filter-problems-title'], ['ul', 'filter-problems-list'],
    ['span', 'update-state'], ['p', 'update-desc'],
    ['div', 'check-update-row'], ['button', 'check-update'], ['div', 'update-recovery-box'],
    ['input', 'strip-params'], ['input', 'skip-redirects'], ['input', 'fingerprint'],
    ['div', 'fingerprint-allowlist-box'], ['div', 'lna-allowlist-box'],
    ['input', 'ephemeral-global'], ['div', 'ephemeral-sites-box'], ['div', 'ephemeral-keep-sites-box'],
    ['div', 'family-safe-mode-box'],
    ['input', 'stop-takeovers'], ['input', 'warn-scam-tricks'], ['input', 'no-bypass'],
    ['div', 'confirm-off'], ['button', 'keep-on'], ['button', 'turn-off'],
    ['div', 'safety-log-box'], ['input', 'hide-ads'],
    ['h2', 'permissions-audit-title'], ['div', 'permissions-audit-box'],
    ['h2', 'storage-footprint-title'], ['div', 'storage-footprint-box'],
    ['h2', 'connections-title'], ['div', 'connections-own'], ['div', 'connections-lists'],
    ['div', 'user-list-rows'], ['input', 'user-list-address'], ['button', 'add-user-list'],
    ['p', 'user-list-status'], ['div', 'connections-apps'], ['div', 'connections-hosts'],
    ['input', 'memory-saver'], ['fieldset', 'memory-level'],
    ['input', 'memory-moderate'], ['input', 'memory-balanced'], ['input', 'memory-maximum'],
    ['div', 'memory-timeout-box'], ['span', 'never-sleep-state'], ['ul', 'never-sleep'],
    ['div', 'gpu-diagnostics-box'], ['div', 'password-health-box'], ['div', 'passkey-health-box'],
    ['h2', 'reading-comfort-title'], ['div', 'reading-comfort-box'],
    ['h2', 'reader-appearance-title'], ['div', 'reader-appearance-box'],
    ['h2', 'shortcuts-title'], ['div', 'shortcuts-box'],
    ['h2', 'backup-sync-title'], ['div', 'backup-sync-auto-box'],
    ['div', 'status'],
  ];
  for (const [tag, id] of staticIds) {
    root.append(new FakeElement(tag, id));
  }
  byId.get('permissions-audit-title').setAttribute('data-i18n', 'protection.permissions_audit_heading');
  byId.get('storage-footprint-title').setAttribute('data-i18n', 'protection.storage_footprint_heading');
  byId.get('backup-sync-title').setAttribute('data-i18n', 'protection.backup_sync_heading');

  const doc = {
    activeElement: null,
    getElementById(id) { return byId.get(id) || null; },
    createElement(tag) { return new FakeElement(tag); },
    createElementNS(_ns, tag) { return new FakeElement(tag); },
    querySelectorAll(sel) { return root.querySelectorAll(sel); },
    querySelector(sel) { return root.querySelector(sel); },
  };

  const sandbox = {
    document: doc,
    window: {},
    chrome: {
      send(name, args) {
        sent.push({ name, args: Array.from(args || []) });
      },
    },
    navigator: { clipboard: { writeText: () => Promise.resolve() } },
    setTimeout: () => 0,
    clearTimeout: () => {},
    URL,
    JSON,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    RegExp,
    Date,
    Set,
    Map,
    isFinite,
    parseInt,
    parseFloat,
  };
  sandbox.window = sandbox;
  if (i18nMap) {
    sandbox.BORING_I18N = i18nMap;
  }

  vm.createContext(sandbox);
  vm.runInContext(RAW_JS, sandbox, { filename: path.basename(JS_PATH) });

  return { sandbox, byId, sent, root };
}

test('raw and stripped protection_page.js parse cleanly without identifier mangling', () => {
  new vm.Script(RAW_JS, { filename: 'protection_page.js' });
  const stripped = stripJs(RAW_JS);
  new vm.Script(stripped, { filename: 'protection_page.stripped.js' });

  // Stripping comments/indent saves measurable payload without mangling symbols.
  if (!process.env.BORING_PROTECTION_JS) {
    assert.ok(
        RAW_JS.length - stripped.length >= 15000,
        `expected >=15KB JS stripping savings, got ${RAW_JS.length - stripped.length}`);
  }
  for (const fnName of [
    'function load(s)',
    'function showReadingComfort(c)',
    'function showApps(apps, ai, passwords)',
    'function showHosts(hosts)',
    'function showPermissionsAudit(st)',
    'function showStorageFootprint(st)',
    'function applyI18n()',
  ]) {
    assert.ok(stripped.includes(fnName), `missing symbol after stripping: ${fnName}`);
  }
});

test('load(s) never mentions Quad9 and page assets stay free of unsafe sinks and delimiters', () => {
  const loadStart = RAW_JS.indexOf('function load(s) {');
  const loadEnd = RAW_JS.indexOf('function say(', loadStart);
  assert.ok(loadStart >= 0 && loadEnd > loadStart, 'could not locate function load(s)');
  const loadBody = RAW_JS.slice(loadStart, loadEnd);
  assert.ok(!loadBody.includes('Quad9'), 'Quad9 must never appear inside function load(s)');
  assert.ok(!RAW_JS.includes('no warning page'));
  assert.ok(!RAW_JS.includes('dnsFiltersThreats'));
  assert.ok(!RAW_JS.includes("s.scam === 'off'"));

  const forbiddenSinks = [
    'innerHTML',
    'outerHTML',
    'insertAdjacentHTML',
    'document.write',
    'eval(',
    'new Function',
    'fetch(',
    'XMLHttpRequest',
    'WebSocket',
    'sendBeacon',
    'localStorage',
    'sessionStorage',
  ];
  for (const sink of forbiddenSinks) {
    assert.ok(!RAW_JS.includes(sink), `forbidden sink ${sink} found in protection_page.js`);
  }

  const emDash = String.fromCharCode(0x2014);
  const forbiddenWord = new RegExp('sen' + 'ior', 'i');
  for (const [name, content] of [
    ['protection_page.html', RAW_HTML],
    ['protection_page.css', RAW_CSS],
    ['protection_page.js', RAW_JS],
  ]) {
    assert.ok(!content.includes(emDash), `raw em dash in ${name}`);
    assert.ok(!forbiddenWord.test(content), `forbidden word in ${name}`);
    assert.ok(!content.includes(')BORINGPROT'), `raw delimiter collision in ${name}`);
  }
});

test('Reading Comfort disables all controls in OTR and works normally in regular windows', () => {
  const { sandbox, byId, sent } = createFakeDomHarness();
  const baseState = {
    preset: 'large_print',
    presetLabel: 'Large print',
    presetDescription: '125% zoom and 16 px minimum text.',
    defaultZoomPct: 125,
    minFontSizePx: 16,
    alwaysShowFocusRing: true,
    forceReducedMotion: false,
    highLegibilityFont: true,
    underlineAllLinks: false,
    minZoomPct: 50,
    maxZoomPct: 300,
    minFontSizePxMin: 0,
    minFontSizePxMax: 24,
    hasActiveStylesheet: true,
  };

  // OTR state: every interactive control must be disabled.
  sandbox.showReadingComfort(Object.assign({}, baseState, {
    isOffTheRecord: true,
    canChange: false,
  }));
  for (const id of [
    'comfort-preset-standard',
    'comfort-preset-large_print',
    'comfort-preset-calm_motion',
    'comfort-preset-high_contrast_focus',
    'reading-comfort-zoom',
    'reading-comfort-min-font',
    'reading-comfort-focus-ring',
    'reading-comfort-reduce-motion',
    'reading-comfort-underline-links',
    'reading-comfort-legible-font',
    'reading-comfort-reset',
  ]) {
    const node = byId.get(id);
    assert.ok(node, `missing Reading Comfort control #${id}`);
    assert.equal(node.disabled, true, `#${id} must be disabled in OTR`);
  }
  assert.equal(
      byId.get('reading-comfort-status').textContent,
      'Change reading comfort in a normal window.');

  // Clicking disabled reset or preset sends nothing.
  sent.length = 0;
  byId.get('reading-comfort-reset').click();
  byId.get('comfort-preset-standard').click();
  assert.equal(sent.length, 0);

  // Regular window: controls re-enable and send expected messages.
  sandbox.showReadingComfort(Object.assign({}, baseState, {
    isOffTheRecord: false,
    canChange: true,
  }));
  assert.equal(byId.get('reading-comfort-zoom').disabled, false);
  assert.equal(byId.get('reading-comfort-focus-ring').disabled, false);
  assert.equal(byId.get('reading-comfort-reset').disabled, false);
  assert.equal(
      byId.get('reading-comfort-status').textContent,
      'Page comfort stylesheet active.');
  byId.get('reading-comfort-reset').click();
  assert.deepEqual(sent[0], { name: 'resetReadingComfort', args: [] });
});

test('AI assistant, add-ons, and native hosts enforce OTR disabled states', () => {
  const { sandbox, byId, sent } = createFakeDomHarness();
  sent.length = 0;

  // OTR: add-on switch disabled, Remove button absent, AI toggle disabled,
  // native host switch disabled.
  sandbox.showApps(
      [{
        id: 'ext-otr-1',
        name: 'Demo Extension',
        group: 'other',
        line: 'Runs on all sites.',
        perms: ['Read browsing history'],
        riskLevel: 'high',
        riskLabel: 'High',
        riskReasons: ['Broad host access'],
        on: true,
        canSwitch: false,
        canRemove: false,
      }],
      { on: true, label: 'Ollama on this computer', host: '127.0.0.1', canTurnOff: false },
      { show: true, stopped: false, canChange: false });

  assert.equal(byId.get('app-ext-otr-1').checked, true);
  assert.equal(byId.get('app-ext-otr-1').disabled, true);
  const appsBox = byId.get('connections-apps');
  assert.equal(
      appsBox.querySelectorAll('button').filter((b) => b.textContent === 'Remove').length,
      0,
      'Remove button must not render when canRemove is false');
  assert.equal(byId.get('ai-assistant').checked, true);
  assert.equal(byId.get('ai-assistant').disabled, true);
  assert.equal(byId.get('stop-saving-passwords').disabled, true);

  sandbox.showHosts([{
    name: 'com.example.helper',
    title: 'Example Helper',
    app: 'C:\\Program Files\\Helper\\helper.exe',
    addons: ['Demo Extension'],
    on: true,
    managed: false,
    canSwitch: false,
  }]);
  assert.equal(byId.get('host-com.example.helper').checked, true);
  assert.equal(byId.get('host-com.example.helper').disabled, true);

  // Regular window: canSwitch/canRemove/canTurnOff enabled.
  sandbox.showApps(
      [{
        id: 'ext-otr-1',
        name: 'Demo Extension',
        group: 'other',
        line: 'Runs on all sites.',
        perms: [],
        riskLevel: 'low',
        riskLabel: 'Low',
        riskReasons: [],
        on: true,
        canSwitch: true,
        canRemove: true,
      }],
      { on: true, label: 'Ollama on this computer', host: '127.0.0.1', canTurnOff: true },
      { show: true, stopped: false, canChange: true });

  assert.equal(byId.get('app-ext-otr-1').disabled, false);
  assert.equal(
      appsBox.querySelectorAll('button').filter((b) => b.textContent === 'Remove').length,
      1);
  assert.equal(byId.get('ai-assistant').disabled, false);
  byId.get('ai-assistant').checked = false;
  byId.get('ai-assistant').dispatchEvent('change');
  assert.deepEqual(sent[0], { name: 'setAiOff', args: [] });

  sandbox.showHosts([{
    name: 'com.example.helper',
    title: 'Example Helper',
    app: 'C:\\Program Files\\Helper\\helper.exe',
    addons: ['Demo Extension'],
    on: true,
    managed: false,
    canSwitch: true,
  }]);
  assert.equal(byId.get('host-com.example.helper').disabled, false);
});

test('Permissions Audit and Storage Footprint enforce OTR disabled states and preserve state on error', () => {
  const { sandbox, byId } = createFakeDomHarness();

  const permState = {
    isOffTheRecord: true,
    totalGrants: 1,
    totalSites: 1,
    highRiskCount: 1,
    staleCount: 1,
    revocableStaleCount: 1,
    revocableHighRiskCount: 1,
    policyManagedCount: 0,
    staleThresholdDays: 60,
    sites: [{
      siteKey: 'example.com',
      displayOrigin: 'https://example.com',
      highRiskCount: 1,
      staleCount: 1,
      grants: [{
        primaryPattern: 'https://example.com:443',
        secondaryPattern: '*',
        displayOrigin: 'https://example.com',
        typeId: 'camera',
        typeLabel: 'Camera',
        riskTier: 'high',
        isStale: true,
        daysSinceUse: 90,
        isPolicyManaged: false,
        canRevoke: true,
      }],
    }],
  };
  sandbox.showPermissionsAudit(permState);
  assert.equal(byId.get('permissions-audit-otr-note').hidden, false);
  assert.equal(byId.get('permissions-revoke-stale').disabled, true);
  assert.equal(byId.get('permissions-revoke-high').disabled, true);
  const permButtons = byId.get('permissions-audit-list').querySelectorAll('button');
  assert.ok(permButtons.length >= 1, 'expected at least 1 revoke button');
  for (const btn of permButtons) {
    assert.equal(btn.disabled, true, `permission button "${btn.textContent}" must be disabled in OTR`);
  }

  // Error reply without replacement state must preserve the existing rendered list.
  sandbox.showPermissionsRevokeResult({
    ok: false,
    error: 'Site permissions cannot be changed in private windows.',
  });
  assert.equal(byId.get('permissions-audit-list').children.length, 1);
  assert.equal(
      byId.get('permissions-audit-status').textContent,
      'Site permissions cannot be changed in private windows.');
  assert.ok(byId.get('permissions-audit-status').classList.contains('warn'));

  const storageState = {
    isOffTheRecord: true,
    totalSites: 1,
    totalBloatBytes: 2048,
    formattedTotalBloat: '2.0 KB',
    bloatSiteCount: 1,
    profileHealth: {
      overallStatus: 'healthy',
      overallStatusLabel: 'Healthy',
      existingStoreCount: 0,
      formattedTotalSize: '0 B',
      stores: [],
    },
    cookieJar: {
      totalCookies: 4,
      totalDomains: 1,
      persistentCookies: 2,
      sessionCookies: 2,
      longLivedCookies: 1,
      staleCookies: 0,
      topDomains: [{
        domain: 'example.com',
        totalCookies: 4,
        persistentCookies: 2,
        longLivedCookies: 1,
      }],
    },
    sites: [{
      site: 'example.com',
      cacheBytes: 2048,
      formattedBloatBytes: '2.0 KB',
      cookieCount: 4,
      staleCookieCount: 1,
      canCleanBloat: true,
      canClearCookies: true,
    }],
  };
  sandbox.showStorageFootprint(storageState);
  assert.equal(byId.get('storage-footprint-otr-note').hidden, false);
  assert.equal(byId.get('storage-clean-bloat-all').disabled, true);
  const storageBtns = byId.get('storage-sites-list').querySelectorAll('button');
  assert.ok(storageBtns.length >= 2);
  for (const btn of storageBtns) {
    if (btn.textContent !== 'Cancel') {
      assert.equal(btn.disabled, true, `button "${btn.textContent}" must be disabled in OTR`);
    }
  }

  // Error reply without replacement state must preserve existing sites list.
  sandbox.showStorageCleanResult({
    ok: false,
    error: 'Storage cleanup is disabled in private windows.',
  });
  assert.equal(byId.get('storage-sites-list').children.length, 1);
  assert.equal(
      byId.get('storage-footprint-status').textContent,
      'Storage cleanup is disabled in private windows.');
  assert.ok(byId.get('storage-footprint-status').classList.contains('warn'));
});

test('textContent-only rendering neutralizes XSS payloads and applyI18n hydrates Wave 21-23 headings', () => {
  const xss = '<img src=x onerror=alert(1)>"><script>evil()</script>';
  const { sandbox, byId } = createFakeDomHarness({
    'protection.permissions_audit_heading': 'Autorisations des sites et audit de confidentialite',
    'protection.storage_footprint_heading': 'Empreinte de stockage et sante du profil',
    'protection.backup_sync_heading': 'Sauvegarde portable et synchronisation auto',
  });

  // Rendering untrusted strings through Apps, Hosts, Permissions, and Storage
  // never touches innerHTML/outerHTML/insertAdjacentHTML (trapped setters throw).
  sandbox.showApps(
      [{
        id: 'xss-ext',
        name: xss,
        group: 'other',
        line: xss,
        perms: [xss],
        riskLevel: 'high',
        riskLabel: 'High',
        riskReasons: [xss],
        on: false,
        canSwitch: false,
        canRemove: false,
      }],
      { on: false, label: xss, host: xss, canTurnOff: false },
      { show: false, stopped: false, canChange: false });
  assert.ok(byId.get('connections-apps').textContent.includes(xss));

  sandbox.showHosts([{
    name: 'xss.host',
    title: xss,
    app: xss,
    addons: [xss],
    on: false,
    managed: false,
    canSwitch: false,
  }]);
  assert.ok(byId.get('connections-hosts').textContent.includes(xss));

  // HTML carries data-i18n on all three Wave 21-23 section headings.
  assert.ok(RAW_HTML.includes(
      'data-i18n="protection.permissions_audit_heading" id="permissions-audit-title"'));
  assert.ok(RAW_HTML.includes(
      'data-i18n="protection.storage_footprint_heading" id="storage-footprint-title"'));
  assert.ok(RAW_HTML.includes(
      'data-i18n="protection.backup_sync_heading" id="backup-sync-title"'));

  sandbox.applyProtectionI18n();
  assert.equal(
      byId.get('permissions-audit-title').textContent,
      'Autorisations des sites et audit de confidentialite');
  assert.equal(
      byId.get('storage-footprint-title').textContent,
      'Empreinte de stockage et sante du profil');
  assert.equal(
      byId.get('backup-sync-title').textContent,
      'Sauvegarde portable et synchronisation auto');
});

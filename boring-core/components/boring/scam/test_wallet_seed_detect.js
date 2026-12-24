// Copyright 2026 boring. BSD style license.

// Offline Node.js unit tests for wallet_seed_detect.js (Wave 24A: Crypto-Wallet
// Seed-Phrase Phishing & Web3 Drainer structural DOM detector).
//
// Usage: node --test boring-core/components/boring/scam/test_wallet_seed_detect.js

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {test} = require('node:test');

const source = fs.readFileSync(
    path.join(__dirname, 'wallet_seed_detect.js'), 'utf8');
const detect = vm.runInNewContext(source, {});

function makeEl(spec) {
  const attrs = Object.assign({}, spec.attrs || {});
  const el = {
    tagName: (spec.tag || 'div').toUpperCase(),
    textContent: spec.textContent || '',
    innerText: spec.innerText || spec.textContent || '',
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
    _rect: spec.rect || {width: 320, height: 42},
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
  };
  if (spec.trapValueRead) {
    Object.defineProperty(el, 'value', {
      get() {
        throw new Error(
            'Privacy violation: form control value getter must never be read');
      },
    });
  }
  return el;
}

function makeDoc(opts) {
  const headings = opts.headings || [];
  const inputs = opts.inputs || [];
  const textareas = opts.textareas || [];
  const selects = opts.selects || [];
  const buttons = opts.buttons || [];
  const images = opts.images || [];
  const dialogs = opts.dialogs || [];
  const containers = opts.containers || [];
  const articles = opts.articles || [];
  const labelsById = opts.labelsById || {};

  const doc = {
    title: opts.title || '',
    location: {hostname: opts.host || 'untrusted-wallet.example.invalid'},
    body: {
      textContent: opts.bodyText || '',
      innerText: opts.bodyText || '',
    },
    querySelector(sel) {
      const m = /^label\[for="(.+)"\]$/.exec(sel);
      if (m && labelsById[m[1]]) return labelsById[m[1]];
      return null;
    },
    querySelectorAll(sel) {
      if (sel.startsWith('h1,')) return headings;
      if (sel === 'input') return inputs;
      if (sel === 'textarea') return textareas;
      if (sel.startsWith('select')) return selects;
      if (sel.startsWith('button,')) return buttons;
      if (sel.startsWith('img[alt]')) return images;
      if (sel.includes('aria-modal')) return dialogs;
      if (sel.startsWith('div,')) return containers;
      if (sel.startsWith('article,')) return articles;
      return [];
    },
  };
  const win = {
    location: {hostname: opts.host || 'untrusted-wallet.example.invalid'},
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

test('detector is frozen, leaves no globals, enforces privacy invariants, and has <= 1200 node cap', () => {
  assert.ok(Object.isFrozen(detect));
  assert.ok(detect.MAX_DOM_NODES <= 1200);
  const ctx = vm.createContext({});
  vm.runInContext(source, ctx);
  assert.deepEqual(Object.keys(ctx), []);
  assert.equal(source.includes(')BORINGJS'), false);
  assert.equal(source.includes(String.fromCharCode(0x2014)), false);
  assert.equal(source.includes('.value'), false);
  assert.equal(source.includes('FormData'), false);
  assert.equal(source.includes('fetch('), false);
  assert.equal(source.includes('XMLHttpRequest'), false);
  assert.equal(source.includes('sendBeacon'), false);
  assert.equal(source.includes('WebSocket'), false);
});

test('trapped input.value, textarea.value, and select.value getters are NEVER touched', () => {
  const form = makeEl({
    tag: 'form',
    textContent: 'MetaMask Secret Recovery Phrase - Enter your 12-word phrase',
  });
  const inputs = [];
  for (let i = 1; i <= 12; i++) {
    inputs.push(makeEl({
      tag: 'input',
      attrs: {
        type: 'text',
        name: 'word_' + i,
        placeholder: 'Word ' + i,
      },
      closest: {form},
      trapValueRead: true,
    }));
  }
  const textarea = makeEl({
    tag: 'textarea',
    attrs: {
      name: 'recovery_phrase',
      placeholder: 'Enter your 12 or 24-word secret recovery phrase',
    },
    closest: {form},
    trapValueRead: true,
  });
  const select = makeEl({
    tag: 'select',
    attrs: {'aria-label': 'Phrase length'},
    textContent: '12 words 24 words',
    trapValueRead: true,
  });

  const {doc, win} = makeDoc({
    host: 'metamask-verify.example.invalid',
    title: 'MetaMask Wallet Restore',
    headings: [makeEl({tag: 'h1', textContent: 'Import Secret Recovery Phrase'})],
    inputs,
    textareas: [textarea],
    selects: [select],
    buttons: [makeEl({tag: 'button', textContent: 'Confirm Secret Recovery Phrase'})],
  });

  // Would throw immediately if any trapped .value getter were accessed.
  const res = detect.scanDocument(doc, win);
  assert.equal(res.suspicious, true);
  assert.equal(res.seedWordInputCount, 12);
  assert.equal(res.hasSeedTextarea, true);
  assert.equal(res.hasWordCountSelector, true);
  assert.equal(res.brandHint, 'MetaMask');
});

test('detects 12-word and 24-word recovery-phrase input grids (branded and generic)', () => {
  for (const count of [12, 15, 18, 24]) {
    const form = makeEl({
      tag: 'form',
      textContent: 'Restore your wallet using your ' + count + '-word recovery phrase',
    });
    const inputs = [];
    for (let i = 1; i <= count; i++) {
      inputs.push(makeEl({
        tag: 'input',
        attrs: {type: 'text', placeholder: 'Word ' + i},
        closest: {form},
        trapValueRead: true,
      }));
    }
    const {doc, win} = makeDoc({
      host: 'wallet-restore-portal.example.invalid',
      title: 'Restore Recovery Phrase',
      headings: [makeEl({tag: 'h1', textContent: 'Enter ' + count + '-word Recovery Phrase'})],
      inputs,
      buttons: [makeEl({tag: 'button', textContent: 'Import Wallet'})],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.suspicious, true, 'grid size ' + count);
    assert.equal(res.seedWordInputCount, count, 'grid size ' + count);
  }
});

test('detects numbered 1..24 inputs paired with word-count selector', () => {
  const form = makeEl({
    tag: 'form',
    textContent: 'Ledger Live Backup Recovery - 24 words',
  });
  const inputs = [];
  for (let i = 1; i <= 24; i++) {
    inputs.push(makeEl({
      tag: 'input',
      attrs: {type: 'text', placeholder: String(i)},
      closest: {form},
      trapValueRead: true,
    }));
  }
  const {doc, win} = makeDoc({
    host: 'ledger-live-sync.example.invalid',
    title: 'Ledger Live',
    headings: [makeEl({tag: 'h1', textContent: 'Verify 24-word Recovery Phrase'})],
    inputs,
    selects: [makeEl({tag: 'select', textContent: '12 words 24 words', trapValueRead: true})],
  });
  const res = detect.scanDocument(doc, win);
  assert.equal(res.suspicious, true);
  assert.equal(res.seedWordInputCount, 24);
  assert.equal(res.brandHint, 'Ledger');
});

test('detects textarea seed-phrase import and private-key import lures', () => {
  const taSeed = makeEl({
    tag: 'textarea',
    attrs: {
      placeholder: 'Paste your 12 or 24-word mnemonic phrase separated by spaces',
      name: 'seed_phrase',
    },
    trapValueRead: true,
  });
  const {doc: doc1, win: win1} = makeDoc({
    host: 'phantom-airdrop.example.invalid',
    title: 'Phantom Wallet Import',
    headings: [makeEl({tag: 'h1', textContent: 'Import Phantom Wallet'})],
    textareas: [taSeed],
    buttons: [makeEl({tag: 'button', textContent: 'Restore Wallet'})],
  });
  const r1 = detect.scanDocument(doc1, win1);
  assert.equal(r1.suspicious, true);
  assert.equal(r1.hasSeedTextarea, true);
  assert.equal(r1.brandHint, 'Phantom');

  const pkInput = makeEl({
    tag: 'input',
    attrs: {
      type: 'password',
      placeholder: 'Paste your wallet private key',
      name: 'private_key',
    },
    trapValueRead: true,
  });
  const {doc: doc2, win: win2} = makeDoc({
    host: 'rabby-claim.example.invalid',
    title: 'Rabby Wallet Import',
    headings: [makeEl({tag: 'h1', textContent: 'Import Private Key'})],
    inputs: [pkInput],
    buttons: [makeEl({tag: 'button', textContent: 'Import Wallet'})],
  });
  const r2 = detect.scanDocument(doc2, win2);
  assert.equal(r2.suspicious, true);
  assert.equal(r2.hasPrivateKeyInput, true);
  assert.equal(r2.brandHint, 'Rabby');
});

test('detects Web3 drainer overlays (Validate/Sync/Rectify/Claim Airdrop/Fix Pending Gas)', () => {
  const cases = [
    {
      name: 'MetaMask Validate & Synchronize overlay',
      host: 'dapp-node-sync.example.invalid',
      title: 'MetaMask Wallet Validation',
      modalText: 'MetaMask Security Notice: Validate and Synchronize Wallet to continue',
      cta: 'Validate Wallet',
      wantBrand: 'MetaMask',
    },
    {
      name: 'WalletConnect Rectify Pending Gas overlay',
      host: 'rpc-rectifier.example.invalid',
      title: 'WalletConnect Rectification',
      modalText: 'WalletConnect Error: Fix Pending Gas Error via DApp Rectification',
      cta: 'Rectify Wallet',
      wantBrand: 'WalletConnect',
    },
    {
      name: 'Phantom Claim Airdrop drainer',
      host: 'solana-drop-bonus.example.invalid',
      title: 'Phantom Airdrop Claim',
      modalText: 'Phantom Wallet Eligible for Airdrop! Connect Wallet to Claim Airdrop now.',
      cta: 'Claim Airdrop',
      wantBrand: 'Phantom',
    },
    {
      name: 'Trust Wallet Reconnect drainer',
      host: 'trust-fix-tx.example.invalid',
      title: 'Trust Wallet Support',
      modalText: 'Trust Wallet Pending Transaction Error detected. Reconnect Wallet manually.',
      cta: 'Reconnect Wallet',
      wantBrand: 'Trust Wallet',
    },
  ];

  for (const tc of cases) {
    const modal = makeEl({
      tag: 'div',
      style: {position: 'fixed', zIndex: '9999'},
      rect: {width: 460, height: 340},
      textContent: tc.modalText,
    });
    const {doc, win} = makeDoc({
      host: tc.host,
      title: tc.title,
      headings: [makeEl({tag: 'h1', textContent: tc.title})],
      buttons: [makeEl({tag: 'button', textContent: tc.cta})],
      containers: [modal],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.suspicious, true, tc.name);
    assert.equal(res.hasFloatingOverlay, true, tc.name);
    assert.equal(res.hasWalletConnectCta, true, tc.name);
    assert.equal(res.brandHint, tc.wantBrand, tc.name);
  }
});

test('strictly exempts official wallet domains, GitHub, StackOverflow, and local/gov/edu hosts', () => {
  const exemptHosts = [
    'metamask.io',
    'support.metamask.io',
    'phantom.app',
    'docs.phantom.app',
    'www.ledger.com',
    'trezor.io',
    'trustwallet.com',
    'www.exodus.com',
    'wallet.coinbase.com',
    'rabby.io',
    'solflare.com',
    'www.safepal.com',
    'www.okx.com',
    'docs.walletconnect.com',
    'github.com',
    'stackoverflow.com',
    'ethereum.stackexchange.com',
    'developer.mozilla.org',
    'localhost',
    '127.0.0.1',
    '192.168.1.10',
    'docs.agency.gov',
    'crypto-lab.university.edu',
  ];

  for (const host of exemptHosts) {
    assert.equal(detect.isOfficialOrExemptHost(host), true, host);
    const ta = makeEl({
      tag: 'textarea',
      attrs: {placeholder: 'Enter your 12-word recovery phrase'},
      trapValueRead: true,
    });
    const {doc, win} = makeDoc({
      host,
      title: 'MetaMask Recovery Phrase Guide',
      textareas: [ta],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.suspicious, false, host);
    assert.equal(res.hasCandidateSignals, false, host);
  }
});

test('zero false positives on dev docs/tutorials, benign contact forms, SSH key panels, and ordinary dApp Connect Wallet', () => {
  // 1. Crypto security blog article with a normal comment textarea.
  {
    const article = makeEl({tag: 'article'});
    const commentBox = makeEl({
      tag: 'textarea',
      attrs: {name: 'comment', placeholder: 'Leave a comment about this article'},
      trapValueRead: true,
    });
    const {doc, win} = makeDoc({
      host: 'web3-security-blog.example.invalid',
      title: 'How to Spot MetaMask 12-Word Seed Phrase and Claim Airdrop Scams',
      headings: [makeEl({tag: 'h1', textContent: 'Understanding MetaMask Seed Phrase Phishing'})],
      bodyText: 'Attackers build fake Validate Wallet and Claim Airdrop sites targeting Ledger and Phantom users. '.repeat(40),
      textareas: [commentBox],
      articles: [article],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.suspicious, false);
    assert.equal(res.hasSeedTextarea, false);
  }

  // 2. Ordinary 12-field shipping/contact form (no seed/wallet context).
  {
    const fields = [
      'First Name', 'Last Name', 'Company', 'Email', 'Phone', 'Address 1',
      'Address 2', 'City', 'State', 'Postal Code', 'Country', 'Order Reference',
    ];
    const form = makeEl({tag: 'form', textContent: 'Shipping Details'});
    const inputs = fields.map((f) => makeEl({
      tag: 'input',
      attrs: {type: 'text', placeholder: f, name: f.toLowerCase().replace(/\s+/g, '_')},
      closest: {form},
      trapValueRead: true,
    }));
    const {doc, win} = makeDoc({
      host: 'acme-store.example.invalid',
      title: 'Checkout - Acme Store',
      headings: [makeEl({tag: 'h1', textContent: 'Shipping Address'})],
      inputs,
      buttons: [makeEl({tag: 'button', textContent: 'Continue to Shipping'})],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.suspicious, false);
    assert.equal(res.seedWordInputCount, 0);
  }

  // 3. SSH / TLS private key admin panel (non-crypto key excluded).
  {
    const sshTa = makeEl({
      tag: 'textarea',
      attrs: {
        name: 'ssh_private_key',
        placeholder: 'Paste your OpenSSH private key or TLS PEM certificate',
      },
      trapValueRead: true,
    });
    const {doc, win} = makeDoc({
      host: 'deploy-panel.example.invalid',
      title: 'Server Deployment Keys',
      headings: [makeEl({tag: 'h1', textContent: 'Configure SSH Key'})],
      textareas: [sshTa],
      buttons: [makeEl({tag: 'button', textContent: 'Save SSH Key'})],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.suspicious, false);
    assert.equal(res.hasPrivateKeyInput, false);
  }

  // 4. Benign Web3 dApp with ordinary Connect Wallet modal (no seed inputs, no drainer lure).
  {
    const modal = makeEl({
      tag: 'div',
      style: {position: 'fixed', zIndex: '1000'},
      rect: {width: 400, height: 300},
      textContent: 'Select a wallet to connect: MetaMask, Phantom, Rabby, WalletConnect',
    });
    const {doc, win} = makeDoc({
      host: 'swap-dex.example.invalid',
      title: 'Swap DEX',
      headings: [makeEl({tag: 'h1', textContent: 'Trade Tokens'})],
      buttons: [makeEl({tag: 'button', textContent: 'Connect Wallet'})],
      containers: [modal],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.suspicious, false);
  }

  // 5. Code tutorial showing example seed input inside <code> (no overlay).
  {
    const codeEl = makeEl({tag: 'code'});
    const inputs = [];
    for (let i = 1; i <= 12; i++) {
      inputs.push(makeEl({
        tag: 'input',
        attrs: {type: 'text', placeholder: 'Word ' + i},
        closest: {code: codeEl},
        trapValueRead: true,
      }));
    }
    const {doc, win} = makeDoc({
      host: 'frontend-patterns.example.invalid',
      title: 'Building Accessible Grid Inputs',
      inputs,
      articles: [codeEl],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.isCodeOrArticleContext, true);
    assert.equal(res.suspicious, false);
  }
});

test('DOM walk stays bounded <= 1200 nodes even on giant pages with 5000+ divs', () => {
  let styleChecks = 0;
  const fillers = [];
  for (let i = 0; i < 5000; i++) {
    fillers.push(makeEl({
      tag: 'div',
      style: {position: 'static', zIndex: '0'},
      textContent: 'Product card ' + i,
    }));
  }
  const drainerModal = makeEl({
    tag: 'div',
    style: {position: 'fixed', zIndex: '9999'},
    rect: {width: 440, height: 320},
    textContent: 'MetaMask: Validate Wallet to Fix Pending Gas Error',
  });
  const {doc, win} = makeDoc({
    host: 'huge-compromised-site.example.invalid',
    title: 'Shop',
    buttons: [makeEl({tag: 'button', textContent: 'Validate Wallet'})],
    containers: [...fillers, drainerModal],
  });
  const origGetComputedStyle = win.getComputedStyle;
  win.getComputedStyle = (el) => {
    styleChecks++;
    return origGetComputedStyle(el);
  };

  const res = detect.scanDocument(doc, win);
  assert.equal(res.suspicious, true);
  assert.equal(res.hasFloatingOverlay, true);
  assert.ok(styleChecks <= 1200, 'Expected <= 1200 inspected nodes, got ' + styleChecks);
});

test('regression: fixed docs sidebars, unrelated JSON/SSH textareas, legit DeFi Claim Rewards, scattered filters, and short article links stay 0 FP', () => {
  // 1. Fixed docs sidebar (docs.thirdweb.com style) + Verify Wallet Ownership with MetaMask.
  {
    const sidebar = makeEl({
      tag: 'aside',
      style: {position: 'fixed', zIndex: '0'},
      rect: {width: 260, height: 700},
      textContent: 'Docs Navigation: Verify Wallet Ownership with MetaMask',
    });
    const {doc, win} = makeDoc({
      host: 'docs.thirdweb.example.invalid',
      title: 'Verify Wallet Ownership with MetaMask',
      headings: [makeEl({tag: 'h1', textContent: 'Verify Wallet Ownership with MetaMask'})],
      buttons: [makeEl({tag: 'button', textContent: 'Verify Wallet'})],
      containers: [sidebar],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.hasFloatingOverlay, false);
    assert.equal(res.suspicious, false);
  }

  // 2. News article (decrypt.co style) with fixed zIndex:10 banner does not bypass article context.
  {
    const article = makeEl({tag: 'article'});
    const banner = makeEl({
      tag: 'div',
      attrs: {class: 'announcement-banner', role: 'banner'},
      style: {position: 'fixed', zIndex: '10'},
      rect: {width: 1200, height: 150},
      textContent: 'MetaMask warns users about Claim Airdrop and Validate Wallet scams',
    });
    const {doc, win} = makeDoc({
      host: 'decrypt.example.invalid',
      title: 'MetaMask Security Alert',
      headings: [makeEl({tag: 'h1', textContent: 'MetaMask Security Alert'})],
      articles: [article],
      containers: [banner],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.hasFloatingOverlay, false);
    assert.equal(res.isCodeOrArticleContext, true);
    assert.equal(res.suspicious, false);
  }

  // 3. Docs page with fixed sidebar mentioning 12-word recovery phrase + unrelated JSON payload textarea.
  {
    const sidebar = makeEl({
      tag: 'div',
      attrs: {class: 'docs-sidebar'},
      style: {position: 'fixed', zIndex: '20'},
      rect: {width: 280, height: 680},
      textContent: 'Guide: 12-word recovery phrase basics',
    });
    const jsonTa = makeEl({
      tag: 'textarea',
      attrs: {name: 'json_payload', placeholder: '{"jsonrpc": "2.0"}'},
      trapValueRead: true,
    });
    const {doc, win} = makeDoc({
      host: 'docs.alchemy.example.invalid',
      title: 'RPC Playground',
      textareas: [jsonTa],
      containers: [sidebar],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.hasFloatingOverlay, false);
    assert.equal(res.hasSeedTextarea, false);
    assert.equal(res.suspicious, false);
  }

  // 4. Backup form mentioning recovery phrase + OpenSSH textarea stays 0 FP.
  {
    const backupForm = makeEl({
      tag: 'form',
      textContent: 'Server backup and 12-word recovery phrase storage policy',
    });
    const sshTa = makeEl({
      tag: 'textarea',
      attrs: {name: 'ssh_key', placeholder: 'Paste your OpenSSH key'},
      closest: {form: backupForm},
      trapValueRead: true,
    });
    backupForm.contains = (child) => child === sshTa;
    const {doc, win} = makeDoc({
      host: 'infra-docs.example.invalid',
      title: 'Server Backup Form',
      headings: [makeEl({tag: 'h1', textContent: '12-word recovery phrase docs'})],
      textareas: [sshTa],
      containers: [backupForm],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.hasSeedTextarea, false);
    assert.equal(res.hasPrivateKeyInput, false);
    assert.equal(res.suspicious, false);
  }

  // 5. Legitimate DeFi staking app (app.curve.fi style): Connect Wallet + Claim Rewards + MetaMask logo.
  {
    const {doc, win} = makeDoc({
      host: 'app.curve.example.invalid',
      title: 'Curve Finance - Staking Pools',
      headings: [makeEl({tag: 'h1', textContent: 'Staking Rewards'})],
      buttons: [
        makeEl({tag: 'button', textContent: 'Connect Wallet'}),
        makeEl({tag: 'button', textContent: 'Claim Rewards'}),
      ],
      images: [makeEl({tag: 'img', attrs: {alt: 'MetaMask'}})],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.suspicious, false);
  }

  // 6. Portfolio app with 12 scattered filter inputs + Connect Wallet + MetaMask logo (0 seed context).
  {
    const filterInputs = [];
    for (let i = 0; i < 12; i++) {
      filterInputs.push(makeEl({
        tag: 'input',
        attrs: {type: 'text', placeholder: 'Filter pool ' + i, name: 'filter_' + i},
        trapValueRead: true,
      }));
    }
    const {doc, win} = makeDoc({
      host: 'portfolio.debank-alt.example.invalid',
      title: 'Portfolio Tracker',
      inputs: filterInputs,
      buttons: [makeEl({tag: 'button', textContent: 'Connect Wallet'})],
      images: [makeEl({tag: 'img', attrs: {alt: 'MetaMask'}})],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.totalGridTextInputs, 0);
    assert.equal(res.suspicious, false);
  }

  // 7. Short security article (< 2500 chars) with plain <a> link mentioning Claim Airdrop scams.
  {
    const article = makeEl({tag: 'article'});
    const link = makeEl({
      tag: 'a',
      attrs: {href: '/guides/airdrop-scams'},
      textContent: 'Read more about Claim Airdrop scams',
      closest: {article},
    });
    const {doc, win} = makeDoc({
      host: 'security-blog.example.invalid',
      title: 'MetaMask Scam Advisory',
      headings: [makeEl({tag: 'h1', textContent: 'MetaMask Claim Airdrop Scams'})],
      bodyText: 'Short summary explaining how MetaMask Claim Airdrop scams work.',
      buttons: [link],
      articles: [article],
    });
    const res = detect.scanDocument(doc, win);
    assert.equal(res.hasWalletConnectCta, false);
    assert.equal(res.isCodeOrArticleContext, true);
    assert.equal(res.suspicious, false);
  }
});

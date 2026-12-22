// Copyright 2026 boring. BSD style license.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const pipControls = require('./pip_controls.js');

// Zero-dependency DOM, video, TextTrack, and PiP mock tracking every listener
// and DOM node to verify 100% clean teardown on detach.
class MockEventTarget {
  constructor() {
    this._listeners = [];
  }

  addEventListener(type, handler, options) {
    this._listeners.push({ type, handler, options: Boolean(options) });
  }

  removeEventListener(type, handler, options) {
    const capture = Boolean(options);
    const idx = this._listeners.findIndex(
      (l) => l.type === type && l.handler === handler && l.options === capture
    );
    if (idx >= 0) {
      this._listeners.splice(idx, 1);
    }
  }

  dispatch(type, props = {}) {
    const ev = Object.assign(
      {
        type,
        target: this,
        defaultPrevented: false,
        propagationStopped: false,
        preventDefault() {
          this.defaultPrevented = true;
        },
        stopPropagation() {
          this.propagationStopped = true;
        },
      },
      props
    );
    const snapshot = this._listeners.slice();
    for (const entry of snapshot) {
      if (entry.type === type) {
        entry.handler(ev);
      }
    }
    return ev;
  }

  get listenerCount() {
    return this._listeners.length;
  }
}

class MockElement extends MockEventTarget {
  constructor(tagName, ownerDocument) {
    super();
    this.tagName = String(tagName).toUpperCase();
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.childNodes = [];
    this.attributes = new Map();
    this.style = {};
    this.textContent = '';
  }

  get nextSibling() {
    if (!this.parentNode) {
      return null;
    }
    const idx = this.parentNode.childNodes.indexOf(this);
    if (idx < 0 || idx + 1 >= this.parentNode.childNodes.length) {
      return null;
    }
    return this.parentNode.childNodes[idx + 1];
  }

  setAttribute(name, value) {
    this.attributes.set(String(name).toLowerCase(), String(value));
  }

  getAttribute(name) {
    const key = String(name).toLowerCase();
    return this.attributes.has(key) ? this.attributes.get(key) : null;
  }

  appendChild(child) {
    if (child.parentNode) {
      child.parentNode.removeChild(child);
    }
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  insertBefore(child, refNode) {
    if (!refNode) {
      return this.appendChild(child);
    }
    if (child.parentNode) {
      child.parentNode.removeChild(child);
    }
    const idx = this.childNodes.indexOf(refNode);
    if (idx < 0) {
      return this.appendChild(child);
    }
    child.parentNode = this;
    this.childNodes.splice(idx, 0, child);
    return child;
  }

  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }

  findByAction(action) {
    if (this.getAttribute('data-action') === action) {
      return this;
    }
    for (const child of this.childNodes) {
      const hit = child.findByAction(action);
      if (hit) {
        return hit;
      }
    }
    return null;
  }

  findByPart(part) {
    if (this.getAttribute('data-part') === part) {
      return this;
    }
    for (const child of this.childNodes) {
      const hit = child.findByPart(part);
      if (hit) {
        return hit;
      }
    }
    return null;
  }

  totalSubtreeListeners() {
    let total = this.listenerCount;
    for (const child of this.childNodes) {
      total += child.totalSubtreeListeners();
    }
    return total;
  }
}

class MockVideo extends MockElement {
  constructor(ownerDocument, opts = {}) {
    super('video', ownerDocument);
    this.currentTime = opts.currentTime ?? 30;
    this.duration = opts.duration ?? 120;
    this.playbackRate = opts.playbackRate ?? 1.0;
    this.volume = opts.volume ?? 0.8;
    this.muted = opts.muted ?? false;
    this.paused = opts.paused ?? true;
    this.videoWidth = opts.videoWidth ?? 640;
    this.videoHeight = opts.videoHeight ?? 360;
    this.disablePictureInPicture = Boolean(opts.disablePictureInPicture);
    this.textTracks = opts.textTracks ?? [];
    this.standardPipCalls = 0;

    if (opts.supportStandardPip !== false) {
      this.requestPictureInPicture = async () => {
        this.standardPipCalls += 1;
        if (opts.failStandardPip) {
          throw new Error('NotAllowedError');
        }
        ownerDocument.pictureInPictureElement = this;
        this.dispatch('enterpictureinpicture');
        return { width: this.videoWidth, height: this.videoHeight };
      };
    }
  }

  play() {
    this.paused = false;
    this.dispatch('play');
    return Promise.resolve();
  }

  pause() {
    this.paused = true;
    this.dispatch('pause');
  }
}

function createMockDocPipWindow() {
  const pipDoc = new MockEventTarget();
  pipDoc.body = new MockElement('body', pipDoc);
  const pipWin = new MockEventTarget();
  pipWin.document = pipDoc;
  pipWin.closed = false;
  pipWin.closeCalls = 0;
  pipWin.close = () => {
    if (!pipWin.closed) {
      pipWin.closed = true;
      pipWin.closeCalls += 1;
      pipWin.dispatch('pagehide');
    }
  };
  return pipWin;
}

function createEnvironment(opts = {}) {
  const win = new MockEventTarget();
  const doc = new MockEventTarget();
  doc.defaultView = win;
  doc.documentElement = new MockElement('html', doc);
  doc.body = new MockElement('body', doc);
  doc.documentElement.appendChild(doc.body);
  doc.pictureInPictureEnabled = opts.pictureInPictureEnabled !== false;
  doc.pictureInPictureElement = null;
  doc.exitPipCalls = 0;
  doc.exitPictureInPicture = async () => {
    doc.exitPipCalls += 1;
    const prev = doc.pictureInPictureElement;
    doc.pictureInPictureElement = null;
    if (prev) {
      prev.dispatch('leavepictureinpicture');
    }
  };
  doc.createElement = (tag) => new MockElement(tag, doc);

  const playerSlot = new MockElement('div', doc);
  const sentinelAfter = new MockElement('span', doc);
  const video = new MockVideo(doc, opts.video || {});
  playerSlot.appendChild(video);
  playerSlot.appendChild(sentinelAfter);
  doc.body.appendChild(playerSlot);

  const createdDocPipWindows = [];
  if (opts.supportDocumentPip) {
    win.documentPictureInPicture = {
      requestCalls: 0,
      async requestWindow(dims) {
        this.requestCalls += 1;
        if (opts.failDocumentPip) {
          throw new Error('Document PiP unavailable');
        }
        const pw = createMockDocPipWindow();
        pw.requestedDims = dims;
        createdDocPipWindows.push(pw);
        return pw;
      },
    };
  }

  return { doc, win, playerSlot, sentinelAfter, video, createdDocPipWindows };
}

test('source invariants: zero em dashes, zero external assets, isolated-world safe', () => {
  const srcPath = path.join(__dirname, 'pip_controls.js');
  const src = fs.readFileSync(srcPath, 'utf8');

  assert.equal(src.includes(String.fromCharCode(0x2014)), false);
  assert.equal(src.toLowerCase().includes('&' + 'mdash;'), false);
  assert.equal(/\bhttps?:\/\//i.test(src), false, 'external URL found');
  assert.equal(/\bfetch\s*\(/i.test(src), false, 'fetch() found');
  assert.equal(/\bXMLHttpRequest\b/i.test(src), false, 'XHR found');
  assert.equal(/\bWebSocket\b/i.test(src), false, 'WebSocket found');

  // Evaluating inside a clean VM sandbox must leak zero globals.
  const sandbox = { window: {}, document: {} };
  vm.createContext(sandbox);
  const exported = vm.runInContext(src, sandbox);
  assert.equal(typeof exported.attachPipControls, 'function');
  assert.deepEqual(Object.keys(sandbox.window), []);
  assert.deepEqual(Object.keys(sandbox.document), []);
});

test('pure clamping helpers enforce seek step 5..30s, playback rate 0.5x..2.0x, and seek bounds', () => {
  assert.equal(pipControls.clampSeekStep(undefined), 10);
  assert.equal(pipControls.clampSeekStep(NaN), 10);
  assert.equal(pipControls.clampSeekStep(1), 5);
  assert.equal(pipControls.clampSeekStep(-50), 5);
  assert.equal(pipControls.clampSeekStep(15), 15);
  assert.equal(pipControls.clampSeekStep(30), 30);
  assert.equal(pipControls.clampSeekStep(90), 30);

  assert.equal(pipControls.clampPlaybackRate(undefined), 1.0);
  assert.equal(pipControls.clampPlaybackRate(0.1), 0.5);
  assert.equal(pipControls.clampPlaybackRate(-2), 0.5);
  assert.equal(pipControls.clampPlaybackRate(1.25), 1.25);
  assert.equal(pipControls.clampPlaybackRate(4.0), 2.0);
  assert.equal(pipControls.formatPlaybackRate(1), '1.0x');
  assert.equal(pipControls.formatPlaybackRate(1.25), '1.25x');
  assert.equal(pipControls.formatPlaybackRate(2.0), '2.0x');

  assert.equal(pipControls.stepPlaybackRate(1.0, +1, 0.25), 1.25);
  assert.equal(pipControls.stepPlaybackRate(1.9, +1, 0.25), 2.0);
  assert.equal(pipControls.stepPlaybackRate(0.6, -1, 0.25), 0.5);
  assert.equal(pipControls.clampPlaybackRateStep(0.01), 0.05);
  assert.equal(pipControls.clampPlaybackRateStep(1.5), 0.5);

  assert.equal(pipControls.computeSeekTarget(5, -10, 100), 0);
  assert.equal(pipControls.computeSeekTarget(95, 10, 100), 100);
  assert.equal(pipControls.computeSeekTarget(30, 15, 100), 45);
  // Live stream with Infinity duration clamps lower bound only.
  assert.equal(pipControls.computeSeekTarget(50, 15, Infinity), 65);
  assert.equal(pipControls.computeSeekTarget(5, -20, Infinity), 0);
});

test('configurable seek step, playback rate stepping/clamping, and ARIA labels', () => {
  const { doc, win, video } = createEnvironment({
    video: { currentTime: 20, duration: 100, playbackRate: 1.0 },
  });

  // Request out-of-range seek step 45 -> clamped to 30s.
  const ctrl = pipControls.attachPipControls(video, {
    document: doc,
    window: win,
    seekStepSeconds: 45,
    playbackRateStep: 0.25,
  });

  assert.equal(ctrl.toolbar.getAttribute('role'), 'toolbar');
  assert.equal(
    ctrl.toolbar.getAttribute('aria-label'),
    'Media and Picture-in-Picture controls'
  );
  assert.equal(ctrl.toolbar.findByAction('seek-back').textContent, '-30s');
  assert.equal(
    ctrl.toolbar.findByAction('seek-forward').getAttribute('aria-label'),
    'Seek forward 30 seconds'
  );

  // Seek forward (+30s -> 50s), backward (-30s -> 20s), and clamp to 0 / duration.
  assert.equal(ctrl.seekForward(), 50);
  assert.equal(video.currentTime, 50);
  assert.equal(ctrl.seekBackward(), 20);
  assert.equal(ctrl.seekBackward(), 0);
  assert.equal(ctrl.seekBy(200), 100);

  // Reconfigure seek step dynamically (clamped to min 5s).
  assert.equal(ctrl.setSeekStepSeconds(2), 5);
  assert.equal(ctrl.toolbar.findByAction('seek-back').textContent, '-5s');

  // Playback rate stepping and clamping 0.5x..2.0x.
  assert.equal(ctrl.increasePlaybackRate(), 1.25);
  assert.equal(ctrl.increasePlaybackRate(), 1.5);
  assert.equal(ctrl.increasePlaybackRate(), 1.75);
  assert.equal(ctrl.increasePlaybackRate(), 2.0);
  assert.equal(ctrl.increasePlaybackRate(), 2.0);
  assert.equal(ctrl.toolbar.findByAction('rate-up').getAttribute('aria-disabled'), 'true');
  assert.equal(ctrl.toolbar.findByAction('rate-reset').textContent, '2.0x');

  assert.equal(ctrl.resetPlaybackRate(), 1.0);
  assert.equal(ctrl.decreasePlaybackRate(), 0.75);
  assert.equal(ctrl.decreasePlaybackRate(), 0.5);
  assert.equal(ctrl.decreasePlaybackRate(), 0.5);
  assert.equal(ctrl.toolbar.findByAction('rate-down').getAttribute('aria-disabled'), 'true');

  // Verify zero em dashes across all generated ARIA labels and text.
  for (const child of ctrl.toolbar.childNodes) {
    const label = child.getAttribute('aria-label') || '';
    assert.equal(label.includes(String.fromCharCode(0x2014)), false);
    assert.equal(child.textContent.includes(String.fromCharCode(0x2014)), false);
  }

  ctrl.detach();
});

test('volume/mute toggle restores exact pre-mute volume and handles volume=0 mute path', () => {
  const { doc, win, video } = createEnvironment({
    video: { volume: 0.72, muted: false },
  });

  const ctrl = pipControls.attachPipControls(video, { document: doc, window: win });
  const muteBtn = ctrl.toolbar.findByAction('mute');
  assert.equal(muteBtn.getAttribute('aria-pressed'), 'false');

  // Toggle mute -> muted, remembers 0.72.
  assert.equal(ctrl.toggleMute(), true);
  assert.equal(video.muted, true);
  assert.equal(muteBtn.getAttribute('aria-pressed'), 'true');

  // Toggle unmute -> restores exact 0.72.
  assert.equal(ctrl.toggleMute(), false);
  assert.equal(video.muted, false);
  assert.equal(video.volume, 0.72);
  assert.equal(muteBtn.getAttribute('aria-pressed'), 'false');

  // Setting volume to 0 mutes while remembering 0.72; unmuting restores 0.72.
  assert.equal(ctrl.setVolume(0), 0);
  assert.equal(video.muted, true);
  assert.equal(video.volume, 0);
  assert.equal(ctrl.toggleMute(), false);
  assert.equal(video.muted, false);
  assert.equal(video.volume, 0.72);

  // Starting from volume 0 + muted restores safe default 0.5 on unmute.
  ctrl.detach();
  const env2 = createEnvironment({ video: { volume: 0, muted: true } });
  const ctrl2 = pipControls.attachPipControls(env2.video, {
    document: env2.doc,
    window: env2.win,
  });
  assert.equal(ctrl2.toggleMute(), false);
  assert.equal(env2.video.muted, false);
  assert.equal(env2.video.volume, 0.5);
  ctrl2.detach();
});

test('captions/TextTrack cycling toggles showing/disabled and respects defaultCaptionsEnabled', () => {
  const tracks = [
    { kind: 'captions', label: 'English', language: 'en', mode: 'disabled' },
    { kind: 'metadata', label: 'ChaptersMeta', language: '', mode: 'hidden' },
    { kind: 'subtitles', label: 'Spanish', language: 'es', mode: 'disabled' },
  ];
  const { doc, win, video } = createEnvironment({
    video: { textTracks: tracks },
  });

  const ctrl = pipControls.attachPipControls(video, {
    document: doc,
    window: win,
    defaultCaptionsEnabled: true,
  });

  const capBtn = ctrl.toolbar.findByAction('captions');
  // Opt-in defaultCaptionsEnabled turns on track 0 and ignores metadata track.
  assert.equal(tracks[0].mode, 'showing');
  assert.equal(tracks[1].mode, 'hidden');
  assert.equal(tracks[2].mode, 'disabled');
  assert.equal(capBtn.getAttribute('aria-pressed'), 'true');

  // Cycle -> Spanish showing, English disabled.
  let state = ctrl.cycleCaptions();
  assert.equal(state.mode, 'showing');
  assert.equal(state.label, 'Spanish');
  assert.equal(tracks[0].mode, 'disabled');
  assert.equal(tracks[1].mode, 'hidden');
  assert.equal(tracks[2].mode, 'showing');

  // Cycle -> Off (all caption/subtitle tracks disabled).
  state = ctrl.cycleCaptions();
  assert.equal(state.mode, 'disabled');
  assert.equal(state.activeIndex, -1);
  assert.equal(tracks[0].mode, 'disabled');
  assert.equal(tracks[2].mode, 'disabled');
  assert.equal(capBtn.getAttribute('aria-pressed'), 'false');

  // Cycle -> wraps back to English.
  state = ctrl.cycleCaptions();
  assert.equal(state.mode, 'showing');
  assert.equal(state.label, 'English');
  assert.equal(tracks[0].mode, 'showing');
  ctrl.detach();

  // Video with zero caption tracks handles cycling cleanly without throwing.
  const noCap = createEnvironment({ video: { textTracks: [] } });
  const ctrlNoCap = pipControls.attachPipControls(noCap.video, {
    document: noCap.doc,
    window: noCap.win,
  });
  const res = ctrlNoCap.cycleCaptions();
  assert.equal(res.trackCount, 0);
  assert.equal(res.mode, 'disabled');
  assert.equal(
    ctrlNoCap.toolbar.findByAction('captions').getAttribute('aria-disabled'),
    'true'
  );
  ctrlNoCap.detach();
});

test('Picture-in-Picture supports Document PiP, pagehide restore, standard fallback, and disabled state', async () => {
  // 1. Document PiP happy path + user closing PiP window via pagehide restores DOM order.
  const docEnv = createEnvironment({ supportDocumentPip: true });
  const docCtrl = pipControls.attachPipControls(docEnv.video, {
    document: docEnv.doc,
    window: docEnv.win,
  });

  const enterRes = await docCtrl.togglePictureInPicture();
  assert.equal(enterRes.active, true);
  assert.equal(enterRes.mode, 'document');
  assert.equal(docEnv.createdDocPipWindows.length, 1);
  const pipWin = docEnv.createdDocPipWindows[0];
  assert.equal(docEnv.video.parentNode, pipWin.document.body);
  assert.equal(docCtrl.toolbar.findByAction('pip').getAttribute('aria-pressed'), 'true');

  // Simulate user closing the floating Document PiP window.
  pipWin.close();
  assert.equal(docEnv.video.parentNode, docEnv.playerSlot);
  assert.equal(docEnv.playerSlot.childNodes[0], docEnv.video);
  assert.equal(docEnv.playerSlot.childNodes[1], docEnv.sentinelAfter);
  assert.equal(docCtrl.toolbar.findByAction('pip').getAttribute('aria-pressed'), 'false');
  assert.equal(pipWin.listenerCount, 0);
  docCtrl.detach();

  // 2. Document PiP failure gracefully falls back to standard requestPictureInPicture.
  const fbEnv = createEnvironment({
    supportDocumentPip: true,
    failDocumentPip: true,
  });
  const fbCtrl = pipControls.attachPipControls(fbEnv.video, {
    document: fbEnv.doc,
    window: fbEnv.win,
  });
  const fbEnter = await fbCtrl.togglePictureInPicture();
  assert.equal(fbEnter.active, true);
  assert.equal(fbEnter.mode, 'video');
  assert.equal(fbEnv.video.standardPipCalls, 1);
  assert.equal(fbEnv.doc.pictureInPictureElement, fbEnv.video);

  const fbExit = await fbCtrl.togglePictureInPicture();
  assert.equal(fbExit.active, false);
  assert.equal(fbExit.mode, 'video');
  assert.equal(fbEnv.doc.exitPipCalls, 1);
  assert.equal(fbEnv.doc.pictureInPictureElement, null);
  fbCtrl.detach();

  // 3. Video with disablePictureInPicture=true rejects gracefully.
  const disEnv = createEnvironment({
    supportDocumentPip: true,
    video: { disablePictureInPicture: true },
  });
  const disCtrl = pipControls.attachPipControls(disEnv.video, {
    document: disEnv.doc,
    window: disEnv.win,
  });
  const disRes = await disCtrl.togglePictureInPicture();
  assert.equal(disRes.active, false);
  assert.equal(disRes.supported, false);
  assert.equal(disRes.reason, 'video_disabled_pip');
  disCtrl.detach();

  // 4. Environment with neither Document PiP nor standard PiP fails gracefully.
  const unsupEnv = createEnvironment({
    supportDocumentPip: false,
    pictureInPictureEnabled: false,
    video: { supportStandardPip: false },
  });
  const unsupCtrl = pipControls.attachPipControls(unsupEnv.video, {
    document: unsupEnv.doc,
    window: unsupEnv.win,
  });
  const unsupRes = await unsupCtrl.togglePictureInPicture();
  assert.equal(unsupRes.active, false);
  assert.equal(unsupRes.supported, false);
  assert.equal(unsupRes.reason, 'unsupported');
  unsupCtrl.detach();
});

test('keyboard shortcuts work, ignore modifier combos and form inputs, and detach cleans up 100%', async () => {
  const tracks = [
    { kind: 'captions', label: 'English', language: 'en', mode: 'disabled' },
  ];
  const env = createEnvironment({
    supportDocumentPip: true,
    video: {
      currentTime: 40,
      duration: 200,
      playbackRate: 1.0,
      volume: 0.6,
      muted: false,
      paused: true,
      textTracks: tracks,
    },
  });

  const ctrl = pipControls.attachPipControls(env.video, {
    document: env.doc,
    window: env.win,
    keyTarget: env.doc,
    seekStepSeconds: 10,
    playbackRateStep: 0.25,
  });

  // Normal shortcuts work and prevent default.
  let ev = env.doc.dispatch('keydown', { key: 'ArrowRight' });
  assert.equal(ev.defaultPrevented, true);
  assert.equal(env.video.currentTime, 50);

  ev = env.doc.dispatch('keydown', { key: 'j' });
  assert.equal(ev.defaultPrevented, true);
  assert.equal(env.video.currentTime, 40);

  ev = env.doc.dispatch('keydown', { key: ']' });
  assert.equal(ev.defaultPrevented, true);
  assert.equal(env.video.playbackRate, 1.25);

  ev = env.doc.dispatch('keydown', { key: '=' });
  assert.equal(env.video.playbackRate, 1.0);

  ev = env.doc.dispatch('keydown', { key: 'm' });
  assert.equal(env.video.muted, true);
  ev = env.doc.dispatch('keydown', { key: 'm' });
  assert.equal(env.video.muted, false);
  assert.equal(env.video.volume, 0.6);

  ev = env.doc.dispatch('keydown', { key: 'c' });
  assert.equal(tracks[0].mode, 'showing');

  ev = env.doc.dispatch('keydown', { key: 'k' });
  assert.equal(env.video.paused, false);

  // Modifier shortcuts (Ctrl+P, Ctrl+C, Alt+ArrowLeft) MUST NOT be hijacked.
  const ctrlP = env.doc.dispatch('keydown', { key: 'p', ctrlKey: true });
  assert.equal(ctrlP.defaultPrevented, false);
  assert.equal(env.createdDocPipWindows.length, 0);

  const altLeft = env.doc.dispatch('keydown', { key: 'ArrowLeft', altKey: true });
  assert.equal(altLeft.defaultPrevented, false);
  assert.equal(env.video.currentTime, 40);

  // Typing inside an <input> MUST NOT be hijacked.
  const inputTarget = { tagName: 'INPUT' };
  const inputEv = env.doc.dispatch('keydown', { key: 'm', target: inputTarget });
  assert.equal(inputEv.defaultPrevented, false);
  assert.equal(env.video.muted, false);

  // Enter Document PiP and then detach -> must close PiP, restore video, remove
  // toolbar from DOM, and leave ZERO listeners anywhere!
  await ctrl.togglePictureInPicture();
  assert.equal(env.createdDocPipWindows.length, 1);
  const pipWin = env.createdDocPipWindows[0];
  assert.equal(env.video.parentNode, pipWin.document.body);

  const toolbarRef = ctrl.toolbar;
  ctrl.detach();
  // Second detach must be idempotent.
  ctrl.detach();

  assert.equal(ctrl.isAttached(), false);
  assert.equal(pipWin.closed, true);
  assert.equal(env.video.parentNode, env.playerSlot);
  assert.equal(toolbarRef.parentNode, null);
  assert.equal(env.doc.listenerCount, 0);
  assert.equal(env.win.listenerCount, 0);
  assert.equal(env.video.listenerCount, 0);
  assert.equal(pipWin.listenerCount, 0);
  assert.equal(toolbarRef.totalSubtreeListeners(), 0);
});

test('re-attaching to the same video automatically detaches the prior controller', () => {
  const env = createEnvironment();
  const first = pipControls.attachPipControls(env.video, {
    document: env.doc,
    window: env.win,
  });
  const firstToolbar = first.toolbar;
  assert.equal(first.isAttached(), true);

  const second = pipControls.attachPipControls(env.video, {
    document: env.doc,
    window: env.win,
  });
  assert.equal(first.isAttached(), false);
  assert.equal(firstToolbar.parentNode, null);
  assert.equal(firstToolbar.totalSubtreeListeners(), 0);
  assert.equal(second.isAttached(), true);

  second.detach();
  assert.equal(env.video.listenerCount, 0);
});

test('toolbar button clicks, volume/speed shortcuts, contentEditable guard, and onStateChange lifecycle', async () => {
  const tracks = [
    { kind: 'captions', label: 'English', language: 'en', mode: 'disabled' },
  ];
  const env = createEnvironment({
    supportDocumentPip: false,
    video: {
      currentTime: 50,
      duration: 200,
      playbackRate: 1.0,
      volume: 0.5,
      muted: false,
      paused: true,
      textTracks: tracks,
    },
  });

  let stateChanges = 0;
  const ctrl = pipControls.attachPipControls(env.video, {
    document: env.doc,
    window: env.win,
    keyTarget: env.doc,
    seekStepSeconds: 10,
    playbackRateStep: 0.25,
    onStateChange() {
      stateChanges += 1;
    },
  });

  // Exercise toolbar buttons directly via click events.
  ctrl.toolbar.findByAction('play-pause').dispatch('click');
  assert.equal(env.video.paused, false);
  ctrl.toolbar.findByAction('seek-forward').dispatch('click');
  assert.equal(env.video.currentTime, 60);
  ctrl.toolbar.findByAction('seek-back').dispatch('click');
  assert.equal(env.video.currentTime, 50);
  ctrl.toolbar.findByAction('rate-up').dispatch('click');
  assert.equal(env.video.playbackRate, 1.25);
  ctrl.toolbar.findByAction('rate-down').dispatch('click');
  assert.equal(env.video.playbackRate, 1.0);
  ctrl.toolbar.findByAction('rate-up').dispatch('click');
  ctrl.toolbar.findByAction('rate-reset').dispatch('click');
  assert.equal(env.video.playbackRate, 1.0);
  ctrl.toolbar.findByAction('mute').dispatch('click');
  assert.equal(env.video.muted, true);
  ctrl.toolbar.findByAction('mute').dispatch('click');
  assert.equal(env.video.muted, false);
  assert.equal(env.video.volume, 0.5);
  ctrl.toolbar.findByAction('captions').dispatch('click');
  assert.equal(tracks[0].mode, 'showing');
  ctrl.toolbar.findByAction('pip').dispatch('click');
  await new Promise((r) => setImmediate(r));
  assert.equal(env.doc.pictureInPictureElement, env.video);

  // Volume ArrowUp/ArrowDown, < / > / Shift+R, and contentEditable guard.
  env.doc.dispatch('keydown', { key: 'ArrowUp' });
  assert.equal(env.video.volume, 0.6);
  env.doc.dispatch('keydown', { key: 'ArrowDown' });
  assert.equal(env.video.volume, 0.5);
  env.doc.dispatch('keydown', { key: '>' });
  assert.equal(env.video.playbackRate, 1.25);
  env.doc.dispatch('keydown', { key: 'R', shiftKey: true });
  assert.equal(env.video.playbackRate, 1.0);

  const editable = { tagName: 'DIV', isContentEditable: true };
  const editEv = env.doc.dispatch('keydown', { key: 'l', target: editable });
  assert.equal(editEv.defaultPrevented, false);
  assert.equal(env.video.currentTime, 50);

  const changesBeforeDetach = stateChanges;
  assert.ok(changesBeforeDetach > 0);
  ctrl.detach();

  // No callbacks or mutations after detach.
  ctrl.seekForward();
  ctrl.toggleMute();
  assert.equal(stateChanges, changesBeforeDetach);
});


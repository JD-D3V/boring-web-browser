// Copyright 2026 boring. BSD style license.
// Zero-dependency isolated-world enhanced video and Picture-in-Picture control
// helper for Boring Browser.
//
// Design invariants:
//   - Zero external assets (no remote fonts, images, stylesheets, or network calls).
//   - Isolated-world safe: never attaches state to window, document, or globalThis.
//   - Keyboard-accessible +/-seek (configurable step 5..30s, default 10s),
//     playback rate stepping/clamping (0.5x..2.0x), volume/mute toggle with
//     pre-mute restore, captions/TextTrack cycling (showing/disabled), and
//     Picture-in-Picture toggle (Document PiP with standard
//     requestPictureInPicture graceful fallback).
//   - Clean ARIA labels (zero em dashes) and polite live-region announcements.
//   - Complete listener and DOM teardown on detach (including Document PiP
//     window cleanup and restoring the video to its original DOM position).
(function (root) {
  'use strict';

  const CONTROLS_ATTR = 'data-boring-pip-controls';
  const MIN_SEEK_STEP_SECONDS = 5;
  const MAX_SEEK_STEP_SECONDS = 30;
  const DEFAULT_SEEK_STEP_SECONDS = 10;

  const MIN_PLAYBACK_RATE = 0.5;
  const MAX_PLAYBACK_RATE = 2.0;
  const DEFAULT_PLAYBACK_RATE = 1.0;

  const MIN_PLAYBACK_RATE_STEP = 0.05;
  const MAX_PLAYBACK_RATE_STEP = 0.5;
  const DEFAULT_PLAYBACK_RATE_STEP = 0.25;

  const DEFAULT_VOLUME_STEP = 0.1;
  const DEFAULT_RESTORE_VOLUME = 0.5;
  const DEFAULT_PIP_WIDTH = 480;
  const DEFAULT_PIP_HEIGHT = 270;

  // Strictly closure-private registry keyed by video element so re-attaching
  // cleanly tears down the prior instance without polluting page globals.
  const activeControllers = typeof WeakMap === 'function' ? new WeakMap() : null;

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

  function roundTwoDecimals(value) {
    return Math.round(value * 100) / 100;
  }

  function clampSeekStep(seconds) {
    const n = Number(seconds);
    if (!Number.isFinite(n)) {
      return DEFAULT_SEEK_STEP_SECONDS;
    }
    return Math.round(clampNumber(n, MIN_SEEK_STEP_SECONDS, MAX_SEEK_STEP_SECONDS));
  }

  function clampPlaybackRate(rate) {
    const n = Number(rate);
    if (!Number.isFinite(n)) {
      return DEFAULT_PLAYBACK_RATE;
    }
    return roundTwoDecimals(clampNumber(n, MIN_PLAYBACK_RATE, MAX_PLAYBACK_RATE));
  }

  function clampPlaybackRateStep(step) {
    const n = Number(step);
    if (!Number.isFinite(n)) {
      return DEFAULT_PLAYBACK_RATE_STEP;
    }
    return roundTwoDecimals(
      clampNumber(n, MIN_PLAYBACK_RATE_STEP, MAX_PLAYBACK_RATE_STEP)
    );
  }

  function stepPlaybackRate(currentRate, direction, step) {
    const base = clampPlaybackRate(currentRate);
    const delta = clampPlaybackRateStep(step);
    const sign = direction < 0 ? -1 : direction > 0 ? 1 : 0;
    return clampPlaybackRate(base + sign * delta);
  }

  function formatPlaybackRate(rate) {
    const clamped = clampPlaybackRate(rate);
    const text = Number.isInteger(clamped)
      ? clamped.toFixed(1)
      : String(clamped);
    return text + 'x';
  }

  function clampVolume(volume) {
    const n = Number(volume);
    if (!Number.isFinite(n)) {
      return 1;
    }
    return roundTwoDecimals(clampNumber(n, 0, 1));
  }

  function computeSeekTarget(currentTime, deltaSeconds, duration) {
    const cur =
      Number.isFinite(currentTime) && currentTime >= 0 ? currentTime : 0;
    const delta = Number.isFinite(deltaSeconds) ? deltaSeconds : 0;
    let next = cur + delta;
    if (next < 0) {
      next = 0;
    }
    if (Number.isFinite(duration) && duration >= 0 && next > duration) {
      next = duration;
    }
    return Math.round(next * 1000) / 1000;
  }

  function getCaptionTracks(video) {
    const list = video && video.textTracks ? video.textTracks : null;
    if (!list || typeof list.length !== 'number') {
      return [];
    }
    const out = [];
    for (let i = 0; i < list.length; i++) {
      const track = list[i];
      if (!track || typeof track !== 'object') {
        continue;
      }
      const kind = track.kind ? String(track.kind).toLowerCase() : '';
      if (kind === '' || kind === 'captions' || kind === 'subtitles') {
        out.push(track);
      }
    }
    return out;
  }

  function describeTrack(track, index) {
    if (!track) {
      return 'Off';
    }
    const label =
      typeof track.label === 'string' && track.label.trim()
        ? track.label.trim()
        : '';
    const lang =
      typeof track.language === 'string' && track.language.trim()
        ? track.language.trim()
        : '';
    if (label) {
      return label;
    }
    if (lang) {
      return lang;
    }
    return 'Track ' + String(index + 1);
  }

  function isEditableTarget(target) {
    if (!target || typeof target !== 'object') {
      return false;
    }
    if (target.isContentEditable === true) {
      return true;
    }
    const tag =
      typeof target.tagName === 'string' ? target.tagName.toUpperCase() : '';
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';
  }

  function setStyles(el, styles) {
    if (!el || !el.style || !styles) {
      return;
    }
    const keys = Object.keys(styles);
    for (let i = 0; i < keys.length; i++) {
      el.style[keys[i]] = styles[keys[i]];
    }
  }

  function createEl(doc, tag, attrs, styles) {
    const el = doc.createElement(tag);
    if (attrs) {
      const keys = Object.keys(attrs);
      for (let i = 0; i < keys.length; i++) {
        el.setAttribute(keys[i], String(attrs[keys[i]]));
      }
    }
    if (styles) {
      setStyles(el, styles);
    }
    return el;
  }

  function attachPipControls(video, options) {
    if (!video || typeof video !== 'object') {
      throw new Error('attachPipControls requires a video element');
    }

    const opts = options || {};
    const doc =
      opts.document ||
      video.ownerDocument ||
      (typeof document !== 'undefined' ? document : null);
    const win =
      opts.window ||
      (doc && doc.defaultView
        ? doc.defaultView
        : typeof window !== 'undefined'
          ? window
          : null);

    if (!doc || typeof doc.createElement !== 'function') {
      throw new Error('attachPipControls requires a valid DOM document');
    }

    if (activeControllers && activeControllers.has(video)) {
      const prev = activeControllers.get(video);
      if (prev && typeof prev.detach === 'function') {
        prev.detach();
      }
    }

    const mountTarget =
      opts.mountTarget ||
      video.parentNode ||
      doc.body ||
      doc.documentElement ||
      null;
    if (!mountTarget || typeof mountTarget.appendChild !== 'function') {
      throw new Error('attachPipControls requires a mountable container element');
    }

    let seekStepSeconds = clampSeekStep(
      opts.seekStepSeconds !== undefined
        ? opts.seekStepSeconds
        : DEFAULT_SEEK_STEP_SECONDS
    );
    let playbackRateStep = clampPlaybackRateStep(
      opts.playbackRateStep !== undefined
        ? opts.playbackRateStep
        : DEFAULT_PLAYBACK_RATE_STEP
    );
    const volumeStep = roundTwoDecimals(
      clampNumber(
        opts.volumeStep !== undefined
          ? Number(opts.volumeStep)
          : DEFAULT_VOLUME_STEP,
        0.05,
        0.5
      )
    );
    const preferDocumentPip = opts.preferDocumentPip !== false;
    const defaultCaptionsEnabled = Boolean(opts.defaultCaptionsEnabled);
    const onStateChange =
      typeof opts.onStateChange === 'function' ? opts.onStateChange : null;

    const initialVol = clampVolume(
      video.volume !== undefined ? video.volume : 1
    );
    let lastNonZeroVolume =
      initialVol > 0 ? initialVol : DEFAULT_RESTORE_VOLUME;

    let detached = false;
    let pipRequestInFlight = false;
    let docPipWindow = null;
    let docPipOriginalParent = null;
    let docPipOriginalNextSibling = null;
    let docPipPageHideHandler = null;
    let lastAnnouncement = '';

    const registeredListeners = [];

    function addTrackedListener(target, type, handler, listenerOpts) {
      if (!target || typeof target.addEventListener !== 'function') {
        return;
      }
      target.addEventListener(type, handler, listenerOpts);
      registeredListeners.push({
        target,
        type,
        handler,
        options: listenerOpts,
      });
    }

    function removeTrackedListener(target, type, handler, listenerOpts) {
      for (let i = registeredListeners.length - 1; i >= 0; i--) {
        const entry = registeredListeners[i];
        if (
          entry.target === target &&
          entry.type === type &&
          entry.handler === handler &&
          Boolean(entry.options) === Boolean(listenerOpts)
        ) {
          if (
            entry.target &&
            typeof entry.target.removeEventListener === 'function'
          ) {
            entry.target.removeEventListener(
              entry.type,
              entry.handler,
              entry.options
            );
          }
          registeredListeners.splice(i, 1);
        }
      }
    }

    function removeAllTrackedListeners() {
      for (let i = registeredListeners.length - 1; i >= 0; i--) {
        const entry = registeredListeners[i];
        if (
          entry.target &&
          typeof entry.target.removeEventListener === 'function'
        ) {
          entry.target.removeEventListener(
            entry.type,
            entry.handler,
            entry.options
          );
        }
      }
      registeredListeners.length = 0;
    }

    // Build zero-external-asset accessible toolbar DOM.
    const toolbar = createEl(
      doc,
      'div',
      {
        [CONTROLS_ATTR]: 'true',
        role: 'toolbar',
        'aria-label': 'Media and Picture-in-Picture controls',
        tabindex: '0',
      },
      {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        padding: '6px 10px',
        borderRadius: '8px',
        backgroundColor: 'rgba(20, 22, 26, 0.92)',
        color: '#f5f7fa',
        fontFamily: 'system-ui, -apple-system, sans-serif',
        fontSize: '13px',
        lineHeight: '1.2',
        boxSizing: 'border-box',
        userSelect: 'none',
      }
    );

    function makeButton(action, text, ariaLabel) {
      const btn = createEl(
        doc,
        'button',
        {
          type: 'button',
          'data-action': action,
          'aria-label': ariaLabel,
        },
        {
          appearance: 'none',
          border: '1px solid rgba(255, 255, 255, 0.18)',
          borderRadius: '6px',
          backgroundColor: 'rgba(255, 255, 255, 0.08)',
          color: '#f5f7fa',
          padding: '4px 8px',
          fontSize: '12px',
          cursor: 'pointer',
        }
      );
      btn.textContent = text;
      toolbar.appendChild(btn);
      return btn;
    }

    const playPauseBtn = makeButton('play-pause', 'Play', 'Play video');
    const seekBackBtn = makeButton(
      'seek-back',
      '-' + String(seekStepSeconds) + 's',
      'Seek backward ' + String(seekStepSeconds) + ' seconds'
    );
    const seekForwardBtn = makeButton(
      'seek-forward',
      '+' + String(seekStepSeconds) + 's',
      'Seek forward ' + String(seekStepSeconds) + ' seconds'
    );
    const rateDownBtn = makeButton('rate-down', '-', 'Decrease playback speed');
    const rateResetBtn = makeButton(
      'rate-reset',
      formatPlaybackRate(video.playbackRate),
      'Playback speed ' +
        formatPlaybackRate(video.playbackRate) +
        ', click to reset to 1.0x'
    );
    const rateUpBtn = makeButton('rate-up', '+', 'Increase playback speed');
    const muteBtn = makeButton('mute', 'Mute', 'Mute audio');
    const captionsBtn = makeButton('captions', 'CC', 'Cycle captions');
    const pipBtn = makeButton(
      'pip',
      'PiP',
      'Enter Picture-in-Picture'
    );

    const liveRegion = createEl(
      doc,
      'div',
      {
        'data-part': 'live-region',
        role: 'status',
        'aria-live': 'polite',
        'aria-atomic': 'true',
      },
      {
        position: 'absolute',
        width: '1px',
        height: '1px',
        overflow: 'hidden',
        clip: 'rect(0, 0, 0, 0)',
        whiteSpace: 'nowrap',
      }
    );
    toolbar.appendChild(liveRegion);

    function announce(message) {
      lastAnnouncement = String(message || '');
      liveRegion.textContent = lastAnnouncement;
    }

    function isDocumentPipActive() {
      return Boolean(docPipWindow && !docPipWindow.closed);
    }

    function isStandardPipActive() {
      return Boolean(doc && doc.pictureInPictureElement === video);
    }

    function isInPictureInPicture() {
      return isDocumentPipActive() || isStandardPipActive();
    }

    function getPipMode() {
      if (isDocumentPipActive()) {
        return 'document';
      }
      if (isStandardPipActive()) {
        return 'video';
      }
      return 'none';
    }

    function getCaptionsState() {
      const tracks = getCaptionTracks(video);
      let activeIndex = -1;
      for (let i = 0; i < tracks.length; i++) {
        if (tracks[i].mode === 'showing') {
          activeIndex = i;
          break;
        }
      }
      return {
        activeIndex,
        activeTrack: activeIndex >= 0 ? tracks[activeIndex] : null,
        label: activeIndex >= 0 ? describeTrack(tracks[activeIndex], activeIndex) : 'Off',
        mode: activeIndex >= 0 ? 'showing' : 'disabled',
        trackCount: tracks.length,
      };
    }

    function getState() {
      const rate = clampPlaybackRate(
        video.playbackRate !== undefined ? video.playbackRate : DEFAULT_PLAYBACK_RATE
      );
      const vol = clampVolume(video.volume !== undefined ? video.volume : 1);
      const muted = Boolean(video.muted) || vol <= 0;
      const captions = getCaptionsState();
      return {
        detached,
        paused: Boolean(video.paused),
        currentTime:
          Number.isFinite(video.currentTime) && video.currentTime >= 0
            ? video.currentTime
            : 0,
        duration: Number.isFinite(video.duration) ? video.duration : NaN,
        seekStepSeconds,
        playbackRate: rate,
        playbackRateStep,
        volume: vol,
        muted,
        lastNonZeroVolume,
        captions,
        inPictureInPicture: isInPictureInPicture(),
        pipMode: getPipMode(),
        lastAnnouncement,
      };
    }

    function syncUi() {
      if (detached) {
        return;
      }
      const paused = Boolean(video.paused);
      playPauseBtn.textContent = paused ? 'Play' : 'Pause';
      playPauseBtn.setAttribute('aria-label', paused ? 'Play video' : 'Pause video');
      playPauseBtn.setAttribute('aria-pressed', paused ? 'false' : 'true');

      seekBackBtn.textContent = '-' + String(seekStepSeconds) + 's';
      seekBackBtn.setAttribute(
        'aria-label',
        'Seek backward ' + String(seekStepSeconds) + ' seconds'
      );
      seekForwardBtn.textContent = '+' + String(seekStepSeconds) + 's';
      seekForwardBtn.setAttribute(
        'aria-label',
        'Seek forward ' + String(seekStepSeconds) + ' seconds'
      );

      const rate = clampPlaybackRate(
        video.playbackRate !== undefined ? video.playbackRate : DEFAULT_PLAYBACK_RATE
      );
      const rateLabel = formatPlaybackRate(rate);
      rateResetBtn.textContent = rateLabel;
      rateResetBtn.setAttribute(
        'aria-label',
        'Playback speed ' + rateLabel + ', click to reset to 1.0x'
      );
      rateDownBtn.setAttribute(
        'aria-disabled',
        rate <= MIN_PLAYBACK_RATE ? 'true' : 'false'
      );
      rateUpBtn.setAttribute(
        'aria-disabled',
        rate >= MAX_PLAYBACK_RATE ? 'true' : 'false'
      );

      const vol = clampVolume(video.volume !== undefined ? video.volume : 1);
      const muted = Boolean(video.muted) || vol <= 0;
      const volPct = Math.round((muted ? 0 : vol) * 100);
      muteBtn.textContent = muted ? 'Unmute' : 'Mute';
      muteBtn.setAttribute(
        'aria-label',
        muted ? 'Unmute audio' : 'Mute audio, current volume ' + String(volPct) + ' percent'
      );
      muteBtn.setAttribute('aria-pressed', muted ? 'true' : 'false');

      const cap = getCaptionsState();
      captionsBtn.setAttribute(
        'aria-pressed',
        cap.mode === 'showing' ? 'true' : 'false'
      );
      if (cap.trackCount === 0) {
        captionsBtn.setAttribute('aria-disabled', 'true');
        captionsBtn.setAttribute('aria-label', 'Captions unavailable');
      } else {
        captionsBtn.setAttribute('aria-disabled', 'false');
        captionsBtn.setAttribute(
          'aria-label',
          cap.mode === 'showing'
            ? 'Captions on: ' + cap.label + ', click to cycle'
            : 'Captions off, click to enable'
        );
      }

      const inPip = isInPictureInPicture();
      pipBtn.setAttribute('aria-pressed', inPip ? 'true' : 'false');
      pipBtn.setAttribute(
        'aria-label',
        inPip ? 'Exit Picture-in-Picture' : 'Enter Picture-in-Picture'
      );
    }

    function emitStateChange() {
      syncUi();
      if (onStateChange && !detached) {
        onStateChange(getState());
      }
    }

    function restoreVideoFromDocumentPip() {
      const pipWin = docPipWindow;
      const origParent = docPipOriginalParent;
      const origNext = docPipOriginalNextSibling;

      if (pipWin && docPipPageHideHandler) {
        removeTrackedListener(pipWin, 'pagehide', docPipPageHideHandler, false);
      }
      docPipPageHideHandler = null;
      docPipWindow = null;
      docPipOriginalParent = null;
      docPipOriginalNextSibling = null;

      if (origParent && video.parentNode !== origParent) {
        if (
          origNext &&
          origNext.parentNode === origParent &&
          typeof origParent.insertBefore === 'function'
        ) {
          origParent.insertBefore(video, origNext);
        } else if (typeof origParent.appendChild === 'function') {
          origParent.appendChild(video);
        }
      }
    }

    function togglePlayPause() {
      if (detached) {
        return getState();
      }
      if (video.paused) {
        if (typeof video.play === 'function') {
          try {
            const p = video.play();
            if (p && typeof p.catch === 'function') {
              p.catch(function () {});
            }
          } catch (_err) {
            // Ignore autoplay restriction errors in stub/restricted contexts.
          }
        } else {
          video.paused = false;
        }
        announce('Playing video');
      } else {
        if (typeof video.pause === 'function') {
          video.pause();
        } else {
          video.paused = true;
        }
        announce('Paused video');
      }
      emitStateChange();
      return getState();
    }

    function seekBy(deltaSeconds) {
      if (detached) {
        return getState().currentTime;
      }
      const next = computeSeekTarget(
        video.currentTime,
        deltaSeconds,
        video.duration
      );
      video.currentTime = next;
      const directionWord = deltaSeconds < 0 ? 'backward' : 'forward';
      const amount = Math.abs(Math.round(deltaSeconds));
      announce(
        'Seeked ' +
          directionWord +
          ' ' +
          String(amount) +
          ' seconds to ' +
          String(Math.round(next)) +
          ' seconds'
      );
      emitStateChange();
      return next;
    }

    function seekBackward() {
      return seekBy(-seekStepSeconds);
    }

    function seekForward() {
      return seekBy(seekStepSeconds);
    }

    function setSeekStepSeconds(seconds) {
      seekStepSeconds = clampSeekStep(seconds);
      emitStateChange();
      return seekStepSeconds;
    }

    function setPlaybackRate(rate) {
      if (detached) {
        return clampPlaybackRate(video.playbackRate);
      }
      const clamped = clampPlaybackRate(rate);
      video.playbackRate = clamped;
      announce('Playback speed ' + formatPlaybackRate(clamped));
      emitStateChange();
      return clamped;
    }

    function increasePlaybackRate() {
      return setPlaybackRate(
        stepPlaybackRate(video.playbackRate, +1, playbackRateStep)
      );
    }

    function decreasePlaybackRate() {
      return setPlaybackRate(
        stepPlaybackRate(video.playbackRate, -1, playbackRateStep)
      );
    }

    function resetPlaybackRate() {
      return setPlaybackRate(DEFAULT_PLAYBACK_RATE);
    }

    function setPlaybackRateStep(step) {
      playbackRateStep = clampPlaybackRateStep(step);
      emitStateChange();
      return playbackRateStep;
    }

    function setVolume(volume) {
      if (detached) {
        return clampVolume(video.volume);
      }
      const clamped = clampVolume(volume);
      if (clamped <= 0) {
        const prev = clampVolume(video.volume !== undefined ? video.volume : 0);
        if (prev > 0) {
          lastNonZeroVolume = prev;
        }
        video.volume = 0;
        video.muted = true;
        announce('Audio muted');
      } else {
        lastNonZeroVolume = clamped;
        video.volume = clamped;
        video.muted = false;
        announce('Volume ' + String(Math.round(clamped * 100)) + ' percent');
      }
      emitStateChange();
      return clamped;
    }

    function stepVolume(delta) {
      if (detached) {
        return clampVolume(video.volume);
      }
      const current = Boolean(video.muted)
        ? 0
        : clampVolume(video.volume !== undefined ? video.volume : 1);
      return setVolume(current + delta);
    }

    function toggleMute() {
      if (detached) {
        return Boolean(video.muted);
      }
      const currentVol = clampVolume(video.volume !== undefined ? video.volume : 1);
      const currentlyMuted = Boolean(video.muted) || currentVol <= 0;
      if (currentlyMuted) {
        const restored =
          lastNonZeroVolume > 0 ? lastNonZeroVolume : DEFAULT_RESTORE_VOLUME;
        video.muted = false;
        video.volume = restored;
        announce(
          'Audio unmuted, volume ' + String(Math.round(restored * 100)) + ' percent'
        );
      } else {
        lastNonZeroVolume = currentVol;
        video.muted = true;
        announce('Audio muted');
      }
      emitStateChange();
      return Boolean(video.muted);
    }

    function setCaptionsEnabled(enabled) {
      if (detached) {
        return getCaptionsState();
      }
      const tracks = getCaptionTracks(video);
      if (tracks.length === 0) {
        announce('No captions available');
        emitStateChange();
        return getCaptionsState();
      }
      if (enabled) {
        let alreadyShowing = -1;
        for (let i = 0; i < tracks.length; i++) {
          if (tracks[i].mode === 'showing') {
            alreadyShowing = i;
            break;
          }
        }
        const targetIndex = alreadyShowing >= 0 ? alreadyShowing : 0;
        for (let i = 0; i < tracks.length; i++) {
          tracks[i].mode = i === targetIndex ? 'showing' : 'disabled';
        }
        announce('Captions on: ' + describeTrack(tracks[targetIndex], targetIndex));
      } else {
        for (let i = 0; i < tracks.length; i++) {
          tracks[i].mode = 'disabled';
        }
        announce('Captions off');
      }
      emitStateChange();
      return getCaptionsState();
    }

    function cycleCaptions() {
      if (detached) {
        return getCaptionsState();
      }
      const tracks = getCaptionTracks(video);
      if (tracks.length === 0) {
        announce('No captions available');
        emitStateChange();
        return getCaptionsState();
      }
      let curIndex = -1;
      for (let i = 0; i < tracks.length; i++) {
        if (tracks[i].mode === 'showing') {
          curIndex = i;
          break;
        }
      }
      const nextIndex = curIndex + 1 < tracks.length ? curIndex + 1 : -1;
      for (let i = 0; i < tracks.length; i++) {
        tracks[i].mode = i === nextIndex ? 'showing' : 'disabled';
      }
      if (nextIndex >= 0) {
        announce('Captions on: ' + describeTrack(tracks[nextIndex], nextIndex));
      } else {
        announce('Captions off');
      }
      emitStateChange();
      return getCaptionsState();
    }

    async function togglePictureInPicture() {
      if (detached) {
        return { active: false, mode: 'none', supported: false, reason: 'detached' };
      }
      if (pipRequestInFlight) {
        return {
          active: isInPictureInPicture(),
          mode: getPipMode(),
          supported: true,
          reason: 'in_flight',
        };
      }
      pipRequestInFlight = true;
      try {
        return await togglePictureInPictureInner();
      } finally {
        pipRequestInFlight = false;
      }
    }

    async function togglePictureInPictureInner() {

      // Exit Document PiP if active.
      if (isDocumentPipActive()) {
        const pipWin = docPipWindow;
        restoreVideoFromDocumentPip();
        if (pipWin && typeof pipWin.close === 'function') {
          try {
            pipWin.close();
          } catch (_err) {
            // Ignore close errors in stub environments.
          }
        }
        announce('Exited Picture-in-Picture');
        emitStateChange();
        return { active: false, mode: 'document', supported: true };
      }

      // Exit standard Video PiP if active.
      if (isStandardPipActive()) {
        if (typeof doc.exitPictureInPicture === 'function') {
          try {
            await doc.exitPictureInPicture();
          } catch (_err) {
            return {
              active: isStandardPipActive(),
              mode: 'video',
              supported: true,
              reason: 'exit_failed',
            };
          }
        }
        announce('Exited Picture-in-Picture');
        emitStateChange();
        return { active: false, mode: 'video', supported: true };
      }

      if (video.disablePictureInPicture === true) {
        announce('Picture-in-Picture is disabled for this video');
        emitStateChange();
        return {
          active: false,
          mode: 'none',
          supported: false,
          reason: 'video_disabled_pip',
        };
      }

      // Preferred path: Document Picture-in-Picture API.
      const docPipApi =
        preferDocumentPip &&
        win &&
        win.documentPictureInPicture &&
        typeof win.documentPictureInPicture.requestWindow === 'function'
          ? win.documentPictureInPicture
          : null;

      if (docPipApi) {
        try {
          const width =
            Number.isFinite(video.videoWidth) && video.videoWidth > 0
              ? Math.round(clampNumber(video.videoWidth, 240, 800))
              : DEFAULT_PIP_WIDTH;
          const height =
            Number.isFinite(video.videoHeight) && video.videoHeight > 0
              ? Math.round(clampNumber(video.videoHeight, 135, 600))
              : DEFAULT_PIP_HEIGHT;
          const pipWin = await docPipApi.requestWindow({ width, height });
          if (detached) {
            if (pipWin && typeof pipWin.close === 'function') {
              try {
                pipWin.close();
              } catch (_err) {}
            }
            return { active: false, mode: 'none', supported: false, reason: 'detached' };
          }
          if (pipWin && pipWin.document && pipWin.document.body) {
            docPipOriginalParent = video.parentNode || null;
            docPipOriginalNextSibling = video.nextSibling || null;
            docPipWindow = pipWin;
            if (typeof pipWin.document.body.appendChild === 'function') {
              pipWin.document.body.appendChild(video);
            }
            docPipPageHideHandler = function () {
              restoreVideoFromDocumentPip();
              if (!detached) {
                announce('Exited Picture-in-Picture');
                emitStateChange();
              }
            };
            addTrackedListener(pipWin, 'pagehide', docPipPageHideHandler, false);
            announce('Entered Document Picture-in-Picture');
            emitStateChange();
            return { active: true, mode: 'document', supported: true };
          }
        } catch (_docPipErr) {
          // Gracefully fall back to standard requestPictureInPicture below.
        }
      }

      // Fallback path: Standard HTMLVideoElement.requestPictureInPicture().
      const standardEnabled = doc.pictureInPictureEnabled !== false;
      if (standardEnabled && typeof video.requestPictureInPicture === 'function') {
        try {
          await video.requestPictureInPicture();
          if (detached) {
            return { active: false, mode: 'none', supported: false, reason: 'detached' };
          }
          announce('Entered Picture-in-Picture');
          emitStateChange();
          return { active: true, mode: 'video', supported: true };
        } catch (_stdErr) {
          announce('Picture-in-Picture request failed');
          emitStateChange();
          return {
            active: false,
            mode: 'none',
            supported: false,
            reason: 'request_failed',
          };
        }
      }

      announce('Picture-in-Picture is not available');
      emitStateChange();
      return {
        active: false,
        mode: 'none',
        supported: false,
        reason: 'unsupported',
      };
    }

    function handleKeyDown(ev) {
      if (detached || !ev) {
        return;
      }
      // Never hijack browser/OS modifier shortcuts (Ctrl+P, Ctrl+C, Alt+Left, etc.).
      if (ev.ctrlKey || ev.altKey || ev.metaKey) {
        return;
      }
      if (isEditableTarget(ev.target)) {
        return;
      }

      const key = typeof ev.key === 'string' ? ev.key : '';
      let handled = true;

      if (key === 'ArrowLeft' || key === 'j' || key === 'J') {
        seekBackward();
      } else if (key === 'ArrowRight' || key === 'l' || key === 'L') {
        seekForward();
      } else if (key === 'ArrowUp') {
        stepVolume(volumeStep);
      } else if (key === 'ArrowDown') {
        stepVolume(-volumeStep);
      } else if (key === '[' || key === '<') {
        decreasePlaybackRate();
      } else if (key === ']' || key === '>') {
        increasePlaybackRate();
      } else if (key === '=' || (key === 'R' && ev.shiftKey)) {
        resetPlaybackRate();
      } else if (key === 'm' || key === 'M') {
        toggleMute();
      } else if (key === 'c' || key === 'C') {
        cycleCaptions();
      } else if (key === 'p' || key === 'P') {
        togglePictureInPicture();
      } else if (key === 'k' || key === 'K') {
        togglePlayPause();
      } else {
        handled = false;
      }

      if (handled) {
        if (typeof ev.preventDefault === 'function') {
          ev.preventDefault();
        }
        if (typeof ev.stopPropagation === 'function') {
          ev.stopPropagation();
        }
      }
    }

    function handleVideoVolumeChange() {
      if (detached) {
        return;
      }
      const vol = clampVolume(video.volume !== undefined ? video.volume : 1);
      if (vol > 0 && !video.muted) {
        lastNonZeroVolume = vol;
      }
      emitStateChange();
    }

    function handleVideoSyncEvent() {
      if (detached) {
        return;
      }
      emitStateChange();
    }

    // Wire button click handlers.
    addTrackedListener(playPauseBtn, 'click', function () {
      togglePlayPause();
    });
    addTrackedListener(seekBackBtn, 'click', function () {
      seekBackward();
    });
    addTrackedListener(seekForwardBtn, 'click', function () {
      seekForward();
    });
    addTrackedListener(rateDownBtn, 'click', function () {
      decreasePlaybackRate();
    });
    addTrackedListener(rateResetBtn, 'click', function () {
      resetPlaybackRate();
    });
    addTrackedListener(rateUpBtn, 'click', function () {
      increasePlaybackRate();
    });
    addTrackedListener(muteBtn, 'click', function () {
      toggleMute();
    });
    addTrackedListener(captionsBtn, 'click', function () {
      cycleCaptions();
    });
    addTrackedListener(pipBtn, 'click', function () {
      togglePictureInPicture();
    });

    // Wire keyboard navigation on the toolbar (and optional keyTarget).
    addTrackedListener(toolbar, 'keydown', handleKeyDown, false);
    if (opts.keyTarget && opts.keyTarget !== toolbar) {
      addTrackedListener(opts.keyTarget, 'keydown', handleKeyDown, false);
    }

    // Sync UI when external media events fire on the video element.
    addTrackedListener(video, 'play', handleVideoSyncEvent, false);
    addTrackedListener(video, 'pause', handleVideoSyncEvent, false);
    addTrackedListener(video, 'ratechange', handleVideoSyncEvent, false);
    addTrackedListener(video, 'volumechange', handleVideoVolumeChange, false);
    addTrackedListener(video, 'enterpictureinpicture', handleVideoSyncEvent, false);
    addTrackedListener(video, 'leavepictureinpicture', handleVideoSyncEvent, false);

    mountTarget.appendChild(toolbar);

    // Apply initial default captions preference if opted in.
    if (defaultCaptionsEnabled) {
      const tracks = getCaptionTracks(video);
      if (tracks.length > 0 && getCaptionsState().activeIndex === -1) {
        setCaptionsEnabled(true);
      }
    }

    syncUi();

    function detach() {
      if (detached) {
        return;
      }
      detached = true;

      const pipWin = docPipWindow;
      restoreVideoFromDocumentPip();
      if (pipWin && !pipWin.closed && typeof pipWin.close === 'function') {
        try {
          pipWin.close();
        } catch (_err) {
          // Ignore close errors during teardown.
        }
      }

      removeAllTrackedListeners();

      if (toolbar.parentNode && typeof toolbar.parentNode.removeChild === 'function') {
        toolbar.parentNode.removeChild(toolbar);
      }
      if (activeControllers && activeControllers.get(video) === controller) {
        activeControllers.delete(video);
      }
    }

    const controller = {
      toolbar,
      video,
      isAttached: function () {
        return !detached;
      },
      getState,
      togglePlayPause,
      seekBy,
      seekBackward,
      seekForward,
      setSeekStepSeconds,
      setPlaybackRate,
      increasePlaybackRate,
      decreasePlaybackRate,
      resetPlaybackRate,
      setPlaybackRateStep,
      setVolume,
      stepVolume,
      toggleMute,
      getCaptionsState,
      setCaptionsEnabled,
      cycleCaptions,
      togglePictureInPicture,
      detach,
    };

    if (activeControllers) {
      activeControllers.set(video, controller);
    }

    return controller;
  }

  const api = Object.freeze({
    CONTROLS_ATTR,
    MIN_SEEK_STEP_SECONDS,
    MAX_SEEK_STEP_SECONDS,
    DEFAULT_SEEK_STEP_SECONDS,
    MIN_PLAYBACK_RATE,
    MAX_PLAYBACK_RATE,
    DEFAULT_PLAYBACK_RATE,
    MIN_PLAYBACK_RATE_STEP,
    MAX_PLAYBACK_RATE_STEP,
    DEFAULT_PLAYBACK_RATE_STEP,
    clampSeekStep,
    clampPlaybackRate,
    clampPlaybackRateStep,
    stepPlaybackRate,
    formatPlaybackRate,
    clampVolume,
    computeSeekTarget,
    attachPipControls,
  });

  if (typeof module !== 'undefined' && module && module.exports) {
    module.exports = api;
  }

  return api;
})(typeof globalThis !== 'undefined' ? globalThis : this);

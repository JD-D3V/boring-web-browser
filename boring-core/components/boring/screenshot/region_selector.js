// Copyright 2026 boring. BSD style license.
// Zero-dependency isolated-world accessible crosshair region selector overlay
// for Boring Browser's built-in screenshot tool.
//
// Design invariants:
//   - Zero external assets (no remote fonts, images, stylesheets, or network calls).
//   - Isolated-world safe: never attaches state to window or main-world globals.
//   - High-contrast selection box and readout legible on both dark and light pages.
//   - Supports pointer/mouse drag (including inverted and out-of-bounds drags),
//     keyboard arrow nudge (1px, Shift+Arrow 10px), Alt+Arrow resize, Enter to
//     confirm, and Escape to cancel.
//   - Removes all DOM nodes and event listeners cleanly BEFORE invoking onConfirm
//     or onCancel so the overlay never appears in the captured bitmap and leaves
//     zero leaked listeners behind.
(function (root) {
  'use strict';

  const OVERLAY_ATTR = 'data-boring-screenshot-overlay';
  const DEFAULT_MIN_SIDE = 1;
  const DEFAULT_NUDGE_STEP = 1;
  const DEFAULT_SHIFT_STEP = 10;
  const DEFAULT_KEYBOARD_WIDTH = 320;
  const DEFAULT_KEYBOARD_HEIGHT = 200;
  const MIN_DPR = 0.25;
  const MAX_DPR = 8.0;

  // Per-document active selector registry kept strictly private to this closure
  // (never exposed on window/document).
  const activeSelectors = typeof WeakMap === 'function' ? new WeakMap() : null;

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

  function sanitizeDevicePixelRatio(dpr) {
    if (!Number.isFinite(dpr) || dpr <= 0) {
      return 1;
    }
    return clampNumber(dpr, MIN_DPR, MAX_DPR);
  }

  function getViewportSize(doc, win) {
    const docEl = doc && doc.documentElement ? doc.documentElement : null;
    const rawW =
      (win && Number.isFinite(win.innerWidth) && win.innerWidth > 0
        ? win.innerWidth
        : docEl && Number.isFinite(docEl.clientWidth)
          ? docEl.clientWidth
          : 0);
    const rawH =
      (win && Number.isFinite(win.innerHeight) && win.innerHeight > 0
        ? win.innerHeight
        : docEl && Number.isFinite(docEl.clientHeight)
          ? docEl.clientHeight
          : 0);
    return {
      width: Math.max(0, Math.round(rawW)),
      height: Math.max(0, Math.round(rawH)),
    };
  }

  function normalizeAndClampDragRect(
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
      return {
        valid: false,
        rect: { x: 0, y: 0, width: 0, height: 0 },
        wasInvertedX: false,
        wasInvertedY: false,
        wasClamped: false,
      };
    }

    const wasInvertedX = endX < startX;
    const wasInvertedY = endY < startY;
    const rawLeft = Math.min(startX, endX);
    const rawRight = Math.max(startX, endX);
    const rawTop = Math.min(startY, endY);
    const rawBottom = Math.max(startY, endY);
    const wasClamped =
      rawLeft < 0 || rawTop < 0 || rawRight > maxW || rawBottom > maxH;

    const left = Math.round(clampNumber(rawLeft, 0, maxW));
    const right = Math.round(clampNumber(rawRight, 0, maxW));
    const top = Math.round(clampNumber(rawTop, 0, maxH));
    const bottom = Math.round(clampNumber(rawBottom, 0, maxH));
    const width = Math.max(0, right - left);
    const height = Math.max(0, bottom - top);
    const valid = width >= effectiveMin && height >= effectiveMin;

    return {
      valid,
      rect: valid ? { x: left, y: top, width, height } : { x: left, y: top, width: 0, height: 0 },
      wasInvertedX,
      wasInvertedY,
      wasClamped,
    };
  }

  function computePhysicalRect(rect, devicePixelRatio) {
    if (!rect || rect.width <= 0 || rect.height <= 0) {
      return { x: 0, y: 0, width: 0, height: 0 };
    }
    const scale = sanitizeDevicePixelRatio(devicePixelRatio);
    const left = Math.round(rect.x * scale);
    const top = Math.round(rect.y * scale);
    const right = Math.max(left + 1, Math.round((rect.x + rect.width) * scale));
    const bottom = Math.max(top + 1, Math.round((rect.y + rect.height) * scale));
    return {
      x: left,
      y: top,
      width: right - left,
      height: bottom - top,
    };
  }

  function formatReadout(rect, dpr) {
    if (!rect || rect.width <= 0 || rect.height <= 0) {
      return 'Drag to select region. Arrows to move, Enter to capture, Esc to cancel.';
    }
    const scale = sanitizeDevicePixelRatio(dpr);
    const base =
      rect.width + ' x ' + rect.height + ' (x: ' + rect.x + ', y: ' + rect.y + ')';
    if (Math.abs(scale - 1) > 0.001) {
      const phys = computePhysicalRect(rect, scale);
      const pct = Math.round(scale * 100);
      return base + ' | ' + phys.width + ' x ' + phys.height + ' px @ ' + pct + '%';
    }
    return base + ' px';
  }

  function setStyles(el, styles) {
    if (!el || !el.style) {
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

  function createRegionSelector(options) {
    const opts = options || {};
    const doc = opts.document || (typeof document !== 'undefined' ? document : null);
    const win =
      opts.window ||
      (doc && doc.defaultView ? doc.defaultView : typeof window !== 'undefined' ? window : null);

    if (!doc || typeof doc.createElement !== 'function') {
      throw new Error('createRegionSelector requires a valid DOM document');
    }

    const mountTarget = doc.documentElement || doc.body;
    if (!mountTarget || typeof mountTarget.appendChild !== 'function') {
      throw new Error('Document has no mountable root element');
    }

    // Ensure only one overlay exists per document at a time.
    if (activeSelectors && activeSelectors.has(doc)) {
      const prev = activeSelectors.get(doc);
      if (prev && typeof prev.destroy === 'function') {
        prev.destroy('replaced');
      }
    }

    const minSide = Math.max(1, Math.round(Number(opts.minSide) || DEFAULT_MIN_SIDE));
    const nudgeStep = Math.max(1, Math.round(Number(opts.nudgeStep) || DEFAULT_NUDGE_STEP));
    const shiftStep = Math.max(1, Math.round(Number(opts.shiftStep) || DEFAULT_SHIFT_STEP));
    const confirmOnDragEnd = Boolean(opts.confirmOnDragEnd);
    const onConfirm = typeof opts.onConfirm === 'function' ? opts.onConfirm : null;
    const onCancel = typeof opts.onCancel === 'function' ? opts.onCancel : null;
    const onChange = typeof opts.onChange === 'function' ? opts.onChange : null;

    const previouslyFocused = doc.activeElement || null;
    const registeredListeners = [];

    let destroyed = false;
    let dragging = false;
    let activeInputKind = null; // 'pointer' or 'mouse'
    let activePointerId = null;
    let dragStartX = 0;
    let dragStartY = 0;
    let selection = null; // { x, y, width, height } or null

    let resolvePromise = null;
    const donePromise = new Promise(function (resolve) {
      resolvePromise = resolve;
    });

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

    function removeAllTrackedListeners() {
      for (let i = registeredListeners.length - 1; i >= 0; i--) {
        const entry = registeredListeners[i];
        if (entry.target && typeof entry.target.removeEventListener === 'function') {
          entry.target.removeEventListener(entry.type, entry.handler, entry.options);
        }
      }
      registeredListeners.length = 0;
    }

    // Root dialog overlay container.
    const overlay = createEl(
      doc,
      'div',
      {
        [OVERLAY_ATTR]: 'true',
        role: 'dialog',
        'aria-modal': 'true',
        'aria-label': 'Select screenshot region',
        tabindex: '-1',
      },
      {
        position: 'fixed',
        top: '0px',
        left: '0px',
        right: '0px',
        bottom: '0px',
        width: '100vw',
        height: '100vh',
        margin: '0px',
        padding: '0px',
        border: '0px',
        zIndex: '2147483647',
        cursor: 'crosshair',
        userSelect: 'none',
        touchAction: 'none',
        boxSizing: 'border-box',
        background: 'transparent',
        fontFamily: 'ui-monospace, Consolas, Menlo, monospace',
      }
    );

    const veilStyleBase = {
      position: 'fixed',
      background: 'rgba(15, 23, 42, 0.48)',
      pointerEvents: 'none',
      boxSizing: 'border-box',
    };
    const veilTop = createEl(doc, 'div', { 'data-part': 'veil-top' }, veilStyleBase);
    const veilBottom = createEl(doc, 'div', { 'data-part': 'veil-bottom' }, veilStyleBase);
    const veilLeft = createEl(doc, 'div', { 'data-part': 'veil-left' }, veilStyleBase);
    const veilRight = createEl(doc, 'div', { 'data-part': 'veil-right' }, veilStyleBase);

    const crosshairH = createEl(
      doc,
      'div',
      { 'data-part': 'crosshair-h', 'aria-hidden': 'true' },
      {
        position: 'fixed',
        left: '0px',
        width: '100vw',
        height: '1px',
        background: 'rgba(248, 250, 252, 0.85)',
        boxShadow: '0 0 0 1px rgba(15, 23, 42, 0.55)',
        pointerEvents: 'none',
        display: 'none',
      }
    );

    const crosshairV = createEl(
      doc,
      'div',
      { 'data-part': 'crosshair-v', 'aria-hidden': 'true' },
      {
        position: 'fixed',
        top: '0px',
        height: '100vh',
        width: '1px',
        background: 'rgba(248, 250, 252, 0.85)',
        boxShadow: '0 0 0 1px rgba(15, 23, 42, 0.55)',
        pointerEvents: 'none',
        display: 'none',
      }
    );

    // High-contrast double-bordered selection frame visible on light & dark sites.
    const selectionBox = createEl(
      doc,
      'div',
      {
        'data-part': 'selection-box',
        role: 'region',
        'aria-label': 'Selected capture area',
      },
      {
        position: 'fixed',
        left: '0px',
        top: '0px',
        width: '0px',
        height: '0px',
        border: '2px solid #ffffff',
        outline: '2px solid #0f172a',
        boxShadow: 'inset 0 0 0 1px #38bdf8',
        background: 'transparent',
        pointerEvents: 'none',
        boxSizing: 'border-box',
        display: 'none',
      }
    );

    // High-contrast readout pill (WCAG AAA contrast: #f8fafc on #0f172a).
    const readout = createEl(
      doc,
      'div',
      { 'data-part': 'readout', 'aria-hidden': 'true' },
      {
        position: 'fixed',
        top: '16px',
        left: '16px',
        padding: '6px 10px',
        borderRadius: '6px',
        background: '#0f172a',
        color: '#f8fafc',
        border: '1px solid #ffffff',
        boxShadow: '0 4px 14px rgba(0, 0, 0, 0.45)',
        fontSize: '12px',
        lineHeight: '1.35',
        fontVariantNumeric: 'tabular-nums',
        whiteSpace: 'nowrap',
        pointerEvents: 'none',
        boxSizing: 'border-box',
      }
    );

    // Action bar with accessible Confirm & Cancel buttons shown after selection.
    const actionBar = createEl(
      doc,
      'div',
      { 'data-part': 'action-bar', role: 'toolbar', 'aria-label': 'Screenshot actions' },
      {
        position: 'fixed',
        display: 'none',
        gap: '8px',
        padding: '6px',
        borderRadius: '8px',
        background: '#0f172a',
        border: '1px solid #ffffff',
        boxShadow: '0 4px 16px rgba(0, 0, 0, 0.45)',
        boxSizing: 'border-box',
      }
    );

    const confirmBtn = createEl(
      doc,
      'button',
      {
        type: 'button',
        'data-part': 'confirm-button',
        'aria-label': 'Capture selected region',
      },
      {
        padding: '5px 12px',
        borderRadius: '4px',
        border: '1px solid #f8fafc',
        background: '#0284c7',
        color: '#ffffff',
        fontSize: '12px',
        fontWeight: '600',
        cursor: 'pointer',
      }
    );
    confirmBtn.textContent = 'Capture';

    const cancelBtn = createEl(
      doc,
      'button',
      {
        type: 'button',
        'data-part': 'cancel-button',
        'aria-label': 'Cancel screenshot',
      },
      {
        padding: '5px 12px',
        borderRadius: '4px',
        border: '1px solid #94a3b8',
        background: '#1e293b',
        color: '#f8fafc',
        fontSize: '12px',
        fontWeight: '600',
        cursor: 'pointer',
      }
    );
    cancelBtn.textContent = 'Cancel';

    actionBar.appendChild(confirmBtn);
    actionBar.appendChild(cancelBtn);

    // Screen-reader live region for accessible status updates.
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
        position: 'fixed',
        width: '1px',
        height: '1px',
        overflow: 'hidden',
        clip: 'rect(0px, 0px, 0px, 0px)',
        whiteSpace: 'nowrap',
        border: '0px',
        padding: '0px',
        margin: '-1px',
      }
    );

    overlay.appendChild(veilTop);
    overlay.appendChild(veilBottom);
    overlay.appendChild(veilLeft);
    overlay.appendChild(veilRight);
    overlay.appendChild(crosshairH);
    overlay.appendChild(crosshairV);
    overlay.appendChild(selectionBox);
    overlay.appendChild(readout);
    overlay.appendChild(actionBar);
    overlay.appendChild(liveRegion);

    function currentDpr() {
      return sanitizeDevicePixelRatio(win ? win.devicePixelRatio : 1);
    }

    function announce(message) {
      liveRegion.textContent = String(message);
    }

    function buildPayload(rect) {
      const vp = getViewportSize(doc, win);
      const dpr = currentDpr();
      const phys = computePhysicalRect(rect, dpr);
      return {
        x: rect.x,
        y: rect.y,
        width: rect.width,
        height: rect.height,
        viewportWidth: vp.width,
        viewportHeight: vp.height,
        devicePixelRatio: dpr,
        physicalWidth: phys.width,
        physicalHeight: phys.height,
      };
    }

    function updateVisuals() {
      const vp = getViewportSize(doc, win);
      const dpr = currentDpr();
      const text = formatReadout(selection, dpr);
      readout.textContent = text;

      if (!selection || selection.width < minSide || selection.height < minSide) {
        setStyles(veilTop, {
          top: '0px',
          left: '0px',
          width: vp.width + 'px',
          height: vp.height + 'px',
        });
        setStyles(veilBottom, { width: '0px', height: '0px' });
        setStyles(veilLeft, { width: '0px', height: '0px' });
        setStyles(veilRight, { width: '0px', height: '0px' });
        selectionBox.style.display = 'none';
        actionBar.style.display = 'none';
        setStyles(readout, { top: '16px', left: '16px' });
        return;
      }

      const r = selection;
      const right = r.x + r.width;
      const bottom = r.y + r.height;

      setStyles(veilTop, {
        top: '0px',
        left: '0px',
        width: vp.width + 'px',
        height: r.y + 'px',
      });
      setStyles(veilBottom, {
        top: bottom + 'px',
        left: '0px',
        width: vp.width + 'px',
        height: Math.max(0, vp.height - bottom) + 'px',
      });
      setStyles(veilLeft, {
        top: r.y + 'px',
        left: '0px',
        width: r.x + 'px',
        height: r.height + 'px',
      });
      setStyles(veilRight, {
        top: r.y + 'px',
        left: right + 'px',
        width: Math.max(0, vp.width - right) + 'px',
        height: r.height + 'px',
      });

      setStyles(selectionBox, {
        display: 'block',
        left: r.x + 'px',
        top: r.y + 'px',
        width: r.width + 'px',
        height: r.height + 'px',
      });

      // Position readout cleanly above the box, or inside/below if near top.
      const approxReadoutWidth = Math.min(340, Math.max(180, text.length * 8 + 24));
      const readoutHeight = 30;
      const readoutLeft = Math.round(
        clampNumber(r.x, 8, Math.max(8, vp.width - approxReadoutWidth - 8))
      );
      const readoutTop =
        r.y >= readoutHeight + 12
          ? r.y - readoutHeight - 8
          : Math.min(Math.max(8, vp.height - readoutHeight - 8), r.y + 8);
      setStyles(readout, {
        left: readoutLeft + 'px',
        top: readoutTop + 'px',
      });

      if (!dragging) {
        const barWidth = 170;
        const barHeight = 40;
        const barLeft = Math.round(
          clampNumber(right - barWidth, 8, Math.max(8, vp.width - barWidth - 8))
        );
        const barTop =
          bottom + barHeight + 12 <= vp.height
            ? bottom + 8
            : Math.max(8, r.y - barHeight - 8);
        setStyles(actionBar, {
          display: 'flex',
          left: barLeft + 'px',
          top: barTop + 'px',
        });
      } else {
        actionBar.style.display = 'none';
      }
    }

    function updateCrosshair(clientX, clientY) {
      const vp = getViewportSize(doc, win);
      const x = Math.round(clampNumber(clientX, 0, vp.width));
      const y = Math.round(clampNumber(clientY, 0, vp.height));
      setStyles(crosshairH, { display: 'block', top: y + 'px' });
      setStyles(crosshairV, { display: 'block', left: x + 'px' });
    }

    function cleanupDomAndListeners() {
      if (destroyed) {
        return false;
      }
      destroyed = true;
      dragging = false;
      activeInputKind = null;
      activePointerId = null;

      removeAllTrackedListeners();

      if (overlay.parentNode && typeof overlay.parentNode.removeChild === 'function') {
        overlay.parentNode.removeChild(overlay);
      }

      if (activeSelectors && activeSelectors.get(doc) === controller) {
        activeSelectors.delete(doc);
      }

      if (
        previouslyFocused &&
        previouslyFocused !== overlay &&
        previouslyFocused.isConnected !== false &&
        typeof previouslyFocused.focus === 'function'
      ) {
        try {
          previouslyFocused.focus();
        } catch (_err) {
          // Ignore focus errors if the page element became unfocusable.
        }
      }
      return true;
    }

    function confirmSelection() {
      if (destroyed) {
        return false;
      }
      if (!selection || selection.width < minSide || selection.height < minSide) {
        announce('Select an area first, or press Escape to cancel.');
        return false;
      }
      const payload = buildPayload(selection);
      // Critical: clean up overlay DOM and all listeners BEFORE invoking
      // onConfirm so CopyFromSurface never captures the crosshair UI.
      cleanupDomAndListeners();
      if (onConfirm) {
        onConfirm(payload);
      }
      if (resolvePromise) {
        resolvePromise({ status: 'confirmed', selection: payload });
        resolvePromise = null;
      }
      return true;
    }

    function cancelSelection(reason) {
      if (destroyed) {
        return false;
      }
      const cancelReason = typeof reason === 'string' && reason ? reason : 'cancelled';
      cleanupDomAndListeners();
      const info = { reason: cancelReason };
      if (onCancel) {
        onCancel(info);
      }
      if (resolvePromise) {
        resolvePromise({ status: 'cancelled', reason: cancelReason, selection: null });
        resolvePromise = null;
      }
      return true;
    }

    function setSelectionRect(nextRect, shouldAnnounce) {
      const vp = getViewportSize(doc, win);
      if (!nextRect || vp.width <= 0 || vp.height <= 0) {
        selection = null;
        updateVisuals();
        return null;
      }
      const width = Math.round(clampNumber(nextRect.width, minSide, vp.width));
      const height = Math.round(clampNumber(nextRect.height, minSide, vp.height));
      const x = Math.round(clampNumber(nextRect.x, 0, Math.max(0, vp.width - width)));
      const y = Math.round(clampNumber(nextRect.y, 0, Math.max(0, vp.height - height)));
      selection = { x, y, width, height };
      updateVisuals();
      if (shouldAnnounce) {
        announce('Region ' + formatReadout(selection, currentDpr()));
      }
      if (onChange) {
        onChange(buildPayload(selection));
      }
      return selection;
    }

    function ensureKeyboardSelection() {
      if (selection && selection.width >= minSide && selection.height >= minSide) {
        return selection;
      }
      const vp = getViewportSize(doc, win);
      if (vp.width < minSide || vp.height < minSide) {
        return null;
      }
      const initW = Math.max(minSide, Math.min(DEFAULT_KEYBOARD_WIDTH, vp.width));
      const initH = Math.max(minSide, Math.min(DEFAULT_KEYBOARD_HEIGHT, vp.height));
      const initX = Math.max(0, Math.floor((vp.width - initW) / 2));
      const initY = Math.max(0, Math.floor((vp.height - initH) / 2));
      return setSelectionRect({ x: initX, y: initY, width: initW, height: initH }, false);
    }

    function stopEvent(ev) {
      if (ev && typeof ev.preventDefault === 'function') {
        ev.preventDefault();
      }
      if (ev && typeof ev.stopPropagation === 'function') {
        ev.stopPropagation();
      }
    }

    function isActionBarTarget(target) {
      let cur = target;
      while (cur) {
        if (cur === actionBar || cur === confirmBtn || cur === cancelBtn) {
          return true;
        }
        cur = cur.parentNode || null;
      }
      return false;
    }

    function beginDrag(kind, ev) {
      if (destroyed) {
        return;
      }
      if (isActionBarTarget(ev.target)) {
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
      selection = null;
      updateCrosshair(dragStartX, dragStartY);
      updateVisuals();
    }

    function moveDrag(kind, ev) {
      if (destroyed) {
        return;
      }
      const cx = Number(ev.clientX);
      const cy = Number(ev.clientY);
      if (Number.isFinite(cx) && Number.isFinite(cy)) {
        updateCrosshair(cx, cy);
      }
      if (!dragging) {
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
      const res = normalizeAndClampDragRect(
        dragStartX,
        dragStartY,
        cx,
        cy,
        vp.width,
        vp.height,
        minSide
      );
      selection = res.valid ? res.rect : null;
      updateVisuals();
      if (selection && onChange) {
        onChange(buildPayload(selection));
      }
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
      const cx = Number.isFinite(Number(ev.clientX)) ? Number(ev.clientX) : dragStartX;
      const cy = Number.isFinite(Number(ev.clientY)) ? Number(ev.clientY) : dragStartY;
      const res = normalizeAndClampDragRect(
        dragStartX,
        dragStartY,
        cx,
        cy,
        vp.width,
        vp.height,
        minSide
      );
      dragging = false;
      activeInputKind = null;
      activePointerId = null;
      selection = res.valid ? res.rect : null;
      updateVisuals();

      if (selection) {
        announce(
          'Selected ' +
            formatReadout(selection, currentDpr()) +
            '. Use arrow keys to adjust, Enter to capture, Escape to cancel.'
        );
        if (onChange) {
          onChange(buildPayload(selection));
        }
        if (confirmOnDragEnd) {
          confirmSelection();
        }
      } else {
        announce('Selection too small. Drag to select region or press Escape to cancel.');
      }
    }

    function handleKeyDown(ev) {
      if (destroyed) {
        return;
      }
      const key = ev.key;
      if (key === 'Escape' || key === 'Esc') {
        stopEvent(ev);
        cancelSelection('escape');
        return;
      }
      if (key === 'Enter') {
        stopEvent(ev);
        if (ev.target === cancelBtn || doc.activeElement === cancelBtn) {
          cancelSelection('button');
        } else {
          confirmSelection();
        }
        return;
      }

      let dx = 0;
      let dy = 0;
      if (key === 'ArrowLeft') {
        dx = -1;
      } else if (key === 'ArrowRight') {
        dx = 1;
      } else if (key === 'ArrowUp') {
        dy = -1;
      } else if (key === 'ArrowDown') {
        dy = 1;
      } else {
        return;
      }

      stopEvent(ev);
      const step = ev.shiftKey ? shiftStep : nudgeStep;
      const current = ensureKeyboardSelection();
      if (!current) {
        return;
      }

      const vp = getViewportSize(doc, win);
      const resizing = Boolean(ev.altKey || ev.ctrlKey);
      if (resizing) {
        const maxW = Math.max(minSide, vp.width - current.x);
        const maxH = Math.max(minSide, vp.height - current.y);
        const nextW = clampNumber(current.width + dx * step, minSide, maxW);
        const nextH = clampNumber(current.height + dy * step, minSide, maxH);
        setSelectionRect(
          { x: current.x, y: current.y, width: nextW, height: nextH },
          true
        );
      } else {
        const nextX = clampNumber(
          current.x + dx * step,
          0,
          Math.max(0, vp.width - current.width)
        );
        const nextY = clampNumber(
          current.y + dy * step,
          0,
          Math.max(0, vp.height - current.height)
        );
        setSelectionRect(
          { x: nextX, y: nextY, width: current.width, height: current.height },
          true
        );
      }
    }

    function handleResize() {
      if (destroyed) {
        return;
      }
      if (selection) {
        setSelectionRect(selection, false);
      } else {
        updateVisuals();
      }
    }

    function handleConfirmClick(ev) {
      stopEvent(ev);
      confirmSelection();
    }

    function handleCancelClick(ev) {
      stopEvent(ev);
      cancelSelection('button');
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
      updateVisuals();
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

    // Register all listeners through the tracked helper so cleanup is 100% exact.
    addTrackedListener(overlay, 'pointerdown', onPointerDown, true);
    addTrackedListener(doc, 'pointermove', onPointerMove, true);
    addTrackedListener(doc, 'pointerup', onPointerUp, true);
    addTrackedListener(doc, 'pointercancel', onPointerCancel, true);
    addTrackedListener(overlay, 'mousedown', onMouseDown, true);
    addTrackedListener(doc, 'mousemove', onMouseMove, true);
    addTrackedListener(doc, 'mouseup', onMouseUp, true);
    addTrackedListener(doc, 'keydown', handleKeyDown, true);
    if (win) {
      addTrackedListener(win, 'resize', handleResize, false);
    }
    addTrackedListener(confirmBtn, 'click', handleConfirmClick, false);
    addTrackedListener(cancelBtn, 'click', handleCancelClick, false);

    mountTarget.appendChild(overlay);
    updateVisuals();
    announce(
      'Screenshot region selector active. Drag to select an area, use arrow keys to adjust, Enter to capture, or Escape to cancel.'
    );
    if (typeof overlay.focus === 'function') {
      try {
        overlay.focus();
      } catch (_err) {
        // Ignore in headless/stub environments.
      }
    }

    const controller = {
      overlay,
      promise: donePromise,
      getSelection: function () {
        return selection ? buildPayload(selection) : null;
      },
      isActive: function () {
        return !destroyed;
      },
      confirm: confirmSelection,
      cancel: cancelSelection,
      destroy: function (reason) {
        return cancelSelection(reason || 'destroyed');
      },
    };

    if (activeSelectors) {
      activeSelectors.set(doc, controller);
    }

    return controller;
  }

  const api = Object.freeze({
    OVERLAY_ATTR,
    DEFAULT_MIN_SIDE,
    DEFAULT_NUDGE_STEP,
    DEFAULT_SHIFT_STEP,
    normalizeAndClampDragRect,
    computePhysicalRect,
    formatReadout,
    createRegionSelector,
  });

  if (typeof module !== 'undefined' && module && module.exports) {
    module.exports = api;
  }

  return api;
})(typeof globalThis !== 'undefined' ? globalThis : this);

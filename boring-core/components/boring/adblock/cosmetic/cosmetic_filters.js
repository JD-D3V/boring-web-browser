// Copyright 2026 boring. BSD style license.

// The page side of cosmetic filtering, run once per document in the
// cosmetic filter isolated world, so the page can neither see nor break
// it. CosmeticFilterAgent starts it at document start, before any page
// script, with:
//
//   sendClassIds(classes, ids)  native; asks the browser for the generic
//                               hiding rules for these names and inserts
//                               the result as a user stylesheet.
//   config.generic              false when the page has $generichide.
//   config.filters              procedural and action filters, each the
//                               adblock-rust JSON plus `attr`, the
//                               attribute that hides or styles a match
//                               (the agent's stylesheet targets it).
//
// Everything here is driven by one MutationObserver and one throttled
// timer, so a busy page costs at most one pass every MIN_INTERVAL_MS.

function startCosmeticFilters(sendClassIds, config, doc, win) {
  'use strict';

  const MIN_INTERVAL_MS = 100;
  // Exponential rescan backoff for consecutive burst disconnects
  // (MIN_INTERVAL_MS -> 250ms -> 500ms -> 1000ms), resetting on quiet frames
  // so sustained framework DOM churn caps full-DOM rescans without delaying
  // isolated bursts or normal page ad hiding.
  const BURST_BACKOFF_MS = [MIN_INTERVAL_MS, 250, 500, 1000];
  // Burst thresholds: once a mutation wave exceeds either limit, disconnect
  // the observer so Blink returns to its zero-observer fast path until the
  // next throttled run() drains the burst and re-attaches.
  const BURST_RECORD_THRESHOLD = 16;
  const BURST_PENDING_THRESHOLD = 64;
  // Names per native call, so one huge page cannot build one huge message.
  const MAX_NAMES_PER_CALL = 1000;
  // A page that invents endless class names (some do, per element) stops
  // being asked about after this many.
  const MAX_SEEN_NAMES = 20000;
  const OBSERVER_OPTIONS = {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['class', 'id'],
  };

  const generic = !!config.generic;
  const filters = [];
  for (const entry of config.filters || []) {
    const compiled = proceduralFilters.compile(entry);
    if (compiled) {
      filters.push({compiled, attr: entry.attr || ''});
    }
  }
  if (!generic && filters.length === 0) {
    return;
  }

  const seenClasses = new Set();
  const seenIds = new Set();
  let newClasses = [];
  let newIds = [];
  // Elements whose subtree is new since the last pass, and elements that
  // only changed their own class or id.
  let pendingRoots = [];
  let pendingSelf = [];
  let scanAll = true;
  let observing = false;
  let permanentlyDisconnected = false;
  let consecutiveBursts = 0;
  let currentIntervalMs = MIN_INTERVAL_MS;
  let burstThisCycle = false;
  // For each marking attribute, the elements it was set on last pass.
  let marked = new Map();
  let timer = 0;
  let lastRun = -Infinity;

  function note(element) {
    const id = element.id;
    if (id && typeof id === 'string' && !seenIds.has(id)) {
      seenIds.add(id);
      newIds.push(id);
    }
    const classList = element.classList;
    if (!classList) {
      return;
    }
    for (const name of classList) {
      if (!seenClasses.has(name)) {
        seenClasses.add(name);
        newClasses.push(name);
      }
    }
  }

  function noteSubtree(root) {
    note(root);
    if (root.childElementCount > 0) {
      for (const element of root.querySelectorAll('[id],[class]')) {
        note(element);
      }
    }
  }

  function maybeDisconnectPermanently() {
    if (seenClasses.size + seenIds.size > MAX_SEEN_NAMES &&
        filters.length === 0) {
      permanentlyDisconnected = true;
      detachObserver();
    }
  }

  function scanGeneric() {
    if (seenClasses.size + seenIds.size > MAX_SEEN_NAMES) {
      pendingRoots.length = 0;
      pendingSelf.length = 0;
      maybeDisconnectPermanently();
      return;
    }
    if (scanAll) {
      if (doc.documentElement) {
        noteSubtree(doc.documentElement);
      }
    } else {
      for (const root of pendingRoots) {
        if (root.isConnected) {
          noteSubtree(root);
        }
      }
      for (const element of pendingSelf) {
        note(element);
      }
    }
    pendingRoots.length = 0;
    pendingSelf.length = 0;
    while (newClasses.length || newIds.length) {
      const classes = newClasses.splice(0, MAX_NAMES_PER_CALL);
      const ids = newIds.splice(0, MAX_NAMES_PER_CALL - classes.length);
      sendClassIds(classes, ids);
    }
    maybeDisconnectPermanently();
  }

  function applyAction(action, element) {
    switch (action.type) {
      case 'remove':
        element.remove();
        break;
      case 'remove-attr':
        for (const name of action.arg.split('|')) {
          if (name && element.hasAttribute(name)) {
            element.removeAttribute(name);
          }
        }
        break;
      case 'remove-class':
        // Only touch the attribute when something changes: every write
        // is a mutation, and the observer would run us again for it.
        for (const name of action.arg.split('|')) {
          if (name && element.classList.contains(name)) {
            element.classList.remove(name);
          }
        }
        break;
    }
  }

  function applyProcedural() {
    const nowMarked = new Map();
    for (const filter of filters) {
      if (filter.broken) {
        continue;
      }
      let found;
      try {
        found = filter.compiled.run(doc, win);
      } catch (e) {
        // A selector the browser rejects: drop this filter, keep the rest.
        filter.broken = true;
        continue;
      }
      const action = filter.compiled.action;
      if (action && action.type !== 'style') {
        for (const element of found) {
          applyAction(action, element);
        }
        continue;
      }
      if (!filter.attr) {
        continue;
      }
      let set = nowMarked.get(filter.attr);
      if (!set) {
        set = new Set();
        nowMarked.set(filter.attr, set);
      }
      for (const element of found) {
        set.add(element);
      }
    }
    // Elements that stopped matching get their attribute back off; the
    // rest get it on. Unchanged ones are left alone.
    for (const [attr, before] of marked) {
      const now = nowMarked.get(attr);
      for (const element of before) {
        if ((!now || !now.has(element)) && element.hasAttribute(attr)) {
          element.removeAttribute(attr);
        }
      }
    }
    for (const [attr, now] of nowMarked) {
      for (const element of now) {
        if (!element.hasAttribute(attr)) {
          element.setAttribute(attr, '');
        }
      }
    }
    marked = nowMarked;
  }

  function attachObserver() {
    if (observing || permanentlyDisconnected) {
      return;
    }
    observer.observe(doc, OBSERVER_OPTIONS);
    observing = true;
  }

  function detachObserver() {
    if (!observing) {
      return;
    }
    observer.disconnect();
    observing = false;
  }

  function resetBurstBackoff() {
    consecutiveBursts = 0;
    currentIntervalMs = MIN_INTERVAL_MS;
  }

  function enterBurstMode() {
    if (!burstThisCycle) {
      if (Date.now() - lastRun >= currentIntervalMs) {
        resetBurstBackoff();
      }
      burstThisCycle = true;
      const idx = Math.min(consecutiveBursts, BURST_BACKOFF_MS.length - 1);
      currentIntervalMs = BURST_BACKOFF_MS[idx];
      consecutiveBursts = Math.min(
          consecutiveBursts + 1, BURST_BACKOFF_MS.length - 1);
    }
    scanAll = true;
    pendingRoots.length = 0;
    pendingSelf.length = 0;
    detachObserver();
    schedule();
  }

  function run() {
    timer = 0;
    lastRun = Date.now();
    const wasBurst = burstThisCycle;
    burstThisCycle = false;
    if (!wasBurst) {
      resetBurstBackoff();
    }
    if (generic) {
      scanGeneric();
    }
    if (filters.length) {
      applyProcedural();
    }
    scanAll = false;
    maybeDisconnectPermanently();
    if (!permanentlyDisconnected && !observing) {
      attachObserver();
    }
  }

  function schedule() {
    if (timer) {
      return;
    }
    const wait = Math.max(0, lastRun + currentIntervalMs - Date.now());
    timer = win.setTimeout(run, wait);
  }

  const observer = new win.MutationObserver((records) => {
    if (permanentlyDisconnected) {
      return;
    }
    if (scanAll) {
      pendingRoots.length = 0;
      pendingSelf.length = 0;
      if (records.length >= BURST_RECORD_THRESHOLD) {
        detachObserver();
      }
      schedule();
      return;
    }
    if (records.length >= BURST_RECORD_THRESHOLD) {
      enterBurstMode();
      return;
    }
    for (const record of records) {
      if (record.type === 'attributes') {
        pendingSelf.push(record.target);
      } else {
        for (const node of record.addedNodes) {
          if (node.nodeType === 1) {
            pendingRoots.push(node);
          }
        }
      }
      if (pendingRoots.length + pendingSelf.length > BURST_PENDING_THRESHOLD) {
        enterBurstMode();
        return;
      }
    }
    if (pendingRoots.length || pendingSelf.length || filters.length) {
      if (!burstThisCycle) {
        resetBurstBackoff();
      }
      schedule();
    }
  });
  attachObserver();
  schedule();
}

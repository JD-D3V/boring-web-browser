function el(id) { return document.getElementById(id); }

function t(key, fallback) {
  var map = window.BORING_I18N;
  return (map && typeof map[key] === 'string') ? map[key] : fallback;
}

function applyI18n() {
  var map = window.BORING_I18N;
  if (!map || !document.querySelectorAll) { return; }
  var nodes = document.querySelectorAll('[data-i18n]');
  for (var i = 0; i < nodes.length; i++) {
    var key = nodes[i].getAttribute('data-i18n');
    if (key && typeof map[key] === 'string') {
      nodes[i].textContent = map[key];
    }
  }
  if (document.querySelector) {
    var switchMap = [
      ['label[for="hide-cookies"] strong', 'protection.block_cookie_banners'],
      ['label[for="stop-takeovers"] strong', 'protection.stop_takeovers'],
      ['label[for="warn-scam-tricks"] strong', 'protection.warn_scam_tricks'],
      ['label[for="no-bypass"] strong', 'protection.no_bypass'],
      ['label[for="hide-ads"] strong', 'protection.hide_sponsored'],
    ];
    for (var j = 0; j < switchMap.length; j++) {
      var target = document.querySelector(switchMap[j][0]);
      var text = map[switchMap[j][1]];
      if (target && typeof text === 'string') {
        target.textContent = text;
      }
    }
  }
}

applyI18n();

// A failure is shown as a failure, with the reason, in the row's own
// description line rather than a separate element.
function showState(name, state, ready, problem) {
  var badge = el(name + '-state');
  var desc = el(name + '-desc');
  badge.className = 'state-value' + (state === 'ready' ? '' :
                                     state === 'failed' ? ' warn' :
                                     ' loading');
  badge.textContent = state === 'ready' ? 'On' :
                      state === 'failed' ? 'Unavailable' : 'Starting';
  if (state === 'off') {
    badge.className = 'state-value warn';
    badge.textContent = 'Off';
    desc.textContent = 'Turned off for this session.';
    return;
  }
  if (state === 'failed') {
    var reason = problem || 'unknown problem';
    desc.textContent = reason.charAt(0).toUpperCase() + reason.slice(1) + '.';
  } else {
    desc.textContent = ready;
  }
}

// Lists that stop being replaced stop recognising the scams people
// are being sent to now, so old lists are shown as a problem rather
// than as a detail.
function showLists(days, updating, available) {
  var badge = el('lists-state');
  var age = el('lists-age');
  var old = days < 0 || days > 14;
  badge.className = 'state-value' +
      (days < 0 ? ' loading' : old ? ' warn' : '');
  badge.textContent = days < 0 ? 'Unknown' : old ? 'Old' : 'Current';
  if (days < 0) {
    age.textContent = 'Cannot tell how old the lists are.';
  } else if (days < 1) {
    age.textContent = 'Updated today.';
  } else if (days === 1) {
    age.textContent = 'Updated yesterday.';
  } else {
    age.textContent = 'Updated ' + days + ' days ago.';
  }
  if (!available) {
    age.textContent += ' They update when you install a newer version.';
  } else if (old && !updating) {
    age.textContent += ' Updates are turned off.';
  }
}

// A copy that cannot update itself says why, and what to do instead,
// rather than showing a switch that would do nothing.
function isSafeHttpsUrl(url) {
  return typeof url === 'string' && /^https:\/\/[^\s]+$/i.test(url);
}

function showUpdates(state, automatic, version, recovery, portable) {
  var badge = el('update-state');
  var desc = el('update-desc');
  var ready = state === 'ready';
  var isPortable = state === 'portable';
  var held = !!(recovery && recovery.heldByPolicy);
  var portableHasUpdate = !!(isPortable && portable && portable.hasUpdate);
  badge.className = 'state-value' + (state === 'starting' ? ' loading' :
      (held || (recovery && recovery.phase && recovery.phase !== 'healthy')) ? ' warn' :
      ready ? '' : (portableHasUpdate ? ' warn' : (isPortable ? '' : ' warn')));
  badge.textContent = state === 'starting' ? 'Starting' :
      held ? 'Held' :
      ready ? (automatic ? 'On' : 'Off') :
      (portableHasUpdate ? 'Update available' : 'Manual');
  var why = {
    starting: '',
    ready: '',
    nokey: 'This preview does not update itself.',
    portable: 'This copy was unpacked from the zip, so it never overwrites ' +
        'portable files automatically. Checks only notify you of new releases.',
    missing: 'The updater is missing from this copy. Reinstall it to ' +
        'get updates.',
    off: 'Updates are turned off for this session.',
  };
  desc.textContent = 'Version ' + version + '. ' + (why[state] || '') +
      (ready || isPortable ? '' : ' Download new versions from the Boring Browser site.');
  el('check-update-row').hidden = !(ready || isPortable);
  var checkDesc = el('check-update-desc');
  if (checkDesc) {
    checkDesc.textContent = isPortable ?
        'Check the signed release feed without modifying portable files.' :
        'Look for a new version straight away.';
  }

  var box = el('update-recovery-box');
  if (!box) { return; }
  box.textContent = '';

  var showPolicyCard = !!(recovery && recovery.checked &&
      (recovery.heldByPolicy || (recovery.phase && recovery.phase !== 'healthy')));
  var showPortableCard = !!(isPortable && portable &&
      (portable.hasUpdate || portable.checked || portable.checking));

  if (showPolicyCard) {
    var card = document.createElement('div');
    card.id = 'update-policy-card';
    card.className = 'recovery-card warn-card';
    var head = document.createElement('div');
    head.className = 'privacy-card-head';
    var title = document.createElement('strong');
    title.textContent = recovery.heldByPolicy ?
        'Update held by security policy' : 'Update check status';
    var pill = document.createElement('span');
    pill.id = 'update-policy-phase';
    pill.className = 'state-value warn';
    pill.textContent = recovery.phase || 'warning';
    head.append(title, pill);
    var msg = document.createElement('p');
    msg.id = 'update-policy-message';
    msg.className = 'health-note';
    msg.textContent = recovery.message || '';
    var guide = document.createElement('p');
    guide.id = 'update-policy-guidance';
    guide.className = 'health-note';
    guide.textContent = recovery.guidance || '';
    card.append(head, msg, guide);
    box.append(card);
  }

  if (showPortableCard) {
    var pCard = document.createElement('div');
    pCard.id = 'portable-update-card';
    pCard.className = 'recovery-card' + (portable.hasUpdate ? ' warn-card' : '');
    var pHead = document.createElement('div');
    pHead.className = 'privacy-card-head';
    var pTitle = document.createElement('strong');
    pTitle.textContent = portable.hasUpdate ?
        ('New portable release available: ' + (portable.latestVersion || '')) :
        (portable.checking ? 'Checking portable release feed...' :
         'Portable copy checked');
    var pBadge = document.createElement('span');
    pBadge.id = 'portable-update-badge';
    pBadge.className = 'state-value' + (portable.hasUpdate ? ' warn' :
        (portable.checking ? ' loading' : ''));
    pBadge.textContent = portable.hasUpdate ? 'New version' :
        (portable.checking ? 'Checking' : 'Up to date');
    pHead.append(pTitle, pBadge);

    var pMsg = document.createElement('p');
    pMsg.id = 'portable-update-message';
    pMsg.className = 'health-note';
    pMsg.textContent = portable.hasUpdate ?
        ('Version ' + (portable.latestVersion || '') + ' is available. ' +
         'Download the new portable zip from the official release page; ' +
         'Boring Browser never overwrites portable files automatically.') :
        (portable.recoveryMessage || 'This portable copy is up to date.');
    pCard.append(pHead, pMsg);

    if (portable.hasUpdate && isSafeHttpsUrl(portable.releaseUrl)) {
      var pActions = document.createElement('div');
      pActions.className = 'actions';
      var link = document.createElement('a');
      link.id = 'portable-release-link';
      link.className = 'primary';
      link.style.textDecoration = 'none';
      link.href = portable.releaseUrl;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = 'Open official release page';
      pActions.append(link);
      pCard.append(pActions);
    }
    box.append(pCard);
  }
}

function showSessionRecovery(sr) {
  var box = el('session-recovery-box');
  if (!box || !sr) { return; }
  var tabs = Array.isArray(sr.tabs) ? sr.tabs : [];
  var hashMatch = typeof location !== 'undefined' &&
      location.hash === '#session-recovery';
  var visible = !!(sr.available && (sr.pickerActive || (hashMatch && tabs.length > 0)));
  if (!visible) {
    box.textContent = '';
    return;
  }

  box.textContent = '';
  var card = document.createElement('div');
  card.id = 'session-recovery';
  card.className = 'recovery-card' + (sr.crashLoopDetected ? ' warn-card' : '');

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = sr.crashLoopDetected ?
      'Safe Restore Picker (crash loop paused)' :
      'Saved session tabs';
  var badge = document.createElement('span');
  badge.id = 'session-recovery-badge';
  badge.className = 'state-value' + (sr.crashLoopDetected ? ' warn' : '');
  badge.textContent = tabs.length === 1 ? '1 tab' : (tabs.length + ' tabs');
  head.append(title, badge);

  var info = document.createElement('p');
  info.id = 'session-recovery-desc';
  info.className = 'health-note';
  info.textContent = sr.crashLoopDetected ?
      ('Boring Browser detected ' + (sr.recentCrashCount || 3) +
       ' rapid crashes and paused automatic restore so a problem tab cannot ' +
       'keep crashing the browser. Pick the tabs you want to reopen.') :
      'Choose which tabs from your last rolling backup to reopen.';
  if (sr.usedPreviousBackup) {
    info.textContent += ' Loaded from the previous rolling backup file.';
  }

  var list = document.createElement('ul');
  list.id = 'session-recovery-list';
  list.className = 'recovery-list';
  list.setAttribute('aria-label', 'Recoverable tabs');

  tabs.forEach(function(tab, idx) {
    var li = document.createElement('li');
    var cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.className = 'session-recovery-cb';
    cb.id = 'session-tab-' + idx;
    cb.value = tab.url || '';
    cb.checked = !sr.crashLoopDetected;
    var label = document.createElement('label');
    label.htmlFor = cb.id;
    var tabTitle = document.createElement('strong');
    tabTitle.textContent = tab.title || tab.url || 'Untitled tab';
    var meta = document.createElement('span');
    meta.className = 'recovery-tab-meta';
    var metaParts = [tab.url || ''];
    if (tab.pinned) { metaParts.push('Pinned'); }
    if (tab.tabGroupId) { metaParts.push('Group ' + tab.tabGroupId.slice(0, 8)); }
    meta.textContent = metaParts.filter(Boolean).join(' | ');
    label.append(tabTitle, meta);
    li.append(cb, label);
    list.append(li);
  });

  var actions = document.createElement('div');
  actions.className = 'actions';
  var restoreBtn = document.createElement('button');
  restoreBtn.type = 'button';
  restoreBtn.id = 'session-restore-selected';
  restoreBtn.className = 'primary';
  restoreBtn.textContent = 'Restore selected tabs';
  restoreBtn.addEventListener('click', function() {
    var chosen = [];
    box.querySelectorAll('.session-recovery-cb').forEach(function(input) {
      if (input.checked && input.value) { chosen.push(input.value); }
    });
    if (!chosen.length) {
      el('session-recovery-status').textContent =
          'Select at least one tab to reopen, or choose Start fresh.';
      return;
    }
    chrome.send('restoreSessionTabs', [chosen]);
    say('Reopening ' + chosen.length +
        (chosen.length === 1 ? ' tab.' : ' tabs.'));
  });

  var selectAllBtn = document.createElement('button');
  selectAllBtn.type = 'button';
  selectAllBtn.id = 'session-select-all';
  selectAllBtn.className = 'secondary';
  selectAllBtn.textContent = 'Select all';
  selectAllBtn.addEventListener('click', function() {
    box.querySelectorAll('.session-recovery-cb').forEach(function(input) {
      input.checked = true;
    });
  });

  var selectNoneBtn = document.createElement('button');
  selectNoneBtn.type = 'button';
  selectNoneBtn.id = 'session-select-none';
  selectNoneBtn.className = 'secondary';
  selectNoneBtn.textContent = 'Select none';
  selectNoneBtn.addEventListener('click', function() {
    box.querySelectorAll('.session-recovery-cb').forEach(function(input) {
      input.checked = false;
    });
  });

  var dismissBtn = document.createElement('button');
  dismissBtn.type = 'button';
  dismissBtn.id = 'session-dismiss';
  dismissBtn.className = 'text-button app-remove';
  dismissBtn.textContent = 'Start fresh';
  dismissBtn.addEventListener('click', function() {
    chrome.send('dismissSessionRecovery', []);
    say('Safe restore picker dismissed.');
  });

  var statusLine = document.createElement('p');
  statusLine.id = 'session-recovery-status';
  statusLine.className = 'health-note';
  statusLine.setAttribute('role', 'status');

  actions.append(restoreBtn, selectAllBtn, selectNoneBtn, dismissBtn);
  card.append(head, info, list, actions, statusLine);
  box.append(card);

  if (hashMatch && typeof card.scrollIntoView === 'function') {
    card.scrollIntoView({block: 'start'});
  }
}

function showPasswordHealth(ph) {
  var box = el('password-health-box');
  if (!box || !ph) { return; }
  box.textContent = '';

  var card = document.createElement('div');
  card.id = 'password-health-card';
  card.className = 'health-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Saved password audit (offline)';
  var badge = document.createElement('span');
  badge.id = 'password-health-badge';
  var hasIssues = (ph.weakCount || 0) > 0 || (ph.reusedGroupCount || 0) > 0;
  badge.className = 'state-value' + (!ph.loaded ? ' loading' :
      (!ph.available || ph.error || hasIssues ? ' warn' : ''));
  badge.textContent = !ph.loaded ? 'Checking' :
      !ph.available ? 'Unavailable' :
      ph.error ? 'Error' :
      hasIssues ? 'Needs review' : 'Good';
  head.append(title, badge);

  var summary = document.createElement('p');
  summary.id = 'password-health-summary';
  summary.className = 'health-note';
  summary.textContent = ph.summary || 'Checking saved passwords offline.';
  card.append(head, summary);

  if (ph.available && ph.loaded && !ph.error) {
    var metrics = document.createElement('div');
    metrics.id = 'password-health-metrics';
    metrics.className = 'health-metrics';
    [
      ['Saved', ph.totalSaved || 0],
      ['Strong', ph.strongCount || 0],
      ['Fair', ph.fairCount || 0],
      ['Weak', ph.weakCount || 0],
      ['Reused groups', ph.reusedGroupCount || 0],
    ].forEach(function(pair) {
      var span = document.createElement('span');
      var strong = document.createElement('strong');
      strong.textContent = String(pair[1]);
      span.append(strong, ' ' + pair[0]);
      metrics.append(span);
    });
    card.append(metrics);

    var weakSites = Array.isArray(ph.weakSites) ? ph.weakSites : [];
    if (weakSites.length) {
      var weakList = document.createElement('ul');
      weakList.id = 'password-weak-list';
      weakList.className = 'health-list';
      weakList.setAttribute('aria-label', 'Sites with weak saved passwords');
      weakSites.forEach(function(entry) {
        var li = document.createElement('li');
        var siteStrong = document.createElement('strong');
        siteStrong.textContent = entry.site || 'saved site';
        var detail = document.createElement('span');
        var tips = Array.isArray(entry.tips) ? entry.tips.join(' ') : '';
        detail.textContent = ' (' + (entry.strength || 'weak') + ')' +
            (tips ? ': ' + tips : '');
        li.append(siteStrong, detail);
        weakList.append(li);
      });
      card.append(weakList);
    }

    var reusedGroups = Array.isArray(ph.reusedGroups) ? ph.reusedGroups : [];
    if (reusedGroups.length) {
      var reuseList = document.createElement('ul');
      reuseList.id = 'password-reuse-list';
      reuseList.className = 'health-list';
      reuseList.setAttribute('aria-label', 'Sites sharing a password');
      reusedGroups.forEach(function(group) {
        var li = document.createElement('li');
        var sites = Array.isArray(group.sites) ? group.sites.join(', ') : '';
        li.textContent = 'Reused password shared across: ' + sites;
        reuseList.append(li);
      });
      card.append(reuseList);
    }

    var auditActions = document.createElement('div');
    auditActions.className = 'actions';
    var refreshBtn = document.createElement('button');
    refreshBtn.type = 'button';
    refreshBtn.id = 'refresh-password-health';
    refreshBtn.className = 'secondary';
    refreshBtn.textContent = 'Refresh offline audit';
    refreshBtn.addEventListener('click', function() {
      chrome.send('refreshPasswordHealth', []);
      say('Refreshing offline password audit.');
    });
    auditActions.append(refreshBtn);
    card.append(auditActions);

    var breach = document.createElement('div');
    breach.id = 'hibp-breach-panel';
    breach.className = 'breach-panel';
    var bTitle = document.createElement('strong');
    bTitle.textContent = 'Optional breach check (Have I Been Pwned k-Anonymity)';
    var bDesc = document.createElement('p');
    bDesc.className = 'health-note';
    bDesc.textContent =
        'Off by default. Runs only when you click below: hashes each saved ' +
        'password locally with SHA-1 and sends only the first 5 characters ' +
        'with Add-Padding: true to api.pwnedpasswords.com. No password, ' +
        'username, cookie, or full hash ever leaves this device.';
    var bActions = document.createElement('div');
    bActions.className = 'actions';
    var bBtn = document.createElement('button');
    bBtn.type = 'button';
    bBtn.id = 'check-password-breaches';
    bBtn.className = 'secondary';
    bBtn.textContent = 'Check saved passwords against known breaches';
    bBtn.addEventListener('click', function() {
      bBtn.disabled = true;
      el('hibp-breach-status').textContent =
          'Checking saved passwords using 5-character k-Anonymity prefixes...';
      chrome.send('checkPasswordBreaches', [true]);
      say('Starting opt-in k-Anonymity password breach check.');
    });
    bActions.append(bBtn);
    var bStatus = document.createElement('p');
    bStatus.id = 'hibp-breach-status';
    bStatus.className = 'health-note';
    bStatus.setAttribute('role', 'status');
    var bList = document.createElement('ul');
    bList.id = 'hibp-breach-sites';
    bList.className = 'health-list';
    bList.setAttribute('aria-label', 'Sites with breached saved passwords');
    breach.append(bTitle, bDesc, bActions, bStatus, bList);
    card.append(breach);
  }

  box.append(card);
}

function showBreachCheck(bc) {
  if (!bc) { return; }
  var btn = el('check-password-breaches');
  if (btn) { btn.disabled = !!bc.inProgress; }
  var status = el('hibp-breach-status');
  if (status) { status.textContent = bc.statusMessage || ''; }
  var list = el('hibp-breach-sites');
  if (!list) { return; }
  list.textContent = '';
  var sites = Array.isArray(bc.breachedSites) ? bc.breachedSites : [];
  sites.forEach(function(site) {
    var li = document.createElement('li');
    li.textContent = 'Change saved password for: ' + site;
    list.append(li);
  });
}

function showPasskeyHealth(pk) {
  var box = el('passkey-health-box');
  if (!box || !pk) { return; }
  box.textContent = '';

  var card = document.createElement('div');
  card.id = 'passkey-health-card';
  card.className = 'health-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Passkeys (Windows Hello) and password managers';
  var badge = document.createElement('span');
  badge.id = 'passkey-health-badge';
  var overall = pk.overallStatus || 'healthy';
  var warn = overall === 'warning' || overall === 'action_required';
  badge.className = 'state-value' + (warn ? ' warn' : '');
  badge.textContent = overall === 'healthy' ? 'Ready' :
      overall === 'info' ? 'Info' :
      overall === 'warning' ? 'Warning' : 'Action needed';
  head.append(title, badge);

  var summary = document.createElement('p');
  summary.id = 'passkey-health-summary';
  summary.className = 'health-note';
  summary.textContent = pk.summary || '';
  card.append(head, summary);

  var checks = Array.isArray(pk.checks) ? pk.checks : [];
  if (checks.length) {
    var list = document.createElement('ul');
    list.id = 'passkey-health-checks';
    list.className = 'health-list';
    list.setAttribute('aria-label', 'Passkey and password manager checks');
    checks.forEach(function(item) {
      var li = document.createElement('li');
      var itemTitle = document.createElement('strong');
      itemTitle.textContent = item.title || '';
      var detail = document.createElement('span');
      detail.textContent = (item.detail ? ': ' + item.detail : '') +
          (item.action ? ' ' + item.action : '');
      li.append(itemTitle, detail);
      list.append(li);
    });
    card.append(list);
  }

  box.append(card);
}

function showConnections(s) {
  var https = el('https-state');
  https.className = 'state-value' + (s.httpsFirst ? '' : ' warn');
  https.textContent = !s.httpsFirst ? 'Off' :
      s.httpsBalanced ? 'On' : 'Strict';
  el('https-desc').textContent = !s.httpsFirst ?
      'Pages may load without encryption and without a warning.' :
      s.httpsBalanced ?
      'Pages load over HTTPS when the site offers it, with a warning ' +
          'before a public site loads without it.' :
      'Every page that is not encrypted is stopped with a warning first.';

  // Chromium's own names for the WebRTC IP handling policy.
  var strict = s.webrtc === 'disable_non_proxied_udp';
  var hidden = strict || s.webrtc === 'default_public_interface_only';
  var webrtc = el('webrtc-state');
  webrtc.className = 'state-value' + (hidden ? '' : ' warn');
  webrtc.textContent = hidden ? 'Hidden' : 'Visible';
  el('webrtc-desc').textContent = strict ?
      'Video and voice calls in the browser cannot reveal your ' +
          'addresses on this network, and use only a route your proxy ' +
          'would allow. Some calls may need a relay and be slower.' :
      hidden ? 'Calls cannot reveal your addresses on this network.' :
      'Calls in the browser can reveal your addresses on this network.';
}

// Each site gets a button to turn blocking back on. The list is
// rebuilt from the profile's own list every time, never kept here.
function showOffSites(sites) {
  var list = el('off-sites');
  var badge = el('off-sites-state');
  list.textContent = '';
  badge.className = 'state-value' + (sites.length ? ' warn' : '');
  badge.textContent = sites.length === 0 ? 'None' :
      sites.length === 1 ? '1 site' : sites.length + ' sites';
  sites.forEach(function(site) {
    var item = document.createElement('li');
    var name = document.createElement('span');
    name.textContent = site;
    var on = document.createElement('button');
    on.className = 'secondary';
    on.textContent = 'Turn back on';
    on.setAttribute('aria-label', 'Turn blocking back on for ' + site);
    on.dataset.site = site;
    on.addEventListener('click', function() {
      chrome.send('setSiteBlocking', [site, true]);
      say('Blocking is back on for ' + site + '.');
    });
    item.append(name, on);
    list.append(item);
  });
}

// The store extension's real state in this profile: installed and
// enabled, installed but turned off, or not there at all.
function showWebStore(state) {
  var badge = el('webstore-state');
  badge.className = 'state-value' + (state === 'on' ? '' : ' warn');
  badge.textContent = state === 'on' ? 'On' :
      state === 'off' ? 'Off' : 'Removed';
  var row = el('conn-web_store');
  if (row) {
    row.checked = state === 'on';
    row.disabled = state === 'removed';
    el('conn-detail-web_store').textContent =
        state === 'removed' ? 'The store is not installed.' : '';
  }
}

// "What the browser connects to", part "On its own": one row for each
// connection in connections.json, with its host, why, and a real switch.
// Rebuilt only when the set of rows changes, so a click keeps focus.
function showOwnConnections(rows) {
  var box = el('connections-own');
  var ids = rows.map(function(r) { return r.id; }).join();
  if (box.dataset.ids !== ids) {
    box.textContent = '';
    box.dataset.ids = ids;
    var title = document.createElement('h3');
    title.textContent = 'On its own';
    box.append(title);
    rows.forEach(function(row) {
      var label = document.createElement('label');
      label.className = 'setting-row';
      label.id = 'conn-row-' + row.id;
      label.htmlFor = 'conn-' + row.id;
      var text = document.createElement('span');
      var name = document.createElement('strong');
      name.append(row.label);
      var host = document.createElement('span');
      host.className = 'conn-host';
      host.textContent = row.hosts.join(', ');
      name.append(host);
      var why = document.createElement('p');
      why.textContent = row.why;
      text.append(name, why);
      if (row.off_note) {
        var note = document.createElement('p');
        note.className = 'conn-note';
        note.id = 'conn-note-' + row.id;
        note.textContent = row.off_note;
        text.append(note);
      }
      var detail = document.createElement('p');
      detail.id = 'conn-detail-' + row.id;
      text.append(detail);
      var check = document.createElement('input');
      check.type = 'checkbox';
      check.className = 'switch';
      check.id = 'conn-' + row.id;
      check.addEventListener('change', function(e) {
        chrome.send('setConnection', [row.id, e.target.checked]);
        say(row.label + (e.target.checked ? ' on.' : ' off.'));
      });
      label.append(text, check);
      box.append(label);
    });
  }
  rows.forEach(function(row) {
    var check = el('conn-' + row.id);
    check.checked = row.on;
    check.disabled = !row.canSwitch;
    el('conn-detail-' + row.id).textContent = row.unavailable || '';
  });
}

// The filter lists a person added by address, each with its host, when it
// was last downloaded, and Remove. Rebuilt only when a row changes.
function showUserLists(lists, isOtr) {
  var box = el('user-list-rows');
  var key = JSON.stringify({lists: lists, otr: !!isOtr});
  if (box.dataset.key === key) { return; }
  var focused = document.activeElement;
  var focusUrl = focused && box.contains(focused) ? focused.dataset.url : '';
  box.dataset.key = key;
  box.textContent = '';
  lists.forEach(function(list) {
    var lines = [];
    var when = list.updated ?
        new Date(list.updated).toLocaleString() : '';
    if (list.busy) {
      lines.push('Downloading.');
    } else if (list.error) {
      lines.push(list.error + (when ? ' Using the copy from ' + when + '.' :
                                      ' Not used.'));
    } else if (when) {
      lines.push('Updated ' + when + '.');
    }
    var built = appRow('user-list-' + list.id, 'Filter list', list.host,
        lines, false);
    built.row.dataset.url = list.url;
    var remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'text-button app-remove';
    remove.textContent = 'Remove';
    remove.dataset.url = list.url;
    remove.disabled = !!isOtr;
    remove.setAttribute('aria-label', 'Remove the list from ' + list.host);
    remove.addEventListener('click', function() {
      if (isOtr) { return; }
      chrome.send('removeUserList', [list.url]);
      say('List removed.');
    });
    built.controls.append(remove);
    box.append(built.row);
  });
  if (focusUrl) {
    var back = Array.prototype.find.call(box.querySelectorAll('button'),
        function(b) { return b.dataset.url === focusUrl; });
    if (back) { back.focus(); } else { el('user-list-address').focus(); }
  }
}

function showUserListStatus(text) {
  el('user-list-status').textContent = text;
  if (!text) { el('user-list-address').value = ''; }
}

// "What the browser connects to", part "Apps you added": one row per
// add-on with Chromium's own wording for what it can do.
// Rebuilt only when the rows change, so a click keeps focus.
function appRow(id, name, host, lines, withSwitch) {
  var row = document.createElement('div');
  row.className = 'setting-row';
  row.id = id + '-row';
  var text = document.createElement('span');
  var strong = document.createElement('strong');
  var label = document.createElement(withSwitch ? 'label' : 'span');
  if (withSwitch) { label.htmlFor = id; }
  label.textContent = name;
  strong.append(label);
  if (host) {
    var h = document.createElement('span');
    h.className = 'conn-host';
    h.textContent = host;
    strong.append(h);
  }
  text.append(strong);
  lines.forEach(function(line) {
    var p = document.createElement('p');
    p.textContent = line;
    text.append(p);
  });
  var controls = document.createElement('span');
  controls.className = 'app-controls';
  var check;
  if (withSwitch) {
    check = document.createElement('input');
    check.type = 'checkbox';
    check.className = 'switch';
    check.id = id;
    controls.append(check);
  }
  row.append(text, controls);
  return {row: row, check: check, controls: controls};
}

function appLink(href, name) {
  var link = document.createElement('a');
  link.className = 'text-button';
  link.href = href;
  link.textContent = name;
  return link;
}

// "Keep a copy in a folder", under Folders and cloud. Built once and
// updated in place, so a click keeps its focus.
var folderState = null;

function folderButton(id, text, message) {
  var button = document.createElement('button');
  button.type = 'button';
  button.className = 'text-button app-remove';
  button.id = id;
  button.textContent = text;
  button.addEventListener('click', function() { chrome.send(message, []); });
  return button;
}

function buildFolder(box) {
  var built = appRow('folder-copy', 'Keep a copy in a folder', '', ['', ''],
                     true);
  var lines = built.row.querySelectorAll('p');
  lines[0].id = 'folder-copy-line';
  lines[1].id = 'folder-copy-status';
  lines[1].setAttribute('role', 'status');
  built.check.addEventListener('change', function(e) {
    chrome.send(e.target.checked ? 'chooseFolder' : 'clearFolder', []);
  });
  built.controls.prepend(
      folderButton('folder-load', 'Load from folder', 'loadFromFolder'),
      folderButton('folder-save-over', 'Save over it', 'saveOverFolder'),
      folderButton('folder-change', 'Change folder', 'chooseFolder'));
  var preview = document.createElement('div');
  preview.id = 'folder-preview';
  preview.className = 'folder-preview';
  preview.hidden = true;
  box.append(built.row, preview);
}

function showFolderPreview(changes) {
  var preview = el('folder-preview');
  var key = JSON.stringify(changes);
  if (preview.dataset.key !== key) {
    preview.dataset.key = key;
    preview.textContent = '';
    if (changes.length) {
      var head = document.createElement('p');
      var strong = document.createElement('strong');
      strong.textContent = 'Change ' + changes.length +
          (changes.length === 1 ? ' setting' : ' settings') +
          ' to match the folder?';
      head.append(strong);
      var list = document.createElement('ul');
      changes.forEach(function(c) {
        var item = document.createElement('li');
        item.textContent = c.label + ': ' + c.from + ' to ' + c.to +
            (c.weakens ? ' (less protection)' : '');
        if (c.weakens) { item.className = 'weakens'; }
        list.append(item);
      });
      var actions = document.createElement('div');
      actions.className = 'actions';
      var apply = document.createElement('button');
      apply.type = 'button';
      apply.className = 'secondary';
      apply.id = 'folder-apply';
      apply.textContent = 'Change them';
      apply.addEventListener('click', function() {
        // The rest of the page follows what was just applied, filter
        // rules box included.
        filtersLoaded = false;
        chrome.send('applyFolderSettings', []);
      });
      actions.append(apply, folderButton('folder-skip', 'Leave them',
                                         'skipFolderSettings'));
      preview.append(head, list, actions);
      apply.focus();
    }
  }
  preview.hidden = !changes.length;
}

function showFolder(s) {
  folderState = s;
  var box = el('folder-copy-box');
  if (!box) { return; }
  if (!box.firstChild) { buildFolder(box); }
  var changes = s.changes || [];
  var check = el('folder-copy');
  check.checked = !!s.on;
  check.disabled = !s.available;
  var line = el('folder-copy-line');
  if (!s.available) {
    line.textContent = 'Not available in a private window.';
  } else if (!s.on) {
    line.textContent = 'Off. Saves your bookmarks and settings in a folder ' +
        'you choose. Your cloud app moves them. This browser sends nothing.';
  } else {
    line.textContent = s.dir;
  }
  var parts = [];
  if (s.error) {
    parts.push(s.error);
  } else {
    if (s.loading) { parts.push('Loading from the folder.'); }
    if (s.message) { parts.push(s.message); }
    if (s.waiting && !changes.length) {
      parts.push('This folder already has a copy. Load it, or save this ' +
                 'browser over it.');
    }
    if (s.on && s.savedAt) {
      parts.push('Last saved at ' + new Date(s.savedAt).toLocaleTimeString(
          [], {hour: '2-digit', minute: '2-digit'}) + '.');
    }
  }
  el('folder-copy-status').textContent = parts.join(' ');
  el('folder-load').hidden = !s.on;
  el('folder-load').disabled = !!s.loading;
  el('folder-change').hidden = !s.on;
  el('folder-save-over').hidden = !(s.waiting && !changes.length);
  showFolderPreview(changes);
}

// "Encrypted folder sync", right beside legacy Folder Copy under Folders
// and cloud. Built once and updated in place so typing a passphrase never
// loses focus or gets wiped by background status refreshes.
var folderSyncState = null;
var syncWipeDismissedKey = '';

function clearSyncUnlockInput() {
  var input = el('folder-sync-passphrase');
  if (input) { input.value = ''; }
}

function clearSyncRotateInputs() {
  ['folder-sync-new-passphrase', 'folder-sync-confirm-passphrase'].forEach(
      function(id) {
    var input = el(id);
    if (input) { input.value = ''; }
  });
}

function clearSyncPassphraseInputs() {
  clearSyncUnlockInput();
  clearSyncRotateInputs();
}

function syncBadgeClass(state, syncing, available) {
  if (!available) { return 'state-value warn'; }
  if (syncing) { return 'state-value loading'; }
  if (state === 'wrong_passphrase' || state === 'blocked_accidental_wipe' ||
      state === 'io_error') {
    return 'state-value warn';
  }
  if (state === 'synced' || state === 'merged_remote_changes' ||
      state === 'recovered_from_backup') {
    return 'state-value';
  }
  return 'state-value loading';
}

function submitSyncUnlock() {
  var input = el('folder-sync-passphrase');
  var err = el('folder-sync-passphrase-error');
  var pass = input ? input.value : '';
  if (input) { input.value = ''; }
  if (!pass) {
    if (err) { err.textContent = 'Enter your sync passphrase to unlock.'; }
    if (input) { input.focus(); }
    return;
  }
  if (err) { err.textContent = ''; }
  chrome.send('unlockFolderSync', [pass]);
  pass = '';
  say('Unlocking encrypted folder sync.');
}

function submitSyncRotate() {
  var nextInput = el('folder-sync-new-passphrase');
  var confirmInput = el('folder-sync-confirm-passphrase');
  var err = el('folder-sync-rotate-error');
  var nextPass = nextInput ? nextInput.value : '';
  var confirmPass = confirmInput ? confirmInput.value : '';
  clearSyncPassphraseInputs();
  if (!nextPass) {
    if (err) { err.textContent = 'Enter a new sync passphrase.'; }
    if (nextInput) { nextInput.focus(); }
    return;
  }
  if (nextPass !== confirmPass) {
    if (err) { err.textContent = 'The two new passphrases do not match.'; }
    if (nextInput) { nextInput.focus(); }
    return;
  }
  if (err) { err.textContent = ''; }
  el('folder-sync-rotate-panel').hidden = true;
  chrome.send('rotateFolderSyncPassphrase', [nextPass]);
  nextPass = '';
  confirmPass = '';
  say('Updating sync passphrase.');
}

function buildFolderSync(box) {
  var built = appRow('folder-sync', 'Encrypted folder sync', '', ['', ''],
                     true);
  var badge = document.createElement('span');
  badge.id = 'folder-sync-badge';
  badge.className = 'conn-host state-value loading';
  badge.textContent = 'Off';
  built.row.querySelector('strong').append(badge);
  var lines = built.row.querySelectorAll('p');
  lines[0].id = 'folder-sync-line';
  lines[1].id = 'folder-sync-status';
  lines[1].setAttribute('role', 'status');
  built.check.addEventListener('change', function(e) {
    clearSyncPassphraseInputs();
    if (e.target.checked) {
      chrome.send('chooseSyncFolder', []);
    } else {
      chrome.send('disableFolderSync', []);
      say('Encrypted folder sync turned off.');
    }
  });

  var pickBtn = folderButton('folder-sync-pick', 'Pick folder',
                             'chooseSyncFolder');
  var syncNowBtn = folderButton('folder-sync-now', 'Sync now', 'syncFolderNow');
  var lockBtn = document.createElement('button');
  lockBtn.type = 'button';
  lockBtn.className = 'text-button app-remove';
  lockBtn.id = 'folder-sync-lock';
  lockBtn.textContent = 'Lock';
  lockBtn.addEventListener('click', function() {
    clearSyncPassphraseInputs();
    el('folder-sync-rotate-panel').hidden = true;
    chrome.send('lockFolderSync', []);
    say('Encrypted folder sync locked.');
  });
  var changeBtn = folderButton('folder-sync-change', 'Change folder',
                               'chooseSyncFolder');
  built.controls.prepend(pickBtn, syncNowBtn, lockBtn, changeBtn);

  var card = document.createElement('div');
  card.id = 'folder-sync-card';
  card.className = 'sync-card';
  card.hidden = true;

  var head = document.createElement('div');
  head.className = 'sync-card-head';
  var title = document.createElement('strong');
  title.id = 'folder-sync-card-title';
  title.textContent = 'Encrypted vault status';
  var pill = document.createElement('span');
  pill.id = 'folder-sync-state-pill';
  pill.className = 'state-value loading';
  pill.textContent = 'Off';
  head.append(title, pill);

  var counts = document.createElement('p');
  counts.id = 'folder-sync-counts';
  counts.className = 'sync-meta';
  var device = document.createElement('p');
  device.id = 'folder-sync-device';
  device.className = 'sync-meta';

  var unlockPanel = document.createElement('div');
  unlockPanel.id = 'folder-sync-unlock-panel';
  unlockPanel.className = 'sync-field';
  unlockPanel.hidden = true;
  var passLabel = document.createElement('label');
  passLabel.htmlFor = 'folder-sync-passphrase';
  passLabel.textContent = 'Sync passphrase';
  var passHelp = document.createElement('p');
  passHelp.id = 'folder-sync-passphrase-help';
  passHelp.textContent = 'Stays in memory for this session only. Never saved ' +
      'to disk or settings.';
  var passRow = document.createElement('div');
  passRow.className = 'sync-input-row';
  var passInput = document.createElement('input');
  passInput.type = 'password';
  passInput.id = 'folder-sync-passphrase';
  passInput.className = 'sync-input';
  passInput.autocomplete = 'off';
  passInput.spellcheck = false;
  passInput.placeholder = 'Enter sync passphrase';
  passInput.setAttribute('aria-describedby', 'folder-sync-passphrase-help');
  passInput.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitSyncUnlock();
    }
  });
  var unlockBtn = document.createElement('button');
  unlockBtn.type = 'button';
  unlockBtn.id = 'folder-sync-unlock-btn';
  unlockBtn.className = 'primary';
  unlockBtn.textContent = 'Unlock and sync';
  unlockBtn.addEventListener('click', submitSyncUnlock);
  passRow.append(passInput, unlockBtn);
  var passErr = document.createElement('p');
  passErr.id = 'folder-sync-passphrase-error';
  passErr.className = 'sync-error';
  passErr.setAttribute('role', 'status');
  unlockPanel.append(passLabel, passHelp, passRow, passErr);

  var wipePanel = document.createElement('div');
  wipePanel.id = 'folder-sync-wipe-panel';
  wipePanel.className = 'information warning-note sync-wipe';
  wipePanel.setAttribute('role', 'alertdialog');
  wipePanel.setAttribute('aria-labelledby', 'folder-sync-wipe-text');
  wipePanel.hidden = true;
  var wipeText = document.createElement('p');
  wipeText.id = 'folder-sync-wipe-text';
  var wipeActions = document.createElement('div');
  wipeActions.className = 'actions';
  var wipeCancel = document.createElement('button');
  wipeCancel.type = 'button';
  wipeCancel.id = 'folder-sync-wipe-cancel';
  wipeCancel.className = 'primary';
  wipeCancel.textContent = 'Keep local data';
  wipeCancel.addEventListener('click', function() {
    if (folderSyncState) {
      syncWipeDismissedKey = String(folderSyncState.syncCount || 0) + ':' +
          String(folderSyncState.lastRemoteHash || '');
    }
    wipePanel.hidden = true;
    say('Remote wipe was not applied. Your local data was kept.');
  });
  var wipeConfirm = document.createElement('button');
  wipeConfirm.type = 'button';
  wipeConfirm.id = 'folder-sync-wipe-confirm';
  wipeConfirm.className = 'secondary';
  wipeConfirm.textContent = 'Apply remote changes';
  wipeConfirm.addEventListener('click', function() {
    chrome.send('confirmFolderSyncWipeOverride', [true]);
    say('Applying remote sync changes.');
  });
  wipeActions.append(wipeCancel, wipeConfirm);
  wipePanel.append(wipeText, wipeActions);

  var actions = document.createElement('div');
  actions.id = 'folder-sync-actions';
  actions.className = 'sync-actions';
  actions.hidden = true;
  var rotateOpen = document.createElement('button');
  rotateOpen.type = 'button';
  rotateOpen.id = 'folder-sync-rotate-open';
  rotateOpen.className = 'secondary';
  rotateOpen.textContent = 'Change passphrase';
  rotateOpen.addEventListener('click', function() {
    var panel = el('folder-sync-rotate-panel');
    panel.hidden = !panel.hidden;
    el('folder-sync-rotate-error').textContent = '';
    clearSyncPassphraseInputs();
    if (!panel.hidden) { el('folder-sync-new-passphrase').focus(); }
  });
  var disableBtn = document.createElement('button');
  disableBtn.type = 'button';
  disableBtn.id = 'folder-sync-disable-btn';
  disableBtn.className = 'text-button app-remove';
  disableBtn.textContent = 'Disable sync';
  disableBtn.addEventListener('click', function() {
    clearSyncPassphraseInputs();
    el('folder-sync-rotate-panel').hidden = true;
    chrome.send('disableFolderSync', []);
    say('Encrypted folder sync turned off.');
  });
  actions.append(rotateOpen, disableBtn);

  var rotatePanel = document.createElement('div');
  rotatePanel.id = 'folder-sync-rotate-panel';
  rotatePanel.className = 'sync-rotate';
  rotatePanel.hidden = true;
  var newField = document.createElement('div');
  newField.className = 'sync-field';
  var newLabel = document.createElement('label');
  newLabel.htmlFor = 'folder-sync-new-passphrase';
  newLabel.textContent = 'New passphrase';
  var newRow = document.createElement('div');
  newRow.className = 'sync-input-row';
  var newInput = document.createElement('input');
  newInput.type = 'password';
  newInput.id = 'folder-sync-new-passphrase';
  newInput.className = 'sync-input';
  newInput.autocomplete = 'off';
  newInput.spellcheck = false;
  newInput.placeholder = 'Enter new passphrase';
  newRow.append(newInput);
  newField.append(newLabel, newRow);

  var confirmField = document.createElement('div');
  confirmField.className = 'sync-field';
  var confirmLabel = document.createElement('label');
  confirmLabel.htmlFor = 'folder-sync-confirm-passphrase';
  confirmLabel.textContent = 'Confirm new passphrase';
  var confirmRow = document.createElement('div');
  confirmRow.className = 'sync-input-row';
  var confirmInput = document.createElement('input');
  confirmInput.type = 'password';
  confirmInput.id = 'folder-sync-confirm-passphrase';
  confirmInput.className = 'sync-input';
  confirmInput.autocomplete = 'off';
  confirmInput.spellcheck = false;
  confirmInput.placeholder = 'Re-enter new passphrase';
  confirmInput.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitSyncRotate();
    }
  });
  confirmRow.append(confirmInput);
  confirmField.append(confirmLabel, confirmRow);

  var rotateErr = document.createElement('p');
  rotateErr.id = 'folder-sync-rotate-error';
  rotateErr.className = 'sync-error';
  rotateErr.setAttribute('role', 'status');
  var rotateActions = document.createElement('div');
  rotateActions.className = 'sync-actions';
  var rotateSubmit = document.createElement('button');
  rotateSubmit.type = 'button';
  rotateSubmit.id = 'folder-sync-rotate-submit';
  rotateSubmit.className = 'primary';
  rotateSubmit.textContent = 'Update passphrase';
  rotateSubmit.addEventListener('click', submitSyncRotate);
  var rotateCancel = document.createElement('button');
  rotateCancel.type = 'button';
  rotateCancel.id = 'folder-sync-rotate-cancel';
  rotateCancel.className = 'secondary';
  rotateCancel.textContent = 'Cancel';
  rotateCancel.addEventListener('click', function() {
    clearSyncPassphraseInputs();
    el('folder-sync-rotate-error').textContent = '';
    rotatePanel.hidden = true;
  });
  rotateActions.append(rotateSubmit, rotateCancel);
  rotatePanel.append(newField, confirmField, rotateErr, rotateActions);

  card.append(head, counts, device, unlockPanel, wipePanel, actions,
              rotatePanel);

  var autoBuilt = appRow(
      'folder-sync-auto', 'Sync automatically while unlocked', '',
      ['Syncs changes after edits and checks the folder periodically. ' +
       'Turn off to sync only when you click Sync now.'],
      true);
  autoBuilt.row.hidden = true;
  autoBuilt.check.addEventListener('change', function(e) {
    chrome.send('setFolderSyncAutoSync', [e.target.checked]);
    say(e.target.checked ? 'Automatic folder sync on.'
                         : 'Automatic folder sync off.');
  });

  box.append(built.row, card, autoBuilt.row);
}

function showFolderSync(s) {
  if (!s) { return; }
  folderSyncState = s;
  var box = el('folder-sync-box');
  if (!box) { return; }
  if (!box.firstChild) { buildFolderSync(box); }

  var available = !!s.available;
  var enabled = available && !!s.enabled;
  var unlocked = enabled && !!s.unlocked;
  var syncing = enabled && !!s.syncing;
  var state = s.state || 'disabled';
  var wrongPass = state === 'wrong_passphrase';
  var wipeBlocked = enabled &&
      (!!s.wipeGuardTriggered || state === 'blocked_accidental_wipe');
  var statusLabel = s.statusLabel || (enabled ? state : 'Off');

  var check = el('folder-sync');
  check.checked = enabled;
  check.disabled = !available;

  var badgeClass = syncBadgeClass(state, syncing, available);
  var badge = el('folder-sync-badge');
  badge.className = 'conn-host ' + badgeClass;
  badge.textContent = available ? statusLabel : 'Unavailable';

  var pill = el('folder-sync-state-pill');
  pill.className = badgeClass;
  pill.textContent = available ? statusLabel : 'Unavailable';

  var line = el('folder-sync-line');
  if (!available) {
    line.textContent = s.message || 'Not available in a private window.';
  } else if (!enabled) {
    line.textContent = 'Off. Encrypts bookmarks, settings and filter rules ' +
        'in a folder you choose so your cloud app can sync devices. This ' +
        'browser sends nothing.';
  } else {
    line.textContent = s.dir || '';
  }

  el('folder-sync-status').textContent = enabled ? (s.message || '') : '';

  el('folder-sync-pick').hidden = !available || enabled;
  el('folder-sync-change').hidden = !enabled;
  el('folder-sync-now').hidden = !(unlocked && !wrongPass);
  el('folder-sync-now').disabled = syncing;
  el('folder-sync-lock').hidden = !unlocked;
  el('folder-sync-lock').disabled = syncing;

  el('folder-sync-card').hidden = !enabled;
  var autoRow = el('folder-sync-auto-row');
  autoRow.hidden = !enabled;
  var autoCheck = el('folder-sync-auto');
  autoCheck.checked = !!s.autoSync;
  autoCheck.disabled = !enabled;

  var countParts = [];
  if (enabled) {
    var bms = Number(s.bookmarksCount || 0);
    var sets = Number(s.settingsCount || 0);
    var rules = Number(s.rulesCount || 0);
    var syncs = Number(s.syncCount || 0);
    var conflicts = Number(s.totalConflictsResolved || 0);
    var tombstones = Number(s.totalTombstonesApplied || 0);
    if (syncs > 0 || unlocked) {
      countParts.push(bms + (bms === 1 ? ' bookmark' : ' bookmarks'));
      countParts.push(sets + (sets === 1 ? ' setting' : ' settings'));
      countParts.push(rules + (rules === 1 ? ' filter rule' : ' filter rules'));
      countParts.push(syncs + (syncs === 1 ? ' sync' : ' syncs'));
    }
    if (conflicts > 0) {
      countParts.push(conflicts + (conflicts === 1 ? ' conflict resolved'
                                                   : ' conflicts resolved'));
    }
    if (tombstones > 0) {
      countParts.push(tombstones + (tombstones === 1 ? ' deletion synced'
                                                     : ' deletions synced'));
    }
    if (s.recoveredFromBackup) {
      countParts.push('Recovered from rolling backup');
    }
  }
  el('folder-sync-counts').textContent = countParts.join(', ');

  var devParts = [];
  if (enabled && s.deviceId) {
    devParts.push('Device ID: ' + s.deviceId);
  }
  if (enabled && s.lastSyncTimeMs && s.lastSyncTimeMs > 0) {
    devParts.push('Last synced ' +
        new Date(s.lastSyncTimeMs).toLocaleTimeString(
            [], {hour: '2-digit', minute: '2-digit'}));
  }
  el('folder-sync-device').textContent = devParts.join('. ') +
      (devParts.length ? '.' : '');

  var showUnlock = enabled && (!unlocked || wrongPass);
  el('folder-sync-unlock-panel').hidden = !showUnlock;
  el('folder-sync-unlock-btn').disabled = syncing;
  if (!showUnlock) {
    el('folder-sync-passphrase-error').textContent = '';
    clearSyncUnlockInput();
  }

  var wipeKey = String(s.syncCount || 0) + ':' + String(s.lastRemoteHash || '');
  var showWipe = wipeBlocked && syncWipeDismissedKey !== wipeKey;
  el('folder-sync-wipe-panel').hidden = !showWipe;
  el('folder-sync-wipe-confirm').disabled = syncing;
  if (showWipe) {
    var localBm = Number(s.localBookmarksCount || 0);
    var mergedBm = Number(s.bookmarksCount || 0);
    el('folder-sync-wipe-text').textContent =
        'Sync paused to protect your data. Remote changes would reduce ' +
        'bookmarks from ' + localBm + ' to ' + mergedBm +
        '. Keep your local data, or apply the remote changes explicitly.';
  } else if (!wipeBlocked) {
    syncWipeDismissedKey = '';
  }

  var showUnlockedActions = unlocked && !wrongPass;
  el('folder-sync-actions').hidden = !showUnlockedActions;
  el('folder-sync-rotate-open').disabled = syncing;
  el('folder-sync-disable-btn').disabled = syncing;
  el('folder-sync-rotate-submit').disabled = syncing;
  if (!showUnlockedActions) {
    el('folder-sync-rotate-panel').hidden = true;
    clearSyncRotateInputs();
  }
}

function showApps(apps, ai, passwords) {
  var box = el('connections-apps');
  var key = JSON.stringify([apps.map(function(a) {
    return [a.id, a.name, a.group, a.line, a.perms, a.canRemove,
            a.riskLevel || '', a.riskLabel || '', a.riskReasons || [],
            !!a.isSideloaded, !!a.hasEscalation];
  }), ai.label, ai.host]);
  // A rebuild drops the focused control; the same one gets focus back.
  var focused = document.activeElement;
  var focusId = focused && box.contains(focused) ? focused.id : '';
  if (box.dataset.key !== key) {
    box.textContent = '';
    box.dataset.key = key;
    var title = document.createElement('h3');
    title.textContent = 'Apps you added';
    var intro = document.createElement('p');
    intro.className = 'muted';
    intro.textContent =
        'Any add-on can reach the internet. Turn off the ones you do not use.';
    box.append(title, intro);
    if (apps.length) {
      var highCount = 0;
      var cautionCount = 0;
      var lowCount = 0;
      apps.forEach(function(a) {
        if (a.riskLevel === 'high') { highCount++; }
        else if (a.riskLevel === 'caution') { cautionCount++; }
        else { lowCount++; }
      });
      var auditSummary = document.createElement('p');
      auditSummary.id = 'apps-audit-summary';
      auditSummary.className = 'apps-audit-summary';
      var parts = [];
      if (highCount) { parts.push(highCount + ' high access'); }
      if (cautionCount) { parts.push(cautionCount + ' caution'); }
      if (lowCount) { parts.push(lowCount + ' low'); }
      auditSummary.textContent =
          'Safety audit: ' + apps.length +
          (apps.length === 1 ? ' add-on' : ' add-ons') +
          ' reviewed (' + parts.join(', ') + ').';
      box.append(auditSummary);
    }
    var addGroup = function(heading, group) {
      var rows = apps.filter(function(a) { return a.group === group; });
      if (!rows.length && group !== 'password' && group !== 'ai' &&
          group !== 'cloud') {
        return;
      }
      var h = document.createElement('h4');
      h.textContent = heading;
      box.append(h);
      rows.forEach(function(app) {
        var lines = [];
        if (app.line) { lines.push(app.line); }
        var reasons = Array.isArray(app.riskReasons) ? app.riskReasons : [];
        reasons.forEach(function(r) { lines.push(r); });
        var perms = Array.isArray(app.perms) ? app.perms : [];
        perms.forEach(function(p) { lines.push(p); });
        var built = appRow('app-' + app.id, app.name, '', lines, true);
        if (app.riskLabel || app.riskLevel) {
          var level = app.riskLevel || 'low';
          var badge = document.createElement('span');
          badge.id = 'app-risk-' + app.id;
          badge.className = 'ext-risk-badge risk-' + level;
          badge.textContent = app.riskLabel ||
              (level === 'high' ? 'High' :
               level === 'caution' ? 'Caution' : 'Low');
          badge.setAttribute('aria-label', 'Safety level: ' + badge.textContent);
          var strongEl = built.row.querySelector('strong');
          if (strongEl) { strongEl.append(badge); }
        }
        if (reasons.length) {
          var pEls = built.row.querySelectorAll('p');
          var reasonOffset = app.line ? 1 : 0;
          for (var ri = 0; ri < reasons.length; ri++) {
            if (pEls[reasonOffset + ri]) {
              pEls[reasonOffset + ri].className = 'ext-risk-reason';
            }
          }
        }
        built.check.addEventListener('change', function(e) {
          chrome.send('setApp', [app.id, e.target.checked]);
        });
        if (app.canRemove) {
          var remove = document.createElement('button');
          remove.type = 'button';
          remove.className = 'text-button app-remove';
          remove.textContent = 'Remove';
          remove.setAttribute('aria-label', 'Remove ' + app.name);
          remove.addEventListener('click', function() {
            chrome.send('removeApp', [app.id]);
          });
          // Before the switch, so every switch ends its row.
          built.controls.prepend(remove);
        }
        box.append(built.row);
      });
    };
    addGroup('Password managers', 'password');
    var saved = appRow('saved-passwords', 'Saved passwords in this browser',
        '', ['Stays on this computer.'], false);
    saved.controls.append(appLink('chrome://password-manager/settings',
                                 'Export'));
    box.append(saved.row);
    var saving = appRow('stop-saving-passwords',
        'Stop this browser offering to save passwords', '', [], true);
    saving.check.addEventListener('change', function(e) {
      chrome.send('setStopSavingPasswords', [e.target.checked]);
    });
    box.append(saving.row);
    addGroup('Folders and cloud', 'cloud');
    var folderBox = document.createElement('div');
    folderBox.id = 'folder-copy-box';
    box.append(folderBox);
    var folderSyncBox = document.createElement('div');
    folderSyncBox.id = 'folder-sync-box';
    box.append(folderSyncBox);
    addGroup('AI', 'ai');
    var aiBuilt = appRow('ai-assistant', 'AI assistant', ai.host,
        [ai.label], true);
    aiBuilt.controls.prepend(appLink('chrome://boring-ai',
                                     ai.on ? 'Change' : 'Set up'));
    aiBuilt.check.addEventListener('change', function(e) {
      if (!e.target.checked) {
        chrome.send('setAiOff', []);
        say('AI assistant off.');
      }
    });
    box.append(aiBuilt.row);
    addGroup('Other add-ons', 'other');
    if (!apps.length) {
      var empty = document.createElement('p');
      empty.id = 'apps-empty';
      empty.className = 'muted';
      empty.append('No apps added. ');
      empty.append('To add one, install an add-on from the web store.');
      box.append(empty);
    }
  }
  if (folderState) { showFolder(folderState); }
  if (folderSyncState) { showFolderSync(folderSyncState); }
  apps.forEach(function(app) {
    var check = el('app-' + app.id);
    check.checked = app.on;
    check.disabled = !app.canSwitch;
  });
  el('stop-saving-passwords-row').hidden = !passwords.show;
  el('stop-saving-passwords').checked = passwords.stopped;
  el('stop-saving-passwords').disabled = !passwords.canChange;
  var aiCheck = el('ai-assistant');
  aiCheck.checked = ai.on;
  aiCheck.disabled = !ai.canTurnOff;
  if (focusId && !box.contains(document.activeElement)) {
    // The AI switch is unusable once it is off: go to Set up instead.
    var back = el(focusId);
    if (back && back.disabled && focusId === 'ai-assistant') {
      back = box.querySelector('#ai-assistant-row a');
    }
    if (back && !back.disabled) { back.focus(); }
  }
}

// "Apps on this computer": programs registered to talk to this browser's
// add-ons. Each is blocked until its switch is on. Rebuilt only when the
// rows change, so a click keeps focus.
function showHosts(hosts) {
  var box = el('connections-hosts');
  var key = JSON.stringify(hosts.map(function(h) {
    return [h.name, h.title, h.app, h.addons, h.managed];
  }));
  var focused = document.activeElement;
  var focusId = focused && box.contains(focused) ? focused.id : '';
  if (box.dataset.key !== key) {
    box.textContent = '';
    box.dataset.key = key;
    var title = document.createElement('h4');
    title.textContent = 'Apps on this computer';
    var intro = document.createElement('p');
    intro.className = 'muted';
    intro.textContent = hosts.length ?
        'Add-ons cannot talk to these until you switch them on.' :
        'No app on this computer is linked to the browser.';
    intro.id = 'hosts-intro';
    box.append(title, intro);
    hosts.forEach(function(host) {
      var lines = [
        host.addons.length ?
            'Add-ons that can use it: ' + host.addons.join(', ') + '.' :
            'No add-on you installed can use it.',
        'Runs ' + host.app, ''];
      var built = appRow('host-' + host.name, host.title,
          host.title === host.name ? '' : host.name, lines, true);
      built.row.querySelectorAll('p')[2].id = 'host-' + host.name + '-state';
      built.check.addEventListener('change', function(e) {
        chrome.send('setNativeHost', [host.name, e.target.checked]);
        say(host.title + (e.target.checked ? ' on.' : ' blocked.'));
      });
      box.append(built.row);
    });
  }
  hosts.forEach(function(host) {
    var check = el('host-' + host.name);
    check.checked = host.on;
    check.disabled = !host.canSwitch;
    el('host-' + host.name + '-state').textContent = host.managed ?
        (host.on ? 'Allowed by your organisation.' :
                   'Blocked by your organisation.') :
        (host.on ? 'On.' : 'Blocked until you switch it on.');
  });
  if (focusId && !box.contains(document.activeElement)) {
    var back = el(focusId);
    if (back) { back.focus(); }
  }
}

// One real checkbox per regional list this build ships. Rebuilt only
// when the set of lists changes, so a click does not lose focus.
function showRegional(lists, chosen) {
  var box = el('regional-lists');
  el('regional').hidden = lists.length === 0;
  var ids = lists.map(function(l) { return l.id; }).join();
  if (box.dataset.ids !== ids) {
    box.textContent = '';
    box.dataset.ids = ids;
    lists.forEach(function(list) {
      var row = document.createElement('label');
      row.className = 'check-row';
      var check = document.createElement('input');
      check.type = 'checkbox';
      check.id = 'regional-' + list.id;
      check.dataset.id = list.id;
      check.addEventListener('change', function(e) {
        chrome.send('setRegionalList', [list.id, e.target.checked]);
        say(list.title + (e.target.checked ? ' on.' : ' off.'));
      });
      var name = document.createElement('span');
      name.textContent = list.title;
      row.append(check, name);
      box.append(row);
    });
  }
  box.querySelectorAll('input').forEach(function(check) {
    check.checked = chosen.indexOf(check.dataset.id) !== -1;
  });
}

function showLevel(level, managed) {
  var std = el('level-standard');
  var agg = el('level-aggressive');
  var choice = el('level-choice');
  if (std) { std.checked = level !== 1; }
  if (agg) { agg.checked = level === 1; }
  if (typeof managed === 'boolean') {
    if (std) { std.disabled = managed; }
    if (agg) { agg.disabled = managed; }
    if (choice) { choice.disabled = managed; }
  }
}

// The box is filled from the profile once, and again after a save, so
// a refresh of the rest of the page never overwrites typing.
var filtersLoaded = false;

function showFilterProblems(problems) {
  var list = el('filter-problems-list');
  list.textContent = '';
  problems.forEach(function(problem) {
    var item = document.createElement('li');
    var rule = document.createElement('code');
    rule.textContent = problem.rule;
    item.append('Line ' + problem.line + ': ', rule,
                problem.error ? ' (' + problem.error + ')' : '');
    list.append(item);
  });
  el('filter-problems').hidden = problems.length === 0;
  el('my-filters-status').textContent = problems.length === 0 ? 'Saved.' :
      problems.length === 1 ? 'Saved. 1 line not used.' :
      'Saved. ' + problems.length + ' lines not used.';
}

var MEMORY_TIMEOUT_PRESETS = [15, 30, 60, 120, 240];

function clampTimeoutMinutes(val, minVal, maxVal) {
  var n = Math.round(Number(val));
  if (!isFinite(n)) { return 120; }
  if (n < minVal) { return minVal; }
  if (n > maxVal) { return maxVal; }
  return n;
}

function buildMemoryTimeout(box) {
  var card = document.createElement('div');
  card.id = 'memory-timeout-card';
  card.className = 'timeout-card';

  var head = document.createElement('div');
  head.className = 'comfort-card-head';
  var title = document.createElement('strong');
  title.id = 'memory-timeout-title';
  title.textContent = t('protection.memory_timeout_label',
                        'Idle tab sleep timeout (minutes)');
  var badge = document.createElement('span');
  badge.id = 'memory-timeout-value';
  badge.className = 'state-value';
  badge.textContent = '120 min';
  head.append(title, badge);

  var presets = document.createElement('div');
  presets.id = 'memory-timeout-presets';
  presets.className = 'timeout-presets';
  presets.setAttribute('role', 'group');
  presets.setAttribute('aria-label', 'Idle tab sleep presets');
  MEMORY_TIMEOUT_PRESETS.forEach(function(mins) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.id = 'memory-timeout-preset-' + mins;
    btn.className = 'timeout-preset-btn';
    btn.dataset.minutes = String(mins);
    btn.setAttribute('aria-pressed', 'false');
    btn.textContent = mins >= 60 ? (mins / 60) + ' h' : mins + ' min';
    btn.addEventListener('click', function() {
      chrome.send('setMemorySaverDiscardMinutes', [mins]);
      say('Idle tab sleep timeout set to ' + mins + ' minutes.');
    });
    presets.append(btn);
  });

  var customRow = document.createElement('div');
  customRow.className = 'timeout-custom-row';
  var label = document.createElement('label');
  label.htmlFor = 'memory-timeout-input';
  label.className = 'comfort-meta';
  label.textContent = 'Custom (5 to 720 min):';
  var input = document.createElement('input');
  input.type = 'number';
  input.id = 'memory-timeout-input';
  input.className = 'timeout-input';
  input.setAttribute('min', '5');
  input.setAttribute('max', '720');
  input.setAttribute('step', '5');
  input.value = '120';
  var applyBtn = document.createElement('button');
  applyBtn.type = 'button';
  applyBtn.id = 'memory-timeout-apply';
  applyBtn.className = 'secondary';
  applyBtn.textContent = t('protection.memory_timeout_apply', 'Apply');

  var submitTimeout = function() {
    var minVal = Number(input.getAttribute('min')) || 5;
    var maxVal = Number(input.getAttribute('max')) || 720;
    var clamped = clampTimeoutMinutes(input.value, minVal, maxVal);
    input.value = String(clamped);
    chrome.send('setMemorySaverDiscardMinutes', [clamped]);
    say('Idle tab sleep timeout set to ' + clamped + ' minutes.');
  };
  applyBtn.addEventListener('click', submitTimeout);
  input.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitTimeout();
    }
  });
  customRow.append(label, input, applyBtn);

  var note = document.createElement('p');
  note.id = 'memory-timeout-note';
  note.className = 'comfort-meta';
  note.setAttribute('role', 'status');

  card.append(head, presets, customRow, note);
  box.append(card);
}

function showMemoryTimeout(m) {
  var box = el('memory-timeout-box');
  if (!box || !m) { return; }
  if (!box.firstChild) { buildMemoryTimeout(box); }

  var minVal = Number(m.minDiscardMinutes || 5);
  var maxVal = Number(m.maxDiscardMinutes || 720);
  var current = clampTimeoutMinutes(
      m.discardTimeoutMinutes !== undefined ? m.discardTimeoutMinutes : 120,
      minVal, maxVal);
  var disabled = !m.available || !!m.managed || !!m.discardTimeoutManaged ||
      !m.on || !!m.isOffTheRecord;

  el('memory-timeout-value').textContent = current + ' min';
  var input = el('memory-timeout-input');
  input.setAttribute('min', String(minVal));
  input.setAttribute('max', String(maxVal));
  input.value = String(current);
  input.disabled = disabled;
  el('memory-timeout-apply').disabled = disabled;

  MEMORY_TIMEOUT_PRESETS.forEach(function(mins) {
    var btn = el('memory-timeout-preset-' + mins);
    if (!btn) { return; }
    btn.disabled = disabled;
    btn.setAttribute('aria-pressed', mins === current ? 'true' : 'false');
  });

  var note = el('memory-timeout-note');
  if (m.managed || m.discardTimeoutManaged) {
    note.textContent = 'Set by your organisation.';
  } else if (m.isOffTheRecord) {
    note.textContent = 'Change this in a normal window.';
  } else if (!m.on) {
    note.textContent = 'Turn on Memory Saver above to adjust idle timeout.';
  } else {
    note.textContent =
        'Inactive background tabs sleep after ' + current + ' minutes.';
  }
}

function showMemory(m) {
  var on = el('memory-saver');
  on.checked = m.on;
  on.disabled = !m.available || m.managed;
  el('memory-saver-desc').textContent = m.managed ?
      'Set by your organisation.' :
      'Tabs you have not used for a while sleep to free memory.';
  var names = ['memory-moderate', 'memory-balanced', 'memory-maximum'];
  names.forEach(function(id, level) {
    el(id).checked = m.level === level;
  });
  el('memory-level').disabled = !m.available || m.managed || !m.on;
  showMemoryTimeout(m);
}

// Sites whose tabs never sleep, each with a Remove button. Rebuilt from
// the profile's own list every time.
function showNeverSleep(sites) {
  var list = el('never-sleep');
  list.textContent = '';
  el('never-sleep-state').textContent = sites.length === 0 ? 'None' :
      sites.length === 1 ? '1 site' : sites.length + ' sites';
  sites.forEach(function(site) {
    var item = document.createElement('li');
    var name = document.createElement('span');
    name.textContent = site;
    var remove = document.createElement('button');
    remove.className = 'secondary';
    remove.textContent = 'Remove';
    remove.setAttribute('aria-label', 'Remove ' + site);
    remove.dataset.site = site;
    remove.addEventListener('click', function() {
      chrome.send('setNeverSleep', [site, false]);
      say(site + ' can sleep again.');
    });
    item.append(name, remove);
    list.append(item);
  });
}

function gpuPillStateClass(stateId, isGraphite) {
  if (stateId === 'enabled') { return 'gpu-pill-state'; }
  if (stateId === 'blocklisted' || stateId === 'unavailable') {
    return 'gpu-pill-state warn';
  }
  if (stateId === 'disabled') {
    return isGraphite ? 'gpu-pill-state muted-state' : 'gpu-pill-state warn';
  }
  if (stateId === 'software') { return 'gpu-pill-state warn'; }
  return 'gpu-pill-state muted-state';
}

function showGpuDiagnostics(gpu) {
  var box = el('gpu-diagnostics-box');
  if (!box || !gpu) { return; }
  box.textContent = '';

  var card = document.createElement('div');
  card.id = 'gpu-diagnostics-card';
  card.className = 'health-card' + (gpu.warning ? ' warn-card' : '');

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Graphics acceleration';
  var badge = document.createElement('span');
  badge.id = 'gpu-diagnostics-badge';
  badge.className = 'state-value' +
      (!gpu.available ? ' loading' : (gpu.warning ? ' warn' : ''));
  badge.textContent = gpu.badgeLabel || 'Unknown';
  head.append(title, badge);

  var summary = document.createElement('p');
  summary.id = 'gpu-diagnostics-summary';
  summary.className = 'health-note';
  summary.textContent = gpu.summary || '';

  var guidance = document.createElement('p');
  guidance.id = 'gpu-diagnostics-guidance';
  guidance.className = 'health-note';
  guidance.textContent = gpu.guidance || '';

  var meta = document.createElement('p');
  meta.id = 'gpu-diagnostics-meta';
  meta.className = 'health-note';
  var metaParts = [];
  if (gpu.adapterSummary) { metaParts.push('Adapter: ' + gpu.adapterSummary); }
  if (gpu.skiaBackend) { metaParts.push('Skia backend: ' + gpu.skiaBackend); }
  meta.textContent = metaParts.join(' | ');

  card.append(head, summary, guidance, meta);

  var features = gpu.features || {};
  var pillDefs = [
    ['canvas2d', 'Canvas 2D', features.canvas2d, false],
    ['webgl', 'WebGL', features.webgl, false],
    ['webgl2', 'WebGL 2', features.webgl2, false],
    ['video-decode', 'Video decode', features.videoDecode, false],
    ['raster', 'GPU raster', features.rasterization, false],
    ['skia-graphite', 'SkiaGraphite', features.skiaGraphite, true],
  ];
  var pills = document.createElement('div');
  pills.id = 'gpu-feature-pills';
  pills.className = 'gpu-pills';
  pills.setAttribute('role', 'list');
  pills.setAttribute('aria-label', 'Graphics feature status');
  pillDefs.forEach(function(def) {
    var entry = def[2] || {};
    var pill = document.createElement('span');
    pill.id = 'gpu-pill-' + def[0];
    pill.className = 'gpu-pill';
    pill.setAttribute('role', 'listitem');
    var nameSpan = document.createElement('span');
    nameSpan.textContent = def[1] + ':';
    var valSpan = document.createElement('span');
    valSpan.className = gpuPillStateClass(entry.state || 'unknown', def[3]);
    valSpan.textContent = entry.label || 'Unknown';
    pill.append(nameSpan, valSpan);
    pills.append(pill);
  });
  card.append(pills);

  var toggleRow = document.createElement('label');
  toggleRow.className = 'setting-row';
  toggleRow.id = 'gpu-hw-accel-row';
  toggleRow.htmlFor = 'gpu-hw-accel';
  var toggleText = document.createElement('span');
  var toggleTitle = document.createElement('strong');
  toggleTitle.textContent = 'Use graphics acceleration when available';
  var toggleDesc = document.createElement('p');
  toggleDesc.id = 'gpu-hw-accel-desc';
  if (gpu.hardwareAccelerationManaged) {
    toggleDesc.textContent = 'Set by your organisation.';
  } else if (gpu.isOffTheRecord) {
    toggleDesc.textContent = 'Change this in a normal window.';
  } else {
    toggleDesc.textContent =
        'Uses your graphics card for smoother scrolling, video decoding, ' +
        'and 3D WebGL. Turn off if you see flickering or blank pages.';
  }
  toggleText.append(toggleTitle, toggleDesc);

  var toggle = document.createElement('input');
  toggle.type = 'checkbox';
  toggle.className = 'switch';
  toggle.id = 'gpu-hw-accel';
  toggle.checked = !!gpu.hardwareAccelerationPrefEnabled;
  toggle.disabled = !gpu.canChange;
  toggle.addEventListener('change', function(e) {
    chrome.send('setHardwareAcceleration', [e.target.checked]);
    say(e.target.checked ?
        'Hardware acceleration will turn on after you restart Boring Browser.' :
        'Hardware acceleration will turn off after you restart Boring Browser.');
  });
  toggleRow.append(toggleText, toggle);
  card.append(toggleRow);

  if (gpu.restartRequired) {
    var restartNote = document.createElement('p');
    restartNote.id = 'gpu-restart-note';
    restartNote.className = 'gpu-restart-note';
    restartNote.setAttribute('role', 'status');
    restartNote.textContent =
        'Restart Boring Browser for this hardware acceleration change to ' +
        'take effect.';
    card.append(restartNote);
  }

  var actions = document.createElement('div');
  actions.className = 'actions';
  var refreshBtn = document.createElement('button');
  refreshBtn.type = 'button';
  refreshBtn.id = 'gpu-refresh-btn';
  refreshBtn.className = 'secondary';
  refreshBtn.textContent = 'Refresh graphics status';
  refreshBtn.addEventListener('click', function() {
    chrome.send('refreshGpuDiagnostics', []);
    say('Refreshing graphics status.');
  });
  actions.append(refreshBtn);
  card.append(actions);

  box.append(card);
}

// Reading comfort & accessibility presets and controls. Built once and updated
// in place so keyboard focus and pointer drag never reset on pref updates.
var DEFAULT_COMFORT_PRESETS = [
  {
    id: 'standard',
    label: 'Standard',
    description: 'Default zoom, font size, motion, and page styling.',
  },
  {
    id: 'large_print',
    label: 'Large Print',
    description: '125% zoom, 16px minimum text size, always-visible focus ' +
        'rings, and underlined links.',
  },
  {
    id: 'calm_motion',
    label: 'Calm Motion',
    description: 'Reduces page animations and keeps keyboard focus rings ' +
        'clearly visible.',
  },
  {
    id: 'high_contrast_focus',
    label: 'High-Contrast Focus',
    description: '125% zoom, high-visibility focus rings, underlined links, ' +
        'and reduced motion.',
  },
];

function clampComfortInt(value, minVal, maxVal, fallback) {
  var n = Math.round(Number(value));
  if (!isFinite(n)) { return fallback; }
  if (n < minVal) { return minVal; }
  if (n > maxVal) { return maxVal; }
  return n;
}

function formatMinFontSize(px) {
  return px <= 0 ? 'Off (0 px)' : px + ' px';
}

function buildComfortSwitchRow(id, titleText, descText, message, onSay, offSay) {
  var label = document.createElement('label');
  label.className = 'setting-row';
  label.id = id + '-row';
  label.htmlFor = id;
  var text = document.createElement('span');
  var strong = document.createElement('strong');
  strong.textContent = titleText;
  var p = document.createElement('p');
  p.textContent = descText;
  text.append(strong, p);
  var check = document.createElement('input');
  check.type = 'checkbox';
  check.className = 'switch';
  check.id = id;
  check.addEventListener('change', function(e) {
    chrome.send(message, [e.target.checked]);
    say(e.target.checked ? onSay : offSay);
  });
  label.append(text, check);
  return label;
}

function buildReadingComfort(box, presets) {
  var catalog = (presets && presets.length) ? presets : DEFAULT_COMFORT_PRESETS;

  var card = document.createElement('div');
  card.id = 'reading-comfort-card';
  card.className = 'comfort-card';

  var head = document.createElement('div');
  head.className = 'comfort-card-head';
  var cardTitle = document.createElement('strong');
  cardTitle.id = 'reading-comfort-card-title';
  cardTitle.textContent = 'Comfort preset';
  var badge = document.createElement('span');
  badge.id = 'reading-comfort-badge';
  badge.className = 'state-value';
  badge.textContent = 'Standard';
  head.append(cardTitle, badge);

  var desc = document.createElement('p');
  desc.id = 'reading-comfort-desc';
  desc.className = 'comfort-meta';

  var presetGrid = document.createElement('div');
  presetGrid.id = 'reading-comfort-presets';
  presetGrid.className = 'comfort-presets';
  presetGrid.setAttribute('role', 'group');
  presetGrid.setAttribute('aria-label', 'Reading comfort presets');

  catalog.forEach(function(item) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'comfort-preset-btn';
    btn.id = 'comfort-preset-' + item.id;
    btn.dataset.preset = item.id;
    btn.setAttribute('aria-pressed', 'false');
    var name = document.createElement('strong');
    name.id = 'comfort-preset-label-' + item.id;
    name.textContent = item.label;
    var sub = document.createElement('span');
    sub.id = 'comfort-preset-desc-' + item.id;
    sub.className = 'comfort-preset-sub';
    sub.textContent = item.description;
    btn.append(name, sub);
    btn.addEventListener('click', function() {
      chrome.send('applyReadingComfortPreset', [item.id]);
      say(item.label + ' reading comfort preset selected.');
    });
    presetGrid.append(btn);
  });

  var actions = document.createElement('div');
  actions.className = 'comfort-actions';
  var statusLine = document.createElement('p');
  statusLine.id = 'reading-comfort-status';
  statusLine.className = 'comfort-meta';
  statusLine.setAttribute('role', 'status');
  var resetBtn = document.createElement('button');
  resetBtn.type = 'button';
  resetBtn.id = 'reading-comfort-reset';
  resetBtn.className = 'text-button app-remove';
  resetBtn.textContent = 'Reset to standard';
  resetBtn.addEventListener('click', function() {
    chrome.send('resetReadingComfort', []);
    say('Reading comfort reset to Standard.');
  });
  actions.append(statusLine, resetBtn);

  card.append(head, desc, presetGrid, actions);

  var zoomRow = document.createElement('div');
  zoomRow.className = 'setting-row';
  zoomRow.id = 'reading-comfort-zoom-row';
  var zoomText = document.createElement('span');
  var zoomLabel = document.createElement('label');
  zoomLabel.htmlFor = 'reading-comfort-zoom';
  var zoomStrong = document.createElement('strong');
  zoomStrong.textContent = 'Default page zoom';
  zoomLabel.append(zoomStrong);
  var zoomHelp = document.createElement('p');
  zoomHelp.id = 'reading-comfort-zoom-desc';
  zoomHelp.textContent = 'Zoom applied to web pages without a site-specific ' +
      'override (50% to 300%).';
  zoomText.append(zoomLabel, zoomHelp);
  var zoomWrap = document.createElement('span');
  zoomWrap.className = 'comfort-range-wrap';
  var zoomInput = document.createElement('input');
  zoomInput.type = 'range';
  zoomInput.id = 'reading-comfort-zoom';
  zoomInput.className = 'comfort-range';
  zoomInput.setAttribute('min', '50');
  zoomInput.setAttribute('max', '300');
  zoomInput.setAttribute('step', '5');
  zoomInput.value = '100';
  zoomInput.setAttribute('aria-describedby', 'reading-comfort-zoom-desc');
  var zoomVal = document.createElement('span');
  zoomVal.id = 'reading-comfort-zoom-value';
  zoomVal.className = 'comfort-readout';
  zoomVal.textContent = '100%';
  zoomInput.addEventListener('input', function(e) {
    var clamped = clampComfortInt(e.target.value, 50, 300, 100);
    zoomVal.textContent = clamped + '%';
  });
  zoomInput.addEventListener('change', function(e) {
    var clamped = clampComfortInt(e.target.value, 50, 300, 100);
    e.target.value = String(clamped);
    zoomVal.textContent = clamped + '%';
    chrome.send('setReadingComfortZoom', [clamped]);
    say('Default page zoom set to ' + clamped + '%.');
  });
  zoomWrap.append(zoomInput, zoomVal);
  zoomRow.append(zoomText, zoomWrap);

  var fontRow = document.createElement('div');
  fontRow.className = 'setting-row';
  fontRow.id = 'reading-comfort-min-font-row';
  var fontText = document.createElement('span');
  var fontLabel = document.createElement('label');
  fontLabel.htmlFor = 'reading-comfort-min-font';
  var fontStrong = document.createElement('strong');
  fontStrong.textContent = 'Minimum font size';
  fontLabel.append(fontStrong);
  var fontHelp = document.createElement('p');
  fontHelp.id = 'reading-comfort-min-font-desc';
  fontHelp.textContent = 'Smallest body text size allowed on web pages ' +
      '(0 px to 24 px). Set to 0 px to keep each site as designed.';
  fontText.append(fontLabel, fontHelp);
  var fontWrap = document.createElement('span');
  fontWrap.className = 'comfort-range-wrap';
  var fontInput = document.createElement('input');
  fontInput.type = 'range';
  fontInput.id = 'reading-comfort-min-font';
  fontInput.className = 'comfort-range';
  fontInput.setAttribute('min', '0');
  fontInput.setAttribute('max', '24');
  fontInput.setAttribute('step', '1');
  fontInput.value = '0';
  fontInput.setAttribute('aria-describedby', 'reading-comfort-min-font-desc');
  var fontVal = document.createElement('span');
  fontVal.id = 'reading-comfort-min-font-value';
  fontVal.className = 'comfort-readout';
  fontVal.textContent = 'Off (0 px)';
  fontInput.addEventListener('input', function(e) {
    var clamped = clampComfortInt(e.target.value, 0, 24, 0);
    fontVal.textContent = formatMinFontSize(clamped);
  });
  fontInput.addEventListener('change', function(e) {
    var clamped = clampComfortInt(e.target.value, 0, 24, 0);
    e.target.value = String(clamped);
    fontVal.textContent = formatMinFontSize(clamped);
    chrome.send('setReadingComfortMinFontSize', [clamped]);
    say(clamped === 0 ? 'Minimum font size off.'
                      : 'Minimum font size set to ' + clamped + ' px.');
  });
  fontWrap.append(fontInput, fontVal);
  fontRow.append(fontText, fontWrap);

  var focusRow = buildComfortSwitchRow(
      'reading-comfort-focus-ring',
      'Always show focus ring',
      'Draws a clear high-visibility outline around the link, button, or ' +
          'field that has keyboard focus.',
      'setReadingComfortFocusRing',
      'Always show focus ring on.',
      'Always show focus ring off.');
  var motionRow = buildComfortSwitchRow(
      'reading-comfort-reduce-motion',
      'Reduce motion',
      'Turns down page animations, transitions, and smooth scrolling.',
      'setReadingComfortReduceMotion',
      'Reduce motion on.',
      'Reduce motion off.');
  var linksRow = buildComfortSwitchRow(
      'reading-comfort-underline-links',
      'Underline links',
      'Underlines links on pages so they stand out without relying on color ' +
          'alone.',
      'setReadingComfortUnderlineLinks',
      'Underline links on.',
      'Underline links off.');
  var fontLegibleRow = buildComfortSwitchRow(
      'reading-comfort-legible-font',
      'High-legibility font',
      'Uses an open sans-serif font stack with slightly wider spacing for ' +
          'body text.',
      'setReadingComfortLegibleFont',
      'High-legibility font on.',
      'High-legibility font off.');

  box.append(card, zoomRow, fontRow, focusRow, motionRow, linksRow,
             fontLegibleRow);
}

function showReadingComfort(c) {
  if (!c) { return; }
  var box = el('reading-comfort-box');
  if (!box) { return; }
  if (!box.firstChild) { buildReadingComfort(box, c.presets); }

  var activePreset = c.preset || 'standard';
  var locked = !!c.isOffTheRecord || c.canChange === false;
  var minZoom = clampComfortInt(
      c.minZoomPct !== undefined ? c.minZoomPct : 50, 50, 300, 50);
  var maxZoom = clampComfortInt(
      c.maxZoomPct !== undefined ? c.maxZoomPct : 300, 50, 300, 300);
  var minFontLow = clampComfortInt(
      c.minFontSizePxMin !== undefined ? c.minFontSizePxMin : 0, 0, 24, 0);
  var minFontHigh = clampComfortInt(
      c.minFontSizePxMax !== undefined ? c.minFontSizePxMax : 24, 0, 24, 24);
  var zoom = clampComfortInt(c.defaultZoomPct, minZoom, maxZoom, 100);
  var minFont = clampComfortInt(c.minFontSizePx, minFontLow, minFontHigh, 0);

  el('reading-comfort-badge').textContent = c.presetLabel || 'Standard';
  el('reading-comfort-desc').textContent = c.presetDescription || '';

  var presets = (c.presets && c.presets.length) ? c.presets
                                                : DEFAULT_COMFORT_PRESETS;
  presets.forEach(function(item) {
    var btn = el('comfort-preset-' + item.id);
    if (!btn) { return; }
    var selected = item.id === activePreset;
    btn.setAttribute('aria-pressed', selected ? 'true' : 'false');
    btn.disabled = locked;
    var nameEl = el('comfort-preset-label-' + item.id);
    if (nameEl && item.label) { nameEl.textContent = item.label; }
    var subEl = el('comfort-preset-desc-' + item.id);
    if (subEl && item.description) { subEl.textContent = item.description; }
  });

  var zoomInput = el('reading-comfort-zoom');
  zoomInput.setAttribute('min', String(minZoom));
  zoomInput.setAttribute('max', String(maxZoom));
  zoomInput.value = String(zoom);
  zoomInput.disabled = locked;
  el('reading-comfort-zoom-value').textContent = zoom + '%';

  var fontInput = el('reading-comfort-min-font');
  fontInput.setAttribute('min', String(minFontLow));
  fontInput.setAttribute('max', String(minFontHigh));
  fontInput.value = String(minFont);
  fontInput.disabled = locked;
  el('reading-comfort-min-font-value').textContent = formatMinFontSize(minFont);

  var focusToggle = el('reading-comfort-focus-ring');
  focusToggle.checked = !!c.alwaysShowFocusRing;
  focusToggle.disabled = locked;
  var motionToggle = el('reading-comfort-reduce-motion');
  motionToggle.checked = !!c.forceReducedMotion;
  motionToggle.disabled = locked;
  var linksToggle = el('reading-comfort-underline-links');
  linksToggle.checked = !!c.underlineAllLinks;
  linksToggle.disabled = locked;
  var legibleToggle = el('reading-comfort-legible-font');
  legibleToggle.checked = !!c.highLegibilityFont;
  legibleToggle.disabled = locked;

  var resetBtn = el('reading-comfort-reset');
  resetBtn.disabled = locked || activePreset === 'standard';
  el('reading-comfort-status').textContent = locked
      ? 'Change reading comfort in a normal window.'
      : (c.hasActiveStylesheet ? 'Page comfort stylesheet active.' : '');
}

function clampFloatRange(value, minVal, maxVal, fallback) {
  var n = Number(value);
  if (!isFinite(n)) { return fallback; }
  if (n < minVal) { return minVal; }
  if (n > maxVal) { return maxVal; }
  return Math.round(n * 100) / 100;
}

function buildReaderAppearance(box) {
  var card = document.createElement('div');
  card.id = 'reader-appearance-card';
  card.className = 'comfort-card';

  var head = document.createElement('div');
  head.className = 'comfort-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Reader typography and palette';
  var badge = document.createElement('span');
  badge.id = 'reader-appearance-badge';
  badge.className = 'state-value';
  badge.textContent = 'Auto';
  head.append(title, badge);

  var status = document.createElement('p');
  status.id = 'reader-appearance-status';
  status.className = 'comfort-meta';
  status.setAttribute('role', 'status');

  var resetRow = document.createElement('div');
  resetRow.className = 'comfort-actions';
  var resetBtn = document.createElement('button');
  resetBtn.type = 'button';
  resetBtn.id = 'reader-appearance-reset';
  resetBtn.className = 'text-button app-remove';
  resetBtn.textContent = t('protection.reader_appearance_reset',
                           'Reset Reader defaults');
  resetBtn.addEventListener('click', function() {
    chrome.send('resetReaderAppearance', []);
    say('Resetting Reader Mode defaults.');
  });
  resetRow.append(status, resetBtn);
  card.append(head, resetRow);

  function buildSelectRow(id, labelText, descText, options, fieldKey) {
    var row = document.createElement('div');
    row.className = 'setting-row';
    row.id = id + '-row';
    var text = document.createElement('span');
    var label = document.createElement('label');
    label.htmlFor = id;
    var strong = document.createElement('strong');
    strong.textContent = labelText;
    label.append(strong);
    var p = document.createElement('p');
    p.textContent = descText;
    text.append(label, p);
    var select = document.createElement('select');
    select.id = id;
    select.className = 'reader-select';
    options.forEach(function(opt) {
      var o = document.createElement('option');
      o.value = opt[0];
      o.textContent = opt[1];
      select.append(o);
    });
    select.addEventListener('change', function(e) {
      var patch = {};
      patch[fieldKey] = e.target.value;
      chrome.send('saveReaderAppearance', [patch]);
      say('Updated Reader Mode ' + labelText.toLowerCase() + '.');
    });
    row.append(text, select);
    return row;
  }

  function buildRangeRow(id, labelText, descText, minV, maxV, stepV, formatFn,
                         fieldKey, isFloat) {
    var row = document.createElement('div');
    row.className = 'setting-row';
    row.id = id + '-row';
    var text = document.createElement('span');
    var label = document.createElement('label');
    label.htmlFor = id;
    var strong = document.createElement('strong');
    strong.textContent = labelText;
    label.append(strong);
    var p = document.createElement('p');
    p.textContent = descText;
    text.append(label, p);
    var wrap = document.createElement('span');
    wrap.className = 'comfort-range-wrap';
    var input = document.createElement('input');
    input.type = 'range';
    input.id = id;
    input.className = 'comfort-range';
    input.setAttribute('min', String(minV));
    input.setAttribute('max', String(maxV));
    input.setAttribute('step', String(stepV));
    var out = document.createElement('span');
    out.id = id + '-value';
    out.className = 'comfort-readout';
    input.addEventListener('input', function(e) {
      var v = isFloat ? clampFloatRange(e.target.value, minV, maxV, minV)
                      : clampComfortInt(e.target.value, minV, maxV, minV);
      out.textContent = formatFn(v);
    });
    input.addEventListener('change', function(e) {
      var v = isFloat ? clampFloatRange(e.target.value, minV, maxV, minV)
                      : clampComfortInt(e.target.value, minV, maxV, minV);
      e.target.value = String(v);
      out.textContent = formatFn(v);
      var patch = {};
      patch[fieldKey] = v;
      chrome.send('saveReaderAppearance', [patch]);
      say('Reader Mode ' + labelText.toLowerCase() + ' set to ' +
          formatFn(v) + '.');
    });
    wrap.append(input, out);
    row.append(text, wrap);
    return row;
  }

  var fontRow = buildSelectRow(
      'reader-font-family', 'Font family',
      'Local system font stack used inside Reader Mode.',
      [
        ['serif', 'Serif'],
        ['sans', 'Sans-serif'],
        ['mono', 'Monospace'],
        ['dyslexic_friendly', 'High-legibility sans'],
      ],
      'fontFamily');

  var themeRow = buildSelectRow(
      'reader-theme', 'Color theme',
      'Page surface and ink colors applied in Reader Mode.',
      [
        ['auto', 'Auto'],
        ['light', 'Light'],
        ['sepia', 'Sepia'],
        ['dark', 'Dark'],
        ['high_contrast', 'High contrast'],
      ],
      'theme');

  var sizeRow = buildRangeRow(
      'reader-font-size', 'Text size',
      'Article body font size (14 px to 32 px).',
      14, 32, 1, function(v) { return v + ' px'; }, 'fontSizePx', false);

  var lhRow = buildRangeRow(
      'reader-line-height', 'Line spacing',
      'Space between lines of text (1.3 to 2.2).',
      1.3, 2.2, 0.05, function(v) { return v.toFixed(2); }, 'lineHeight', true);

  var widthRow = buildRangeRow(
      'reader-column-width', 'Column width',
      'Maximum article column width (520 px to 920 px).',
      520, 920, 20, function(v) { return v + ' px'; }, 'columnWidthPx', false);

  var ttsRow = buildRangeRow(
      'reader-tts-rate', 'Read-aloud speed',
      'Local speech rate for Reader Mode (0.6x to 2.0x).',
      0.6, 2.0, 0.1, function(v) { return v.toFixed(1) + 'x'; },
      'ttsRate', true);

  box.append(card, fontRow, themeRow, sizeRow, lhRow, widthRow, ttsRow);
}

function showReaderAppearance(r) {
  var box = el('reader-appearance-box');
  if (!box || !r) { return; }
  if (!box.firstChild) { buildReaderAppearance(box); }

  var disabled = !r.canChange;
  el('reader-appearance-badge').textContent = r.themeLabel || 'Auto';

  var fontSel = el('reader-font-family');
  fontSel.value = r.fontFamily || 'serif';
  fontSel.disabled = disabled;

  var themeSel = el('reader-theme');
  themeSel.value = r.theme || 'auto';
  themeSel.disabled = disabled;

  var sizePx = clampComfortInt(r.fontSizePx, 14, 32, 19);
  var sizeIn = el('reader-font-size');
  sizeIn.value = String(sizePx);
  sizeIn.disabled = disabled;
  el('reader-font-size-value').textContent = sizePx + ' px';

  var lh = clampFloatRange(r.lineHeight, 1.3, 2.2, 1.65);
  var lhIn = el('reader-line-height');
  lhIn.value = String(lh);
  lhIn.disabled = disabled;
  el('reader-line-height-value').textContent = lh.toFixed(2);

  var widthPx = clampComfortInt(r.columnWidthPx, 520, 920, 680);
  var widthIn = el('reader-column-width');
  widthIn.value = String(widthPx);
  widthIn.disabled = disabled;
  el('reader-column-width-value').textContent = widthPx + ' px';

  var tts = clampFloatRange(r.ttsRate, 0.6, 2.0, 1.0);
  var ttsIn = el('reader-tts-rate');
  ttsIn.value = String(tts);
  ttsIn.disabled = disabled;
  el('reader-tts-rate-value').textContent = tts.toFixed(1) + 'x';

  var resetBtn = el('reader-appearance-reset');
  resetBtn.disabled = disabled || !!r.isDefault;

  var status = el('reader-appearance-status');
  if (r.isOffTheRecord) {
    status.textContent = 'Read-only in a private window.';
  } else if (r.newerSchemaVersion) {
    status.textContent =
        'Saved by a newer version of Boring Browser (read-only).';
  } else {
    status.textContent = '';
  }
}

function showReaderAppearanceSaveResult(reply) {
  if (!reply) { return; }
  if (reply.state) { showReaderAppearance(reply.state); }
  var status = el('reader-appearance-status');
  if (status) {
    status.textContent = reply.ok ? 'Saved locally for Reader Mode.'
                                  : (reply.error || 'Could not save.');
  }
}

function buildShortcuts(box) {
  var card = document.createElement('div');
  card.id = 'shortcuts-card';
  card.className = 'comfort-card';

  var head = document.createElement('div');
  head.className = 'comfort-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Boring Browser shortcuts';
  var badge = document.createElement('span');
  badge.id = 'shortcuts-count-badge';
  badge.className = 'state-value';
  badge.textContent = 'Default';
  head.append(title, badge);

  var actions = document.createElement('div');
  actions.className = 'comfort-actions';
  var status = document.createElement('p');
  status.id = 'shortcuts-status';
  status.className = 'shortcut-status';
  status.setAttribute('role', 'status');
  var resetBtn = document.createElement('button');
  resetBtn.type = 'button';
  resetBtn.id = 'shortcuts-reset';
  resetBtn.className = 'text-button app-remove';
  resetBtn.textContent = t('protection.shortcuts_reset', 'Reset to defaults');
  resetBtn.addEventListener('click', function() {
    chrome.send('resetShortcuts', []);
    say('Resetting keyboard shortcuts to defaults.');
  });
  actions.append(status, resetBtn);

  var list = document.createElement('ul');
  list.id = 'shortcuts-list';
  list.className = 'shortcut-list';
  list.setAttribute('aria-label', 'Remappable keyboard shortcuts');

  card.append(head, actions, list);
  box.append(card);
}

function showShortcuts(data) {
  var box = el('shortcuts-box');
  if (!box || !data) { return; }
  if (!box.firstChild) { buildShortcuts(box); }

  var isOtr = !!data.is_off_the_record;
  var actions = data.actions || [];
  var customCount = 0;
  actions.forEach(function(item) {
    if (item && item.customized) { customCount++; }
  });

  el('shortcuts-count-badge').textContent = isOtr ? 'Read-only' :
      (customCount === 0 ? 'Default' :
       customCount === 1 ? '1 custom' : customCount + ' custom');

  var resetBtn = el('shortcuts-reset');
  resetBtn.disabled = isOtr || customCount === 0;

  var status = el('shortcuts-status');
  if (isOtr && !status.textContent) {
    status.className = 'shortcut-status';
    status.textContent =
        'Keyboard shortcuts cannot be changed in a private window.';
  }

  var list = el('shortcuts-list');
  list.textContent = '';
  actions.forEach(function(item) {
    if (!item || !item.action_id) { return; }
    var row = document.createElement('li');
    row.className = 'shortcut-row';

    var meta = document.createElement('div');
    meta.className = 'shortcut-meta';
    var name = document.createElement('strong');
    name.textContent = item.label || item.action_id;
    var sub = document.createElement('p');
    sub.className = 'shortcut-sub';
    var defText = item.default_chord ? ('Default: ' + item.default_chord)
                                     : 'Default: Unbound';
    sub.textContent = (item.category ? (item.category + ' | ') : '') + defText;
    meta.append(name, sub);

    var controls = document.createElement('div');
    controls.className = 'shortcut-controls';

    var input = document.createElement('input');
    input.type = 'text';
    input.id = 'shortcut-input-' + item.action_id;
    input.className = 'shortcut-input';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.value = item.current_chord || '';
    input.placeholder = item.default_chord || 'e.g. Alt+Shift+K';
    input.disabled = isOtr;
    input.setAttribute('aria-label', 'Shortcut for ' +
                       (item.label || item.action_id));

    var saveAction = function() {
      chrome.send('saveShortcut', [item.action_id, (input.value || '').trim()]);
    };
    input.addEventListener('keydown', function(e) {
      if (e.key === 'Enter') {
        e.preventDefault();
        saveAction();
      }
    });

    var saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.id = 'shortcut-save-' + item.action_id;
    saveBtn.className = 'secondary';
    saveBtn.textContent = t('protection.shortcuts_save', 'Save');
    saveBtn.disabled = isOtr;
    saveBtn.addEventListener('click', saveAction);

    controls.append(input, saveBtn);

    if (item.customized) {
      var clearBtn = document.createElement('button');
      clearBtn.type = 'button';
      clearBtn.id = 'shortcut-clear-' + item.action_id;
      clearBtn.className = 'text-button app-remove';
      clearBtn.textContent = 'Default';
      clearBtn.disabled = isOtr;
      clearBtn.addEventListener('click', function() {
        chrome.send('saveShortcut', [item.action_id, '']);
      });
      controls.append(clearBtn);
    }

    row.append(meta, controls);
    list.append(row);
  });
}

function showShortcutSaveResult(reply) {
  if (!reply) { return; }
  if (reply.state) { showShortcuts(reply.state); }
  var status = el('shortcuts-status');
  if (!status) { return; }
  if (reply.ok) {
    status.className = 'shortcut-status';
    status.textContent =
        'Shortcut saved and applied immediately to open windows.';
    say('Keyboard shortcut saved.');
  } else {
    status.className = 'shortcut-status warn';
    status.textContent = reply.error || 'Shortcut could not be saved.';
    say(status.textContent);
  }
}

// WebRTC policy selector, Encrypted DNS (DoH) + ECH status with captive-portal
// Wi-Fi tip, Per-site Fingerprint Shield allowlist, and Local Network Access
// (LAN / router) allowlist. Each container is built once and updated in place,
// and guarded if absent so minimal test harnesses stay unaffected.
function buildWebRtcPolicy(box) {
  var fieldset = document.createElement('fieldset');
  fieldset.className = 'choice';
  fieldset.id = 'webrtc-policy-choice';
  var legend = document.createElement('legend');
  legend.textContent = 'WebRTC call privacy mode';
  fieldset.append(legend);

  var options = [
    {
      id: 'webrtc-policy-default',
      value: 'default_public_interface_only',
      title: 'Recommended (Calls compatible)',
      sub: 'Hides local network IP addresses while keeping Google Meet, Zoom, ' +
          'Microsoft Teams, and Discord calls working.',
      sayText: 'WebRTC set to Recommended (calls compatible).',
    },
    {
      id: 'webrtc-policy-strict',
      value: 'disable_non_proxied_udp',
      title: 'Strict (Proxy-only)',
      sub: 'Blocks non-proxied UDP routes and hides local IP addresses. Some ' +
          'calls may need a relay or fail behind strict networks.',
      sayText: 'WebRTC set to Strict (proxy-only).',
    },
  ];
  options.forEach(function(opt) {
    var row = document.createElement('label');
    row.className = 'choice-option';
    var radio = document.createElement('input');
    radio.type = 'radio';
    radio.name = 'webrtc-policy';
    radio.id = opt.id;
    radio.value = opt.value;
    radio.addEventListener('change', function(e) {
      if (e.target.checked) {
        chrome.send('setWebRtcPolicy', [opt.value]);
        say(opt.sayText);
      }
    });
    var text = document.createElement('span');
    var title = document.createElement('span');
    title.className = 'choice-option-title';
    title.textContent = opt.title;
    var sub = document.createElement('span');
    sub.className = 'choice-option-sub';
    sub.textContent = opt.sub;
    text.append(title, sub);
    row.append(radio, text);
    fieldset.append(row);
  });

  var note = document.createElement('p');
  note.id = 'webrtc-policy-note';
  note.className = 'privacy-meta';
  fieldset.append(note);
  box.append(fieldset);
}

function showWebRtcPolicy(pc) {
  var box = el('webrtc-policy-box');
  if (!box) { return; }
  if (!box.firstChild) { buildWebRtcPolicy(box); }
  var policy = pc.webrtcPolicy || 'default_public_interface_only';
  var strict = policy === 'disable_non_proxied_udp';
  var hidden = strict || policy === 'default_public_interface_only';
  el('webrtc-policy-default').checked = !strict && hidden;
  el('webrtc-policy-strict').checked = strict;
  el('webrtc-policy-choice').disabled = !!pc.webrtcManaged || !pc.webrtcCanChange;
  el('webrtc-policy-note').textContent = pc.webrtcManaged ?
      'Set by your organisation.' :
      (!hidden ? 'Currently set to a custom Chromium WebRTC policy.' : '');
}

var DEFAULT_DOH_PRESETS = [
  {id: 'quad9', label: 'Quad9 Filtered (Default)'},
  {id: 'cloudflare', label: 'Cloudflare (1.1.1.1)'},
  {id: 'mullvad', label: 'Mullvad DNS'},
];

function populateDohProviderSelect(select, presets) {
  if (!select) { return; }
  var list = (Array.isArray(presets) && presets.length) ? presets :
      DEFAULT_DOH_PRESETS;
  var sig = list.map(function(p) { return p.id + ':' + p.label; }).join('|');
  if (select.dataset.sig === sig) { return; }
  select.dataset.sig = sig;
  select.textContent = '';
  list.forEach(function(p) {
    var opt = document.createElement('option');
    opt.value = p.id;
    opt.textContent = p.isDefault && p.label.indexOf('Default') === -1 ?
        (p.label + ' (Default)') : p.label;
    select.append(opt);
  });
  var customOpt = document.createElement('option');
  customOpt.value = 'custom';
  customOpt.textContent = 'NextDNS / Custom HTTPS template';
  select.append(customOpt);
}

var dohSyncPending = false;

function dohRestoreProviderName(pc, resolvedId) {
  if (resolvedId === 'quad9' || (pc && pc.dohIsQuad9)) {
    return 'Quad9';
  }
  if (resolvedId === 'cloudflare') {
    return 'Cloudflare';
  }
  if (resolvedId === 'mullvad') {
    return 'Mullvad';
  }
  if (resolvedId === 'custom') {
    return 'Custom';
  }
  return '';
}

function showDohProviderStatus(text, ok) {
  if (!ok) {
    dohSyncPending = false;
  }
  var status = el('doh-provider-status');
  if (!status) { return; }
  status.className = ok ? 'privacy-meta' : 'privacy-error';
  status.textContent = text || '';
}

function buildDohEch(box) {
  var card = document.createElement('div');
  card.id = 'doh-ech-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Encrypted DNS (DoH) and Encrypted Client Hello (ECH)';
  var badge = document.createElement('span');
  badge.id = 'doh-ech-badge';
  badge.className = 'state-value';
  badge.textContent = 'Quad9 secure';
  head.append(title, badge);

  var server = document.createElement('p');
  server.id = 'doh-ech-server';
  server.className = 'privacy-meta';
  var echLine = document.createElement('p');
  echLine.id = 'doh-ech-status';
  echLine.className = 'privacy-meta';
  var echDetail = document.createElement('p');
  echDetail.id = 'doh-ech-detail';
  echDetail.className = 'privacy-meta';

  var picker = document.createElement('div');
  picker.id = 'doh-provider-picker';
  picker.className = 'doh-picker';

  var selectLabel = document.createElement('label');
  selectLabel.htmlFor = 'doh-provider-select';
  selectLabel.textContent = 'Secure DNS provider';

  var select = document.createElement('select');
  select.id = 'doh-provider-select';
  select.className = 'privacy-select';
  select.setAttribute('aria-label', 'Secure DNS provider');
  populateDohProviderSelect(select, DEFAULT_DOH_PRESETS);

  var customRow = document.createElement('div');
  customRow.id = 'doh-custom-row';
  customRow.className = 'privacy-input-row';
  customRow.hidden = true;

  var customInput = document.createElement('input');
  customInput.type = 'text';
  customInput.id = 'doh-custom-input';
  customInput.className = 'privacy-input';
  customInput.autocomplete = 'off';
  customInput.spellcheck = false;
  customInput.placeholder = 'Enter HTTPS DoH template (RFC 6570)';
  customInput.setAttribute('aria-label', 'Custom Secure DNS HTTPS template');
  customRow.append(customInput);

  var submitProvider = function() {
    if (select.disabled) { return; }
    var chosen = select.value || 'quad9';
    if (chosen === 'custom') {
      var raw = (customInput.value || '').trim();
      if (!raw || raw.toLowerCase().indexOf('https://') !== 0) {
        showDohProviderStatus(
            'Enter a valid https:// DNS-over-HTTPS template.', false);
        customInput.focus();
        return;
      }
      showDohProviderStatus('', true);
      dohSyncPending = true;
      chrome.send('setDohProvider', ['custom', raw]);
      say('Updating custom Secure DNS provider.');
      return;
    }
    showDohProviderStatus('', true);
    dohSyncPending = true;
    chrome.send('setDohProvider', [chosen, '']);
    say('Updating Secure DNS provider.');
  };

  select.addEventListener('change', function() {
    customRow.hidden = select.value !== 'custom';
    showDohProviderStatus('', true);
    if (select.value === 'custom') {
      customInput.focus();
    }
  });
  customInput.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      submitProvider();
    }
  });

  var pickerActions = document.createElement('div');
  pickerActions.className = 'captive-actions';
  var applyBtn = document.createElement('button');
  applyBtn.type = 'button';
  applyBtn.id = 'doh-provider-apply';
  applyBtn.className = 'secondary';
  applyBtn.textContent = 'Apply provider';
  applyBtn.addEventListener('click', submitProvider);

  var resetBtn = document.createElement('button');
  resetBtn.type = 'button';
  resetBtn.id = 'doh-provider-reset';
  resetBtn.className = 'text-button app-remove';
  resetBtn.textContent = 'Reset to default';
  resetBtn.addEventListener('click', function() {
    if (resetBtn.disabled) { return; }
    showDohProviderStatus('', true);
    dohSyncPending = true;
    chrome.send('resetDohProvider', []);
    say('Resetting Secure DNS to default.');
  });
  pickerActions.append(applyBtn, resetBtn);

  var pickerNote = document.createElement('p');
  pickerNote.id = 'doh-provider-note';
  pickerNote.className = 'privacy-meta';

  var pickerStatus = document.createElement('p');
  pickerStatus.id = 'doh-provider-status';
  pickerStatus.className = 'privacy-error';
  pickerStatus.setAttribute('role', 'status');

  picker.append(selectLabel, select, customRow, pickerActions, pickerNote,
                pickerStatus);

  var tip = document.createElement('div');
  tip.id = 'doh-captive-tip';
  tip.className = 'captive-tip';
  var tipText = document.createElement('p');
  tipText.id = 'doh-captive-text';
  tipText.textContent =
      'Hotel, airport, or cafe Wi-Fi login page not loading, or on a ' +
      'corporate split-DNS network? Secure DNS can block captive-portal ' +
      'sign-in screens. Pause Secure DNS briefly to sign in, then restore ' +
      'it. All other shields stay on.';
  var actions = document.createElement('div');
  actions.className = 'captive-actions';
  var toggleDns = document.createElement('button');
  toggleDns.type = 'button';
  toggleDns.id = 'doh-captive-toggle-dns';
  toggleDns.className = 'secondary';
  toggleDns.addEventListener('click', function() {
    var nextOn = toggleDns.dataset.nextOn === 'true';
    var providerName = toggleDns.dataset.providerName || '';
    chrome.send('setConnection', ['secure_dns', nextOn]);
    say(nextOn ?
        (providerName ? ('Restoring ' + providerName + ' Secure DNS.') :
                        'Restoring Secure DNS.') :
        'Secure DNS paused for Wi-Fi sign-in.');
  });
  var settingsLink = appLink('chrome://settings/security',
                             'Change DNS in Settings');
  var hideBtn = document.createElement('button');
  hideBtn.type = 'button';
  hideBtn.id = 'doh-captive-hide';
  hideBtn.className = 'text-button app-remove';
  hideBtn.textContent = 'Hide tip';
  hideBtn.addEventListener('click', function() {
    chrome.send('setDohCaptivePortalBanner', [false]);
    say('Wi-Fi sign-in tip hidden.');
  });
  actions.append(toggleDns, settingsLink, hideBtn);
  tip.append(tipText, actions);

  var showWrap = document.createElement('div');
  showWrap.id = 'doh-captive-show-wrap';
  showWrap.className = 'captive-actions';
  showWrap.hidden = true;
  var showBtn = document.createElement('button');
  showBtn.type = 'button';
  showBtn.id = 'doh-captive-show';
  showBtn.className = 'text-button app-remove';
  showBtn.textContent = 'Show captive-portal Wi-Fi tip';
  showBtn.addEventListener('click', function() {
    chrome.send('setDohCaptivePortalBanner', [true]);
    say('Wi-Fi sign-in tip shown.');
  });
  showWrap.append(showBtn);

  card.append(head, server, echLine, echDetail, picker, tip, showWrap);
  box.append(card);
}

function showDohEch(pc) {
  var box = el('doh-ech-box');
  if (!box) { return; }
  if (!box.firstChild) { buildDohEch(box); }

  var dohOff = !pc.dohMode || pc.dohMode === 'off';
  var badge = el('doh-ech-badge');
  badge.className = 'state-value' + (dohOff ? ' warn' : '');
  badge.textContent = pc.dohProviderLabel || (dohOff ? 'Off' : 'Secure');

  el('doh-ech-server').textContent = dohOff ?
      'Resolver: System DNS (unencrypted). Turn Secure DNS back on once signed in.' :
      (pc.dohServer ? 'Resolver: ' + pc.dohServer : 'Resolver: Automatic');

  el('doh-ech-status').textContent =
      'Encrypted Client Hello (ECH): ' +
      (pc.echStatusLabel || (pc.echActive ? 'Active (Opportunistic)' :
                                            'Limited (Secure DNS off)'));
  el('doh-ech-detail').textContent = pc.echActive ?
      'Encrypts the site name during TLS handshakes when a site publishes ' +
      'ECH keys over HTTPS DNS records.' :
      'Turn Secure DNS on so HTTPS DNS records can fetch ECH keys privately.';

  var select = el('doh-provider-select');
  var customRow = el('doh-custom-row');
  var customInput = el('doh-custom-input');
  var applyBtn = el('doh-provider-apply');
  var resetBtn = el('doh-provider-reset');
  var note = el('doh-provider-note');
  if (select) {
    populateDohProviderSelect(select, pc.dohPresets);
    var resolvedId = pc.dohProviderId || '';
    if (!resolvedId) {
      if (pc.dohIsQuad9) { resolvedId = 'quad9'; }
      else if (pc.dohServer === 'cloudflare-dns.com') { resolvedId = 'cloudflare'; }
      else if (pc.dohServer === 'dns.mullvad.net') { resolvedId = 'mullvad'; }
      else if (pc.dohServer) { resolvedId = 'custom'; }
      else { resolvedId = 'quad9'; }
    }
    var managed = !!(pc.dohManaged || pc.dohModeManaged || pc.dohTemplatesManaged);
    var isOtr = !!pc.dohIsOffTheRecord;
    var canChange = !!pc.dohCanChange && !managed && !isOtr;

    if (dohSyncPending ||
        (document.activeElement !== select &&
         document.activeElement !== customInput)) {
      dohSyncPending = false;
      select.value = resolvedId;
      if (customRow) { customRow.hidden = resolvedId !== 'custom'; }
      if (customInput) {
        if (resolvedId === 'custom' && typeof pc.dohTemplate === 'string') {
          customInput.value = pc.dohTemplate;
        } else if (document.activeElement === customInput &&
                   typeof customInput.blur === 'function') {
          customInput.blur();
        }
      }
    }
    select.disabled = !canChange;
    if (customInput) { customInput.disabled = !canChange; }
    if (applyBtn) { applyBtn.disabled = !canChange; }
    if (resetBtn) {
      resetBtn.disabled = !canChange || (resolvedId === 'quad9' && !dohOff);
    }
    if (note) {
      if (managed) {
        note.textContent =
            'Managed by your organization policy. Secure DNS provider cannot be changed here.';
      } else if (isOtr) {
        note.textContent = 'Change Secure DNS provider in a normal window.';
      } else if (!dohOff && resolvedId !== 'quad9') {
        note.textContent =
            'Note: Built-in DNS malware and phishing filtering only runs on Quad9 Filtered.';
      } else {
        note.textContent = '';
      }
    }
  }

  var showTip = pc.dohCaptivePortalBanner !== false;
  el('doh-captive-tip').hidden = !showTip;
  el('doh-captive-show-wrap').hidden = showTip;

  var toggleBtn = el('doh-captive-toggle-dns');
  var restoreProvider = dohRestoreProviderName(pc, resolvedId);
  toggleBtn.hidden = !pc.dohCanChange;
  toggleBtn.disabled = !pc.dohCanChange;
  toggleBtn.dataset.nextOn = dohOff ? 'true' : 'false';
  toggleBtn.dataset.providerName = restoreProvider;
  toggleBtn.textContent = dohOff ?
      (restoreProvider ? ('Restore ' + restoreProvider + ' Secure DNS') :
                         'Restore Secure DNS') :
      'Pause Secure DNS for Wi-Fi sign-in';
}

function buildAllowlistBox(box, cfg) {
  var card = document.createElement('div');
  card.id = cfg.prefix + '-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = cfg.title;
  var count = document.createElement('span');
  count.id = cfg.prefix + '-count';
  count.className = 'state-value';
  count.textContent = 'None';
  head.append(title, count);

  var desc = document.createElement('p');
  desc.id = cfg.prefix + '-desc';
  desc.className = 'privacy-meta';
  desc.textContent = cfg.desc;

  var row = document.createElement('div');
  row.className = 'privacy-input-row';
  var input = document.createElement('input');
  input.type = 'text';
  input.id = cfg.prefix + '-input';
  input.className = 'privacy-input';
  input.autocomplete = 'off';
  input.spellcheck = false;
  input.placeholder = cfg.placeholder;
  input.setAttribute('aria-label', cfg.title);
  input.setAttribute('aria-describedby', cfg.prefix + '-desc');

  var submit = function() {
    var raw = (input.value || '').trim();
    if (!raw) {
      el(cfg.prefix + '-status').textContent = cfg.emptyMsg;
      input.focus();
      return;
    }
    el(cfg.prefix + '-status').textContent = '';
    chrome.send(cfg.addMessage, [raw]);
  };
  input.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      e.preventDefault();
      submit();
    }
  });

  var addBtn = document.createElement('button');
  addBtn.type = 'button';
  addBtn.id = cfg.prefix + '-add';
  addBtn.className = 'secondary';
  addBtn.textContent = cfg.buttonLabel;
  addBtn.addEventListener('click', submit);
  row.append(input, addBtn);

  var status = document.createElement('p');
  status.id = cfg.prefix + '-status';
  status.className = 'privacy-error';
  status.setAttribute('role', 'status');

  var list = document.createElement('ul');
  list.id = cfg.prefix + '-list';
  list.className = 'site-list';
  list.setAttribute('aria-label', cfg.title);

  card.append(head, desc, row, status, list);
  box.append(card);
}

function renderAllowlistEntries(prefix, entries, removeMessage, removeSayFn,
                                readOnly) {
  var list = el(prefix + '-list');
  var count = el(prefix + '-count');
  if (!list || !count) { return; }
  list.textContent = '';
  count.textContent = entries.length === 0 ? 'None' :
      entries.length === 1 ? '1 site' : entries.length + ' sites';
  entries.forEach(function(host) {
    var item = document.createElement('li');
    var name = document.createElement('span');
    name.textContent = host;
    var remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'secondary';
    remove.textContent = 'Remove';
    remove.setAttribute('aria-label', 'Remove ' + host);
    remove.dataset.host = host;
    remove.disabled = !!readOnly;
    remove.addEventListener('click', function() {
      if (readOnly) { return; }
      chrome.send(removeMessage, [host]);
      say(removeSayFn(host));
    });
    item.append(name, remove);
    list.append(item);
  });
}

function showFingerprintAllowlistStatus(text, clearInput) {
  var status = el('fp-allowlist-status');
  if (status) { status.textContent = text || ''; }
  var input = el('fp-allowlist-input');
  if (clearInput && input) { input.value = ''; }
}

function showLnaAllowlistStatus(text, clearInput) {
  var status = el('lna-allowlist-status');
  if (status) { status.textContent = text || ''; }
  var input = el('lna-allowlist-input');
  if (clearInput && input) { input.value = ''; }
}

function showPrivacyControls(pc) {
  if (!pc) { return; }
  showWebRtcPolicy(pc);
  showDohEch(pc);

  var fpBox = el('fingerprint-allowlist-box');
  if (fpBox) {
    if (!fpBox.firstChild) {
      buildAllowlistBox(fpBox, {
        prefix: 'fp-allowlist',
        title: 'Fingerprint shield site exceptions',
        desc: 'Pause fingerprint noise on specific sites if a CAPTCHA, ' +
            'canvas app, or audio tool breaks, while keeping fingerprint ' +
            'protection on everywhere else. Reload open tabs to apply.',
        placeholder: 'example.com',
        buttonLabel: 'Add site',
        addMessage: 'addFingerprintAllowlist',
        emptyMsg: 'Enter a valid site name, such as example.com.',
      });
    }
    var fpManaged = !!pc.fingerprintManaged;
    var fpOtr = !!pc.isOffTheRecord;
    var fpReadOnly = fpManaged || fpOtr || pc.fingerprintCanChange === false;
    var fpInput = el('fp-allowlist-input');
    var fpAdd = el('fp-allowlist-add');
    if (fpInput) { fpInput.disabled = fpReadOnly; }
    if (fpAdd) { fpAdd.disabled = fpReadOnly; }
    var fpStatus = el('fp-allowlist-status');
    if (fpStatus) {
      if (fpManaged) {
        fpStatus.textContent =
            'Fingerprint protection is managed by your organization.';
      } else if (fpOtr) {
        fpStatus.textContent =
            'Site exceptions cannot be changed in a private window.';
      } else if (fpStatus.textContent ===
                 'Fingerprint protection is managed by your organization.' ||
                 fpStatus.textContent ===
                 'Site exceptions cannot be changed in a private window.') {
        fpStatus.textContent = '';
      }
    }
    renderAllowlistEntries(
        'fp-allowlist', pc.fingerprintAllowlist || [],
        'removeFingerprintAllowlist',
        function(host) { return 'Fingerprint protection restored for ' + host + '.'; },
        fpReadOnly);
  }

  var lnaBox = el('lna-allowlist-box');
  if (lnaBox) {
    if (!lnaBox.firstChild) {
      buildAllowlistBox(lnaBox, {
        prefix: 'lna-allowlist',
        title: 'Local network access (LAN and router) exceptions',
        desc: 'Allow trusted local hostnames or private IP addresses ' +
            '(such as 192.168.1.1, localhost, or nas.local) to bypass ' +
            'local network access blocking.',
        placeholder: '192.168.1.1 or nas.local',
        buttonLabel: 'Add exception',
        addMessage: 'addLnaAllowlist',
        emptyMsg: 'Enter a valid hostname or local IP, such as 192.168.1.1 or nas.local.',
      });
    }
    var lnaReadOnly = !!pc.isOffTheRecord || pc.lnaCanChange === false;
    var lnaInput = el('lna-allowlist-input');
    var lnaAdd = el('lna-allowlist-add');
    if (lnaInput) { lnaInput.disabled = lnaReadOnly; }
    if (lnaAdd) { lnaAdd.disabled = lnaReadOnly; }
    var lnaStatus = el('lna-allowlist-status');
    if (lnaStatus) {
      if (lnaReadOnly) {
        lnaStatus.textContent =
            'Site exceptions cannot be changed in a private window.';
      } else if (lnaStatus.textContent ===
                 'Site exceptions cannot be changed in a private window.') {
        lnaStatus.textContent = '';
      }
    }
    renderAllowlistEntries(
        'lna-allowlist', pc.lnaAllowlist || [],
        'removeLnaAllowlist',
        function(host) { return 'Removed local network exception for ' + host + '.'; },
        lnaReadOnly);
  }
}

function showScriptletStatus(st) {
  if (!st) { return; }
  var toggle = el('scriptlet-updates');
  if (toggle) {
    toggle.checked = !!st.enabled;
    toggle.disabled = !st.available || !!st.managed || !!st.isOffTheRecord;
  }
  var badge = el('scriptlet-state');
  var desc = el('scriptlet-desc');
  if (!badge || !desc) { return; }

  var tagText = st.activeTag ? ('uBlock Origin ' + st.activeTag) :
      'Built-in scriptlets';
  var verText = st.activeVersion > 0 ? (' (version ' + st.activeVersion + ')') : '';
  if (!st.available) {
    badge.className = 'state-value loading';
    badge.textContent = 'Shipped';
    desc.textContent = tagText + verText +
        '. Updates arrive when you install a newer browser version.';
    return;
  }
  if (st.usingHotUpdate) {
    badge.className = 'state-value';
    badge.textContent = 'Updated';
    desc.textContent = tagText + verText +
        ', signed hot-update active.';
  } else {
    badge.className = 'state-value' + (st.enabled ? '' : ' loading');
    badge.textContent = st.enabled ? 'Shipped' : 'Off';
    desc.textContent = tagText + verText + ', shipped with this browser.' +
        (st.enabled ? '' : ' Automatic scriptlet updates are turned off.');
  }
  if (st.outcome === 'signature' || st.outcome === 'content' ||
      st.outcome === 'manifest') {
    badge.className = 'state-value warn';
    desc.textContent += ' Last check was refused (' + st.outcome + ').';
  }
}

function showEphemeralSiteStatus(text, clearInput) {
  var status = el('ephemeral-sites-status');
  if (status) { status.textContent = text || ''; }
  var input = el('ephemeral-sites-input');
  if (clearInput && input) { input.value = ''; }
}

function showEphemeralKeepSiteStatus(text, clearInput) {
  var status = el('ephemeral-keep-sites-status');
  if (status) { status.textContent = text || ''; }
  var input = el('ephemeral-keep-sites-input');
  if (clearInput && input) { input.value = ''; }
}

function showEphemeralStorage(ep) {
  if (!ep) { return; }
  var epOtr = !!ep.isOffTheRecord;
  var epManaged = !!ep.globalManaged;
  var keepLocked = epOtr || epManaged || !!ep.keepSitesManaged;
  var toggle = el('ephemeral-global');
  if (toggle) {
    toggle.checked = !!ep.globalEnabled;
    toggle.disabled = epOtr || epManaged;
  }

  var forgetBox = el('ephemeral-sites-box');
  if (forgetBox) {
    if (!forgetBox.firstChild) {
      buildAllowlistBox(forgetBox, {
        prefix: 'ephemeral-sites',
        title: 'Forget these sites when closed',
        desc: 'Clear cookies, site storage, and cache 5 seconds after the ' +
            'last tab for these sites closes, even when Forget sites when ' +
            'closed is off.',
        placeholder: 'example.com',
        buttonLabel: 'Add site',
        addMessage: 'addEphemeralSite',
        emptyMsg: 'Enter a public website domain, such as example.com.',
      });
    }
    var forgetInput = el('ephemeral-sites-input');
    var forgetAdd = el('ephemeral-sites-add');
    if (forgetInput) { forgetInput.disabled = epOtr; }
    if (forgetAdd) { forgetAdd.disabled = epOtr; }
    var forgetStatus = el('ephemeral-sites-status');
    if (forgetStatus) {
      if (epOtr) {
        forgetStatus.textContent =
            'Site storage rules cannot be changed in a private window.';
      } else if (forgetStatus.textContent ===
                 'Site storage rules cannot be changed in a private window.') {
        forgetStatus.textContent = '';
      }
    }
    renderAllowlistEntries(
        'ephemeral-sites', ep.ephemeralSites || [],
        'removeEphemeralSite',
        function(host) { return 'Stopped forgetting ' + host + ' on close.'; },
        epOtr);
  }

  var keepBox = el('ephemeral-keep-sites-box');
  if (keepBox) {
    if (!keepBox.firstChild) {
      buildAllowlistBox(keepBox, {
        prefix: 'ephemeral-keep-sites',
        title: 'Keep these sites signed in',
        desc: 'Never clear cookies or storage on close for these sites, ' +
            'even when Forget sites when closed is turned on.',
        placeholder: 'example.com',
        buttonLabel: 'Add site',
        addMessage: 'addEphemeralKeepSite',
        emptyMsg: 'Enter a public website domain, such as example.com.',
      });
    }
    var keepInput = el('ephemeral-keep-sites-input');
    var keepAdd = el('ephemeral-keep-sites-add');
    if (keepInput) { keepInput.disabled = keepLocked; }
    if (keepAdd) { keepAdd.disabled = keepLocked; }
    var keepStatus = el('ephemeral-keep-sites-status');
    if (keepStatus) {
      if (epManaged) {
        keepStatus.textContent =
            'Forget sites when closed is managed by your organization policy.';
      } else if (epOtr) {
        keepStatus.textContent =
            'Site storage rules cannot be changed in a private window.';
      } else if (keepStatus.textContent ===
                 'Forget sites when closed is managed by your organization policy.' ||
                 keepStatus.textContent ===
                 'Site storage rules cannot be changed in a private window.') {
        keepStatus.textContent = '';
      }
    }
    renderAllowlistEntries(
        'ephemeral-keep-sites', ep.keepSites || [],
        'removeEphemeralKeepSite',
        function(host) { return 'Removed ' + host + ' from Keep signed in.'; },
        keepLocked);
  }
}

function buildFamilySafeMode(box) {
  var card = document.createElement('div');
  card.id = 'family-safe-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Extra Protection (Family Safe Mode)';
  var badge = document.createElement('span');
  badge.id = 'family-safe-badge';
  badge.className = 'state-value loading';
  badge.textContent = 'Off';
  head.append(title, badge);

  var desc = document.createElement('p');
  desc.id = 'family-safe-desc';
  desc.className = 'privacy-meta';
  desc.textContent =
      'One click turns on no-bypass scam warnings, screen takeover lock, ' +
      'remote access and clipboard/phone/fake-update/login scam guards, ' +
      'always HTTPS, sponsored ad hiding, and redirect skipping. Your ' +
      'previous settings are saved locally so you can revert cleanly.';

  var managedNote = document.createElement('p');
  managedNote.id = 'family-safe-managed-note';
  managedNote.className = 'health-note';
  managedNote.hidden = true;

  var otrNote = document.createElement('p');
  otrNote.id = 'family-safe-otr-note';
  otrNote.className = 'health-note';
  otrNote.hidden = true;

  var list = document.createElement('ul');
  list.id = 'family-safe-prefs-list';
  list.className = 'family-safe-list';
  list.setAttribute('aria-label', 'Extra Protection safeguards');

  var actions = document.createElement('div');
  actions.className = 'actions';

  var enableBtn = document.createElement('button');
  enableBtn.type = 'button';
  enableBtn.id = 'family-safe-enable';
  enableBtn.className = 'primary';
  enableBtn.textContent = 'Turn on Extra Protection';
  enableBtn.addEventListener('click', function() {
    var st = el('family-safe-status');
    if (st) { st.textContent = 'Applying Extra Protection...'; }
    chrome.send('enableFamilySafeMode');
  });

  var revertBtn = document.createElement('button');
  revertBtn.type = 'button';
  revertBtn.id = 'family-safe-revert';
  revertBtn.className = 'secondary';
  revertBtn.textContent = 'Revert to previous settings';
  revertBtn.hidden = true;
  revertBtn.addEventListener('click', function() {
    var st = el('family-safe-status');
    if (st) { st.textContent = 'Restoring previous settings...'; }
    chrome.send('revertFamilySafeMode');
  });

  actions.append(enableBtn, revertBtn);

  var status = document.createElement('p');
  status.id = 'family-safe-status';
  status.className = 'shortcut-status';
  status.setAttribute('role', 'status');

  card.append(head, desc, managedNote, otrNote, list, actions, status);
  box.append(card);
}

function showFamilySafeMode(st) {
  var box = el('family-safe-mode-box');
  if (!box || !st) { return; }
  if (!box.firstChild) { buildFamilySafeMode(box); }

  var badge = el('family-safe-badge');
  var managedNote = el('family-safe-managed-note');
  var otrNote = el('family-safe-otr-note');
  var list = el('family-safe-prefs-list');
  var enableBtn = el('family-safe-enable');
  var revertBtn = el('family-safe-revert');

  var isOtr = !!st.isOffTheRecord;
  var newer = !!st.newerSchemaVersion;
  var active = !!st.active;
  var drifted = !!st.drifted;
  var canChange = !!st.canChange && !isOtr && !newer;
  var managedCount = Number(st.managedPrefs) || 0;

  if (badge) {
    if (isOtr) {
      badge.className = 'state-value loading';
      badge.textContent = 'Read-only';
    } else if (active && drifted) {
      badge.className = 'state-value warn';
      badge.textContent = 'Active (modified)';
    } else if (active) {
      badge.className = 'state-value';
      badge.textContent = 'Active';
    } else {
      badge.className = 'state-value loading';
      badge.textContent = 'Off';
    }
  }

  if (managedNote) {
    if (managedCount > 0) {
      managedNote.hidden = false;
      managedNote.textContent =
          managedCount === 1 ?
              '1 setting is managed by your organization policy and will ' +
              'not be overridden.' :
              managedCount + ' settings are managed by your organization ' +
              'policy and will not be overridden.';
    } else {
      managedNote.hidden = true;
      managedNote.textContent = '';
    }
  }

  if (otrNote) {
    if (isOtr) {
      otrNote.hidden = false;
      otrNote.textContent =
          'Extra Protection is read-only in private windows. Open a normal ' +
          'window to enable or revert.';
    } else if (newer) {
      otrNote.hidden = false;
      otrNote.textContent =
          'Extra Protection snapshot was created by a newer version of ' +
          'Boring Browser and is read-only.';
    } else {
      otrNote.hidden = true;
      otrNote.textContent = '';
    }
  }

  if (list) {
    list.textContent = '';
    var prefs = Array.isArray(st.prefs) ? st.prefs : [];
    prefs.forEach(function(item) {
      var li = document.createElement('li');
      li.className = 'family-safe-row';
      var name = document.createElement('strong');
      name.textContent = item.label || item.prefName || '';
      var pill = document.createElement('span');
      if (item.managed) {
        pill.className = 'family-safe-pill managed';
        pill.textContent = item.currentValue ? 'Managed (On)' : 'Managed (Off)';
      } else if (item.hardened) {
        pill.className = 'family-safe-pill';
        pill.textContent = 'On';
      } else {
        pill.className = 'family-safe-pill off';
        pill.textContent = 'Off';
      }
      li.append(name, pill);
      list.append(li);
    });
  }

  if (enableBtn) {
    enableBtn.textContent = (active && drifted) ?
        'Re-apply Extra Protection' : 'Turn on Extra Protection';
    enableBtn.disabled = !canChange || (active && !drifted);
  }
  if (revertBtn) {
    revertBtn.hidden = !active;
    revertBtn.disabled = !st.canRevert || !canChange;
  }
}

function showFamilySafeModeResult(reply) {
  if (!reply) { return; }
  if (reply.state) {
    showFamilySafeMode(reply.state);
  }
  var status = el('family-safe-status');
  if (!status) { return; }
  if (!reply.ok) {
    status.className = 'shortcut-status warn';
    status.textContent = reply.error || 'Could not update Extra Protection.';
    return;
  }
  status.className = 'shortcut-status';
  var skipped = Number(reply.skippedManagedPrefs) || 0;
  var managedSuffix = skipped > 0 ?
      ' (' + skipped + ' managed policy setting' + (skipped === 1 ? '' : 's') +
      ' left unchanged).' : '.';
  if (reply.action === 'revert') {
    status.textContent = 'Previous settings restored' + managedSuffix;
    say('Extra Protection reverted to previous settings.');
  } else {
    status.textContent = 'Extra Protection is active' + managedSuffix;
    say('Extra Protection is active.');
  }
}

var lastSafetyLogExport = null;

function buildSafetyLog(box) {
  var card = document.createElement('div');
  card.id = 'safety-log-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Local safety log';
  var count = document.createElement('span');
  count.id = 'safety-log-count';
  count.className = 'state-value loading';
  count.textContent = 'No events';
  head.append(title, count);

  var privacyNote = document.createElement('p');
  privacyNote.id = 'safety-log-privacy-note';
  privacyNote.className = 'privacy-meta';

  var otrNote = document.createElement('p');
  otrNote.id = 'safety-log-otr-note';
  otrNote.className = 'health-note';
  otrNote.hidden = true;

  var actions = document.createElement('div');
  actions.className = 'actions';

  var exportJsonBtn = document.createElement('button');
  exportJsonBtn.type = 'button';
  exportJsonBtn.id = 'safety-log-export-json';
  exportJsonBtn.className = 'secondary';
  exportJsonBtn.textContent = 'Export JSON';
  exportJsonBtn.addEventListener('click', function() {
    chrome.send('exportSafetyLog', ['json']);
  });

  var exportMdBtn = document.createElement('button');
  exportMdBtn.type = 'button';
  exportMdBtn.id = 'safety-log-export-md';
  exportMdBtn.className = 'secondary';
  exportMdBtn.textContent = 'Export Markdown';
  exportMdBtn.addEventListener('click', function() {
    chrome.send('exportSafetyLog', ['markdown']);
  });

  var clearBtn = document.createElement('button');
  clearBtn.type = 'button';
  clearBtn.id = 'safety-log-clear';
  clearBtn.className = 'secondary';
  clearBtn.textContent = 'Clear log';
  clearBtn.addEventListener('click', function() {
    chrome.send('clearSafetyLog');
  });

  actions.append(exportJsonBtn, exportMdBtn, clearBtn);

  var status = document.createElement('p');
  status.id = 'safety-log-status';
  status.className = 'shortcut-status';
  status.setAttribute('role', 'status');

  var emptyNote = document.createElement('p');
  emptyNote.id = 'safety-log-empty';
  emptyNote.className = 'health-note';
  emptyNote.textContent = 'No blocked threats recorded yet.';

  var list = document.createElement('ul');
  list.id = 'safety-log-list';
  list.className = 'safety-log-list';
  list.setAttribute('aria-label', 'Recent blocked threats');

  var exportWrap = document.createElement('div');
  exportWrap.id = 'safety-log-export-wrap';
  exportWrap.hidden = true;

  var exportArea = document.createElement('textarea');
  exportArea.id = 'safety-log-export-text';
  exportArea.className = 'safety-log-export-area';
  exportArea.readOnly = true;
  exportArea.spellcheck = false;
  exportArea.setAttribute('aria-label', 'Sanitized safety log export');

  var exportActions = document.createElement('div');
  exportActions.className = 'actions';

  var copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.id = 'safety-log-copy';
  copyBtn.className = 'secondary';
  copyBtn.textContent = 'Copy report';
  copyBtn.addEventListener('click', function() {
    var area = el('safety-log-export-text');
    var text = area ? area.value : '';
    if (!text) { return; }
    if (typeof navigator !== 'undefined' && navigator.clipboard &&
        typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(function() {
        var st = el('safety-log-status');
        if (st) {
          st.className = 'shortcut-status';
          st.textContent = 'Sanitized report copied to clipboard.';
        }
        say('Sanitized safety log copied.');
      }, function() {
        var st = el('safety-log-status');
        if (st) {
          st.className = 'shortcut-status warn';
          st.textContent = 'Select the report text above to copy manually.';
        }
      });
    } else {
      var st = el('safety-log-status');
      if (st) {
        st.className = 'shortcut-status';
        st.textContent = 'Report ready to copy.';
      }
    }
  });

  var downloadBtn = document.createElement('button');
  downloadBtn.type = 'button';
  downloadBtn.id = 'safety-log-download';
  downloadBtn.className = 'secondary';
  downloadBtn.textContent = 'Download file';
  downloadBtn.addEventListener('click', function() {
    if (!lastSafetyLogExport || !lastSafetyLogExport.content) { return; }
    if (typeof Blob !== 'function' || typeof URL === 'undefined' ||
        typeof URL.createObjectURL !== 'function') {
      return;
    }
    var blob = new Blob([lastSafetyLogExport.content], {
      type: lastSafetyLogExport.mimeType || 'text/plain;charset=utf-8',
    });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = lastSafetyLogExport.filename || 'boring-safety-log.json';
    a.click();
    if (typeof URL.revokeObjectURL === 'function') {
      if (typeof setTimeout === 'function') {
        setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
      } else {
        URL.revokeObjectURL(url);
      }
    }
    say('Safety log download started.');
  });

  exportActions.append(copyBtn, downloadBtn);
  exportWrap.append(exportArea, exportActions);

  card.append(head, privacyNote, otrNote, actions, status, emptyNote, list,
      exportWrap);
  box.append(card);
}

function showSafetyLog(st) {
  var box = el('safety-log-box');
  if (!box || !st) { return; }
  if (!box.firstChild) { buildSafetyLog(box); }

  var isOtr = !!st.isOffTheRecord;
  var entries = Array.isArray(st.entries) ? st.entries : [];
  var count = el('safety-log-count');
  var privacyNote = el('safety-log-privacy-note');
  var otrNote = el('safety-log-otr-note');
  var exportJsonBtn = el('safety-log-export-json');
  var exportMdBtn = el('safety-log-export-md');
  var clearBtn = el('safety-log-clear');
  var emptyNote = el('safety-log-empty');
  var list = el('safety-log-list');

  if (count) {
    if (isOtr) {
      count.className = 'state-value loading';
      count.textContent = 'Private window';
    } else if (entries.length === 0) {
      count.className = 'state-value loading';
      count.textContent = 'No events';
    } else {
      count.className = 'state-value';
      count.textContent = entries.length === 1 ?
          '1 event' : entries.length + ' events';
    }
  }

  if (privacyNote) {
    privacyNote.textContent = st.privacyNote ||
        'Stores only sanitized hostnames, threat categories, actions, and ' +
        'UTC timestamps on this device.';
  }

  if (otrNote) {
    if (isOtr) {
      otrNote.hidden = false;
      otrNote.textContent =
          'Private windows never record or export safety log entries.';
    } else if (st.newerSchemaVersion) {
      otrNote.hidden = false;
      otrNote.textContent =
          'This safety log was written by a newer version of Boring Browser ' +
          'and is read-only.';
    } else {
      otrNote.hidden = true;
      otrNote.textContent = '';
    }
  }

  if (exportJsonBtn) { exportJsonBtn.disabled = isOtr || !st.canExport; }
  if (exportMdBtn) { exportMdBtn.disabled = isOtr || !st.canExport; }
  if (clearBtn) { clearBtn.disabled = isOtr || !st.canClear; }

  if (emptyNote) {
    emptyNote.hidden = isOtr || entries.length > 0;
  }

  if (list) {
    list.textContent = '';
    entries.forEach(function(item) {
      var li = document.createElement('li');
      li.className = 'safety-log-row';
      var main = document.createElement('div');
      main.className = 'safety-log-main';

      var cat = document.createElement('span');
      cat.className = 'safety-log-cat';
      cat.textContent = item.categoryLabel || item.category || '';

      var host = document.createElement('span');
      host.className = 'safety-log-host';
      host.textContent = item.originHost || '';

      var act = document.createElement('span');
      act.className = 'safety-log-action';
      act.textContent = item.action || '';

      main.append(cat, host, act);

      var ts = document.createElement('span');
      ts.className = 'safety-log-time';
      ts.textContent = item.timestampUtc || '';

      li.append(main, ts);
      list.append(li);
    });
  }
}

function showSafetyLogClearResult(reply) {
  if (!reply) { return; }
  if (reply.state) {
    showSafetyLog(reply.state);
  }
  var wrap = el('safety-log-export-wrap');
  if (reply.ok && wrap) {
    wrap.hidden = true;
    lastSafetyLogExport = null;
  }
  var status = el('safety-log-status');
  if (!status) { return; }
  if (reply.ok) {
    status.className = 'shortcut-status';
    status.textContent = 'Local safety log cleared.';
    say('Local safety log cleared.');
  } else {
    status.className = 'shortcut-status warn';
    status.textContent = reply.error || 'Could not clear safety log.';
  }
}

function showSafetyLogExport(reply) {
  var box = el('safety-log-box');
  if (!box || !reply) { return; }
  if (!box.firstChild) { buildSafetyLog(box); }
  var status = el('safety-log-status');
  var wrap = el('safety-log-export-wrap');
  var area = el('safety-log-export-text');
  if (!reply.ok) {
    if (status) {
      status.className = 'shortcut-status warn';
      status.textContent = reply.error || 'Could not export safety log.';
    }
    return;
  }
  lastSafetyLogExport = reply;
  if (area) { area.value = reply.content || ''; }
  if (wrap) { wrap.hidden = false; }
  if (status) {
    status.className = 'shortcut-status';
    status.textContent = 'Sanitized ' +
        (reply.format === 'markdown' ? 'Markdown' : 'JSON') +
        ' report ready (' + (reply.entryCount || 0) + ' events).';
  }
  say('Sanitized safety log exported.');
}

function renderQrModulesSvg(container, size, bits) {
  if (!container) { return; }
  container.textContent = '';
  if (!size || typeof bits !== 'string' || bits.length !== size * size) {
    return;
  }
  var ns = 'http://www.w3.org/2000/svg';
  var px = 4;
  var qz = 4;
  var total = (size + 2 * qz) * px;
  var svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 ' + total + ' ' + total);
  svg.setAttribute('width', String(total));
  svg.setAttribute('height', String(total));
  svg.setAttribute('shape-rendering', 'crispEdges');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Offline device pairing QR code');
  var bg = document.createElementNS(ns, 'rect');
  bg.setAttribute('x', '0');
  bg.setAttribute('y', '0');
  bg.setAttribute('width', String(total));
  bg.setAttribute('height', String(total));
  bg.setAttribute('fill', '#ffffff');
  svg.appendChild(bg);
  for (var r = 0; r < size; r++) {
    var c = 0;
    while (c < size) {
      if (bits.charAt(r * size + c) !== '1') { c++; continue; }
      var start = c;
      while (c < size && bits.charAt(r * size + c) === '1') { c++; }
      var rect = document.createElementNS(ns, 'rect');
      rect.setAttribute('x', String((start + qz) * px));
      rect.setAttribute('y', String((r + qz) * px));
      rect.setAttribute('width', String((c - start) * px));
      rect.setAttribute('height', String(px));
      rect.setAttribute('fill', '#000000');
      svg.appendChild(rect);
    }
  }
  container.appendChild(svg);
}

var lastPermissionsAuditState = null;
var permissionsAuditFilter = 'all';

function buildPermissionsAudit(box) {
  var card = document.createElement('div');
  card.id = 'permissions-audit-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Granted site permissions';
  var badge = document.createElement('span');
  badge.id = 'permissions-audit-badge';
  badge.className = 'state-value loading';
  badge.textContent = '0 grants';
  head.append(title, badge);

  var summary = document.createElement('p');
  summary.id = 'permissions-audit-summary';
  summary.className = 'privacy-meta';

  var otrNote = document.createElement('p');
  otrNote.id = 'permissions-audit-otr-note';
  otrNote.className = 'health-note';
  otrNote.hidden = true;

  var filters = document.createElement('div');
  filters.className = 'perm-audit-filters';
  var filterSpecs = [
    ['all', 'permissions-filter-all', 'All grants'],
    ['high', 'permissions-filter-high', 'High risk'],
    ['stale', 'permissions-filter-stale', 'Stale (>60d)'],
  ];
  filterSpecs.forEach(function(spec) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.id = spec[1];
    btn.className = 'perm-filter-btn';
    btn.dataset.filter = spec[0];
    btn.setAttribute('aria-pressed', spec[0] === 'all' ? 'true' : 'false');
    btn.textContent = spec[2];
    btn.addEventListener('click', function() {
      permissionsAuditFilter = spec[0];
      if (lastPermissionsAuditState) {
        renderPermissionsAudit(lastPermissionsAuditState);
      }
    });
    filters.append(btn);
  });

  var actions = document.createElement('div');
  actions.className = 'actions';

  var revokeStaleBtn = document.createElement('button');
  revokeStaleBtn.type = 'button';
  revokeStaleBtn.id = 'permissions-revoke-stale';
  revokeStaleBtn.className = 'secondary';
  revokeStaleBtn.textContent = 'Revoke all stale (>60d)';
  revokeStaleBtn.addEventListener('click', function() {
    if (revokeStaleBtn.disabled) { return; }
    chrome.send('boringBulkRevokePermissions', ['stale', '']);
    say('Revoking stale site permissions.');
  });

  var revokeHighBtn = document.createElement('button');
  revokeHighBtn.type = 'button';
  revokeHighBtn.id = 'permissions-revoke-high';
  revokeHighBtn.className = 'secondary';
  revokeHighBtn.textContent = 'Revoke all high-risk';
  revokeHighBtn.addEventListener('click', function() {
    if (revokeHighBtn.disabled) { return; }
    chrome.send('boringBulkRevokePermissions', ['high_risk', '']);
    say('Revoking high-risk site permissions.');
  });

  var refreshBtn = document.createElement('button');
  refreshBtn.type = 'button';
  refreshBtn.id = 'permissions-refresh';
  refreshBtn.className = 'secondary';
  refreshBtn.textContent = 'Refresh';
  refreshBtn.addEventListener('click', function() {
    chrome.send('boringGetPermissionsAudit', []);
  });
  actions.append(revokeStaleBtn, revokeHighBtn, refreshBtn);

  var status = document.createElement('p');
  status.id = 'permissions-audit-status';
  status.className = 'shortcut-status';
  status.setAttribute('role', 'status');

  var emptyNote = document.createElement('p');
  emptyNote.id = 'permissions-audit-empty';
  emptyNote.className = 'privacy-meta';
  emptyNote.hidden = true;

  var list = document.createElement('ul');
  list.id = 'permissions-audit-list';
  list.className = 'perm-site-list';
  list.setAttribute('aria-label', 'Websites with granted permissions');

  card.append(head, summary, otrNote, filters, actions, status, emptyNote, list);
  box.append(card);
}

function renderPermissionsAudit(st) {
  var box = el('permissions-audit-box');
  if (!box || !st) { return; }
  if (!box.firstChild) { buildPermissionsAudit(box); }

  var isOtr = !!st.isOffTheRecord;
  var totalGrants = Number(st.totalGrants) || 0;
  var totalSites = Number(st.totalSites) || 0;
  var highCount = Number(st.highRiskCount) || 0;
  var staleCount = Number(st.staleCount) || 0;
  var revocableStale = Number(st.revocableStaleCount) || 0;
  var revocableHigh = Number(st.revocableHighRiskCount) || 0;
  var policyCount = Number(st.policyManagedCount) || 0;
  var thresholdDays = Number(st.staleThresholdDays) || 60;

  var badge = el('permissions-audit-badge');
  if (badge) {
    badge.className = 'state-value' +
        (totalGrants === 0 ? ' loading' :
         (highCount > 0 || staleCount > 0) ? ' warn' : '');
    badge.textContent = totalGrants === 0 ? 'None' :
        (totalGrants === 1 ? '1 grant' : totalGrants + ' grants');
  }

  var summary = el('permissions-audit-summary');
  if (summary) {
    if (totalGrants === 0) {
      summary.textContent =
          'No websites currently hold persistent camera, microphone, ' +
          'location, notification, clipboard, hardware, or local network grants.';
    } else {
      var parts = [
        totalSites === 1 ? '1 site' : totalSites + ' sites',
        highCount + ' high-risk',
        staleCount + ' stale (>' + thresholdDays + 'd)',
      ];
      if (policyCount > 0) {
        parts.push(policyCount + ' managed by policy');
      }
      summary.textContent = parts.join(' | ');
    }
  }

  var otrNote = el('permissions-audit-otr-note');
  if (otrNote) {
    otrNote.hidden = !isOtr;
    otrNote.textContent = isOtr ?
        'Site permissions are read-only in private windows. Open a normal ' +
        'window to revoke site permissions.' : '';
  }

  ['all', 'high', 'stale'].forEach(function(mode) {
    var btn = el('permissions-filter-' + mode);
    if (btn) {
      btn.setAttribute('aria-pressed',
                       permissionsAuditFilter === mode ? 'true' : 'false');
    }
  });

  var revokeStaleBtn = el('permissions-revoke-stale');
  if (revokeStaleBtn) {
    revokeStaleBtn.disabled = isOtr || revocableStale === 0;
    revokeStaleBtn.textContent = revocableStale > 0 ?
        'Revoke all stale (>' + thresholdDays + 'd) (' + revocableStale + ')' :
        'Revoke all stale (>' + thresholdDays + 'd)';
  }

  var revokeHighBtn = el('permissions-revoke-high');
  if (revokeHighBtn) {
    revokeHighBtn.disabled = isOtr || revocableHigh === 0;
    revokeHighBtn.textContent = revocableHigh > 0 ?
        'Revoke all high-risk (' + revocableHigh + ')' :
        'Revoke all high-risk';
  }

  var list = el('permissions-audit-list');
  var emptyNote = el('permissions-audit-empty');
  if (!list) { return; }
  list.textContent = '';

  var sites = Array.isArray(st.sites) ? st.sites : [];
  var shownSites = 0;
  sites.forEach(function(site) {
    var grants = Array.isArray(site.grants) ? site.grants : [];
    var filteredGrants = grants.filter(function(g) {
      if (permissionsAuditFilter === 'high') { return g.riskTier === 'high'; }
      if (permissionsAuditFilter === 'stale') { return !!g.isStale; }
      return true;
    });
    if (filteredGrants.length === 0) { return; }
    shownSites++;

    var li = document.createElement('li');
    li.className = 'perm-site-item';

    var siteHead = document.createElement('div');
    siteHead.className = 'perm-site-head';

    var originSpan = document.createElement('span');
    originSpan.className = 'perm-site-origin';
    originSpan.textContent = site.displayOrigin || site.primaryPattern || '';

    var siteRevokeBtn = document.createElement('button');
    siteRevokeBtn.type = 'button';
    siteRevokeBtn.className = 'secondary';
    siteRevokeBtn.textContent = 'Revoke site';
    siteRevokeBtn.disabled = isOtr || !(Number(site.revocableCount) > 0);
    siteRevokeBtn.setAttribute(
        'aria-label', 'Revoke all revocable permissions for ' +
        (site.displayOrigin || site.primaryPattern || 'site'));
    siteRevokeBtn.addEventListener('click', function() {
      if (siteRevokeBtn.disabled) { return; }
      chrome.send('boringBulkRevokePermissions',
                  ['single_site', site.primaryPattern || site.displayOrigin || '']);
      say('Revoking site permissions.');
    });
    siteHead.append(originSpan, siteRevokeBtn);

    var grantList = document.createElement('ul');
    grantList.className = 'perm-grant-list';
    filteredGrants.forEach(function(grant) {
      var row = document.createElement('li');
      row.className = 'perm-grant-row';

      var meta = document.createElement('span');
      meta.className = 'perm-grant-meta';

      var name = document.createElement('strong');
      name.textContent = grant.typeLabel || grant.typeId || '';
      meta.append(name);

      var risk = document.createElement('span');
      var tier = grant.riskTier || 'low';
      risk.className = 'perm-badge perm-badge-' + tier;
      risk.textContent = grant.riskLabel || tier;
      meta.append(risk);

      if (grant.isStale) {
        var staleBadge = document.createElement('span');
        staleBadge.className = 'perm-badge perm-badge-stale';
        var days = Number(grant.daysSinceActivity);
        staleBadge.textContent = days > 0 ?
            ('Stale (' + days + 'd)') : ('Stale (>' + thresholdDays + 'd)');
        meta.append(staleBadge);
      }

      if (grant.isPolicyManaged) {
        var polBadge = document.createElement('span');
        polBadge.className = 'perm-badge perm-badge-policy';
        polBadge.textContent = 'Managed by policy';
        meta.append(polBadge);
      }

      var revokeBtn = document.createElement('button');
      revokeBtn.type = 'button';
      revokeBtn.className = 'secondary';
      revokeBtn.textContent = grant.isPolicyManaged ? 'Policy locked' : 'Revoke';
      revokeBtn.disabled = isOtr || !!grant.isPolicyManaged || !grant.canRevoke;
      revokeBtn.setAttribute(
          'aria-label',
          'Revoke ' + (grant.typeLabel || grant.typeId || 'permission') +
          ' for ' + (grant.displayOrigin || grant.primaryPattern || 'site'));
      revokeBtn.addEventListener('click', function() {
        if (revokeBtn.disabled) { return; }
        chrome.send('boringRevokeSitePermission', [
          grant.primaryPattern || '',
          grant.secondaryPattern || '*',
          grant.typeId || '',
        ]);
        say('Revoking permission.');
      });

      row.append(meta, revokeBtn);
      grantList.append(row);
    });

    li.append(siteHead, grantList);
    list.append(li);
  });

  if (emptyNote) {
    emptyNote.hidden = shownSites > 0;
    if (shownSites === 0) {
      emptyNote.textContent = totalGrants === 0 ?
          'No active site permission grants found.' :
          'No permission grants match the current filter.';
    }
  }
}

function showPermissionsAudit(st) {
  if (!st) { return; }
  lastPermissionsAuditState = st;
  renderPermissionsAudit(st);
}

function showPermissionsRevokeResult(reply) {
  if (!reply) { return; }
  if (reply.state) {
    showPermissionsAudit(reply.state);
  }
  var st = el('permissions-audit-status');
  if (!st) { return; }
  if (!reply.ok) {
    st.className = 'shortcut-status warn';
    st.textContent = reply.error || 'Could not revoke site permissions.';
    return;
  }
  st.className = 'shortcut-status';
  var revoked = Number(reply.revokedCount) || 0;
  var skipped = Number(reply.skippedPolicyManaged) || 0;
  if (revoked === 0 && skipped > 0) {
    st.textContent = reply.error ||
        (skipped + ' policy-managed permission' + (skipped === 1 ? '' : 's') +
         ' left unchanged.');
  } else if (revoked === 0) {
    st.textContent = 'No revocable permissions matched.';
  } else {
    var suffix = skipped > 0 ?
        (' (' + skipped + ' policy-managed kept).') : '.';
    st.textContent = 'Revoked ' + revoked + ' permission' +
        (revoked === 1 ? '' : 's') + suffix;
  }
}

var lastStorageFootprintState = null;

function formatStorageSiteBreakdown(site) {
  var parts = [];
  if (Number(site.cacheBytes) > 0) { parts.push('Cache'); }
  if (Number(site.indexedDbBytes) > 0) { parts.push('IndexedDB'); }
  if (Number(site.domStorageBytes) > 0) { parts.push('LocalStorage'); }
  if (Number(site.serviceWorkerBytes) > 0) { parts.push('ServiceWorkers'); }
  if (Number(site.cacheStorageBytes) > 0) { parts.push('CacheStorage'); }
  if (Number(site.fileSystemBytes) > 0) { parts.push('FileSystem'); }
  return parts.join(', ');
}

function buildStorageFootprint(box) {
  var card = document.createElement('div');
  card.id = 'storage-footprint-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Storage footprint and profile health';
  var badge = document.createElement('span');
  badge.id = 'storage-footprint-badge';
  badge.className = 'state-value loading';
  badge.textContent = 'Scanning';
  head.append(title, badge);

  var summary = document.createElement('p');
  summary.id = 'storage-footprint-summary';
  summary.className = 'privacy-meta';

  var otrNote = document.createElement('p');
  otrNote.id = 'storage-footprint-otr-note';
  otrNote.className = 'health-note';
  otrNote.hidden = true;

  var actions = document.createElement('div');
  actions.className = 'actions';

  var cleanAllBtn = document.createElement('button');
  cleanAllBtn.type = 'button';
  cleanAllBtn.id = 'storage-clean-bloat-all';
  cleanAllBtn.className = 'primary';
  cleanAllBtn.textContent = 'Clean bloat (keep logins)';
  cleanAllBtn.addEventListener('click', function() {
    if (cleanAllBtn.disabled) { return; }
    chrome.send('boringCleanStorageBloat', ['']);
    say('Cleaning site cache and storage bloat while keeping logins.');
  });

  var refreshBtn = document.createElement('button');
  refreshBtn.type = 'button';
  refreshBtn.id = 'storage-footprint-refresh';
  refreshBtn.className = 'secondary';
  refreshBtn.textContent = 'Refresh';
  refreshBtn.addEventListener('click', function() {
    chrome.send('boringGetStorageFootprint', []);
  });
  actions.append(cleanAllBtn, refreshBtn);

  var status = document.createElement('p');
  status.id = 'storage-footprint-status';
  status.className = 'shortcut-status';
  status.setAttribute('role', 'status');

  // 1. Boring profile store health section.
  var healthSec = document.createElement('div');
  healthSec.className = 'storage-subsection';
  var healthHead = document.createElement('div');
  healthHead.className = 'storage-subhead';
  var healthTitle = document.createElement('strong');
  healthTitle.textContent = 'Profile health';
  var healthBadge = document.createElement('span');
  healthBadge.id = 'storage-profile-health-badge';
  healthBadge.className = 'storage-badge storage-badge-healthy';
  healthBadge.textContent = 'Healthy';
  healthHead.append(healthTitle, healthBadge);
  var healthMeta = document.createElement('p');
  healthMeta.id = 'storage-profile-health-meta';
  healthMeta.className = 'privacy-meta';
  var healthList = document.createElement('ul');
  healthList.id = 'storage-profile-health-list';
  healthList.className = 'storage-health-list';
  healthList.setAttribute('aria-label', 'Boring profile store sizes');
  healthSec.append(healthHead, healthMeta, healthList);

  // 2. Cookie-jar audit section (metadata-only; zero cookie values).
  var cookieSec = document.createElement('div');
  cookieSec.className = 'storage-subsection';
  var cookieHead = document.createElement('div');
  cookieHead.className = 'storage-subhead';
  var cookieTitle = document.createElement('strong');
  cookieTitle.textContent = 'Cookie-jar audit';
  var cookieBadge = document.createElement('span');
  cookieBadge.id = 'storage-cookie-jar-badge';
  cookieBadge.className = 'storage-badge storage-badge-cookies';
  cookieBadge.textContent = '0 cookies';
  cookieHead.append(cookieTitle, cookieBadge);
  var cookieSummary = document.createElement('p');
  cookieSummary.id = 'storage-cookie-jar-summary';
  cookieSummary.className = 'privacy-meta';
  var cookieList = document.createElement('ul');
  cookieList.id = 'storage-cookie-jar-list';
  cookieList.className = 'storage-cookie-list';
  cookieList.setAttribute('aria-label', 'Top cookie-heavy domains');
  cookieSec.append(cookieHead, cookieSummary, cookieList);

  // 3. Top storage sites section (bloat vs login cookies).
  var sitesSec = document.createElement('div');
  sitesSec.className = 'storage-subsection';
  var sitesHead = document.createElement('div');
  sitesHead.className = 'storage-subhead';
  var sitesTitle = document.createElement('strong');
  sitesTitle.textContent = 'Top storage sites';
  var sitesMeta = document.createElement('span');
  sitesMeta.id = 'storage-sites-meta';
  sitesMeta.className = 'privacy-meta';
  sitesHead.append(sitesTitle, sitesMeta);
  var sitesEmpty = document.createElement('p');
  sitesEmpty.id = 'storage-sites-empty';
  sitesEmpty.className = 'privacy-meta';
  sitesEmpty.hidden = true;
  var sitesList = document.createElement('ul');
  sitesList.id = 'storage-sites-list';
  sitesList.className = 'storage-site-list';
  sitesList.setAttribute('aria-label', 'Websites ranked by storage footprint');
  sitesSec.append(sitesHead, sitesEmpty, sitesList);

  card.append(head, summary, otrNote, actions, status, healthSec, cookieSec,
              sitesSec);
  box.append(card);
}

function renderStorageFootprint(st) {
  var box = el('storage-footprint-box');
  if (!box || !st) { return; }
  if (!box.firstChild) { buildStorageFootprint(box); }

  var isOtr = !!st.isOffTheRecord;
  var totalBloatBytes = Number(st.totalReclaimableBloatBytes) || 0;
  var formattedBloat = st.formattedTotalBloatSize || '0 B';
  var totalSites = Number(st.totalSitesCount) || 0;
  var bloatSites = Number(st.sitesWithBloatCount) || 0;
  var truncatedSites = Number(st.truncatedSitesCount) || 0;
  var cookieJar = st.cookieJar || {};
  var totalCookies = Number(cookieJar.totalCookies) || 0;
  var persistentCookies = Number(cookieJar.persistentCookies) || 0;
  var sessionCookies = Number(cookieJar.sessionCookies) || 0;
  var longLivedCookies = Number(cookieJar.longLivedCookies) || 0;
  var staleCookies = Number(cookieJar.staleCookies) || 0;
  var cookieDomains = Number(cookieJar.totalDomains) || 0;
  var profileHealth = st.profileHealth || {};

  var badge = el('storage-footprint-badge');
  if (badge) {
    badge.className = 'state-value' +
        (isOtr ? ' loading' : (totalBloatBytes > 0 ? '' : ' loading'));
    badge.textContent = isOtr ? 'Private window' :
        (totalBloatBytes > 0 ? (formattedBloat + ' bloat') : 'Clean');
  }

  var summary = el('storage-footprint-summary');
  if (summary) {
    if (isOtr) {
      summary.textContent =
          'Private windows do not inspect or modify regular profile storage ' +
          'or cookies.';
    } else {
      summary.textContent =
          totalSites + (totalSites === 1 ? ' site' : ' sites') + ' | ' +
          formattedBloat + ' reclaimable bloat (' + bloatSites +
          (bloatSites === 1 ? ' site' : ' sites') + ') | ' +
          totalCookies + ' cookies across ' + cookieDomains +
          (cookieDomains === 1 ? ' domain' : ' domains') +
          ' (logins kept during bloat clean)';
    }
  }

  var otrNote = el('storage-footprint-otr-note');
  if (otrNote) {
    otrNote.hidden = !isOtr;
    otrNote.textContent = isOtr ?
        'Storage footprint inspection and cleanup are read-only in private ' +
        'windows. Open a normal window to reclaim site bloat or clear site ' +
        'cookies.' : '';
  }

  var cleanAllBtn = el('storage-clean-bloat-all');
  if (cleanAllBtn) {
    cleanAllBtn.disabled = isOtr || totalBloatBytes === 0;
    cleanAllBtn.textContent = totalBloatBytes > 0 ?
        ('Clean bloat (keep logins) (' + formattedBloat + ')') :
        'Clean bloat (keep logins)';
  }

  // Render profile health.
  var healthBadge = el('storage-profile-health-badge');
  var healthStatus = profileHealth.overallStatus || 'healthy';
  if (healthBadge) {
    healthBadge.className = 'storage-badge storage-badge-' + healthStatus;
    healthBadge.textContent =
        (profileHealth.overallStatusLabel || 'Healthy') + ' (' +
        (profileHealth.formattedTotalSize || '0 B') + ')';
  }
  var healthMeta = el('storage-profile-health-meta');
  if (healthMeta) {
    var existingStores = Number(profileHealth.existingStoreCount) || 0;
    healthMeta.textContent = isOtr ?
        'Regular profile files are not accessed in private windows.' :
        (existingStores + ' Boring profile stores present on disk (' +
         (profileHealth.formattedTotalSize || '0 B') + ' total).');
  }
  var healthList = el('storage-profile-health-list');
  if (healthList) {
    healthList.textContent = '';
    var stores = Array.isArray(profileHealth.stores) ? profileHealth.stores : [];
    stores.forEach(function(store) {
      var li = document.createElement('li');
      li.className = 'storage-health-row';

      var left = document.createElement('span');
      var label = document.createElement('strong');
      label.textContent = store.label || store.relativePath || '';
      var pathSpan = document.createElement('span');
      pathSpan.className = 'conn-host';
      pathSpan.textContent = store.relativePath || '';
      left.append(label, pathSpan);

      var right = document.createElement('span');
      var statusPill = document.createElement('span');
      var stCode = store.status || 'healthy';
      statusPill.className = 'storage-badge storage-badge-' + stCode;
      statusPill.textContent = (store.exists ? (store.formattedSize || '0 B') :
          'Not created') + ' | ' + (store.statusLabel || 'Healthy');
      right.append(statusPill);

      li.append(left, right);
      healthList.append(li);
    });
  }

  // Render cookie-jar audit summary.
  var cookieBadge = el('storage-cookie-jar-badge');
  if (cookieBadge) {
    cookieBadge.textContent = totalCookies === 1 ? '1 cookie' :
        (totalCookies + ' cookies');
  }
  var cookieSummary = el('storage-cookie-jar-summary');
  if (cookieSummary) {
    cookieSummary.textContent =
        'Persistent: ' + persistentCookies + ' | Session: ' + sessionCookies +
        ' | Long-lived (>90d): ' + longLivedCookies +
        ' | Stale (>90d unused): ' + staleCookies +
        ' (hostnames & counts only; cookie values are never read)';
  }
  var cookieList = el('storage-cookie-jar-list');
  if (cookieList) {
    cookieList.textContent = '';
    var topDomains = Array.isArray(cookieJar.topDomains) ?
        cookieJar.topDomains.slice(0, 8) : [];
    topDomains.forEach(function(dom) {
      var li = document.createElement('li');
      li.className = 'storage-cookie-row';
      var host = document.createElement('span');
      host.className = 'storage-site-host';
      host.textContent = dom.domain || '';
      var meta = document.createElement('span');
      meta.className = 'privacy-meta';
      meta.textContent =
          (Number(dom.totalCookies) || 0) + ' total (' +
          (Number(dom.persistentCookies) || 0) + ' persistent, ' +
          (Number(dom.longLivedCookies) || 0) + ' >90d)';
      li.append(host, meta);
      cookieList.append(li);
    });
  }

  // Render top storage sites with separate bloat vs cookie actions.
  var sitesMeta = el('storage-sites-meta');
  var sitesList = el('storage-sites-list');
  var sitesEmpty = el('storage-sites-empty');
  var sites = Array.isArray(st.sites) ? st.sites : [];
  if (sitesMeta) {
    sitesMeta.textContent = truncatedSites > 0 ?
        ('Showing top ' + sites.length + ' of ' + totalSites + ' sites') :
        (sites.length + (sites.length === 1 ? ' site' : ' sites'));
  }
  if (!sitesList) { return; }
  sitesList.textContent = '';

  sites.forEach(function(site) {
    var li = document.createElement('li');
    li.className = 'storage-site-item';

    var siteHead = document.createElement('div');
    siteHead.className = 'storage-site-head';
    var hostSpan = document.createElement('span');
    hostSpan.className = 'storage-site-host';
    hostSpan.textContent = site.site || '';
    siteHead.append(hostSpan);

    var badges = document.createElement('div');
    badges.className = 'storage-site-badges';

    var bloatBadge = document.createElement('span');
    bloatBadge.className = 'storage-badge storage-badge-bloat';
    var breakdown = formatStorageSiteBreakdown(site);
    bloatBadge.textContent = 'Bloat: ' + (site.formattedBloatSize || '0 B') +
        (breakdown ? (' (' + breakdown + ')') : '');
    badges.append(bloatBadge);

    var cCount = Number(site.cookieCount) || 0;
    var pCount = Number(site.persistentCookieCount) || 0;
    var llCount = Number(site.thirdPartyOrLongLivedCount) || 0;
    var cookieSiteBadge = document.createElement('span');
    cookieSiteBadge.className = 'storage-badge storage-badge-cookies';
    cookieSiteBadge.textContent = cCount > 0 ?
        ('Cookies: ' + cCount + ' (' + pCount + ' persistent, ' + llCount +
         ' 3P/>90d)') :
        'Cookies: 0';
    badges.append(cookieSiteBadge);

    var rowActions = document.createElement('div');
    rowActions.className = 'storage-site-actions';

    var cleanBtn = document.createElement('button');
    cleanBtn.type = 'button';
    cleanBtn.className = 'secondary storage-site-clean-btn';
    cleanBtn.textContent = 'Clear non-login bloat';
    cleanBtn.disabled = isOtr || !site.hasReclaimableBloat;
    cleanBtn.setAttribute(
        'aria-label',
        'Clear non-login cache and storage bloat for ' + (site.site || 'site'));
    cleanBtn.addEventListener('click', function() {
      if (cleanBtn.disabled) { return; }
      chrome.send('boringCleanStorageBloat', [site.site || '']);
      say('Clearing non-login storage bloat for ' + (site.site || 'site') + '.');
    });

    var cookieBtn = document.createElement('button');
    cookieBtn.type = 'button';
    cookieBtn.className = 'secondary storage-site-cookies-btn';
    cookieBtn.textContent = 'Clear cookies...';
    cookieBtn.disabled = isOtr || cCount === 0;
    cookieBtn.setAttribute(
        'aria-label',
        'Clear cookies for ' + (site.site || 'site') + ' (may sign you out)');

    var confirmRow = document.createElement('div');
    confirmRow.className = 'storage-confirm-row';
    confirmRow.hidden = true;

    var confirmNote = document.createElement('span');
    confirmNote.textContent =
        'Clearing cookies for ' + (site.site || '') +
        ' may sign you out of this site.';

    var confirmStaleBtn = document.createElement('button');
    confirmStaleBtn.type = 'button';
    confirmStaleBtn.className = 'secondary storage-site-cookies-stale-btn';
    var staleSiteCount = Number(site.staleCookieCount) || 0;
    confirmStaleBtn.textContent = 'Clear stale cookies (>90d)' +
        (staleSiteCount > 0 ? (' (' + staleSiteCount + ')') : '');
    confirmStaleBtn.disabled = isOtr || staleSiteCount === 0;
    confirmStaleBtn.addEventListener('click', function() {
      if (confirmStaleBtn.disabled) { return; }
      confirmRow.hidden = true;
      chrome.send('boringClearSiteCookies', [site.site || '', 'stale']);
      say('Clearing stale cookies for ' + (site.site || 'site') + '.');
    });

    var confirmAllBtn = document.createElement('button');
    confirmAllBtn.type = 'button';
    confirmAllBtn.className = 'secondary storage-site-cookies-confirm-btn';
    confirmAllBtn.textContent = 'Clear all cookies (signs out)';
    confirmAllBtn.disabled = isOtr || cCount === 0;
    confirmAllBtn.addEventListener('click', function() {
      if (confirmAllBtn.disabled) { return; }
      confirmRow.hidden = true;
      chrome.send('boringClearSiteCookies', [site.site || '', 'all']);
      say('Clearing all cookies for ' + (site.site || 'site') + '.');
    });

    var cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'secondary';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.addEventListener('click', function() {
      confirmRow.hidden = true;
    });

    confirmRow.append(confirmNote, confirmStaleBtn, confirmAllBtn, cancelBtn);
    cookieBtn.addEventListener('click', function() {
      if (cookieBtn.disabled) { return; }
      confirmRow.hidden = !confirmRow.hidden;
    });

    rowActions.append(cleanBtn, cookieBtn);
    li.append(siteHead, badges, rowActions, confirmRow);
    sitesList.append(li);
  });

  if (sitesEmpty) {
    sitesEmpty.hidden = sites.length > 0;
    if (sites.length === 0) {
      sitesEmpty.textContent = isOtr ?
          'Regular profile site storage is hidden in private windows.' :
          'No website storage or cookies found.';
    }
  }
}

function showStorageFootprint(st) {
  if (!st) { return; }
  lastStorageFootprintState = st;
  renderStorageFootprint(st);
}

function showStorageCleanResult(reply) {
  if (!reply) { return; }
  if (reply.state) {
    showStorageFootprint(reply.state);
  }
  var st = el('storage-footprint-status');
  if (!st) { return; }
  if (!reply.ok) {
    st.className = 'shortcut-status warn';
    st.textContent = reply.error || 'Could not clear site storage.';
    return;
  }
  st.className = 'shortcut-status';
  if (reply.action === 'clear_cookies') {
    var deleted = Number(reply.cookiesDeleted) || 0;
    st.textContent = 'Cleared ' + deleted + ' cookie' +
        (deleted === 1 ? '' : 's') + ' for ' + (reply.scope || 'site') + '.';
  } else {
    var scopeMsg = (!reply.scope || reply.scope === 'all') ?
        'all sites' : reply.scope;
    st.textContent = 'Cleaned non-login bloat for ' + scopeMsg +
        ' (cookies and logins kept).';
  }
}

function buildBackupSyncAuto(box) {
  var card = document.createElement('div');
  card.id = 'backup-sync-card';
  card.className = 'privacy-card';

  var head = document.createElement('div');
  head.className = 'privacy-card-head';
  var title = document.createElement('strong');
  title.textContent = 'Encrypted .bbackup profile backup';
  var badge = document.createElement('span');
  badge.id = 'backup-auto-sync-badge';
  badge.className = 'state-value loading';
  badge.textContent = 'Auto-sync off';
  head.append(title, badge);

  var passRow = document.createElement('div');
  passRow.className = 'actions';
  var passInput = document.createElement('input');
  passInput.type = 'password';
  passInput.id = 'backup-passphrase';
  passInput.autocomplete = 'off';
  passInput.placeholder = 'Backup passphrase (10+ characters)';
  passInput.setAttribute('aria-label', 'Profile backup passphrase');
  passRow.append(passInput);

  var backupActions = document.createElement('div');
  backupActions.className = 'actions';
  var exportBtn = document.createElement('button');
  exportBtn.type = 'button';
  exportBtn.id = 'backup-export-btn';
  exportBtn.className = 'secondary';
  exportBtn.textContent = 'Export .bbackup';
  exportBtn.addEventListener('click', function() {
    var p = el('backup-passphrase');
    var v = p ? p.value : '';
    if (p) { p.value = ''; }
    chrome.send('exportProfileBackup', [v]);
  });

  var previewBtn = document.createElement('button');
  previewBtn.type = 'button';
  previewBtn.id = 'backup-preview-btn';
  previewBtn.className = 'secondary';
  previewBtn.textContent = 'Preview .bbackup';
  previewBtn.addEventListener('click', function() {
    var p = el('backup-passphrase');
    var v = p ? p.value : '';
    if (p) { p.value = ''; }
    chrome.send('previewProfileBackup', [v]);
  });

  var restoreBtn = document.createElement('button');
  restoreBtn.type = 'button';
  restoreBtn.id = 'backup-restore-btn';
  restoreBtn.className = 'secondary';
  restoreBtn.textContent = 'Restore .bbackup';
  restoreBtn.addEventListener('click', function() {
    var p = el('backup-passphrase');
    var v = p ? p.value : '';
    if (p) { p.value = ''; }
    chrome.send('restoreProfileBackup', [v]);
  });
  backupActions.append(exportBtn, previewBtn, restoreBtn);

  var backupStatus = document.createElement('p');
  backupStatus.id = 'backup-status';
  backupStatus.className = 'shortcut-status';
  backupStatus.setAttribute('role', 'status');

  var autoRow = document.createElement('div');
  autoRow.className = 'actions';
  var autoToggle = document.createElement('input');
  autoToggle.type = 'checkbox';
  autoToggle.id = 'self-host-auto-enabled';
  autoToggle.setAttribute('aria-label', 'Enable background self-hosted auto-sync');
  var autoLabel = document.createElement('label');
  autoLabel.htmlFor = 'self-host-auto-enabled';
  autoLabel.textContent = 'Auto-sync interval (min):';
  var autoInterval = document.createElement('input');
  autoInterval.type = 'number';
  autoInterval.id = 'self-host-auto-interval';
  autoInterval.min = '5';
  autoInterval.max = '1440';
  autoInterval.value = '30';
  autoInterval.setAttribute('aria-label', 'Auto-sync interval in minutes');
  var autoSaveBtn = document.createElement('button');
  autoSaveBtn.type = 'button';
  autoSaveBtn.id = 'self-host-auto-save';
  autoSaveBtn.className = 'secondary';
  autoSaveBtn.textContent = 'Apply schedule';
  autoSaveBtn.addEventListener('click', function() {
    var en = el('self-host-auto-enabled');
    var iv = el('self-host-auto-interval');
    var p = el('backup-passphrase');
    var v = p ? p.value : '';
    if (p) { p.value = ''; }
    chrome.send('configureSelfHostAutoSync',
        [!!(en && en.checked), parseInt(iv ? iv.value : '30', 10) || 30, v]);
  });
  var autoResumeBtn = document.createElement('button');
  autoResumeBtn.type = 'button';
  autoResumeBtn.id = 'self-host-auto-resume';
  autoResumeBtn.className = 'secondary';
  autoResumeBtn.textContent = 'Resume auto-sync';
  autoResumeBtn.hidden = true;
  autoResumeBtn.addEventListener('click', function() {
    chrome.send('resumeSelfHostAutoSync');
  });
  var qrBtn = document.createElement('button');
  qrBtn.type = 'button';
  qrBtn.id = 'pairing-qr-btn';
  qrBtn.className = 'secondary';
  qrBtn.textContent = 'Show pairing QR';
  qrBtn.addEventListener('click', function() {
    chrome.send('generatePairingQr', ['', '', '']);
  });
  autoRow.append(autoToggle, autoLabel, autoInterval, autoSaveBtn,
                 autoResumeBtn, qrBtn);

  var autoStatus = document.createElement('p');
  autoStatus.id = 'self-host-auto-status';
  autoStatus.className = 'shortcut-status';
  autoStatus.setAttribute('role', 'status');

  var qrWrap = document.createElement('div');
  qrWrap.id = 'pairing-qr-wrap';
  qrWrap.hidden = true;
  var qrCanvas = document.createElement('div');
  qrCanvas.id = 'pairing-qr-svg';
  var qrCodeText = document.createElement('p');
  qrCodeText.id = 'pairing-qr-bundle';
  qrCodeText.className = 'privacy-meta';
  qrWrap.append(qrCanvas, qrCodeText);

  card.append(head, passRow, backupActions, backupStatus, autoRow, autoStatus,
              qrWrap);
  box.append(card);
}

function showBackupSyncAutoState(st) {
  var box = el('backup-sync-auto-box');
  if (!box || !st) { return; }
  if (!box.firstChild) { buildBackupSyncAuto(box); }
  var isOtr = !!st.isOffTheRecord;
  var managed = !!st.managedDisabled;
  var badge = el('backup-auto-sync-badge');
  var toggle = el('self-host-auto-enabled');
  var interval = el('self-host-auto-interval');
  var saveBtn = el('self-host-auto-save');
  var resumeBtn = el('self-host-auto-resume');
  var qrBtn = el('pairing-qr-btn');
  var exportBtn = el('backup-export-btn');
  var previewBtn = el('backup-preview-btn');
  var restoreBtn = el('backup-restore-btn');
  var status = el('self-host-auto-status');

  if (badge) {
    badge.className = 'state-value' +
        (st.state === 'paused' ? ' warn' :
         st.enabled ? '' : ' loading');
    badge.textContent = isOtr ? 'Private window' :
        managed ? 'Managed off' :
        st.state === 'paused' ? 'Paused' :
        st.enabled ? 'Auto-sync on' : 'Auto-sync off';
  }
  if (toggle) {
    toggle.checked = !!st.enabled;
    toggle.disabled = isOtr || managed;
  }
  if (interval) {
    interval.value = String(st.intervalMinutes || 30);
    interval.disabled = isOtr || managed;
  }
  if (saveBtn) { saveBtn.disabled = isOtr || managed; }
  if (resumeBtn) {
    resumeBtn.hidden = st.state !== 'paused' || isOtr || managed;
  }
  if (qrBtn) { qrBtn.disabled = isOtr || managed; }
  if (exportBtn) { exportBtn.disabled = isOtr; }
  if (previewBtn) { previewBtn.disabled = isOtr; }
  if (restoreBtn) { restoreBtn.disabled = isOtr; }
  if (status) { status.textContent = st.message || ''; }
}

function showProfileBackupResult(reply) {
  var st = el('backup-status');
  if (!st || !reply) { return; }
  st.className = reply.ok ? 'shortcut-status' : 'shortcut-status warn';
  var msg = reply.message || '';
  if (reply.ok && reply.counts) {
    msg += ' (' + (reply.counts.settings || 0) + ' settings, ' +
        (reply.counts.customRules || 0) + ' rules, ' +
        (reply.counts.perSiteEntries || 0) + ' site rules, ' +
        (reply.counts.localFiles || 0) + ' profile files)';
  }
  st.textContent = msg;
}

function showAutoSyncResult(reply) {
  if (!reply) { return; }
  if (reply.state) { showBackupSyncAutoState(reply.state); }
}

function showPairingQrResult(reply) {
  var st = el('self-host-auto-status');
  var wrap = el('pairing-qr-wrap');
  var svgBox = el('pairing-qr-svg');
  var bundle = el('pairing-qr-bundle');
  if (!reply) { return; }
  if (!reply.ok) {
    if (wrap) { wrap.hidden = true; }
    if (st) {
      st.className = 'shortcut-status warn';
      st.textContent = reply.error || 'Could not generate pairing QR code.';
    }
    return;
  }
  renderQrModulesSvg(svgBox, Number(reply.qrSize) || 0, reply.qrModules || '');
  if (bundle) { bundle.textContent = reply.bundleText || ''; }
  if (wrap) { wrap.hidden = false; }
  if (st) {
    st.className = 'shortcut-status';
    st.textContent = 'Offline pairing QR ready (no server auth token embedded).';
  }
}

var pollTimer = null;

function load(s) {
  showState('scam', s.scam,
      'Known listed sites are blocked before they open.', s.scamProblem);
  showState('ads', s.ads,
      'Known advertising and tracking requests are blocked.', s.adsProblem);
  showOffSites(s.offSites);
  showWebStore(s.webStore);
  showLists(s.listDays, s.listUpdates, s.listUpdatesAvailable);
  showConnections(s);
  showOwnConnections(s.connections);
  var isOtr = !!s.isOffTheRecord;
  showUserLists(s.userLists, isOtr);
  var addUserListBtn = el('add-user-list');
  var addUserListInput = el('user-list-address');
  if (addUserListBtn) { addUserListBtn.disabled = isOtr; }
  if (addUserListInput) { addUserListInput.disabled = isOtr; }
  showApps(s.apps, s.ai, s.passwords);
  showFolder(s.folder);
  showFolderSync(s.folderSync);
  var hideCookiesToggle = el('hide-cookies');
  if (hideCookiesToggle) {
    hideCookiesToggle.checked = s.hideCookies;
    hideCookiesToggle.disabled = !!s.hideCookiesManaged || isOtr;
  }
  var fpToggle = el('fingerprint');
  if (fpToggle) {
    fpToggle.checked = s.fingerprint;
    fpToggle.disabled = !!s.fingerprintManaged || isOtr;
  }
  var stripToggle = el('strip-params');
  if (stripToggle) {
    stripToggle.checked = s.stripParams;
    stripToggle.disabled = !!s.stripParamsManaged || isOtr;
  }
  var skipToggle = el('skip-redirects');
  if (skipToggle) {
    skipToggle.checked = s.skipRedirects;
    skipToggle.disabled = !!s.skipRedirectsManaged || isOtr;
  }
  showUpdates(s.update, s.updateAuto, s.version,
      s.updateRecovery, s.portableUpdate);
  if (s.sessionRecovery) {
    showSessionRecovery(s.sessionRecovery);
  }
  if (s.passwordHealth) {
    showPasswordHealth(s.passwordHealth);
  }
  if (s.passkeyHealth) {
    showPasskeyHealth(s.passkeyHealth);
  }
  showLevel(s.level, !!s.levelManaged || isOtr);
  if (!filtersLoaded) {
    el('my-filters').value = s.customRules;
    filtersLoaded = true;
  }
  var saveFiltersBtn = el('save-filters');
  if (saveFiltersBtn) { saveFiltersBtn.disabled = isOtr; }
  showMemory(s.memory);
  showNeverSleep(s.neverSleep);
  if (s.gpuDiagnostics) {
    showGpuDiagnostics(s.gpuDiagnostics);
  }
  if (s.readingComfort) {
    showReadingComfort(s.readingComfort);
  }
  if (s.privacyControls) {
    showPrivacyControls(s.privacyControls);
  }
  if (s.scriptletStatus) {
    showScriptletStatus(s.scriptletStatus);
  }
  if (s.ephemeralStorage) {
    showEphemeralStorage(s.ephemeralStorage);
  }
  if (s.readerAppearance) {
    showReaderAppearance(s.readerAppearance);
  }
  if (s.shortcuts) {
    showShortcuts(s.shortcuts);
  }
  if (s.familySafeMode) {
    showFamilySafeMode(s.familySafeMode);
  }
  if (s.safetyLog) {
    showSafetyLog(s.safetyLog);
  }
  if (s.permissionsAudit) {
    showPermissionsAudit(s.permissionsAudit);
  }
  if (s.storageFootprint) {
    showStorageFootprint(s.storageFootprint);
  }
  if (s.backupSyncAuto) {
    showBackupSyncAutoState(s.backupSyncAuto);
  }

  var stopToggle = el('stop-takeovers');
  if (stopToggle) {
    stopToggle.checked = s.stopTakeovers;
    stopToggle.disabled = !!s.stopTakeoversManaged || isOtr;
  }
  var warnToggle = el('warn-scam-tricks');
  if (warnToggle) {
    warnToggle.checked = s.warnScamTricks;
    warnToggle.disabled = !!s.warnScamTricksManaged || isOtr;
  }
  var noBypassToggle = el('no-bypass');
  if (noBypassToggle) {
    noBypassToggle.checked = s.noBypass;
    noBypassToggle.disabled = !!s.noBypassManaged || isOtr;
  }
  var hideAdsToggle = el('hide-ads');
  if (hideAdsToggle) {
    hideAdsToggle.checked = s.hideSponsored;
    hideAdsToggle.disabled = isOtr;
  }

  // Keep asking only while something is still starting up.
  var starting = s.scam === 'loading' || s.ads === 'loading' ||
      s.update === 'starting' || s.userLists.some(function(l) {
        return l.busy;
      });
  if (starting && !pollTimer) {
    pollTimer = setInterval(function() {
      chrome.send('getProtection');
    }, 2000);
  } else if (!starting && pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function say(text) {
  el('status').textContent = text;
}

el('stop-takeovers').addEventListener('change', function(e) {
  chrome.send('setStopTakeovers', [e.target.checked]);
  say(e.target.checked ? 'Screen takeovers will be stopped.'
                       : 'Screen takeovers will not be stopped.');
});

el('warn-scam-tricks').addEventListener('change', function(e) {
  chrome.send('setWarnScamTricks', [e.target.checked]);
  say(e.target.checked ? 'Scam tricks will be warned about.'
                       : 'Scam tricks will not be warned about.');
});

el('no-bypass').addEventListener('change', function(e) {
  if (e.target.checked) {
    chrome.send('setNoScamBypass', [true]);
    say('Scam warnings have no way past them.');
    return;
  }
  // Turning it off is the one change a scammer asks for, so ask first.
  e.target.checked = true;
  el('confirm-off').classList.remove('hidden');
  el('keep-on').focus();
});

el('keep-on').addEventListener('click', function() {
  el('confirm-off').classList.add('hidden');
  el('no-bypass').focus();
});

el('turn-off').addEventListener('click', function() {
  el('confirm-off').classList.add('hidden');
  chrome.send('setNoScamBypass', [false]);
  el('no-bypass').focus();
  say('Scam warnings can be continued past.');
});

el('strip-params').addEventListener('change', function(e) {
  chrome.send('setStripParams', [e.target.checked]);
  say(e.target.checked ? 'Tracking will be removed from links.'
                       : 'Links will be opened as they are.');
});

el('skip-redirects').addEventListener('change', function(e) {
  chrome.send('setSkipRedirects', [e.target.checked]);
  say(e.target.checked ? 'Redirect pages will be skipped.'
                       : 'Redirect pages will be opened.');
});

el('fingerprint').addEventListener('change', function(e) {
  chrome.send('setFingerprintNoise', [e.target.checked]);
  say(e.target.checked ?
      'Fingerprint noise on for pages opened from now.' :
      'Fingerprint noise off for pages opened from now.');
});

el('hide-ads').addEventListener('change', function(e) {
  chrome.send('setHideSponsored', [e.target.checked]);
});

el('check-update').addEventListener('click', function() {
  chrome.send('checkUpdateNow');
});


el('hide-cookies').addEventListener('change', function(e) {
  chrome.send('setHideCookieNotices', [e.target.checked]);
  say(e.target.checked ? 'Cookie banners blocked.' : 'Cookie banners allowed.');
});

if (el('scriptlet-updates')) {
  el('scriptlet-updates').addEventListener('change', function(e) {
    chrome.send('setScriptletHotUpdates', [e.target.checked]);
    say(e.target.checked ? 'Signed scriptlet updates on.'
                         : 'Signed scriptlet updates off.');
  });
}

if (el('ephemeral-global')) {
  el('ephemeral-global').addEventListener('change', function(e) {
    chrome.send('setEphemeralGlobal', [e.target.checked]);
    say(e.target.checked ? 'Sites will be forgotten when closed.'
                         : 'Forget sites when closed turned off.');
  });
}

document.querySelectorAll('input[name="level"]').forEach(function(radio) {
  radio.addEventListener('change', function(e) {
    var aggressive = e.target.value === '1';
    chrome.send('setBlockingLevel', [aggressive ? 1 : 0]);
    say(aggressive ? 'Aggressive blocking on.' : 'Standard blocking on.');
  });
});

el('save-filters').addEventListener('click', function() {
  el('my-filters-status').textContent = 'Saving.';
  chrome.send('setCustomRules', [el('my-filters').value]);
});

el('add-user-list').addEventListener('click', function() {
  el('user-list-status').textContent = 'Adding.';
  chrome.send('addUserList', [el('user-list-address').value]);
});

el('memory-saver').addEventListener('change', function(e) {
  chrome.send('setMemorySaver', [e.target.checked]);
  say(e.target.checked ? 'Memory Saver on.' : 'Memory Saver off.');
});

document.querySelectorAll('input[name="memory-level"]').forEach(
    function(radio) {
  radio.addEventListener('change', function(e) {
    chrome.send('setMemorySaverLevel', [Number(e.target.value)]);
  });
});

var colorSeq = 0;
function refreshThemeColors() {
  var seq = ++colorSeq;
  var old = document.querySelector(
      'link[rel="stylesheet"][href^="chrome://theme/colors.css"]');
  if (!old || !old.parentNode) return;
  var next = document.createElement('link');
  next.rel = 'stylesheet';
  next.href = 'chrome://theme/colors.css?sets=ui,chrome&v=' + seq;
  next.onload = function() {
    if (seq !== colorSeq) { next.remove(); return; }
    var links = document.querySelectorAll(
        'link[rel="stylesheet"][href^="chrome://theme/colors.css"]');
    for (var i = 0; i < links.length; i++) {
      if (links[i] !== next) links[i].remove();
    }
  };
  next.onerror = function() { next.remove(); };
  old.parentNode.insertBefore(next, old.nextSibling);
}
window.refreshThemeColors = refreshThemeColors;

window.loadProtection = load;
window.showLevel = showLevel;
window.showFilterProblems = showFilterProblems;
window.showUserListStatus = showUserListStatus;
window.showNeverSleep = showNeverSleep;
window.showGpuDiagnostics = showGpuDiagnostics;
window.showRegional = showRegional;
window.showOffSites = showOffSites;
window.showWebStore = showWebStore;
window.showFolderSync = showFolderSync;
window.showReadingComfort = showReadingComfort;
window.showPrivacyControls = showPrivacyControls;
window.showDohProviderStatus = showDohProviderStatus;
window.showFingerprintAllowlistStatus = showFingerprintAllowlistStatus;
window.showLnaAllowlistStatus = showLnaAllowlistStatus;
window.showSessionRecovery = showSessionRecovery;
window.showPasswordHealth = showPasswordHealth;
window.showBreachCheck = showBreachCheck;
window.showPasskeyHealth = showPasskeyHealth;
window.showScriptletStatus = showScriptletStatus;
window.showEphemeralStorage = showEphemeralStorage;
window.showEphemeralSiteStatus = showEphemeralSiteStatus;
window.showEphemeralKeepSiteStatus = showEphemeralKeepSiteStatus;
window.showReaderAppearance = showReaderAppearance;
window.showReaderAppearanceSaveResult = showReaderAppearanceSaveResult;
window.showShortcuts = showShortcuts;
window.showShortcutSaveResult = showShortcutSaveResult;
window.showFamilySafeMode = showFamilySafeMode;
window.showFamilySafeModeResult = showFamilySafeModeResult;
window.showSafetyLog = showSafetyLog;
window.showSafetyLogClearResult = showSafetyLogClearResult;
window.showSafetyLogExport = showSafetyLogExport;
window.showPermissionsAudit = showPermissionsAudit;
window.showPermissionsRevokeResult = showPermissionsRevokeResult;
window.showStorageFootprint = showStorageFootprint;
window.showStorageCleanResult = showStorageCleanResult;
window.showBackupSyncAutoState = showBackupSyncAutoState;
window.showProfileBackupResult = showProfileBackupResult;
window.applyProtectionI18n = applyI18n;
chrome.send('getProtection');

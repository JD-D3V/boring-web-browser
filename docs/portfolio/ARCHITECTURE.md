# Architecture, five-minute version

## The base decision

This project does not write a rendering engine. It builds on
[ungoogled-chromium](https://github.com/ungoogled-software/ungoogled-chromium),
which is itself a patch set over stock Chromium that strips Google's
services, telemetry and background calls. Chromium's Blink engine, V8, the
sandbox and site isolation are all upstream and untouched.

- Shipped Release 5 base: **Chromium 159.0.8154.58** (ungoogled-chromium tag
  `159.0.8154.58-1.1`, shipped with 110 patches on Chromium 159).
- Release 6 staging branch: **44 active Chromium 159 patches** (consolidated
  down from 110 in Release 5, `-66` patches, `956 / 1,100` hunks, zero new
  patch files added, enforced under a 110-patch / 1,100-hunk ceiling by
  `patch_budget.py --check`) plus 46 feature modules (expanding Release 6's
  baseline 40 feature modules with `i18n`, `shortcuts`, `permissions`,
  `notes`, `storage`, and `bookmarks`), **21/21** standalone + libFuzzer C++
  harnesses, **21** isolated-world JS suites, **21/21** Rust/C++20 hot-path
  microbenchmarks, **38** Rust tests, **352 x 6** compile-time i18n keys, and
  native `boring_unittests` ahead of final PGO compile and release-gate
  verification on Chromium `159.0.8154.112`.
  See [LIMITATIONS.md](LIMITATIONS.md) for what is shipped versus staged.

## The layers

```
Chromium / Blink (upstream, pinned, untouched)
        |
ungoogled-chromium (de-Google patch set, upstream)
        |
boring-core/patches/<major>/ (thin hooks into Chromium)
        |
boring-core/components/boring/* + chromium_src/ + rust/ (modular features)
        |
the built browser
```

`boring-core` is structured to keep Chromium diffs small and rebaseable:

- Patch files live under `boring-core/patches/` (44 active patches in
  `boring-core/patches/series`, resolved via `boring-core/patches/159/`
  overrides and shared `boring-core/patches/`), applied in order by
  `boring-core/tools/apply.py`.
- Feature code lives in **46 feature modules** (expanding the baseline
  40 feature modules with `i18n`, `shortcuts`, `permissions`, `notes`,
  `storage`, and `bookmarks`) under `boring-core/components/boring/*` (plus
  `unittests/` backing the native `test("boring_unittests")` GN target in
  `boring-core/components/boring/BUILD.gn`)
  and overlay files under `boring-core/chromium_src/`, wired via GN targets
  (including `group(wave4_modules)` in `components/boring/core/BUILD.gn` so
  `gn check` verifies standalone Release 6 modules without adding Chromium
  patches).
- Core decision logic in newer modules (startup caches, sync crypto/merge
  and self-host sync config, Chromium/Firefox importer rules, scam/login
  impersonation/notification/QR guards, Passport risk explainer, translation
  language/model/bar state, DRM handoff rules, Cookie Containers, Workspaces
  model, Media Hub model, Reader prefs, update policy, Windows GPO policy
  mapping, crash log parser, GPU resilience diagnostics, screenshot geometry,
  compile-time UI i18n catalog, Windows-safe keyboard shortcut model/store,
  and Command Palette tab hygiene planner) is kept free of Chromium headers
  so standalone C++20 probes and native `boring_unittests` compile and test
  production code directly.

Keeping the patch surface small matters for one practical reason: Chromium
ships security fixes on its own schedule, and a smaller patch set is faster
to rebase onto each new upstream point release.

## Build configuration and release metadata

- **Single-source build config (`boring-core/tools/build_config.py`):**
  reads `boring-core/UPSTREAM_VERSION` and
  `boring-core/components/boring/core/boring_release.h` to resolve the
  active upstream tag, Chromium version and major milestone, patch set,
  build tree paths, and release version for both local tools and GitHub
  Actions workflows (with optional manual `workflow_dispatch` overrides).
  This keeps workflows and scripts from hardcoding milestone numbers or
  local tree paths.

## Core browser and privacy layers

- **New WebUI surfaces**, under `chrome://boring-*` and wired into
  Settings: a Protection page (modular `protection_page.{html,css,js}`
  embedded via `embed_protection_assets.py` and tested by
  `test_protection_page.js`, including the transparent connections table
  backed by `components/boring/protection/connections.json` and OTR-safe
  pref-write guards), a first-run welcome screen, a new tab page (bundled
  offline backdrops, floating dock of pinned sites and recent pages,
  optional on-click AI mode shortcuts), an on-click summary panel, and
  reader mode (`web_distiller` / `reader_mode`). Scam warnings render for
  sites on the scam list and for sites Quad9 blocks while it is the secure
  DNS provider.
- **Engine-level ad and tracker blocking**, via a small Rust static
  library (`boring-core/rust/`, crate `boring_adblock`) wrapping the
  third-party `adblock` crate and called from C++ over FFI
  (`components/boring/adblock/adblock_ffi.cc`), with lock-free immutable
  `Arc<Engine>` reads in `EngineHandle`, immutable `EngineSnapshot` reads in
  `AdblockService`, per-renderer concurrent Mojo runners for
  `AdblockCheckerImpl` and `CosmeticFiltersImpl`, multi-engine request and
  cosmetic fast paths (`boring_adblock_check_request_multi`,
  `boring_adblock_url_cosmetic_resources_multi`,
  `boring_adblock_hidden_class_id_selectors_multi`, and zero-JSON packed
  `boring_adblock_hidden_class_id_selectors_multi_packed`) using stack-backed
  `EngineList` storage in `AdblockService`, a zero-dependency FxHash hasher
  for `ScamList`, loopback fast-exit + exponential burst backoff
  (`100ms -> 250ms -> 500ms -> 1000ms`) in `cosmetic_filters.js`, strict
  OTR disk-leak and `BlockedCounts` partitioning guards, per-site toggles
  from the toolbar shield, and user-added HTTPS filter lists.
- **Warm startup cache v2, binary `ScamHostIndex`, lazy startup services,
  and deferred tab freezing** (`components/boring/adblock/startup_cache.{h,cc}`,
  `adblock_service.*`, `scam/scam_service.*`, `lists/list_updater.*`,
  `containers/container_service.*`, `folder_copy/{folder_copy,folder_sync_service}.cc`,
  `policy/boring_policy_pref_store.*`, `performance/idle_tab_freezer.*`):
  - Engine cache v2 writes a two-line header: line 1 holds a fast stat
    fingerprint (skipping raw filter-list reads and hashing when files on
    disk are unchanged) and line 2 holds a full content SHA-256 fallback.
  - `ScamHostIndex` compiles `scamlist.txt` into a pre-parsed, sorted flat
    binary cache (format v2 with bulk `memcpy` deserialization and a 4-lane
    64-bit word FNV-1a payload checksum, remaining backwards-compatible with
    legacy v1 byte-wise FNV-1a caches) so warm startups load in one
    contiguous read and perform zero-allocation `O(log N)` host lookups.
  - `ContainerService` loads `boring_containers.json` asynchronously on
    `io_task_runner_` (re-pushing live `ContainerProxyBridge` configs on
    completion while keeping the default Personal container usable
    immediately), `FolderCopy` and `FolderSyncService` gate eager startup on
    configured/enabled prefs via `BEST_EFFORT` UI tasks, and
    `BoringPolicyPrefStore` shares one process-wide `Software\Policies`
    registry watcher hub across Local State and Profile stores.
  - `LoadCoalescer` merges overlapping background list-load requests,
    `IdleTabFreezer` defers background-tab freezing votes and achieves 0-Hz
    steady-state idle wakeups (arming its recheck timer only while a tab is
    temporarily held awake), `BoringBarProvider` defers custom bangs loading
    until the first `!` query, `TranslateTabHelper` fast-exits on localhost,
    and `feature-defaults.patch` enables 9 verified Chromium 159
    `PerformanceManager` startup/RAM/idle policies.
- **Privacy defaults**, in `privacy-defaults.patch` and
  `fingerprint-uniform.patch`: HTTPS-first (balanced), Quad9 secure DNS
  (refusing known malware and phishing domains), WebRTC kept to proxied
  routes, and ungoogled-chromium fingerprint noise on canvas, text, and
  element sizes, plus uniform script-visible GPU/WebGPU strings, core
  count (8), touch points (0), and screen size (CSS media queries still
  read the real size).
- **Tracking parameter stripping and link debouncing**, in
  `components/boring/privacy/`: navigation throttles that strip cross-site
  tracking query parameters and skip tracking redirect/AMP hops (adapted
  from Brave, MPL-2.0, plus project rules).
- **Updater, binary delta pipeline, and portable notifier**, WinSparkle
  driven from `components/boring/update/` (`browser_updater.*`,
  `update_policy.*`, `delta_patch.*`):
  runs a bounded 64 KB appcast pre-flight checking version monotonicity
  (blocking downgrades and same-Chromium replays), pinned hosts, Ed25519
  signature syntax, SHA-256 syntax, feed freshness, and retry backoff before
  invoking WinSparkle on installed copies. Release 6 adds a bounded
  `BDELTA1` + `zstd` binary delta pipeline (`delta_patch.{h,cc}`, wired live
  into `BrowserUpdater::OnPreflightComplete`, `tools/make_delta.py`, optional
  `--delta` / `<sparkle:deltas>` in `make_appcast.py`) enforcing mandatory
  3-stage cryptographic verification (Ed25519 signature of the `.bdelta` file
  against compiled `kUpdateKey`, `from_sha256` verification of the cached base
  installer before decode, and `target_sha256` plus full-installer Ed25519
  signature verification of the reconstructed target before atomic staging on
  a `MayBlock` `ThreadPool` worker), deleting temporary files and falling
  straight back to WinSparkle's full `<enclosure>` on any mismatch, missing
  base, download failure, or I/O error, while honoring the
  `BoringUpdatesEnabled` managed policy. On portable zip copies (`kNotInstalled`),
  Release 6 runs the same read-only pre-flight to notify users of newer
  security releases without ever downloading or modifying portable files
  (off in private windows and when disabled).
- **Chrome Web Store installs**, via `extension-install-defaults.patch`
  (every install prompts) and a bundled, pinned copy of
  [chromium-web-store](https://github.com/NeverDecaf/chromium-web-store)
  (MIT) with its self-update URL removed, set up by
  `components/boring/webstore`.
- **Spellcheck fallback**, an en-US Hunspell dictionary (SCOWL licence)
  shipped beside the browser; Windows' own checker still goes first.

## Scam shield, Passport, and behavioral guards

- **Daily global scam feeds, signed list refresh, and reviewed scriptlets**
  (`tools/get_scamlist.py`, `tools/publish_lists.py`,
  `tools/publish_scriptlets.py`, `.github/workflows/lists.yml`,
  `.github/workflows/scriptlets.yml`, `components/boring/lists/`):
  - Release 5 shipped with CERT Polska Warning List and DurableNapkin Scam
    Blocklist. Release 6 foundation adds PhishDestroy Content Active
    (`phishdestroy-content`, MIT) and moves `.github/workflows/lists.yml`
    to a daily schedule.
  - Every published bundle passes Rust `check_lists` parsing, per-source
    floors, shrink guards, strict ICANN public-suffix checks, and
    `NEVER_BLOCK` / `PLATFORM_SUFFIXES` protections before its manifest is
    signed with ECDSA P-256. The browser compares per-file SHA-256 hashes
    against `lists.json` and only downloads changed files, never rolling
    back to an older list date.
  - `ScriptletUpdater` (`components/boring/lists/scriptlet_updater.*`)
    separates reviewed uBlock Origin scriptlet hot-updates onto a dedicated
    ECDSA P-256 signed `scriptlets` tag (`workflow_dispatch`-only
    `.github/workflows/scriptlets.yml`), enforcing strict monotonic versions,
    a 2 MB cap, exact SHA-256, and live `boring_resources_new()` parse
    validation before atomic swap into `AdblockService` (never part of daily
    `lists.json`).
- **Engaged, IDN, and live login/payment-form impersonation protection**
  (`components/boring/scam/lookalike_brands.*`,
  `lookalike_navigation_throttle.cc`, `login_impersonation.*`,
  `login_impersonation_detect.js`): checks navigations against an expanded
  list of 282 global payment, banking, crypto, account, retail, postal,
  toll, DMV, and tax/identity brands (plus `kOtherAddresses` aliases), plus
  sites the user has already engaged with and IDN/punycode spoofing
  patterns. Release 6 adds an isolated-world structural password/payment-form
  extractor (`kBoringWorldId`, never reading `<input>` values) wired into
  `PhoneScamTabHelper` to warn before credentials are entered on
  brand-impersonating domains and flag High Risk in Passport.
- **Site Passport and plain-language risk explainer**
  (`components/boring/passport/risk_explainer.{h,cc}`, `passport_words.*`,
  `registry_check.*`, `chromium_src/.../boring_passport_*`):
  - Combines strictly local signals (first visit, lookalike match,
    punycode spoof, offline read-only password and payment-card field
    detection without reading field values, recent RDAP registration under
    30 days when checked, insecure HTTP, and fake support warning) into a
    calm summary (`kNone`, `kCaution`, or `kHighRisk`) inside the Passport
    bubble.
  - Makes zero automatic network requests. Only pressing "Check
    registration date" sends one RDAP lookup to the registry listed in the
    bundled IANA bootstrap table (`rdap_bootstrap.inc`).
- **Notification, fake-CAPTCHA, QR/URL, ClickFix/FileFix, RMM, and phone
  scam guards** (`components/boring/guards/`, `components/boring/scam/phone/`,
  `components/boring/scam/takeover/`):
  - `notification_guard.{h,cc}`, `notification_guard_tab_helper.{h,cc}`, and
    isolated-world `notification_trap_detect.js` screen abusive notification
    prompts, run bounded visible-overlay fake-CAPTCHA DOM scans, track
    dismissed permission prompts via `NotificationPermissionContext`, and
    record lookalike signals from `LookalikeNavigationThrottle` (Passport
    known-site marks never relax this guard).
  - `qr_url_guard.{h,cc}` evaluates navigation redirect-chain hops,
    QR-decoded payloads, and suspicious copied URLs (`ClipboardGuard`) for
    open-redirect, `data:`/`javascript:`, credential-in-URL, raw-IP, and
    punycode spoofing risks.
  - **Live On-Page Offline QR Code Destination Inspector**
    (`components/boring/guards/qr_decoder.js`, `qr_inspector.{h,cc}`,
    `chromium_src/.../boring_qr_preview_bubble.{h,cc}`): right-click
    "Inspect QR code safely" decodes same-origin images/canvases offline in
    `kBoringWorldId` (falling back to `CopyFromSurface` + pure C++20
    `DecodeQrFromGrayscale` for cross-origin images), screens destinations
    with `InspectDecodedQrPayload`, and opens a calm preview bubble with
    extra-confirm/block gates for dangerous schemes and OTR-safe copy.
  - **Family Safe Mode, Local Safety Log, ClearFake, and Scam Shield v4/v5
    BitB / OAuth / Crypto-Wallet / ClickFix v2 Guards**
    (`components/boring/scam/family_safe_mode.{h,cc}`, `safety_log.{h,cc}`,
    `scam/phone/fake_update_detect.js`, `scam/bitb_oauth_guard.{h,cc}`,
    `scam/bitb_detect.js`, `scam/wallet_seed_guard.{h,cc}`,
    `scam/wallet_seed_detect.js`, `guards/clickfix_page_guard.{h,cc}`):
    1-click "Extra Protection" profile lockdown with atomic pre-change
    snapshot and clean revert (respecting GPO managed prefs and OTR
    read-only), bounded 250-entry non-OTR `<Profile>/boring_safety_log.json`
    (origin hostnames only, zero PII, JSON/Markdown export, wired across
    download/clipboard/QR/notification/ClickFix/wallet guards), isolated-world
    fake browser update lure detection, pure C++20 + isolated-world
    Browser-in-the-Browser (BitB) fake login popup and OAuth/SSO
    over-privileged consent / device-code phishing guards (fuzzed by
    `fuzz_bitb_oauth.cc`), Crypto-Wallet Seed-Phrase Phishing & Web3 Drainer
    guard (fuzzed by `fuzz_wallet_seed_guard.cc`, tested by
    `test_wallet_seed_detect.js`, zero `<input>`/`<textarea>` value reads),
    and ClickFix v2 / FileFix deobfuscation + on-page fake-CAPTCHA step
    guard (fuzzed by `fuzz_clickfix_v2.cc`).
  - `shell_command.{h,cc}`, `remote_access_tools.*`, and
    `download_guard.cc` detect ClickFix/FileFix clipboard command lures,
    scammer remote-access tools, and dangerous download lures/double
    extensions.
  - `phone_scam_detect.js` and `takeover_policy.*` cover fake tech-support
    phone banners (including international toll-free patterns and fake
    BSOD/countdown traps) and screen/keyboard lock takeovers.

## Daily-driver, sync, and enterprise modules (staged in Release 6)

The 46 feature modules under `boring-core/components/boring/` (`accessibility`,
`accounts`, `adblock`, `ai`, `assistance`, `bookmarks`, `branding`,
`clipboard_shield`, `command_palette`, `containers`, `core`, `crashes`,
`downloads`, `drm_handoff`, `earlier`, `folder_copy`, `guards`, `i18n`,
`importer`, `lists`, `media`, `newtab`, `notes`, `notices`, `passport`,
`password_hygiene`, `performance`, `permissions`, `policy`, `popunder`,
`privacy`, `protection`, `reader`, `scam`, `screenshot`, `search`, `serp`,
`session_guard`, `shortcuts`, `storage`, `sync`, `translate`, `update`,
`webstore`, `welcome`, `workspaces`) plus `unittests/` add the following staged
capabilities:

- **Multi-browser and Windows Firefox importer + extension assistant**
  (`components/boring/importer/`):
  `chromium_profile_rules.{h,cc}` and `chromium_profiles.*` discover
  profiles across 7 Chromium-family browsers on Windows (Google Chrome,
  Microsoft Edge, Brave, Vivaldi, Opera, Opera GX, and Chromium), handling
  both multi-profile `Local State` layouts and Opera root layouts.
  `firefox_profile_discovery.*` discovers Windows desktop (`%APPDATA%`) and
  Microsoft Store MSIX (`Mozilla.Firefox_*`) Firefox profiles with strict
  path-traversal validation, `bookmarks_html_importer.{h,cc}` parses Netscape
  `bookmarks.html` and Reading List exports non-recursively under strict
  8 MiB / depth 32 / 10,000 bookmark / HTTP(S)-only bounds (paired with a
  Welcome Wizard guided password CSV deep-link to
  `chrome://password-manager/settings` and fuzzed by `fuzz_bookmarks_html.cc`),
  and `extension_inventory.*` maps installed Chrome/Firefox extensions locally
  with zero network lookups. Imports bookmarks, history, and added search
  engines only; never passwords or cookies.
- **Encrypted BYO-folder sync, opt-in self-hosted sync, and `boring-vault-cli`**
  (`components/boring/folder_copy/`, `components/boring/sync/`,
  `sync-server/`, `sync-server/cmd/boring-vault-cli/`):
  - `folder_sync_crypto.*`, `folder_sync_merge.*`, and `folder_sync_service.*`
    synchronize bookmarks, settings, and custom filter rules bidirectionally
    through any user-chosen local or cloud-synced folder with zero browser
    network calls (never passwords or cookies), using the `BSYNC01` 52-byte
    AAD-authenticated AEAD envelope (PBKDF2-HMAC-SHA256 600,000 iterations or
    scrypt + AES-256-GCM or ChaCha20-Poly1305) and a conflict-safe
    LWW-Element-Set CRDT with accidental-wipe protection.
  - `components/boring/folder_copy/profile_backup.{h,cc}` (fuzzed by
    `fuzz_profile_backup.cc`) builds single-file encrypted `.bbackup`
    portable profile archives reusing `BSYNC01` (`scrypt` + `AES-256-GCM`,
    distinct AAD `"boring-profile-backup-v1"`, `<= 32 MiB` manifest cap,
    strict schema/unknown-key/path-traversal validation, strictly excluding
    cookies, passwords, tokens, and history) with side-effect-free Dry-Run
    Preview and transactional Rollback-Safe Restore (refused in OTR).
  - `components/boring/sync/` (`self_host_sync_config.*`,
    `self_host_sync_client.*`, `self_host_sync_scheduler.*`, `pairing_qr.*`)
    provides an opt-in, DPAPI-protected client for the repository's
    self-hosted Go `sync-server/` (`/healthz` and `/v1/command/`), carrying
    only `BSYNC01` encrypted vaults, strictly off by default, blocked in
    private windows, and declared under `self_host_sync` in
    `connections.json`. Includes an opt-in background auto-sync scheduler
    (default OFF, `5..1440` min interval, `5m -> 15m -> 60m -> 240m` backoff,
    immediate pause on `birthday_mismatch`/conflict/wipe-guard/auth/GPO/OTR,
    serialized on `FolderSyncService::io_task_runner()`) and zero-network
    `BORING-PAIR-V1` offline pairing QR SVG generation (ISO/IEC 18004 V1-10,
    strictly numeric `<rect>` output, zero embedded auth tokens by default).
  - `sync-server/cmd/boring-vault-cli/` is a pure-Go, zero-dependency,
    cross-platform, read-only CLI (`inspect`, `verify`, `list-bookmarks`,
    `list-tabs`, `export-bookmarks`, `export-tabs`) that decrypts and
    exports `BSYNC01` vaults to standard Netscape HTML, Markdown, or JSON
    without requiring the browser (accepting passphrases only via
    interactive prompt, `--passphrase-env`, or `--passphrase-file`).
- **Cookie Containers, per-container proxy routing, and ephemeral site
  storage auto-purge** (`components/boring/containers/`,
  `components/boring/privacy/ephemeral_*`):
  isolates site storage into named `StoragePartition` containers (`schema_version`
  v2, backward-compatible with v1 stores) with omnibox badge and menu UI
  (`BoringContainerBadge`, `BoringContainerMenu`, `BoringContainerProxyPopup`).
  Each non-default container optionally configures `Inherit`, `Direct`, or a
  fixed `HTTP`, `HTTPS`, `SOCKS4`, or `SOCKS5` proxy server (`container_proxy.{h,cc}`,
  strictly rejecting embedded credentials, PAC/WPAD URLs, invalid ports, and
  delimiter/control-character injection, and never storing proxy passwords).
  `ContainerService::MaybeApplyContainerProxyToNetworkContextParams()`
  (hooked in `ChromeContentBrowserClient::ConfigureNetworkContextParams`)
  matches Chromium's `Storage/ext/boring_container/<UPPER_HEX_12(SHA256(id)[0..6])>`
  partition path and interposes a forwarding `ContainerProxyBridge`
  (`ProxyConfigClient` receiver + downstream remote) on every non-default
  container partition including `kInherit`, so `kInherit <-> kFixedServer /
  kDirect` edits apply live via `OnProxyConfigUpdated()` without restarting,
  live OS/VPN proxy updates stay intact in `kInherit` mode, and enterprise
  `ProxyServer`/`ProxyMode` (`kProxy`) or `BoringContainerProxyAllowed=false`
  GPO policies strictly block container proxy overrides. Declared opt-in with
  `hosts: []` under `container_proxy` in `connections.json`. SOCKS5 resolves
  domain names (DNS) through the configured proxy server, while HTTP/HTTPS
  and SOCKS4 proxies may resolve domain names locally. Separately,
  `EphemeralSiteCleaner` automatically purges storage across default and
  container partitions for opted-in ephemeral sites or global ephemeral
  sessions after a 5-second grace timer on tab close (never attaching to
  off-the-record profiles).
- **Local crash inspector and Windows Group Policy enforcement**
  (`components/boring/crashes/`, `components/boring/policy/`,
  `packaging/enterprise/`):
  - `chrome://boring-crashes` (`crashes_ui.cc`, `crash_log_store.*`)
    inspects local Crashpad metadata strictly offline with zero upload
    endpoints.
  - `BoringPolicyPrefStore` and `policy_mapping.{h,cc}` enforce Windows
    Group Policy registry keys (`HKLM`/`HKCU`) with 1:1 parity against
    `packaging/enterprise/boring-browser.admx` and `en-US/boring-browser.adml`
    (10 Chromium-native policies under `Software\Policies\Chromium` and 15
    Boring policies under `Software\Policies\BoringBrowser`, including
    `BoringContainerProxyAllowed` and `BoringUpdatesEnabled`), verified by
    `boring-core/tools/validate_admx.py`.
- **Media Hub, Workspaces, Reader Mode, and daily-driver polish**
  (`components/boring/media/`, `components/boring/workspaces/`,
  `components/boring/reader/`, `components/boring/accessibility/`,
  `components/boring/clipboard_shield/`, `components/boring/command_palette/`,
  `components/boring/downloads/`, `components/boring/password_hygiene/`,
  `components/boring/popunder/`, `components/boring/session_guard/`):
  - `MediaHubController` persists per-site `AutoplayPolicy` (`kAllow`,
    `kMuteAutoplay`, `kBlockAutoplay`), enforced in
    `ChromeContentBrowserClient::DetermineWebContentsAutoplayPolicy()`
    (after enterprise GPO and before MEI bypass) with immediate
    `OnWebPreferencesChanged()` updates from `BoringMediaPopup` plus PiP
    controls.
  - `WorkspaceModel`, atomic `WorkspaceStore` (with `.corrupt.bak`
    quarantine), `WorkspaceController`, and Side Rail `BoringWorkspaceStrip`
    / `BoringWorkspaceMenu` support Windows-safe `Alt+Shift+1..9` and
    `Alt+Shift+0` (MRU) keyboard shortcuts (avoiding Windows `Ctrl+Alt`
    AltGr/`DCHECK` conflicts).
  - `ReaderScrollKeeper` restores scroll anchors and injects saved
    `ReaderPrefs` typography/palette/column-width CSS (`GenerateReaderStylesheet`)
    into `chrome-distiller://` pages inside `kBoringWorldId`, paired with
    offline outline, local OS-only TTS helpers, and a dedicated Reader Mode
    appearance card on `chrome://boring-protection` that atomically persists
    `<Profile>/Boring Reader Prefs` (honoring newer-schema and off-the-record
    read-only guards).
  - `performance/gpu_diagnostics.*` surfaces live graphics adapter, Skia
    backend, Canvas 2D, WebGL/WebGL 2, hardware video decode, GPU raster,
    and SkiaGraphite feature status on `chrome://boring-protection` with a
    restart-aware hardware acceleration switch (managed-policy and
    off-the-record safe).
  - `command_palette` adds cross-window open tab search
    (`GlobalBrowserCollection`), non-OTR live recent history search
    (`HistoryService` + `CancelableTaskTracker`), live custom containers from
    `ContainerService`, per-tab RAM badges, per-workspace live RAM summaries
    (`performance/memory_summary.{h,cc}` on `BoringWorkspaceStrip`), and
    deterministic tab hygiene power actions (`tab_cleanup_planner.{h,cc}`:
    Close duplicate tabs, Sleep background tabs, Sleep heavy tabs `>400 MB`,
    and Mute other tabs, respecting `Never sleep` sites and active/pinned/
    audible/media/form guards), domain auto-grouping
    (`tab_group_planner.{h,cc}`, `Alt+Shift+G`), keyboard split-view pane
    controls (`Alt+Shift+X/L/E/U` swap/layout/ratio cycle/unsplit), emergency
    1-click **Panic / Lockdown** (`> panic`, `> lockdown`) and strictly
    zero-PII **Family Safety Audit** export (`> safety audit`,
    `panic_lockdown.{h,cc}`, fuzzed by `fuzz_panic_lockdown.cc`, respecting
    OTR and enterprise GPO locks with off-UI-thread `SafetyLogStore` counts),
    and `Ctrl+Shift+A` instant `@` Tab Search mode alongside custom Memory Saver
    idle discard timeout tuning (`5..720` min backed by Local State
    `kMemorySaverModeTimeBeforeDiscardInMinutes` in
    `boring_memory_saver_bridge.cc` and `chrome://boring-protection`).
  - `privacy/doh_providers.{h,cc}` and `webstore/extension_auditor.{h,cc}` add
    an opt-in Secure DNS (DoH) Provider Picker (Quad9 Filtered default,
    Cloudflare, Mullvad, or custom HTTPS RFC 6570 template validated with
    `net::DnsOverHttpsConfig::FromString()` and disclosed under
    `doh_provider_picker` in `connections.json`) plus a live local runtime
    Extension Safety Auditor (`Low`/`Caution`/`High` risk scoring for
    sideloads, high-risk permission combos, and granted-vs-active
    escalations) inside `chrome://boring-protection`.
  - Per-site Shields (`boring_protection_button.{h,cc}`) adds per-site
    JavaScript blocking, GPO-aware Fingerprint Shield exceptions, Ephemeral
    forget-on-close toggles, 1-click "Site broken? Relax protections" +
    restore, Undo last blocked element, and an expandable offline "Privacy &
    Fingerprint Proof" section backed by `privacy/fingerprint_audit.{h,cc}`
    and zero-network `fingerprint_audit_probe.js` (fuzzed by
    `fuzz_fingerprint_audit.cc`, tested by `test_fingerprint_audit_probe.js`,
    evaluating 10 surfaces honestly with OTR-safe `scw.MarkAsOffTheRecord()`
    proof copy), paired with right-click "Block element" and OTR-safe "Copy
    clean link" (`StripTrackingParamsForCopy`) in both the link context menu
    and Omnibox context menu.
  - `downloads/binary_inspector.{h,cc}` (covered alongside 20 other parsers by
    21/21 standalone + libFuzzer C++ harnesses in `tools/fuzz/run_fuzz.py`)
    adds offline static
    analysis for Windows `.lnk` ShellLinks, bounded ISO-9660/Joliet disc
    images (`<= 256` root entries), PE32/PE32+ Authenticode signature-table
    presence and disguised-extension mismatches, and bounded streaming FIPS
    180-4 SHA-256 (`<= 256 MiB`), wired into `download_guard.cc` and an
    off-UI-thread Boring Shelf Download Safety Inspector with copyable
    SHA-256, MotW `ZoneId=3/4` status, and 1-click Quarantine (Delete).
  - `components/boring/permissions/` (`permissions_audit.{h,cc}`,
    `permissions_bridge.h`, and `chrome/browser/boring/permissions_bridge_impl.cc`)
    adds a Site Permissions & Privacy Audit Dashboard on
    `chrome://boring-protection` that classifies active site grants by risk
    tier, flags stale (`>60d`) unused grants, enforces strict read-only
    preservation of policy-managed grants, and unconditionally refuses
    revocations in off-the-record profiles.
  - `components/boring/search/search_bangs.{h,cc}` (wired into
    `boring_bar_provider.cc` on an off-UI `MayBlock` `SequencedTaskRunner` and
    fuzzed by `fuzz_search_bangs.cc`) adds 100% local zero-telemetry omnibox
    search bangs (`!w`, `!gh`, `!mdn`, etc.) plus a bounded atomic
    `<Profile>/Boring Search Bangs` custom store enforcing HTTPS-only RFC 3986
    template validation (rejecting HTTP, embedded credentials, loopback, and
    non-Global-Unicast IPv6) and strict OTR read-only guarantees.
  - **Wave 23 staged productivity, privacy transparency, and maintenance
    modules:**
    - `components/boring/notes/` (`notes_store.{h,cc}`, `<Profile>/Boring Notes`
      atomic page/origin-linked Markdown store) +
      `workspaces/workspace_export.{h,cc}` (Markdown/Netscape HTML/JSON export
      and bounded safe import, fuzzed by `fuzz_workspace_export.cc`) wired into
      Boring Shelf alongside dedicated Reading List controls.
    - `privacy/link_unwrapper.{h,cc}` (linear non-backtracking redirector,
      AMP, and ClearURLs unwrapper, fuzzed by `fuzz_link_unwrapper.cc`),
      `adblock/privacy_activity_log.{h,cc}` (in-memory host-only CNAME/debounce/
      bounce ring buffer, zero OTR leakage), and
      `privacy/site_troubleshooter.{h,cc}` ("Why did this site break?" minimal
      GPO/OTR-aware remediation advisor inside the Shields popup).
    - `components/boring/storage/` (`storage_footprint.{h,cc}`,
      `storage_bridge.h`, and `chrome/browser/boring/storage_bridge_impl.cc`)
      adding Profile Health (bounded off-UI 8-store inventory), Per-Site
      Storage Footprint Manager ("Clean bloat, keep logins" strictly excluding
      `DATA_TYPE_COOKIES`), and metadata-only Cookie-Jar Audit (zero cookie
      values read) on `chrome://boring-protection`.
    - `media/media_diagnostics.{h,cc}` + `boring_gpu_diagnostics_bridge.cc` +
      `boring_media_popup.{h,cc}` surfacing live AV1/HEVC/VP9/H.264 HW decode/
      encode tiers, counts-only WebRTC call readiness, honest Widevine/Edge
      DRM status, and rate-limited (`>= 10s` cooldown) 1-click GPU/media restart.
    - `components/boring/bookmarks/bookmark_hygiene.{h,cc}` (fuzzed by
      `fuzz_bookmark_hygiene.cc`) + `welcome_ui.cc` card for 100% offline
      tracking-param cleaning, canonical deduplication, cascading empty-folder
      pruning, informational public `http://` reporting, and atomic rollback
      (`<Profile>/boring_bookmarks_undo.json`).
    - `session_guard/named_sessions_store.{h,cc}` (fuzzed by
      `fuzz_named_sessions.cc`) persisting up to 64 named multi-window
      snapshots (`<Profile>/boring_named_sessions.json`, HTTP(S)-only, zero
      OTR/credentials) with Command Palette (`boring_command_palette_popup.{h,cc}`)
      and `BoringSessionRecoveryBridge` (`boring_session_recovery_bridge.{h,cc}`)
      save/restore integration plus `ExportSessionMarkdown`.
    - `reader/article_archiver.{h,cc}` + `reader/article_extract.js` (fuzzed by
      `fuzz_article_archiver.cc`, tested by `test_article_extract.js`) +
      `boring_reader_button.{h,cc}` for 1-click offline Markdown (`.md`) and
      CSP-sandboxed single-file HTML (`.html`) article archiving.
  - `password_hygiene` provides opt-in Have I Been Pwned k-anonymity
    (`hibp_breach_check` in `connections.json`), `clipboard_shield` guards
    sensitive clipboard handling, `downloads` hardens download hygiene,
    `popunder` blocks pop-under abuse, `session_guard` protects session
    recovery, and `accessibility` provides high-contrast and focus-trap
    helpers.
- **Zero-bloat compile-time UI localization (`components/boring/i18n/`)**:
  - `tools/gen_i18n_catalog.py` compiles 6 locale JSON catalogs (`en`, `es`,
    `fr`, `de`, `pt-BR`, `ja`) with strict key/placeholder parity and XSS
    validation into a static C++20 lookup table (`catalog_data.inc`, zero
    runtime disk I/O, zero `//chrome/` or `//content/` dependencies).
  - Resolves Chromium's active application locale (`g_browser_process->GetApplicationLocale()`)
    with clean BCP-47 fallback (`es-MX` -> `es`, `pt-PT` -> `pt-BR`, unknown
    -> `en`), hydrates all 5 Boring WebUI pages (`welcome`, `crashes`, `ai`,
    `newtab`, `protection`) via script-escaped `i18n.js` and `textContent`
    only (never `innerHTML`), and localizes Guard/DRM infobars and native
    Views bubbles/menus (`Passport`, `Workspaces`, `Media Hub`, `Translate`).
- **Windows-safe custom keyboard shortcut remapper (`components/boring/shortcuts/`)**:
  - Pure C++20 `shortcut_model.{h,cc}` and `shortcut_store.{h,cc}` validate
    and atomically persist `<Profile>/boring_shortcuts.json` (with
    `.corrupt.bak` quarantine and strict off-the-record read-only protection),
    explicitly forbidding Windows AltGr conflicts (`Ctrl+Alt`), bare or
    Shift-only printable keys, critical reserved browser/OS chords, and
    duplicate effective bindings.
  - `shortcut_registry.{h,cc}` loads overrides asynchronously off the UI
    thread on a serialized `MayBlock` `SequencedTaskRunner` with an in-memory
    cache, applies validated overrides inside `BrowserView::LoadAccelerators()`
    without clobbering unrelated Chromium shortcuts, live-reloads open
    windows via `ReloadBoringAcceleratorsForProfile()` after saves/resets
    (cleaning up cleanly on `~BrowserView()`), and backs management cards on
    `chrome://boring-protection` and `SiteRulesHandler` (`getShortcuts`,
    `saveShortcut`, `resetShortcuts`).
- **Private on-device translation and signed spellcheck packs**
  (`components/boring/translate/`):
  - `language_detector.*`, `model_registry.*`, `model_store.*`,
    `pack_downloader.*`, `translate_bar_state.*`, `translate_tab_helper.*`,
    isolated-world `dom_translator.js`, and `bergamot_bridge.js` (WASM
    runtime adapter with chunking, 2-hop English pivot chaining, navigation
    cancellation, and crash/timeout recovery).
  - Never sends page or typed text off-device and never downloads models or
    dictionaries automatically. Packs are fetched over HTTPS only on
    explicit user action, verified by ECDSA signature / SHA-256 before
    saving locally, and declared under `translate_models` and
    `spellcheck_packs` in `connections.json`.
- **DRM Edge handoff** (`components/boring/drm_handoff/`):
  - `drm_handoff.*`, `drm_handoff_infobar.*`, and
    `drm_handoff_tab_helper.*` detect Widevine-gated streaming pages when
    `kDrmPlaybackAvailable` is `false` via curated `KnownDrmSites` on
    navigation plus renderer console EME diagnostics (deliberately avoiding
    fragile Blink EME patches; `OnEmeKeySystemUnavailable()` has no direct
    Blink caller). Launches occur only inside `Accept()` on explicit user
    click for public HTTPS URLs, and prompts never show in Incognito.
- **Built-in screenshot and page capture tool**
  (`components/boring/screenshot/`):
  - Supports visible-viewport capture, interactive region selection
    (zero-dependency isolated-world accessible `region_selector.js` with
    mouse/pointer and keyboard controls and full DOM/listener teardown
    before capture), offline quick annotation and privacy redaction
    (`annotation_editor.js` closed Shadow DOM drag blur/blackout/highlight +
    `pii_redactor.{h,cc}` linear non-backtracking PII detection and
    irreversible RGBA mosaic/blackout applied prior to PNG encoding and
    OTR-aware clipboard writes), and bounded full-page scrolling capture
    (capped at 16,384 px, 128 MiB, and 128 tiles).
  - Encodes PNGs off-network, sanitizes default filenames, writes files off
    the UI thread via atomic sibling temp files, and marks clipboard writes
    off-the-record in Incognito windows.
- **Assistance helpers scope** (`components/boring/assistance/`):
  - `embed_scripts.py` is actively shared by `media`, `scam/phone`,
    `screenshot`, `translate`, and `guards` to embed isolated-world scripts.
    `assistance_session.{h,cc}` (`//components/boring/assistance:assistance`)
    currently has no browser GN dependents and is exercised only by offline
    protocol tests (`assistance_protocol.test.cjs`, `smoke_assistance.py`).

## Native window parts and branding

- **UI shape and Glass UI**: toolbar, tab shape, omnibox, settings layout,
  Windows 11 Desktop Acrylic framing, top-bar gradients, opaque rounded
  menus/popups, and Quartz prism branding applied through focused Chromium
  UI patches and `boring-core/tools/rebrand.py`.
- **Native Views parts** (`boring-core/chromium_src/`): the Bar (address
  bar search over open tabs, Settings, and actions), the Accounts shortcut
  button and popup, the Passport chip and bubble, the Shelf side panel
  with Side Tabs, Earlier tabs (idle-tab archiving to a profile file), and
  the staged Workspaces strip and menu.

## What it deliberately does not touch

- **Sandbox and site isolation** are never disabled. This is treated as a
  hard invariant, not a user setting.
- **Widevine/DRM** is not bundled or re-enabled in shipped builds (see
  [LIMITATIONS.md](LIMITATIONS.md)).
- **No custom cryptography.** Blocklist signing uses ECDSA P-256, browser
  update signing uses WinSparkle Ed25519, encrypted BYO-folder sync uses
  standard PBKDF2-HMAC-SHA256 or scrypt with AES-256-GCM or
  ChaCha20-Poly1305, and release provenance uses GitHub SLSA attestations.

## Tooling and verification harnesses

`boring-core/tools/` holds the automation that keeps the patch layer
maintainable and measurable:

- **Tree and patch lifecycle:** `build_config.py`, `apply.py`
  (`--restore`), `make_patch.py`, `rebase_check.py`, `bump.py`,
  `joblock.py`, `clean_tree.py`, `patch_budget.py`, `pre_compile_check.py`.
- **Functional, policy, security, and native test gates:** `smoke_*.py` and
  `smoke_all.py` (headless CDP suites), `run_window_pass.py` (real-window
  verification), `net_audit.py` (9-scenario network audit),
  `check_connections.py`, `security_audit.py`, `validate_admx.py`,
  `verify_update_recovery.py`, `check_package.py`,
  `branded_string_check.py`, native `components/boring:boring_unittests`
  (`boring_unittests.exe`), and `release_gate.py` (auto-running
  `boring_unittests.exe` when built, `validate_admx.py`, and optional
  `--stage perf` / `--perf-report`).
- **Automated performance, protection, compatibility, and scorecard
  harnesses:**
  - `tools/bench/run_microbench.py`: offline deterministic Rust and C++20
    hot-path micro-benchmark harness covering 21 core kernels (single- and
    multi-engine adblock request & cosmetic FFI, packed zero-JSON cosmetic
    FFI, rule validation, scam host index lookup and deserialization, login
    impersonation scoring, LNA/privacy-referer checks, link unwrapper, BitB/
    OAuth classification, search bangs expansion, article archiver
    sanitization, and encrypted folder-sync AEAD) with `--check` regression
    budget verification.
  - `bench_compare.py` and `perf_regression_gate.py`: interleaved local
    loopback benchmark comparing Boring Browser against installed Chrome,
    Edge, Brave, and Vivaldi (including `--preset r6-vs-chrome` 50-tab
    head-to-head mode) across cold startup, warm startup, multi-tab memory,
    settled idle CPU, and an optional local JS/DOM/Canvas workload, paired
    with `perf_regression_gate.py` checking candidates against the real
    measured Release 5 baseline
    (`boring-core/tools/testdata/perf_baseline_r5.json`) with automatic
    25-tab vs 50-tab per-tab normalization and offline `--self-check` CI
    coverage.
  - `bench_scam.py`: offline local C++20 + Node.js 11-vector Scam Corpus v4
    benchmark (`testdata/scam_v4_corpus.json`) validating recall (`>= 95%`),
    false-positive rate (`< 0.1%`), and adversarial/Wave 24 v5 evasion
    coverage directly against compiled production detectors.
  - `bench_protection.py`: strictly headless loopback 5-dimension privacy
    and protection benchmark (ad/tracker blocking, tracking-parameter
    stripping, cookie-banner handling, fingerprint surface uniformity, and
    `--log-net-log` zero unexpected external requests).
  - `compat_matrix.py`: strictly headless loopback 10-workflow daily-driver
    compatibility harness (media codecs/MSE, print-to-PDF, OAuth
    popup/redirect and SameSite cookies, clipboard/keyboard accessibility,
    WebAuthn/passkey API, Canvas/WebGL/WebGPU under fingerprint noise,
    session/discard recovery, WebRTC SDP/ICE local-IP leak check, WebRTC
    loopback DataChannel/MediaStream, and GPU video decode MediaCapabilities).
  - `make_scorecard.py`: stdlib-only strict schema-validating generator
    that reads real JSON outputs from the harnesses above (3-pillar or
    4-pillar with optional `--scam`), evaluates engineering targets without
    fabricating missing values, and emits Markdown and self-contained
    zero-external-asset HTML scorecards.
- **Release, lists, and signing verification:** `get_filterlists.py`,
  `get_scamlist.py`, `get_ubo_resources.py`, `publish_lists.py`,
  `make_appcast.py`, `rename_release.py`, `sign_windows.py`,
  `make_winget.py`, `.github/workflows/release.yml` (with SLSA provenance
  via `actions/attest-build-provenance`), and
  `.github/workflows/signpath-verify.yml` (read-only verification of
  `SHA256SUMS.txt`, SLSA attestations, and Windows Authenticode status).

## Why this shape

The goal is to inherit Chromium's engine, sandboxing, and security patch
cadence intact, isolate Boring Browser's own features into clean,
independently testable components with zero telemetry, prove privacy and
performance with repeatable local harnesses, and keep the Chromium patch
delta small enough for one maintainer to keep current.

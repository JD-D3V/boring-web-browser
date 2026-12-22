# Architecture, five-minute version

## The base decision

This project does not write a rendering engine. It builds on
[ungoogled-chromium](https://github.com/ungoogled-software/ungoogled-chromium),
which is itself a patch set over stock Chromium that strips Google's
services, telemetry and background calls. Chromium's Blink engine, V8, the
sandbox and site isolation are all upstream and untouched.

- Shipped Release 5 base: **Chromium 159.0.8154.58** (ungoogled-chromium tag
  `159.0.8154.58-1.1`).
- Release 6 foundation branch: staged modular C++20, WebUI, JS and tooling
  layers built on the same Chromium 159 patch surface (zero new Chromium
  patches added) ahead of compiling and gating Chromium `159.0.8154.112`.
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

- Patch files live under `boring-core/patches/` (with milestone-specific
  rebased sets such as `boring-core/patches/159/`), applied in order by
  `boring-core/tools/apply.py`.
- Feature code lives in our own directories under
  `boring-core/components/boring/*` and overlay files under
  `boring-core/chromium_src/`, wired via GN targets (including
  `group(wave4_modules)` in `components/boring/core/BUILD.gn` so `gn check`
  verifies standalone Release 6 modules without adding Chromium patches).
- Core decision logic in newer modules (startup caches, sync crypto/merge,
  importer rules, scam/notification/QR guards, Passport risk explainer,
  translation language/model/bar state, DRM handoff rules, Workspaces model,
  and screenshot geometry) is kept free of Chromium headers so standalone
  C++20 probes compile and test production code directly offline.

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
  Settings: a Protection page (including the transparent connections table
  backed by `components/boring/protection/connections.json`), a first-run
  welcome screen, a new tab page (bundled offline backdrops, floating dock
  of pinned sites and recent pages, optional on-click AI mode shortcuts),
  an on-click summary panel, and reader mode (`web_distiller` /
  `reader_mode`). Scam warnings render for sites on the scam list and for
  sites Quad9 blocks while it is the secure DNS provider.
- **Engine-level ad and tracker blocking**, via a small Rust static
  library (`boring-core/rust/`, crate `boring_adblock`) wrapping the
  third-party `adblock` crate and called from C++ over FFI
  (`components/boring/adblock/adblock_ffi.cc`), with per-site toggles from
  the toolbar shield and user-added HTTPS filter lists.
- **Warm startup cache v2, binary `ScamHostIndex`, and deferred tab
  freezing** (`components/boring/adblock/startup_cache.{h,cc}`,
  `adblock_service.*`, `scam/scam_service.*`, `lists/list_updater.*`,
  `performance/idle_tab_freezer.*`):
  - Engine cache v2 writes a two-line header: line 1 holds a fast stat
    fingerprint (skipping raw filter-list reads and hashing when files on
    disk are unchanged) and line 2 holds a full content SHA-256 fallback.
  - `ScamHostIndex` compiles `scamlist.txt` into a pre-parsed, sorted flat
    binary cache with header validation and a 64-bit FNV-1a payload
    checksum so warm startups load in one contiguous read and perform
    zero-allocation `O(log N)` host lookups.
  - `LoadCoalescer` merges overlapping background list-load requests, and
    `IdleTabFreezer` defers background-tab freezing votes and its recheck
    timer until startup completes.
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
- **Updater**, WinSparkle driven from `components/boring/update/`: reads a
  fixed appcast feed once a day in installed copies only, prompts before
  installing, and requires a valid Ed25519 signature compiled into the
  binary.
- **Chrome Web Store installs**, via `extension-install-defaults.patch`
  (every install prompts) and a bundled, pinned copy of
  [chromium-web-store](https://github.com/NeverDecaf/chromium-web-store)
  (MIT) with its self-update URL removed, set up by
  `components/boring/webstore`.
- **Spellcheck fallback**, an en-US Hunspell dictionary (SCOWL licence)
  shipped beside the browser; Windows' own checker still goes first.

## Scam shield, Passport, and behavioral guards

- **Daily global scam feeds and signed list refresh**
  (`tools/get_scamlist.py`, `tools/publish_lists.py`,
  `.github/workflows/lists.yml`, `components/boring/lists/`):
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
- **Engaged and IDN lookalike protection**
  (`components/boring/scam/lookalike_brands.*`,
  `lookalike_navigation_throttle.cc`): checks navigations against an
  expanded list of 242 global payment, banking, crypto, account, retail,
  postal, and tax/identity brands, plus sites the user has already engaged
  with and IDN/punycode spoofing patterns.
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
- **Notification, QR/URL, ClickFix/FileFix, RMM, and phone scam v2
  guards** (`components/boring/guards/`, `components/boring/scam/phone/`,
  `components/boring/scam/takeover/`):
  - `notification_guard.{h,cc}` and `notification_guard_tab_helper.{h,cc}`
    screen abusive notification permission prompts (Passport known-site
    marks never relax this guard).
  - `qr_url_guard.{h,cc}` evaluates QR-decoded and pasted URL payloads for
    scam/script/host-spoofing risks.
  - `shell_command.{h,cc}`, `remote_access_tools.*`, and
    `download_guard.cc` detect ClickFix/FileFix clipboard command lures,
    scammer remote-access tools, and dangerous download lures/double
    extensions.
  - `phone_scam_detect.js` and `takeover_policy.*` cover fake tech-support
    phone banners (including international toll-free patterns and fake
    BSOD/countdown traps) and screen/keyboard lock takeovers.

## Daily-driver modular components (staged in Release 6 foundation)

- **Multi-browser importer** (`components/boring/importer/`):
  `chromium_profile_rules.{h,cc}` and `chromium_profiles.*` discover
  profiles across 7 Chromium-family browsers on Windows (Google Chrome,
  Microsoft Edge, Brave, Vivaldi, Opera, Opera GX, and Chromium), handling
  both multi-profile `Local State` layouts and Opera root layouts. Imports
  bookmarks, history, and added search engines only; never passwords or
  cookies.
- **Encrypted BYO-folder sync service and UI**
  (`components/boring/folder_copy/folder_sync_crypto.*`,
  `folder_sync_merge.*`, `folder_sync_service.*`, wired into
  `components/boring/protection/`):
  - Synchronizes bookmarks, settings, and custom filter rules
    bidirectionally through any user-chosen local or cloud-synced folder
    (such as OneDrive, Syncthing, Dropbox, iCloud Drive, or a LAN share)
    with zero browser network calls. Never syncs passwords or cookies.
  - Uses a versioned `BSYNC01` authenticated binary envelope (52-byte
    header authenticated in full as AEAD AAD, fresh random 16-byte salt
    and 12-byte nonce) with PBKDF2-HMAC-SHA256 (default 600,000
    iterations) or scrypt, paired with AES-256-GCM or ChaCha20-Poly1305,
    written via atomic sibling temp-file replacement.
  - Resolves multi-device edits deterministically with a conflict-safe
    LWW-Element-Set CRDT (`folder_sync_merge.*`) supporting deletion
    tombstones, an accidental-wipe guard, and corrupt-payload recovery.
  - Exposed on `chrome://boring-protection` beside the legacy one-way
    Folder Copy tool, with manual Sync Now and an opt-in auto-sync toggle
    (`prefs::kBoringFolderSyncAutoSync`).
- **Private on-device translation core** (`components/boring/translate/`):
  - `language_detector.*`, `model_registry.*`, `model_store.*`,
    `translate_bar_state.*`, `translate_tab_helper.*`, isolated-world
    `dom_translator.js`, and `bergamot_bridge.js` (WASM runtime adapter
    with chunking, 2-hop English pivot chaining, navigation cancellation,
    and crash/timeout recovery).
  - Never sends page text off-device and never downloads models
    automatically. Model packs are fetched over HTTPS only after explicit
    user consent, verified by SHA-256 before saving locally, and declared
    under `translate_models` in `connections.json`.
- **DRM Edge handoff** (`components/boring/drm_handoff/`):
  - `drm_handoff.*`, `drm_handoff_infobar.*`, and
    `drm_handoff_tab_helper.*` detect Widevine-gated streaming pages when
    `kDrmPlaybackAvailable` is `false` and show an opt-in infobar to open
    the current URL in Microsoft Edge via a strict HTTPS public-hostname
    `microsoft-edge:` URI. Launches happen only inside the explicit button
    click handler (`Accept()`), and prompts are suppressed in Incognito
    and on non-HTTPS or private/local addresses.
- **Workspaces** (`components/boring/workspaces/`,
  `chromium_src/chrome/browser/ui/views/boring/boring_workspace_*`):
  - `WorkspaceModel`, atomic `WorkspaceStore` (with `.corrupt.bak`
    quarantine on corrupt JSON), live `WorkspaceController`, and native
    Views Side Rail switcher UI (`BoringWorkspaceStrip`,
    `BoringWorkspaceMenu`).
- **Built-in screenshot and page capture tool**
  (`components/boring/screenshot/`):
  - Supports visible-viewport capture, interactive region selection
    (zero-dependency isolated-world accessible `region_selector.js` with
    mouse/pointer and keyboard controls and full DOM/listener teardown
    before capture), and bounded full-page scrolling capture (capped at
    16,384 px, 128 MiB, and 128 tiles).
  - Encodes PNGs off-network, sanitizes default filenames (stripping path
    traversal, control bytes, Windows reserved device names, and bidi
    overrides), writes files off the UI thread via atomic sibling temp
    files, and marks clipboard writes off-the-record in Incognito windows.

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
  `joblock.py`, `clean_tree.py`.
- **Functional and privacy gates:** `smoke_*.py` and `smoke_all.py`
  (headless CDP suites), `run_window_pass.py` (real-window verification),
  `net_audit.py` (9-scenario network audit), `check_connections.py`,
  `check_package.py`, `branded_string_check.py`, `release_gate.py`.
- **Automated performance, protection, compatibility, and scorecard
  harnesses:**
  - `bench_compare.py`: interleaved local loopback benchmark comparing
    Boring Browser against installed Chrome and Edge across cold startup,
    warm startup, multi-tab memory, settled idle CPU, and an optional
    local JS/DOM/Canvas workload.
  - `bench_protection.py`: strictly headless loopback 5-dimension privacy
    and protection benchmark (ad/tracker blocking, tracking-parameter
    stripping, cookie-banner handling, fingerprint surface uniformity, and
    `--log-net-log` zero unexpected external requests).
  - `compat_matrix.py`: strictly headless loopback 7-workflow daily-driver
    compatibility harness (media codecs/MSE, print-to-PDF, OAuth
    popup/redirect and SameSite cookies, clipboard/keyboard accessibility,
    WebAuthn/passkey API, Canvas/WebGL/WebGPU under fingerprint noise, and
    session/discard recovery).
  - `make_scorecard.py`: stdlib-only strict schema-validating generator
    that reads real JSON outputs from the three harnesses above, evaluates
    Phase 0 engineering targets without fabricating missing values, and
    emits Markdown and self-contained zero-external-asset HTML scorecards.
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

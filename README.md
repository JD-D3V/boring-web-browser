# the boring web browser

A plain, private Windows browser. It is Chromium's engine, de-Googled by
ungoogled-chromium, with a small patch layer on top for blocking, privacy
defaults and a calmer UI. It is not a new engine.

## Release 5

- Chromium 159.0.8154.58, via ungoogled-chromium 159.0.8154.58-1.1.
- Windows x64 only.
- Not code signed. SmartScreen will warn. Do not turn it off; check the
  SHA-256 from the release page instead.
- Downloads: the [release 5 page](https://github.com/JD-D3V/boring-web-browser/releases/tag/v159.0.8154.58.1),
  with the installer, the zip and `SHA256SUMS.txt`.
- Installer SHA-256: `4f13bd6091984ebb7843aa9222591c1b60bab0f65b67e0aeaf6983e36f7c37f0`

New in release 5:

- Chromium 159.0.8154.58 with upstream security fixes and rebased Chromium
  159 patches (since consolidated from 110 in Release 5 down to 44 active
  patches on the Release 6 staging branch; migrated Reader Mode to
  `web_distiller` / `reader_mode` and Settings to Chromium 159 Lit templates).
- Windows 11 Glass UI: live Desktop Acrylic framing across the tab strip,
  toolbar, and side rail, multi-stop top-bar gradients (`Iridescent`,
  `Quartz Aurora`, `Twilight Sunset`, and `Custom`), unified Settings
  Appearance theme-color sync, and 100% solid opaque 16 px rounded menus
  and popups.
- Quartz 3-facet prism cube logo and offline `Instrument Serif` display
  typography across internal pages.
- Redesigned New Tab page with three bundled offline backdrops (Twilight
  Forest, Glacier Dusk, Alpine Dawn), slim floating bottom dock with
  local favicons, and optional AI Mode pill plus `@gemini` / `@aimode`
  address-bar shortcuts (zero background requests; connects only on user
  submission).
- Verified with the full 6-stage release gate on Windows 11 x64: 1,556
  unit tests, 50 headless smokes, 30 real-window pass steps (1,384
  assertions), 9-scenario 90-second network audit (0 unexpected external
  hosts), and shippable package checks.

### Staged in source for Release 6 (`159.0.8154.112.1`, not compiled or shipped yet)

Release 5 (`159.0.8154.58.1`) remains the latest compiled and gated download
until Chromium `159.0.8154.112` finishes final PGO compilation, full
release-gate verification, and Windows Sandbox upgrade testing. Source work
staged across Waves 1 to 25 adds:

- **Patch diet and native tests:** consolidated from 110 down to **44 active
  Chromium patches** (`956 / 1,100` hunks, `-66` vs Release 5, zero new
  patch files added), 46 feature modules (expanding Release 6's baseline 40
  feature modules) under `boring-core/components/boring/`, a native Chromium
  `boring_unittests` GN target, **21/21** C++ fuzzers, **21** isolated-world
  JS suites, **21/21** hot-path microbenchmarks, **38** Rust tests, **352 x 6**
  compile-time i18n keys, **2,842** offline Python unit tests, and an
  automated performance regression gate (`perf_regression_gate.py`) plus
  4-pillar competitive scorecard (`bench_compare.py --preset r6-vs-chrome`,
  `bench_scam.py`, `make_scorecard.py --scam`) anchored to the real measured
  Release 5 baseline.
- **Warm startup, DOM/cosmetic speedups, lock-free engine, and PGO tooling:**
  engine cache v2, lock-free Rust `Arc<Engine>` adblock reads + zero-JSON
  packed cosmetic FFI (`boring_adblock_hidden_class_id_selectors_multi_packed`),
  immutable `EngineSnapshot` reads in `AdblockService`, per-renderer
  concurrent Mojo runners, loopback fast-exit for cosmetic/translate probes,
  exponential burst backoff in `cosmetic_filters.js`, 0-Hz idle timer in
  `IdleTabFreezer`, lazy `BoringBarProvider` bangs loading, native Chromium
  159 `PerformanceManager` feature defaults, fast v2 flat binary
  `ScamHostIndex` bulk deserialization, pre-indexed login impersonation
  scoring, coalesced isolated-world scam bundles, async `ContainerService`
  storage loading, lazy-gated `FolderCopy` / `FolderSyncService`, a shared
  process-wide `BoringPolicyPrefStore` registry watcher hub, `LoadCoalescer`,
  and PGO build readiness checks (`pre_compile_check.py`).
- **Scam protection v5:** daily PhishDestroy Content Active feed alongside
  CERT Polska and DurableNapkin, **282-brand** (adding 40 toll/DMV/tax
  smishing brands) + engaged/IDN lookalike checks, Crypto-Wallet Seed-Phrase
  Phishing & Web3 Drainer Guard (`wallet_seed_guard.*`, `wallet_seed_detect.js`,
  fuzzed by `fuzz_wallet_seed_guard.cc`), ClickFix v2 / FileFix deobfuscation
  & on-page fake-CAPTCHA step guard (`clickfix_page_guard.*`, `shell_command.*`,
  fuzzed by `fuzz_clickfix_v2.cc`), live login/payment-form brand
  impersonation warnings, Browser-in-the-Browser (BitB) fake login popup and
  OAuth/SSO consent & device-code phishing detection (`bitb_oauth_guard.*`,
  `bitb_detect.js`, fuzzed by `fuzz_bitb_oauth.cc`), live fake-CAPTCHA DOM
  checks, ClearFake fake-update guard, offline on-page QR inspector, Family
  Safe Mode + local safety log (wired across 5 additional guards),
  redirect-chain/QR/clipboard URL inspection, notification dismissal tracking,
  and offline 11-vector Scam Corpus v4 benchmarking (`bench_scam.py`:
  100.00% recall, 0.0000% FP).
- **Privacy, permissions audit, search bangs, containers, and scriptlets:**
  Site Permissions & Privacy Audit Dashboard (`components/boring/permissions/`,
  risk tiers, `>60d` stale permission detection, GPO read-only preservation,
  OTR revocation refusal), local zero-telemetry omnibox search bangs (`!w`,
  `!gh`, `!mdn`, custom `<Profile>/Boring Search Bangs` store with HTTPS-only
  RFC 3986 validation, fuzzed by `fuzz_search_bangs.cc`), OTR adblock
  disk-leak guards, DoH IPv6 SSRF & domain-scoped tracking-parameter
  hardening, Cookie Containers with `StoragePartition` isolation, ephemeral
  per-site/global storage auto-purge, bounce-tracker purge,
  WebRTC/fingerprint/DoH/ECH controls, and separately signed reviewed uBlock
  Origin scriptlet hot-updates (`scriptlets` tag).
- **Zero-lock-in sync and migration:** encrypted bidirectional BYO-folder
  sync (`BSYNC01` AEAD vault), an opt-in DPAPI-protected self-hosted
  `sync-server/` client (off by default, never connects unless configured),
  the standalone read-only `boring-vault-cli` exporter, 7-Chromium plus
  always-on Windows Firefox desktop/MSIX profile discovery, and a local
  extension migration assistant.
- **Daily-driver, enterprise, and recovery features:** Workspaces with
  Windows-safe `Alt+Shift+1..9` / `Alt+Shift+0` shortcuts, live per-site
  Media Hub autoplay enforcement, Reader Mode ergonomics and live
  `ReaderPrefs` styling, built-in screenshot capture, on-device Bergamot
  translation and signed spellcheck packs, opt-in HIBP k-anonymity password
  breach checks, opt-in Microsoft Edge Widevine DRM handoff, read-only
  portable zip update notifications, local `chrome://boring-crashes` viewer,
  and Windows Group Policy ADMX/ADML templates (10 Chromium-native + 15
  Boring policies validated by `validate_admx.py`, including
  `BoringContainerProxyAllowed` and `BoringUpdatesEnabled`), live
  `BDELTA1` + `zstd` delta staging with full-installer fallback, forwarding
  `ContainerProxyBridge` per-container proxy routing, and off-UI-thread
  custom keyboard shortcut hot-reload across open windows.
- **Wave 23 productivity, transparency, and maintenance suite:** Boring Shelf
  page-linked Markdown notes (`<Profile>/Boring Notes`), dedicated Reading List
  controls, and Workspace Markdown/HTML/JSON export/import (`workspace_export.*`);
  linear redirector/AMP/ClearURLs unwrapper (`link_unwrapper.*`), in-memory
  CNAME/debounce/bounce privacy audit log, and "Why did this site break?"
  minimal-fix troubleshooter (`site_troubleshooter.*`); Profile Health,
  Per-Site Storage Footprint Manager ("Clean bloat, keep logins") &
  metadata-only Cookie-Jar Audit (`components/boring/storage/`); hardware
  AV1/HEVC/VP9/H.264 codec, WebRTC, and honest DRM readiness diagnostics +
  rate-limited 1-click GPU/media restart (`media/media_diagnostics.*`); offline
  Bookmark Hygiene deduplicator & tracking-param cleaner with atomic rollback
  (`components/boring/bookmarks/`); Named Session Snapshots & multi-window
  session manager (`<Profile>/boring_named_sessions.json`); and offline Clean
  Article Archiver & Web Clipper (`reader/article_archiver.*`,
  `article_extract.js`, CSP-sandboxed HTML & Markdown export).

  - **Wave 24 hardening, performance, Scam Shield v5, and competitive
  benchmarking:** Patch Diet Round 4 (`60 -> 44` active patches, `1,008 -> 956`
  hunks, `-66` vs Release 5), OTR `BlockedCounts` isolation + 11 OTR
  pref-write leak fixes + modular `protection_ui.cc` assets
  (`protection_page.{html,css,js}` tested by `test_protection_page.js`),
  `.bbackup` 10-store completeness + 9-store `kIoError` write-failure
  surfacing + `bundled_web_store` UAF fix, lock-free Rust `Arc<Engine>` +
  packed cosmetic FFI + loopback fast-exit + 0-Hz `IdleTabFreezer` + lazy
  bangs + 21/21 microbenchmarks, Scam Shield v5 (`wallet_seed_guard.*`,
  `clickfix_page_guard.*`, 282 brands), and Brave/Vivaldi discovery +
  `--preset r6-vs-chrome` + 11-vector `bench_scam.py` + 4-pillar
  `make_scorecard.py --scam`.
- **Wave 25 offline fingerprint proof and emergency Panic/Lockdown:**
  pure C++20 Offline Fingerprint & Privacy Self-Audit Engine
  (`privacy/fingerprint_audit.*`, zero-network `fingerprint_audit_probe.js`,
  `test_fingerprint_audit_probe.js`, fuzzed by `fuzz_fingerprint_audit.cc`)
  evaluating 10 surfaces honestly with an expandable "Privacy & Fingerprint
  Proof" panel and OTR-safe 1-click "Copy proof summary" inside the toolbar
  Shields popup; plus emergency 1-click **Panic / Lockdown** planner and
  strictly zero-PII **Family Safety Audit** Markdown/JSON export
  (`command_palette/panic_lockdown.*`, fuzzed by `fuzz_panic_lockdown.cc`,
  wired into `Ctrl+K` Command Palette with GPO/OTR guards and off-UI-thread
  aggregate counts).

See [docs/portfolio/LIMITATIONS.md](docs/portfolio/LIMITATIONS.md) for the
exact shipped-versus-staged breakdown.

## On by default

- Ad, tracker and pop-up blocking.
- HTTPS first (Chromium's balanced mode).
- A scam warning page for sites on a built-in list, and Quad9 secure DNS.
  Quad9 refuses known malware and phishing domains, and the browser shows
  the same warning page for them, with "Go back to safety" and no way
  through. That works only while Quad9 is the secure DNS provider. It comes
  on top of the built-in list. New sites get through.
- WebRTC kept to proxied routes.
- Fingerprint noise on canvas, text measurement and element sizes. Every
  page also reads the same graphics card name (WebGPU too), a core count
  of 8, no touch points and a common screen size in scripts. CSS
  media queries can still read the real screen size.
- Tracking parameters removed from links to other sites. The list comes
  from Brave; `utm_` tags are kept.
- DuckDuckGo search. To pick another engine, use the icon at the left of
  the address field on a new tab.
- Cookie banners blocked, and answered with no where a page asks.
- Tracking redirects and AMP copies skipped, so a link opens the real page.
- Stop screen takeovers. A page cannot lock your keyboard or screen
  with fake alerts. Video fullscreen still works. If a page does lock up,
  one button closes the tab. Mouse lock is handled too, but that part is
  not tested.
- Warn about scam tricks: downloads of remote control tools such as
  AnyDesk (in more file types, such as .scr and .iso), a page that copies
  a command for you to run, and sites named like another site, including
  names on free hosting sites such as github.io and a known site's
  address put in front of another site's name.
- A quiet note when a warning-looking page shows a phone number.
- Hide sponsored results on Google and Bing searches.

Also there:

- No way past scam warnings. Off by default, and offered on the Welcome
  page. It takes away the "continue anyway" link on a scam warning.
- Reader view from the toolbar.
- Page summaries, only on click. Off until you pick a provider. A remote
  provider receives the page text.
- Turn off blocking on one site from the toolbar shield. Chromium's own
  pop-up blocker stays on. The Protection page lists these sites. The
  shield also shows what was blocked on the page, and has Forget this
  site, clear on close and never sleep for that site.
- Forget this session, from the Forget button on the toolbar, after one
  confirmation. It clears the history, cookies, storage and cache since
  the browser last started, and deletes the files that hold closed tabs
  and this session's tab groups at once.
- Keep a copy in a folder: your bookmarks and a settings file, copied one
  way into a folder you pick. Loading from it happens only when you click,
  only adds, and no passwords are copied.
- Split view. New profiles open where you left off, so session cookies
  survive closing the browser and you stay signed in to sites.
- What the browser connects to, on the Protection page: every connection
  it makes on its own, why, and a switch for each. You can add your own
  filter lists by address (https only, weekly, 5 MB each). Programs on
  this computer that talk to add-ons are blocked until you switch them
  on, one by one, on new profiles. Password manager, AI and other add-ons
  have their own rows.
- Chrome Web Store extensions. Every install asks first. The store helper
  ([chromium-web-store](https://github.com/NeverDecaf/chromium-web-store)
  1.5.5.4) is built in, can be removed, and changes only with a browser
  update. It asks Google's update service about your store extensions
  every 5 hours.
- Spellcheck with Windows' own checker, and a bundled English (US)
  dictionary as a fallback. No download.
- Import from Chrome or Edge: bookmarks, history and search engines you
  added. Never passwords or cookies.

## The window

- Soft white in light mode, charcoal in dark. Settings, Appearance offers
  the Looks Soft white, Slate and Dusk (always dark), eight accent colours
  and Custom. The colours come from the Look and the accent alone; the
  Customize Boring Browser panel holds only the Toolbar card. The system
  font, no downloaded font.
- The toolbar: Forget, Protected, Downloads, your accounts and the menu.
  Right-click it for Customize toolbar.
- The new tab page: pinned sites, "Pick up where you left off" and a
  Protection line. It has no search box; the address field is the search.
- The Bar: the address field also finds open tabs, Settings pages and
  things to do, in groups (Do, Open tabs, Settings, Search). Ctrl+K puts
  you in it.
- Accounts: Mail, Calendar and Files for each account you add, from the
  toolbar and the new tab page. They are shortcuts to each company's own
  pages. The browser keeps the list on this computer, never sees your
  password and sends nothing to us.
- The Passport: a chip in the address field says Known site or New to
  you. Press it for plain facts about the site, worked out on this
  computer. On a site that is new to you, Check registration date asks
  the site's registry when the site was registered, only when you press
  it. Nothing else is looked up online.
- The Shelf: one side panel with pinned sites, tab groups, Earlier tabs,
  and what you saved and downloaded. With side tabs on, the tab list sits
  in it and the top tab row goes: at start-up, when you switch in
  Settings either way, in a second window and after a restart. The page
  then sits in a rounded sheet with a margin of the frame colour to the
  right and below.
- Earlier tabs, off until you switch it on: a tab you have not used for a
  day moves to Earlier and is kept for 30 days. Pinned and grouped tabs
  never move.
- Scam warnings keep "Continue anyway" inside "Why was this blocked?", and
  have a "Report a mistake" link to the public issues page.

## Updates

Installed copies check for a new release once a day, using WinSparkle
and a fixed feed at `https://jd-d3v.github.io/boring-web-browser/appcast.xml`. A new
release installs only after you agree, and only if it carries a valid
EdDSA signature from our key. In Release 5, a copy run from the portable zip
does not check for or install updates (Release 6 source adds a read-only
update notifier for portable copies that links to the GitHub release page
without downloading or modifying portable files). Use the installer for
automatic updates. The daily check can be turned off on the Protection page.

## Not yet

- A broad scam list in shipped Release 5. Release 5 uses CERT Polska and
  DurableNapkin only, so coverage outside Poland is thin. Release 6 stages
  PhishDestroy Content Active (MIT) on a daily schedule.
- Native Widevine playback, so no native Netflix or other DRM video
  (Release 6 stages an opt-in "Open in Microsoft Edge" handoff infobar).
- Hosted account sync. Release 5 ships one-way Folder Copy only. Release 6
  stages encrypted bidirectional BYO-folder sync (bookmarks, settings, and
  custom filter rules; never passwords or cookies), an opt-in self-hosted
  `sync-server/` client (off by default; connects only to the server URL you
  enter), and the standalone read-only `boring-vault-cli` exporter. There is
  no cloud sync service operated by this project.
- Tor windows.
- Code signing (Release 5 is unsigned; Release 6 stays unsigned until
  SignPath Foundation signing completes).

## Honest limits

- Nothing has been independently audited.
- Protection is not antivirus. The scam list is short and mostly covers
  Poland. Quad9 only knows reported sites.
- The network behaviour of each build is measured before release and
  listed on the project's privacy page. Sites you visit and your search
  engine are contacted as you browse.
- One person maintains this. There is no support promise and no fixed
  update schedule.

## What is ours and what is upstream

| Layer | Whose |
| --- | --- |
| Blink, V8, the sandbox, site isolation | Chromium, untouched |
| De-Googling | [ungoogled-chromium](https://github.com/ungoogled-software/ungoogled-chromium) |
| `boring-core/patches/` (44 active patches, down from 110 in Release 5) | Ours. UI shape, settings, new pages, privacy defaults, packaging |
| `boring-core/components/boring/` (43 modules + `unittests/`) | Ours. Blocking, per-site controls, Protection page, new tab, welcome, reader, summaries, tracking parameters, Cookie Containers, ephemeral auto-purge, updater policy, multi-browser + Firefox import, store helper setup, accounts, Passport, Earlier tabs, Workspaces, Media Hub, screenshots, on-device translation, DRM handoff, encrypted BYO-folder sync, opt-in self-host sync, local crashes viewer, Windows GPO policy store, Site Permissions Audit, offline search bangs, and native `boring_unittests` |
| `boring-core/chromium_src/` | Ours. Files copied into the Chromium tree: the Bar, the Passport, the Shelf, Earlier tabs, Workspaces UI, Media popup, accounts button, colours and icons |
| `sync-server/` | Ours. Optional self-hosted Go sync server (`sync-server`) and standalone read-only `BSYNC01` vault exporter (`cmd/boring-vault-cli`) |
| Store helper | [chromium-web-store](https://github.com/NeverDecaf/chromium-web-store) by NeverDecaf, bundled with its self-update address removed and its check interval set to 5 hours |
| `boring-core/rust/` | Ours. Wraps the third-party `adblock` crate |
| `boring-core/tools/` | Ours. Apply, rebase, smoke tests, `release_gate.py`, `perf_regression_gate.py`, `validate_admx.py`, `patch_budget.py`, `security_audit.py`, packaging |

HTTPS-first, secure DNS, WebRTC routing and the canvas, text and size
noise are Chromium and ungoogled-chromium features. Our part is turning them on by
default and showing them on the Protection page. The sandbox is never
turned off.

## Building

Windows only. Needs Visual Studio 2022 with C++, ATL and MFC, the Windows
11 SDK with Debugging Tools, Python 3.11+, Git, 7-Zip, ninja, Rust, and
about 100 GB free on an SSD.

1. Build [ungoogled-chromium-windows](https://github.com/ungoogled-software/ungoogled-chromium-windows)
   at tag `159.0.8154.58-1.1` (shipped Release 5) or `159.0.8154.112-1.1`
   (Release 6 staging) with its own `build.py`.
   `--patch-set 159` below picks our 44 active patches rebased for Chromium 159.
2. Fetch the updater DLL, then apply our layer:

   ```
   python boring-core/tools/get_winsparkle.py
   python boring-core/tools/apply.py --patch-set 159 --src <checkout>\build\src
   ```

3. Build, from a VS developer prompt (use `out\Default` for official release
   builds or `out\Dev` for faster incremental dev builds):

   ```
   set DEPOT_TOOLS_WIN_TOOLCHAIN=0
   cd <checkout>\build\src
   ninja -C out\Default chrome chromedriver mini_installer components/boring:boring_unittests
   ```

4. Run the native unit tests and a headless smoke check, for example
   `out\Default\boring_unittests.exe` and `python boring-core/tools/smoke_scam.py`.

The headless smoke suite (`python boring-core/tools/smoke_all.py`) runs
headless checks in parallel (`--jobs 6` by default) and skips native
Windows checks unless you opt in. For real-window checks, run
`python boring-core/tools/run_window_pass.py` or pass `--include-headful`
to `smoke_all.py` in a dedicated Windows test session with
`BORING_ALLOW_HEADFUL=1` set. Native browser windows can take focus even
when positioned off screen.

More detail is in [docs/portfolio/BUILD.md](docs/portfolio/BUILD.md).

## Screenshots

Captured from the Release 5 build (Chromium 159.0.8154.58) with Glass UI
enabled.

| | |
| --- | --- |
| ![New tab (Dark Glass)](docs/portfolio/images/browsing.png) | ![New tab (Light Iridescent)](docs/portfolio/images/ntp-light.png) |
| New tab (Quartz Aurora) | New tab (Soft white, Iridescent) |
| ![Settings, Appearance](docs/portfolio/images/settings-menu.png) | ![Settings, Protection](docs/portfolio/images/protection-dark.png) |
| Settings, Appearance | Settings, Protection |

## Licences

- Our code: [MIT](LICENSE).
- `boring-core/components/boring/privacy/tracking_params.cc`: MPL-2.0,
  adapted from Brave.
- `boring-core/components/boring/privacy/debounce_brave.inc`: MPL-2.0,
  Brave's debounce rules, unchanged. Our own rules are in
  `debounce_boring.inc`.
- Scam list: the CERT Polska Warning List (used under its data policy)
  and the DurableNapkin Scam Blocklist (MIT). The notice ships as
  `NOTICES-scam-blocklist.txt`.
- Cookie banner list: Easylist Cookie List, CC BY 3.0. The notice ships as
  `NOTICES-easylist-cookie.txt`.
- WinSparkle: MIT.
- chromium-web-store (NeverDecaf): MIT.
- English (US) spelling dictionary: SCOWL licence.
- The 3-facet Quartz prism cube logo is original vector art. Display
  headings use Instrument Serif under the SIL Open Font License 1.1
  (bundled offline under `boring-core/branding/source/`).
- Chromium, ungoogled-chromium and their third-party parts keep their own
  licences. Their notices ship with the browser.

## More

- [SECURITY.md](SECURITY.md)
- [docs/portfolio/ARCHITECTURE.md](docs/portfolio/ARCHITECTURE.md)
- [docs/portfolio/BUILD.md](docs/portfolio/BUILD.md)
- [docs/portfolio/LIMITATIONS.md](docs/portfolio/LIMITATIONS.md)
- [docs/portfolio/SIGNING.md](docs/portfolio/SIGNING.md)

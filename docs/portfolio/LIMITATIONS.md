# Limitations, plainly

What this browser does not do, what is shipped versus only staged in source,
and what has not been proven yet.

## Shipped in Release 5 vs. staged in Release 6 foundation

Keep these two states strictly separate:

### 1. Shipped and verified in Release 5 (`159.0.8154.58`, tag `v159.0.8154.58.1`)

Release 5 is the latest compiled, packaged, and gated Windows x64 binary.

- **6-stage release gate on Windows 11 x64:** 1,556 unit tests passed (9
  skipped on the test PC) and 50 headless smoke checks passed (Widevine is
  marked n/a). In the real-window pass, 30 runnable steps passed (1,384
  assertions pass, 0 fail, 1 skip on pointer-lock in screen takeover).
- **Network audit (9 runs of 90 seconds each):** zero unexpected external
  hosts. Nothing was contacted with everything off, with saved accounts,
  with Google as the search engine, or when opening every Settings and
  internal page with a saved password; only `dns.quad9.net` appeared on
  default runs (plus `github.com` and
  `release-assets.githubusercontent.com` during the forced list check).
- **Package checks:** `branded_string_check.py --leftovers` and
  `check_package.py` passed on both the installer and the portable zip.
  Prior clean-install and Release 3 to Release 4 updater runs passed in
  Windows Sandbox on Windows 11 24H2 (25 and 54 checks, 0 fail).
- **Headless competitive baseline on Release 5 (`159.0.8154.58` vs. Chrome
  `159.0.8154.110` and Edge `159.0.4402.72`):**
  - Protection benchmark: **100.0% (5/5)** for Boring Browser with **0
    unexpected external hosts** (versus 4.0% / 7 unexpected hosts on
    Chrome and 4.0% / 10 unexpected hosts on Edge).
  - Compatibility matrix: **7/7 (100.0%)** headless workflows passed.
  - Performance (25-tab loopback fixture, checked in verbatim as
    `boring-core/tools/testdata/perf_baseline_r5.json`): cold startup was
    essentially tied with Chrome (`1589.0 ms` vs `1585.0 ms`, `+0.25%`),
    25-tab private commit was slightly lower than Chrome (`860.7 MB` vs
    `875.6 MB`, `-1.70%`), 25-tab private working set was `463.7 MB` vs
    `456.8 MB` (`+1.51%`), and settled idle CPU was `0.13%` (`< 1%`).
    However, Release 5 **warm startup trailed Chrome by `+33.09%`**
    (`1162.5 ms` vs `873.5 ms`) and the non-PGO local JS/DOM workload trailed
    Chrome by **`+21.29%`** (`311.1 ms` / `108,007 ops/s` vs `256.5 ms` /
    `130,998 ops/s`). Those two gaps are real in Release 5 and are the
    reason Release 6 targets warm-startup caching, PGO build tooling, and
    `perf_regression_gate.py`.
- **Not tested in Release 5:** pointer lock (needs a real click), toolbar
  button hover and fullscreen with side tabs (checked in code only),
  outside-site challenge loops (last run on Chromium 157.0.8103.38), and
  extension auto-updates through the bundled store helper.

### 2. Staged in the Release 6 branch (NOT shipped yet)

The Release 6 staging branch consolidates our Chromium 159 patch set from
`110` down to `44` active patches (`956 / 1,100` hunks, `-66` vs Release 5)
and adds modular features and tooling in source, verified offline through
`2,842` Python `pytest` unit tests (expanding on the `2,400+` pre-Wave-21
suite), standalone C++20 probes, Chromium 159 `clang-cl /Zs /WX` syntax
checks, **21** isolated-world Node.js `node --test` suites, Rust
`cargo test --locked` (**38** tests), Go `go test -race`, **21/21**
standalone + libFuzzer C++ fuzzers, **21/21** hot-path microbenchmarks,
**352 x 6** compile-time i18n keys, the offline 11-vector Scam Corpus v4
benchmark (`bench_scam.py`), and `validate_admx.py` /
`perf_regression_gate.py --self-check` gates (plus the native Chromium
`boring_unittests` GN target). **None of the items below has
been compiled into a Chromium `159.0.8154.112` release binary yet, nor run
through a headful real-window pass, a full 9-scenario network audit on the new
binary, or a clean Windows Sandbox install/upgrade test:**

- Warm startup engine cache v2, multi-engine Rust adblock FFI
  (`boring_adblock_check_request_multi`) with stack-backed `EngineList` and
  FxHash `ScamList`, fast bulk-`memcpy` v2 flat binary `ScamHostIndex`
  deserialization, pre-indexed `DetectLoginImpersonation`, coalesced
  isolated-world scam detector bundles (`globalThis.__boringScamBundle`) +
  zero-alloc clean-URL fast path, `LoadCoalescer`, deferred `IdleTabFreezer`,
  and automated performance regression gating (`perf_regression_gate.py`
  against `testdata/perf_baseline_r5.json`).
- Expanded scam list (`phishdestroy-content` added alongside CERT Polska
  and DurableNapkin on a daily CI schedule), 282-brand / engaged / IDN
  lookalike detection (including 40 toll/DMV/tax smishing brands), live login
  and payment-form brand impersonation warnings, Site Passport composite risk
  explainer with offline password-field detection, live fake-CAPTCHA /
  notification allow-trap DOM scans, redirect-chain / QR / clipboard URL
  inspection, notification dismissal tracking, Crypto-Wallet Seed-Phrase &
  Web3 Drainer guard, and hardened ClickFix v2 / FileFix, RMM, download-lure,
  and phone scam guards.
- Signed uBlock Origin scriptlet hot-updates (`scriptlets` release tag,
  strictly separate from daily filter lists, with 20s delayed pref-disable
  and `AtExitManager` cleanup), Cookie Containers with `StoragePartition`
  routing and opt-in per-container HTTP/HTTPS/SOCKS4/SOCKS5 proxy routing
  (live forwarding `ContainerProxyBridge` across `kInherit <-> kFixedServer /
  kDirect` transitions, corporate `kProxy` / `BoringContainerProxyAllowed`
  GPO enforcement, zero default hosts, never storing proxy passwords),
  ephemeral per-site/global storage auto-purge, and WebRTC / fingerprint /
  DoH / ECH controls (with managed-policy fingerprint allowlist lock).
- Cryptographically verified `BDELTA1` + `zstd` binary delta updates
  (`components/boring/update/delta_patch.*`, wired live into
  `BrowserUpdater::OnPreflightComplete` on `ThreadPool`, `tools/make_delta.py`,
  `make_appcast.py --delta`) with 3-stage Ed25519 + SHA-256 verification,
  `BoringUpdatesEnabled` GPO support, and automatic full-installer fallback
  on any error or missing cached base.
- Multi-browser importer expansion (Brave, Vivaldi, Opera, Opera GX, and
  Chromium alongside Chrome and Edge), always-on Windows Firefox desktop
  (`%APPDATA%`) and Microsoft Store MSIX (`Mozilla.Firefox_*`) profile
  discovery, and local Chrome/Firefox extension migration assistant.
- Encrypted bidirectional BYO-folder sync (`folder_sync_crypto`,
  `folder_sync_merge`, `folder_sync_service`), opt-in DPAPI-protected
  self-hosted `sync-server/` client (`components/boring/sync/`), and
  standalone pure-Go read-only `boring-vault-cli` vault exporter.
- Private on-device translation core (`components/boring/translate/`,
  `bergamot_bridge.js`, opt-in signed model downloads), signed additional
  spellcheck dictionary packs, and opt-in HIBP k-anonymity password breach
  checks.
- Widevine DRM opt-in Microsoft Edge handoff (`components/boring/drm_handoff/`),
  Workspaces with Windows-safe `Alt+Shift+1..9` / `Alt+Shift+0` keyboard
  shortcuts, live per-site Media Hub `AutoplayPolicy` enforcement, Reader
  Mode ergonomics with live `ReaderPrefs` styling, built-in screenshot tool,
  and read-only portable zip update notifications.
- Local offline crash inspector (`chrome://boring-crashes`, read-only in
  private windows with COM STA shell opens), Windows Group Policy ADMX/ADML
  templates and `BoringPolicyPrefStore` (10 Chromium-native + 15 Boring
  policies, including `BoringContainerProxyAllowed` and
  `BoringUpdatesEnabled`), expanded 10-check `compat_matrix.py` (adding WebRTC
  privacy/loopback and GPU video decode probes), public scorecard generator
  (`make_scorecard.py`), and read-only release verification workflow
  (`.github/workflows/signpath-verify.yml`).
- Opt-in site-driven Web App Install APIs toggle (`InstallElement` and
  `WebAppInstallation`, default off in Settings, System with restart prompt),
  local PDF Ink2 extra text styles (underline and strikethrough), and the
  split-view side-tab mini-toolbar and Acrylic backing corner fix.
- GPU resilience diagnostics (`components/boring/performance/gpu_diagnostics.*`
  and `chrome://boring-protection` Graphics and hardware acceleration card
  with feature pills and restart-aware hardware acceleration toggle) plus
  the 16-kernel Rust/C++20 hot-path micro-benchmark harness
  (`boring-core/tools/bench/run_microbench.py`).
- Zero-bloat compile-time UI localization (`components/boring/i18n/`) across
  6 built-in locales (`en`, `es`, `fr`, `de`, `pt-BR`, `ja`) wired into
  Boring WebUI pages (`welcome`, `crashes`, `ai`, `newtab`, `protection`),
  Guard/DRM infobars, and native Views surfaces (`Passport`, `Workspaces`,
  `Media Hub`, `Translate`), Windows-safe custom keyboard shortcut remapping
  (`components/boring/shortcuts/`, `BrowserView::LoadAccelerators()`, and
  `chrome://boring-protection`), Command Palette v2 (cross-window tabs,
  non-OTR live history search, custom containers, per-tab RAM badges,
  per-workspace live RAM summaries via `performance/memory_summary.*`, and
  `PlanSleepHeavyTabs` > 400 MB alongside `tab_cleanup_planner.*`), custom
  Memory Saver idle discard timeout tuning (`5..720` minutes), and the
  Reader Mode appearance preferences UI (`<Profile>/Boring Reader Prefs`).
- Opt-in DoH Provider Picker (`privacy/doh_providers.*`, Quad9 Filtered
  default plus Cloudflare, Mullvad, or custom HTTPS RFC 6570 template
  disclosed under `doh_provider_picker` in `connections.json`), live runtime
  Extension Safety Auditor (`webstore/extension_auditor.*` on
  `chrome://boring-protection`), per-site Shields granularity (JS block,
  GPO-aware Fingerprint exception, Ephemeral forget-on-close, 1-click
  Relax/Restore, Undo last picked rule) with right-click "Block element" and
  OTR-safe "Copy clean link" (`StripTrackingParamsForCopy`) in link and
  Omnibox context menus, and the offline Download Safety & Quarantine
  Inspector (`downloads/binary_inspector.*` for `.lnk`, ISO-9660/Joliet
  `<= 256` root entries, PE32/PE32+ Authenticode signature-table presence vs
  OS chain verification and disguised PE mismatch, streaming FIPS 180-4
  SHA-256 `<= 256 MiB`, MotW `ZoneId=3/4` status, and 1-click Quarantine in
  Boring Shelf).
- Wave 21 staged capabilities (covered by **10/10** C++ fuzzers, **15**
  isolated-world JS suites, and native `boring_unittests`):
  - Live on-page offline QR code destination inspector (`guards/qr_decoder.js`,
    `guards/qr_inspector.*`, `boring_qr_preview_bubble.*`, right-click "Inspect
    QR code safely" with cross-origin `CopyFromSurface` fallback).
  - 1-click Extra Protection / Family Safe Mode preset (`scam/family_safe_mode.*`
    with atomic revert and GPO/OTR guards), bounded 250-entry non-OTR local
    safety event log (`scam/safety_log.*`, origin hostnames only, zero PII,
    JSON/Markdown export), and isolated-world ClearFake fake browser update
    lure detection (`scam/phone/fake_update_detect.js`).
  - Portable encrypted `.bbackup` profile backup/restore
    (`folder_copy/profile_backup.*`, `BSYNC01` scrypt/AES-256-GCM, distinct AAD,
    `<= 32 MiB` cap, Dry-Run Preview, transactional Rollback-Safe Restore,
    excluding cookies/passwords/tokens/history, fuzzed by
    `fuzz_profile_backup.cc`), opt-in background self-host sync auto-scheduler
    (`sync/self_host_sync_scheduler.*`, default OFF, `5..1440` min interval,
    exponential backoff, immediate pause on conflict/birthday/wipe/auth/GPO/OTR),
    and zero-network offline `BORING-PAIR-V1` pairing QR SVG generator
    (`sync/pairing_qr.*`, ISO/IEC 18004 V1-10, numeric `<rect>` output only).
  - Auto-group tabs by domain (`command_palette/tab_group_planner.*`,
    `Alt+Shift+G`), split-view keyboard ergonomics (`Alt+Shift+X/L/E/U`), and
    `Ctrl+Shift+A` instant `@` Tab Search mode.
  - Offline screenshot quick annotation and privacy redaction
    (`screenshot/annotation_editor.js` closed Shadow DOM overlay +
    `screenshot/pii_redactor.*` linear non-backtracking PII scanner and
    irreversible RGBA mosaic/blackout prior to PNG/clipboard output).
  - Non-recursive Netscape `bookmarks.html` and Reading List importer
    (`importer/bookmarks_html_importer.*`, 8 MiB / depth 32 / 10,000 cap,
    HTTP(S)-only, fuzzed by `fuzz_bookmarks_html.cc`) plus a guided Welcome
    Wizard password CSV deep-link to `chrome://password-manager/settings`
    (never decrypting external browser password databases).
- Wave 22 staged capabilities (covered by **12/12** C++ fuzzers, **17**
  isolated-world JS suites, **16/16** microbenchmarks, **36** Rust tests,
  and native `boring_unittests`):
  - Patch Diet Round 3 (`74 -> 60` active patches, `1,052 -> 1,008` hunks,
    `-50` vs Release 5, 0 orphans, LF-only) plus targeted Chromium 159 GN,
    OTR block-element/clipboard, and lazy-badge fixes inside existing hunks.
  - DOM cosmetic observer burst-disconnect/re-observe (`cosmetic_filters.js`
    + `test_cosmetic_filters.js`), multi-engine Rust cosmetic FFI
    (`boring_adblock_url_cosmetic_resources_multi`,
    `boring_adblock_hidden_class_id_selectors_multi`), OTR adblock disk-leak
    guards (`element_picker.cc`, `custom_rules.cc`), and warm-startup service
    lazy loading (`ContainerService` async I/O, gated `FolderCopy` /
    `FolderSyncService`, shared `BoringPolicyPrefStore` registry watcher hub).
  - Security hardening across DoH IPv6 SSRF rejection (`[::127.0.0.1]`,
    RFC 4291 / non-GUA), domain-scoped `StripTrackingParamsForCopy` (`si`,
    `igsh`, `ved`, `ei`, `ref_src`), OTR/GPO guards across Extension Auditor,
    Download Inspector, Shields, Command Palette, Workspaces, and Shelf UI.
  - Scam Shield v4 Browser-in-the-Browser (BitB) fake login popup and
    OAuth/SSO over-privileged consent & device-code phishing guard
    (`scam/bitb_oauth_guard.*`, `scam/bitb_detect.js`, fuzzed by
    `fuzz_bitb_oauth.cc`).
  - Site Permissions & Privacy Audit Dashboard (`components/boring/permissions/`,
    `permissions_bridge_impl.cc`, risk tiers, `>60d` stale permission detection,
    GPO read-only preservation, and unconditional OTR revocation refusal) plus
    hardened Protection UI OTR/GPO/DoH controls.
  - Local zero-telemetry omnibox search bangs (`search/search_bangs.*`,
    `boring_bar_provider.cc`, curated offline catalog + atomic
    `<Profile>/Boring Search Bangs` custom store, strict HTTPS-only RFC 3986
    validation, OTR read-only, fuzzed by `fuzz_search_bangs.cc`).
- Wave 23 staged capabilities (covered by **17/17** C++ fuzzers, **18**
  isolated-world JS suites, **16/16** microbenchmarks, **36** Rust tests,
  and native `boring_unittests`, with `+0` new Chromium patches or hunks):
  - Boring Shelf page-linked Markdown notes (`components/boring/notes/`,
    `<Profile>/Boring Notes`, OTR read-only), dedicated Reading List controls,
    and Workspace Markdown/HTML/JSON export/import
    (`workspaces/workspace_export.*`, fuzzed by `fuzz_workspace_export.cc`).
  - Linear non-backtracking redirector/AMP/ClearURLs unwrapper
    (`privacy/link_unwrapper.*`, fuzzed by `fuzz_link_unwrapper.cc`),
    in-memory host-only CNAME/debounce/bounce privacy audit log
    (`adblock/privacy_activity_log.*`, zero OTR leakage), and "Why did this
    site break?" minimal-fix troubleshooter (`privacy/site_troubleshooter.*`)
    in the Shields popup.
  - Profile Health, Per-Site Storage Footprint Manager ("Clean bloat, keep
    logins" strictly excluding `DATA_TYPE_COOKIES`) & metadata-only
    Cookie-Jar Audit (`components/boring/storage/`, `storage_bridge_impl.cc`,
    `#storage-footprint-box` on `chrome://boring-protection`, zero cookie
    values ever read, strict OTR/Guest read-only guards).
  - Hardware AV1/HEVC/VP9/H.264 codec matrix, counts-only WebRTC call
    readiness, honest Widevine/Edge DRM status, and rate-limited (`>= 10s`
    cooldown) 1-click GPU/media restart (`media/media_diagnostics.*`,
    `boring_gpu_diagnostics_bridge.cc`, `boring_media_popup.*`).
  - Offline Bookmark Hygiene deduplicator, tracking-param cleaner, cascading
    empty-folder pruner, and informational public `http://` counter with
    atomic rollback (`components/boring/bookmarks/`,
    `<Profile>/boring_bookmarks_undo.json`, `welcome_ui.cc`, fuzzed by
    `fuzz_bookmark_hygiene.cc`).
  - Named Session Snapshots & multi-window session manager
    (`session_guard/named_sessions_store.*`,
    `<Profile>/boring_named_sessions.json`, HTTP(S)-only, zero OTR/credentials,
    Command Palette & `BoringSessionRecoveryBridge` integration plus
    `ExportSessionMarkdown`, fuzzed by `fuzz_named_sessions.cc`).
  - Offline Clean Article Archiver & Web Clipper (`reader/article_archiver.*`,
    `reader/article_extract.js`, `test_article_extract.js`,
    `boring_reader_button.*`, Markdown `.md` and CSP-sandboxed single-file
    `.html` export, fuzzed by `fuzz_article_archiver.cc`).
- Wave 24 staged capabilities (covered by **19/19** C++ fuzzers, **20**
  isolated-world JS suites, **21/21** microbenchmarks, **38** Rust tests,
  **352 x 6** i18n keys, **11/11** Scam Corpus v4 vectors, and native
  `boring_unittests`):
  - Patch Diet Round 4 (`60 -> 44` active patches, `1,008 -> 956` hunks,
    `-66` vs Release 5, 0 orphans, LF-only, byte-identical pristine 159
    verification).
  - Lock-free Rust `Arc<Engine>` adblock reads + zero-JSON packed cosmetic
    FFI (`boring_adblock_hidden_class_id_selectors_multi_packed`), immutable
    `EngineSnapshot` reads in `AdblockService`, per-renderer concurrent Mojo
    runners, OTR `BlockedCounts` isolation, loopback fast-exit for cosmetic
    and translate probes, exponential burst backoff in `cosmetic_filters.js`,
    0-Hz `IdleTabFreezer` idle timer, lazy `BoringBarProvider` bangs loading,
    9 verified Chromium 159 `PerformanceManager` feature defaults, and 5 new
    microbenchmarks (`16 -> 21`).
  - Modular `protection_ui.cc` assets (`protection_page.{html,css,js}` +
    `test_protection_page.js`) and 11 OTR pref-write leak fixes across
    WebUI/browser handlers.
  - `.bbackup` 10-store completeness (including legacy `boring_reader_prefs.json`
    alias mapping), 9-store `kIoError` write-failure surfacing,
    `bundled_web_store` UAF fix, and 5 additional `SafetyLog` guard wirings.
  - Scam Shield v5A Crypto-Wallet Seed-Phrase Phishing & Web3 Drainer guard
    (`scam/wallet_seed_guard.*`, `scam/wallet_seed_detect.js`,
    `test_wallet_seed_detect.js`, fuzzed by `fuzz_wallet_seed_guard.cc`) and
    Scam Shield v5B ClickFix v2 / FileFix deobfuscation, on-page fake-CAPTCHA
    step guard (`guards/clickfix_page_guard.*`, `guards/shell_command.*`,
    fuzzed by `fuzz_clickfix_v2.cc`), and 40 toll/DMV/tax smishing brands
    (`242 -> 282` brands).
  - Competitive benchmark harness upgrades (`bench_compare.py` Brave/Vivaldi
    auto-discovery and `--preset r6-vs-chrome`), offline 11-vector Scam
    Corpus v4 runner (`bench_scam.py`), and 4-pillar `make_scorecard.py --scam`.
- Wave 25 staged capabilities (covered by **21/21** C++ fuzzers, **21**
  isolated-world JS suites, **21/21** microbenchmarks, **38** Rust tests,
  **352 x 6** i18n keys, **2,842** offline Python unit tests, and native
  `boring_unittests`, with `+0` new Chromium patches or hunks):
  - Offline Fingerprint & Privacy Self-Audit Engine (`privacy/fingerprint_audit.*`,
    zero-network `fingerprint_audit_probe.js`, `test_fingerprint_audit_probe.js`,
    fuzzed by `fuzz_fingerprint_audit.cc`) evaluating 10 concrete surfaces
    honestly (flagging OfflineAudioContext DSP output as `Caution` rather than
    making false claims) with an expandable "Privacy & Fingerprint Proof"
    section and OTR-safe `scw.MarkAsOffTheRecord()` proof copy in the toolbar
    Shields popup.
  - Emergency 1-click **Panic / Lockdown** planner and strictly zero-PII
    **Family Safety Audit** Markdown/JSON export
    (`command_palette/panic_lockdown.*`, fuzzed by `fuzz_panic_lockdown.cc`,
    wired into `Ctrl+K` Command Palette with ordered fullscreen-drop, tab
    mute, clipboard clear, GPO/OTR-guarded pref check, and `IDC_BORING_FORGET_SESSION`
    plus closed-allowlist aggregate safety counts).

Until Chromium `159.0.8154.112` compiles with these modules linked and
passes the full headless, headful real-window, network audit, performance
gate, and Windows Sandbox gates, treat every Release 6 feature as staged
work in progress rather than proven shipped behavior.

## Ongoing real limits

### Unsigned (pending SignPath Foundation)

There is no code-signing certificate yet. Windows Defender SmartScreen
will warn ("Unknown publisher") when you run the installer. Do not turn
SmartScreen or Defender off. Verify `SHA256SUMS.txt` from the release page
(and GitHub SLSA provenance attestations on releases built after
`actions/attest-build-provenance` was enabled in `release.yml`, auditable
via `.github/workflows/signpath-verify.yml`). A signature proves publisher
identity and catches tampering; it does not prove software is safe. See
[SIGNING.md](SIGNING.md) for the SignPath Foundation readiness checklist.

### No Widevine DRM (opt-in Edge fallback staged)

Widevine requires a proprietary licence and runtime CDM from Google.
Netflix, Spotify web DRM, and other Widevine-protected streams do not play
in Boring Browser. Release 6 stages an opt-in "Open in Microsoft Edge"
infobar (`drm_handoff`), which still requires Microsoft Edge installed on
Windows and hands DRM playback off outside Boring Browser rather than
playing it natively. By design, `drm_handoff::OnEmeKeySystemUnavailable()`
has no direct Blink EME C++ hook (to avoid fragile upstream renderer
patches); handoff triggers via curated `KnownDrmSites` on navigation plus
renderer console EME diagnostics, so obscure non-curated DRM hosts that fail
silently without console errors will not automatically display the infobar.

### Deliberately unlinked module scope (`assistance_session`)

`boring-core/components/boring/assistance/` provides `embed_scripts.py`
(actively shared by `media`, `scam/phone`, `screenshot`, `translate`, and
`guards` to embed isolated-world scripts), while its C++ target
`//components/boring/assistance:assistance` (`assistance_session.{h,cc}`)
currently has zero browser GN dependents and is not linked into the browser
binary. Its protocol scripts remain covered by offline tests
(`assistance_protocol.test.cjs` and `smoke_assistance.py`).

### Windows x64 only (no mobile, macOS, or Linux yet)

Boring Browser ships for Windows x64 only. There are no macOS, Linux,
Android, or iOS builds, and no Windows ARM64 release binary has shipped
yet.

### No independent security audit yet

Nothing in `boring-core`, the Rust `boring_adblock` FFI wrapper, the
staged encrypted BYO-folder sync envelope, or `sync-server/` has undergone
an independent third-party security audit.

### Scam protection is not antivirus

- Release 5 ships only two redistributable scam feeds (CERT Polska Warning
  List and DurableNapkin Scam Blocklist), so coverage outside Poland is
  thin. Release 6 stages a third redistributable feed (PhishDestroy
  Content Active, MIT) and daily list refreshes, which broadens global
  coverage once compiled and published, but brand-new or unreported
  phishing domains still get through.
- Quad9 Secure DNS adds a second malware and phishing layer, but only
  while Quad9 stays selected as the secure DNS provider.
- Lookalike warnings (a smaller starter brand list in Release 5; expanded to
  282 global brands including toll/DMV/tax smishing plus engaged-site, IDN,
  and live login/payment-form brand impersonation checks staged in Release 6)
  and behavioral guards (ClickFix v2/FileFix, crypto-wallet seed-phrase and
  Web3 drainer lures, RMM, live fake-CAPTCHA notification traps,
  redirect-chain and QR/clipboard URL inspection, phone banners) reduce
  common scam traps, not every social-engineering trick.

### Sync limits

- Release 5 has no sync; it only has one-way Folder Copy for bookmarks and
  a settings file, and does not connect to `sync-server/`.
- Release 6 stages encrypted bidirectional BYO-folder sync for bookmarks,
  settings, and custom filter rules only. Passwords and cookies are never
  synced. You supply your own local or cloud-synced folder (OneDrive,
  Syncthing, Dropbox, etc.) and passphrase; if you lose the passphrase,
  there is no recovery mechanism. A standalone read-only `boring-vault-cli`
  binary (`sync-server/cmd/boring-vault-cli/`) lets you inspect, verify, and
  export `BSYNC01` vaults without running the browser.
- `sync-server/` is an optional self-hosted Go sync server in this
  repository. Release 6 stages an opt-in DPAPI-protected client
  (`components/boring/sync/`, off by default, blocked in private windows,
  connecting strictly to the HTTPS or loopback server URL you enter) that
  sends only end-to-end encrypted `BSYNC01` vaults. There is no hosted cloud
  sync service run by this project.
- Tor windows are not in this browser.
- Per-container proxy routing (staged in Release 6) routes only non-default
  Cookie Containers through user-configured HTTP, HTTPS, SOCKS4, or SOCKS5
  servers (or Direct mode) with zero default hosts. SOCKS5 resolves DNS
  through the proxy server, whereas HTTP/HTTPS and SOCKS4 proxies may
  resolve domain names locally. Embedded proxy credentials (`user:pass@`)
  and automatic PAC/WPAD scripts are rejected by design, and end-to-end
  routing inside a compiled Release 6 binary has not yet been live-tested.

### On-device translation limits (staged)

- Language models are not bundled inside the browser installer; each
  language pack downloads over HTTPS on first click for that language.
- Non-English language pairs use a 2-hop English pivot.
- Real Bergamot WASM execution inside a compiled Chromium `159.0.8154.112`
  binary has not been end-to-end tested yet (only offline C++20 and
  Node.js bridge tests have run).

### PDF viewer limits

- Local Ink2 text annotations include extra styles (underline and
  strikethrough, enabled via `PdfInk2:text-annotations-extra-styles/true`)
  with zero network calls.
- PDF Ink2 handwritten signatures (`kPdfInk2Signatures`) stay disabled on
  Chromium `159.0.8154.112` because Chromium's upstream
  `viewer_signature_side_panel.html.ts` is still an empty `<div></div>` stub;
  support is deferred until Chromium 160+ ships a complete side panel.
- Legacy Adobe XFA forms (`pdf_enable_xfa=false`, matching upstream Chrome's
  default `kPdfXfaSupport=disabled`) remain off to avoid PDFium's legacy
  XML/JavaScript parser attack surface and binary bloat.

### Updates and blocking lists

- Installed copies check once a day via WinSparkle against
  `https://jd-d3v.github.io/boring-web-browser/appcast.xml` and install
  only after you agree and the Ed25519 signature verifies. Release 6 stages
  optional `BDELTA1` + `zstd` binary delta updates (`<sparkle:deltas>`)
  verified in 3 stages (Ed25519 on `.bdelta`, `from_sha256` on the cached
  base installer, and `target_sha256` + Ed25519 on the reconstructed target);
  if no matching cached base installer is present or any verification check
  fails, temporary files are deleted and updates fall back to the full
  installer automatically. In Release 5,
  portable zip copies do not check for or install updates; Release 6 stages
  a read-only portable update notifier (`BrowserUpdater::PortableUpdateStatus`)
  that surfaces newer release links without ever auto-downloading or
  modifying portable files (off in private windows and controlled by the
  same Protection page switch).
- If the updater ever fails, an out-of-date Chromium becomes less safe
  every week, so check the GitHub Releases page directly.
- Blocking and scam lists update from the `lists` release tag only when a
  newer ECDSA P-256 signed manifest is published. Release 5 checks weekly;
  daily scam-list publishing is staged in `.github/workflows/lists.yml`,
  and reviewed uBlock Origin scriptlet hot-updates use a separate manually
  published `scriptlets` tag (`.github/workflows/scriptlets.yml`).

### Extensions, spelling, Earlier tabs, and Passport

- Chrome Web Store extensions update only through the bundled
  `chromium-web-store` helper, which checks Google's update service every
  5 hours. Removing the helper stops store extension updates.
- Spellcheck prefers Windows' built-in checker; on a PC with English
  spelling data installed, the bundled en-US fallback dictionary stays
  unused. Release 6 adds opt-in signed additional dictionary packs
  (`spellcheck_packs` in `connections.json`).
- Release 5 imports from Chrome and Edge only. Release 6 stages multi-browser
  import across 7 Chromium-family browsers (Chrome, Edge, Brave, Vivaldi,
  Opera, Opera GX, and Chromium), always-on Windows Firefox desktop
  (`%APPDATA%`) and Microsoft Store MSIX (`Mozilla.Firefox_*`) profile
  discovery, and a local extension migration assistant; passwords and
  cookies are never imported.
- Earlier tabs preserves each tab's URL and title, not scroll position or
  typed form text. Pinned/grouped exclusions and Shelf rows were checked
  mostly in code/unit tests rather than via synthetic OS clicks.
- The Passport cannot prove who owns a website. On a new site, "Check
  registration date" sends one RDAP query only when clicked; TLDs without
  a public server in IANA's bootstrap list (such as `.de`, `.io`, `.co`,
  `.eu`, `.it`, and `.es`) show no button, and an old domain can still be
  compromised. "Known site" marks survive history deletion until cleared
  with "Forget this site", and never disable scam or notification guards.
- UI alignment checks run against off-screen windows at tested scales, so
  unusual DPI scales or monitor layouts can still show spacing quirks.
- Boring UI localization (staged in Release 6) ships 6 compile-time locales
  (`en`, `es`, `fr`, `de`, `pt-BR`, `ja`) for Boring-owned surfaces; other
  application locales fall back cleanly to English on Boring-specific pages
  while upstream Chromium menus and dialogs follow Chromium's locale packs.
- Custom keyboard shortcuts (staged in Release 6) strictly forbid Windows
  `Ctrl+Alt` (AltGr), bare/Shift-only printable keys, critical reserved
  browser/OS chords aligned with Chromium's desktop accelerator table, and
  duplicate bindings; overrides load asynchronously off the UI thread,
  hot-reload live across open browser windows after saves/resets, and stay
  read-only in private windows.

## Privacy is measured, not promised

ungoogled-chromium removes Google's background calls, and this project
adds no telemetry. The browser still contacts declared services such as
Quad9 for Secure DNS, GitHub for signed list updates, and the update feed
for installed copies. Each release's network audit covers the paths it
exercises, not every possible code path.

- The uniform screen size applies to scripts only; CSS media queries such
  as `device-width` can still observe the real screen size.
- Page summaries stay off until you pick a provider; choosing a remote
  provider sends that page's text to that provider.
- AI Mode shortcuts (`@gemini`, `@aimode`) make zero background requests,
  but submitting a query navigates to the chosen service.

## One maintainer

Solo maintainer. No support promise, no SLA, and no fixed update schedule.

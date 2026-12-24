# Release 6 Readiness & Chromium 160 Patch-Consolidation Playbook

This runbook covers two concrete jobs:

1. Taking the staged Chromium `159.0.8154.112` tree (`E:\ung-159-112`) from
   pre-compile checks through compile (`chrome`, `chromedriver`,
   `mini_installer`, and `components/boring:boring_unittests`), the release
   gate + performance regression gate (`perf_regression_gate.py`), a clean
   Windows Sandbox upgrade from Release 5 (`159.0.8154.58.1 -> 159.0.8154.112.1`),
   and signing/publishing (SignPath, `appcast.xml`, WinGet, Scoop).
2. Tracking our Chromium patch-diet progress (**achieved `44 / 110` active
   patches and `956 / 1,100` hunks**, `-66` patches vs Release 5, surpassing
   the original `95-101` goal ahead of Chromium 160 so future security
   point-releases stay under 48 hours end to end).

Keep Release 5 (shipped `159.0.8154.58.1`) and Release 6 (staged in source, not
yet compiled or gated) strictly separate until every gate below passes. See
[LIMITATIONS.md](LIMITATIONS.md) for current shipped-versus-staged status,
[SIGNING.md](SIGNING.md) for Authenticode signing status, and
[OWNER_BACKLOG.md](OWNER_BACKLOG.md) for the prioritized maintainer action
backlog (manual GitHub approvals, CLAs, SignPath application, and post-ship
decisions).

---

## Part 1: Release 6 (`159.0.8154.112.1`) Ship Sequence

### 1. Pre-compile flight check (<5s, zero wasted build hours)

Before spending ~6.5 hours compiling Chromium, verify the build host, tree
layout, lock state, `args.gn`, repo gates, and Rust adblock DLL hardening in
one read-only pass.

1. Keep temporary build files off `C:` in the build shell:
   ```powershell
   $env:TMP = "E:\tmp"
   $env:TEMP = "E:\tmp"
   ```
2. Rebuild and stage `boring_adblock.dll` with Control Flow Guard and CET
   Shadow Stack (`boring-core/rust/.cargo/config.toml`) whenever `pre_compile_check.py`
   warns that `out\Default\boring_adblock.dll` or staged
   `components\boring\adblock\lib\boring_adblock.dll` lacks `GUARD_CF` or
   `CET_COMPAT`:
   ```powershell
   python boring-core/tools/apply.py --src E:\ung-159-112\build\src --no-patches --force-rust
   ```
3. Run the 1-command pre-compile check:
   ```powershell
   # Non-PGO check (chrome_pgo_phase=0)
   python boring-core/tools/pre_compile_check.py --tree E:\ung-159-112 --arch x64 --markdown

   # PGO release check (requires chrome_pgo_phase=2 + valid win64 .profdata)
   python boring-core/tools/pre_compile_check.py --tree E:\ung-159-112 --arch x64 --pgo --markdown
   ```

What `pre_compile_check.py` enforces before compile starts:

| Gate | Requirement | Catch prevented |
| --- | --- | --- |
| Disk headroom & temp dir | `>= 80 GB` free on build drive; `TMP`/`TEMP` off `C:` | Mid-link disk exhaustion on `E:` or `C:` |
| Tree & `ninja_guard.py` | `build/src/BUILD.gn`, `out/<dir>/build.ninja`, `out/<dir>/args.gn`, in-tree `third_party/ninja/ninja.exe` matches `.ninja_log` | PATH `ninja` clashing with `.ninja_log` version (for example v6 vs v7) and forcing a full rebuild |
| Build lock (`joblock.py`) | No active OS lock or live lease on `boring-build.lock` | Concurrent ninja runs corrupting `out\Default` |
| `args.gn` & PGO | `is_debug=false`, `is_official_build=true`, `target_cpu` matches `--arch`, zero weak dev flags; under `--pgo`, `chrome_pgo_phase=2` + valid LLVM indexed `.profdata` via `stage_upstream.py` | Shipping debug/non-official flags or failing hours later on missing/corrupt `.profdata` |
| Repo gates | `patch_budget.py --check` (`44 / 110` active, `956 / 1,100` hunks), `security_audit.py --repo . --strict` (`10/10`), `check_connections.py`, `validate_admx.py`, `perf_regression_gate.py --self-check` | Compiling a tree with undocumented network hosts, sandbox flags, ADMX drift, or patch-series errors |
| `boring_adblock.dll` | Checks `GUARD_CF` + `CET_COMPAT` on `out/<dir>/boring_adblock.dll` (and pre-compile staged `components/boring/adblock/lib/boring_adblock.dll`) | Packaging a stale Rust DLL built without CFG/CET |

Never invoke a bare `ninja` from PATH against a Chromium tree. Always build
through `bump.py`, `build_chrome.bat`, or `joblock.py`, which route through
`ninja_guard.py`.

### 2. Compile Chromium `159.0.8154.112` (PGO or non-PGO)

Passing `--with-installer` compiles `chrome`, `chromedriver`, and
`mini_installer` in one ninja invocation so `release_gate.py --stage package`
does not pay for a second link/pack pass. Use `--jobs 8` on the build host to
keep memory pressure predictable during LTO/link steps (add `--low-priority` if
working interactively). Check `E:\ung-159-112\boring-bump\state.json` for the
recorded branch name before resuming `bump.py`.

#### Option A: PGO release build (recommended)

PGO (`chrome_pgo_phase=2`) targets the Release 5 `+21.29%` local JS/DOM
workload gap noted in [LIMITATIONS.md](LIMITATIONS.md).

1. Fetch the pinned `win64` `.profdata`, rewrite `args.gn` with
   `chrome_pgo_phase=2`, re-stage the hardened Rust DLL, and re-run `gn gen` +
   `gn check`, stopping cleanly before compile:
   ```powershell
   python boring-core/tools/bump.py --dir E:\ung-159-112 --branch <branch> `
     --redo args --pgo --accept-args --until gn
   ```
2. Re-run the pre-compile flight check in strict PGO mode and confirm `READY`:
   ```powershell
   python boring-core/tools/pre_compile_check.py --tree E:\ung-159-112 --arch x64 --pgo --strict --markdown
   ```
3. Launch the detached background compile and monitor progress (and compile
   the native Chromium `boring_unittests` GTest target right after via
   `joblock.py` / `build_chrome.bat`):
   ```powershell
   python boring-core/tools/bump.py --dir E:\ung-159-112 --branch <branch> `
     --with-installer --pgo --jobs 8
   python boring-core/tools/bump.py --dir E:\ung-159-112 --status
   python boring-core/tools/joblock.py --tree E:\ung-159-112 -- `
     cmd /c boring-core\tools\build_chrome.bat -j 8 components/boring:boring_unittests
   ```

#### Option B: Non-PGO fallback build (`chrome_pgo_phase=0`)

Use this when PGO profile download is unavailable or for rapid iteration:

```powershell
python boring-core/tools/apply.py --src E:\ung-159-112\build\src --no-patches --force-rust
python boring-core/tools/pre_compile_check.py --tree E:\ung-159-112 --arch x64 --strict --markdown
python boring-core/tools/bump.py --dir E:\ung-159-112 --branch <branch> `
  --with-installer --no-pgo --jobs 8
```

#### Post-compile binary hardening check

Immediately after ninja finishes (`DONE RC=0`), verify every compiled PE binary
(`chrome.exe`, `chrome.dll`, `chrome_elf.dll`, `boring_adblock.dll`):

```powershell
python boring-core/tools/security_audit.py `
  --out-dir E:\ung-159-112\build\src\out\Default `
  --repo . --markdown -
```

Confirm `ASLR`, `High-Entropy VA`, `DEP (NX)`, `GUARD_CF`, and `CET_COMPAT` are
all `PASS` on all four binaries (Authenticode will remain `WARN` until signed).

### 3. Run the 6-stage Release Gate (`release_gate.py`)

`release_gate.py` caches each stage by SHA-256 of `(chrome.exe, chrome.dll,
boring_adblock.dll)` plus the git tree hash, so reruns after fixing one failure
never redo already-green stages.

1. Preview the execution plan without running anything:
   ```powershell
   python boring-core/tools/release_gate.py --tree E:\ung-159-112 --out-dir out\Default --dry-run
   ```
2. Run all 6 stages across the 3 non-conflicting waves:
   ```powershell
   python boring-core/tools/release_gate.py --tree E:\ung-159-112 --out-dir out\Default --stage all --jobs 8
   ```
   - **Wave A (parallel):** `unit` (`check_connections.py`, `patch_budget.py --check`,
     `security_audit.py`, `pytest -n auto`, plus `boring_unittests.exe`
     automatically when built in `out\Default`) + `look` (`icon_identity.py`)
     alongside `headless` (`smoke_all.py --jobs 8`, `compat_matrix.py`
     covering all 10 headless workflows including WebRTC privacy/loopback
     and GPU video decode, `check_site_breakage.py --headless`).
   - **Wave B (serial desktop):** `window` (`run_window_pass.py --skip 4-net-audit`).
   - **Wave C (parallel):** `net` (`net_audit.py --all --seconds 90 --jobs 8`)
     alongside `package` (`mini_installer`, `package.py`,
     `branded_string_check.py --leftovers`, `validate_admx.py`,
     `check_package.py`).
   - **Wave D (optional perf gate):** pass `--stage perf` or
     `--perf-report E:\tmp\bench-r6.json` to run `perf_regression_gate.py`
     against `boring-core/tools/testdata/perf_baseline_r5.json`.
3. Run the offline update-resilience, ADMX, `boring-vault-cli`, performance
   regression gate, and public scorecard checks:
   ```powershell
   python boring-core/tools/verify_update_recovery.py
   python boring-core/tools/validate_admx.py
   # Verify Go sync-server + zero-lock-in boring-vault-cli cross-compat:
   pushd sync-server; go test -race -count=1 ./...; popd

   # After running bench_compare.py --preset r6-vs-chrome --headless,
   # bench_protection.py --headless, compat_matrix.py, and bench_scam.py:
   python boring-core/tools/bench_scam.py --json E:\tmp\scam-r6.json

   python boring-core/tools/perf_regression_gate.py `
     --baseline boring-core/tools/testdata/perf_baseline_r5.json `
     --candidate E:\tmp\bench-r6.json `
     --markdown E:\tmp\perf-gate-r6.md `
     --json E:\tmp\perf-gate-r6.json

   python boring-core/tools/make_scorecard.py `
     --perf E:\tmp\bench-r6.json `
     --protection E:\tmp\bench-protection-r6.json `
     --compat E:\tmp\compat-r6.json `
     --scam E:\tmp\scam-r6.json `
     --markdown E:\tmp\scorecard-r6.md `
     --html E:\tmp\scorecard-r6.html
   ```

Confirm Release 6 closes the Release 5 warm-startup (`+33.09%`) and JS/DOM
workload (`+21.29%`) gaps with zero regressions in `perf_regression_gate.py`,
while holding `100%` protection (`0` unexpected external hosts) and `10/10`
compatibility (including WebRTC and GPU video decode).

### 4. Clean Windows Sandbox upgrade (`159.0.8154.58.1 -> 159.0.8154.112.1`)

Test the live installer and WinSparkle updater inside a fresh Windows 11
Sandbox (`WDAGUtilityAccount`) so nothing touches the build host profile:

1. Copy the shipped Release 5 installer
   (`BoringBrowser_159.0.8154.58.1_installer_x64.exe`), the Release 6 candidate
   installer (`BoringBrowser_159.0.8154.112.1_installer_x64.exe`),
   `boring-core/tools/`, and `boring-core/third_party/winsparkle/winsparkle-tool.exe`
   into a read-only mapped folder (for example `C:\b` inside Sandbox).
2. Install Release 5 (`159.0.8154.58.1`), launch it once, add a bookmark and
   change one Protection toggle, then close it.
3. Run the local offline updater harness inside Sandbox (use `--non-local-name`
   pointing to a `hosts` alias for `127.0.0.1` to avoid a Windows Firewall
   prompt):
   ```powershell
   python C:\b\tools\test_update_local.py `
     --real-installer C:\b\BoringBrowser_159.0.8154.112.1_installer_x64.exe `
     --real-version 159.0.8154.112.1 `
     --non-local-name sandbox-test.invalid
   ```
4. Verify all 7 updater cases pass: `older_not_offered`, `feed_unreachable`,
   `non_local_http_ignored`, `tampered_refused`, `wrong_key_refused`,
   `newer_offered`, and `update_a_to_b`.
5. Re-open Boring Browser after `update_a_to_b` completes and confirm:
   - `chrome.exe` file version is `159.0.8154.112` (About page shows `159.0.8154.112.1`),
   - the test bookmark and Protection toggle survived intact,
   - a clean install of `159.0.8154.112.1` on a second Sandbox instance launches
     cleanly and uninstalls without leftover shortcuts or broken registry keys.

### 5. SignPath, Appcast, GitHub Release, WinGet, and Scoop Ship Sequence

Execute in this exact order so every checksum, Ed25519 signature, SLSA
attestation, and package manifest covers the final shipped bytes:

1. **Record upstream version:** run the `record` stage of `bump.py` (or update
   `boring-core/UPSTREAM_VERSION` to `159.0.8154.112-1.1` + `# tree E:\ung-159-112`)
   and confirm `kBoringRelease = 1` in
   `boring-core/components/boring/core/boring_release.h`.
2. **Two-pass Authenticode signing (when SignPath or a certificate is active;
   otherwise ship honestly labeled UNSIGNED per [SIGNING.md](SIGNING.md)):**
   - **Pass 1 (before packaging):** sign our compiled inner binaries
     (`chrome.exe`, `chrome.dll`, `chrome_elf.dll`, `boring_adblock.dll`,
     `setup.exe`, and any present helper binaries) via `sign_windows.py` or the
     SignPath submission workflow, preserving third-party Microsoft/vendor
     signatures untouched.
   - **Repack & package:** rebuild `mini_installer` around the signed inner
     binaries and run `package.py`.
   - **Pass 2 (after packaging, before hashing):** sign the outer installer,
     verify with `python boring-core/tools/sign_windows.py --verify`, and run
     `check_package.py` to confirm zero problems.
3. **Name artifacts, write `SHA256SUMS.txt`, sign `appcast.xml`, and create
   draft release** (automated by `.github/workflows/release.yml` on manual
   `workflow_dispatch`, or locally with the same scripts):
   ```powershell
   python boring-core/tools/rename_release.py `
     --installer <pkg-installer> `
     --zip <pkg-zip> `
     --version-file E:\ung-159-112\build\src\chrome\VERSION `
     --release-header E:\ung-159-112\build\src\components\boring\core\boring_release.h `
     --expect-version 159.0.8154.112.1 `
     --out dist

   python boring-core/tools/make_appcast.py `
     --installer dist\BoringBrowser_159.0.8154.112.1_installer_x64.exe `
     --version 159.0.8154.112 --release 1 `
     --base-url https://github.com/JD-D3V/boring-web-browser/releases/download/v159.0.8154.112.1 `
     --feed-url https://jd-d3v.github.io/boring-web-browser/appcast.xml `
     --require-signature `
     --check-key-from E:\ung-159-112\build\src\components\boring\update\browser_updater.cc `
     --out dist\appcast.xml
   ```
   `release.yml` also attaches GitHub SLSA provenance via
   `actions/attest-build-provenance` over the installer, portable zip, and
   `SHA256SUMS.txt` before creating draft release `v159.0.8154.112.1`.
4. **Publish GitHub Release & verify independently:** review the draft notes,
   publish `v159.0.8154.112.1`, and confirm `.github/workflows/signpath-verify.yml`
   passes on `windows-latest` (`SHA256SUMS.txt`, SLSA attestations, Authenticode
   status).
5. **Publish `appcast.xml` to `gh-pages`:** copy the signed `dist\appcast.xml`
   to `https://jd-d3v.github.io/boring-web-browser/appcast.xml` ONLY after the
   GitHub Release assets are live and downloadable.
6. **Generate WinGet & Scoop manifests from the published `dist\` checksums:**
   ```powershell
   python boring-core/tools/make_winget.py `
     --release-dir dist `
     --release-date <YYYY-MM-DD>

   python packaging/scoop/make_scoop.py `
     --release-dir dist `
     --out packaging\scoop\boring-browser.json
   ```
   Verify `packaging/winget/manifests/j/JD-D3V/BoringBrowser/159.0.8154.112.1/`
   and `packaging/scoop/boring-browser.json` match `dist\SHA256SUMS.txt`, then
   submit the WinGet PR (`microsoft/winget-pkgs`) and update the Scoop bucket.

---

## Part 2: Chromium 160 Patch-Consolidation Status (Goal Achieved: `110 -> 44` Patches)

Keeping security updates under 48 hours depends on staying well below our
patch-budget ceiling and collapsing stacked single-file diffs on busy Chromium
hubs. **Waves 14, 19, 22, and 24 surpassed the original `95-101` patch goal,
shrinking the active Chromium 159 series from `110` down to `44` patches
(`66` patches and `144` hunks of headroom below the `110 / 1,100` ceilings).**

### Current Chromium 159 baseline (`patch_budget.py`)

Measured directly from `python boring-core/tools/patch_budget.py --markdown --top 10`:

| Metric | Release 5 Baseline | Current Release 6 Staging |
| --- | --- | --- |
| Active patches / ceiling | `110 / 110` (0 headroom) | **`44 / 110` (66 headroom)** |
| Total hunks / ceiling | `1,051 / 1,100` | **`956 / 1,100` (144 headroom)** |
| Source split | `84` in `patches/159/`, `26` shared | `35` in `patches/159/`, `9` shared in `patches/` |
| Upstream files touched | `341` unique (`82` overlapping) | `372` unique (`30` overlapping) |
| High-churn patches | `63` | `32` |
| Automated consolidation candidates | `13` (`7` exact + `6` subset) | **`1` optional subset pair (`0` exact groups remaining)** |

### Completed consolidation summary (`110 -> 44` patches, `-66` patches)

- All 7 original exact-match groups (`location_bar_view.cc`, `tab_features.cc`,
  `vector_icons/BUILD.gn`, `chrome_content_browser_client.cc`, WebUI config
  pairs, and tab style pairs), the 7-patch tab revert stack (`tab-shape`,
  `tab-underline`, `tab-mock-metrics`, `tab-connected`, `tab-separator-pinned`,
  `tab-chrome-sizes` folded into `tab-center-content.patch`), Wave 19's
  5 UI consolidation clusters (Toolbar -> `cui-toolbar.patch`, Settings ->
  `settings-restyle.patch` / `cui-glass-webui.patch`, App Menu ->
  `app-menu-refresh.patch`, LocationBar -> `bar.patch`, Native Glass ->
  `cui-glass-native.patch`), Wave 22's Patch Diet Round 3 (`74 -> 60`,
  `-14` patches, `1,052 -> 1,008` hunks), and Wave 24's Patch Diet Round 4
  (`60 -> 44`, `-16` patches, `1,008 -> 956` hunks: folding 16 smaller
  default/session/toolbar/side-tab/polish patches into `default-search.patch`,
  `forget-session.patch`, `cui-toolbar.patch`, `sidetabs.patch`, and
  `ui-polish.patch` while keeping guardrailed `feature-defaults.patch`,
  `protection-icon.patch`, `app-menu-icon.patch`, `tab-center-content.patch`,
  and `cui-glass-native.patch` intact) were consolidated cleanly with
  pristine Chromium `159.0.8154.112` `git apply` parity, zero behavioral
  regressions, and zero orphan files. Wave 24 also added lock-free Rust
  adblock/packed FFI, OTR `BlockedCounts`/pref-write isolation, `.bbackup`
  10-store + `kIoError` hardening, Scam Shield v5 (`wallet_seed_guard`,
  `clickfix_page_guard`, 282 brands), and competitive/scam scorecard tooling,
  followed by Wave 25's Offline Fingerprint & Privacy Self-Audit Engine +
  Shields Proof Panel (`fingerprint_audit.*`) and Command Palette 1-click
  Panic/Lockdown + zero-PII Family Safety Audit (`panic_lockdown.*`) with
  `+0` new patches or hunks (`21/21` C++ fuzzers, `21` JS suites, `21/21`
  microbenchmarks, `38` Rust tests, `352 x 6` i18n keys, `2,842` offline
  Python unit tests, `46` feature modules).

### Remaining optional subset candidate (`44 -> 43`)

| # | Kind | Overlapping File | Patches to Fold | Saves | Hunks | Lines |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | `subset_single_file` | `chrome/app/vector_icons/BUILD.gn` | `app-menu-icon.patch` + `protection-icon.patch` | 1 | 5 | 81 |

### Highest-overlap Chromium 160 rebase hotspots to watch

Even at `44` active patches, the busiest multi-patch upstream files reported
by `patch_budget.py` remain the primary conflict surfaces on a major milestone
jump (down to at most 3 patches per file):

| Upstream File | Current Stack | Total Hunks | Focus During M160 Rebase |
| --- | ---: | ---: | --- |
| `chrome/browser/ui/views/location_bar/location_bar_view.cc` | 3 patches | 32 | Dropped from 9 -> 5 -> 3; audit omnibox/Passport/Glass layout ordering first |
| `chrome/browser/ui/views/tabs/common/horizontal_tab_style_views.cc` | 3 patches | 10 | Verify tab-center, tab-groups, and Glass native painting order |
| `chrome/browser/extensions/api/settings_private/prefs_util.cc` | 3 patches | 3 | Check Chromium Settings private pref allowlist additions |
| `chrome/browser/themes/theme_service.cc` | 3 patches | 11 | Check `frame-color`, `cui-colours`, and `cui-glass-native` color hooks |
| `chrome/browser/ui/views/frame/layout/browser_view_tabbed_layout_impl.cc` | 2 patches | 24 | Verify `sidetabs` and `cui-glass-native` frame bounds |
| `chrome/browser/ui/layout_constants.cc` | 2 patches | 12 | Dropped from 9 -> 5 -> 2; verify layout enum changes first |
| `chrome/browser/ui/views/toolbar/BUILD.gn` | 2 patches | 11 | Dropped from 7 -> 2; keep new Boring targets under `//components/boring/core` |

### Safe consolidation workflow and budget ratchet

1. **Never consolidate during an urgent security point-release.** Execute any
   further fold (such as `app-menu-icon.patch` + `protection-icon.patch`) on a
   dedicated branch against a known-good Chromium tree before staging M160.
2. **Mechanical merge per group (zero behavioral change):**
   - Apply the series cleanly, regenerate the single combined diff against
     pristine (`bump.py --write-port` or `make_patch.py`), remove superseded
     entries from `boring-core/patches/series`, and delete superseded `.patch`
     files from both `boring-core/patches/` and `boring-core/patches/159/` so
     zero orphans remain.
   - Verify byte-identical patched tree state before and after each merge
     (`apply.py --restore` followed by `apply.py --patch-set 159`).
3. **Gate every consolidation PR:**
   - `python boring-core/tools/patch_budget.py --check` (0 orphans, 0 missing),
   - `python boring-core/tools/security_audit.py --repo . --strict` (`10/10`),
   - `python boring-core/tools/check_connections.py`,
   - `python boring-core/tools/validate_admx.py`,
   - `python boring-core/tools/perf_regression_gate.py --self-check`,
   - `pytest -n auto boring-core/tools/tests`.
4. **Ratchet the ceiling down once Release 6 ships:**
   - Lower `DEFAULT_MAX_PATCHES` in `boring-core/tools/patch_budget.py` from
     `110` to `95` so Chromium 160 starts with locked-in patch-diet gains and
     security point-releases stay under 48 hours.
   - Keep all new Release 6+ features inside `boring-core/components/boring/*`
     (wired via `group("wave4_modules")` or existing hooks).

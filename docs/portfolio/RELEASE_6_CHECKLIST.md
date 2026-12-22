# Release 6 Readiness & Chromium 160 Patch-Consolidation Playbook

This runbook covers two concrete jobs:

1. Taking the staged Chromium `159.0.8154.112` tree (`E:\ung-159-112`) from
   pre-compile checks through compile, the 6-stage release gate, a clean
   Windows Sandbox upgrade from Release 5 (`159.0.8154.58.1 -> 159.0.8154.112.1`),
   and signing/publishing (SignPath, `appcast.xml`, WinGet, Scoop).
2. Shrinking our Chromium patch count from `110` down to `95-101` patches before
   Chromium 160 so future security point-releases stay under 48 hours end to end.

Keep Release 5 (shipped `159.0.8154.58.1`) and Release 6 (staged in source, not
yet compiled or gated) strictly separate until every gate below passes. See
[LIMITATIONS.md](LIMITATIONS.md) for current shipped-versus-staged status and
[SIGNING.md](SIGNING.md) for Authenticode signing status.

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
| Repo gates | `patch_budget.py --check` (`<= 110`), `security_audit.py --repo . --strict` (`10/10`), `check_connections.py` | Compiling a tree with undocumented network hosts, sandbox flags, or patch-series errors |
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
3. Launch the detached background compile and monitor progress:
   ```powershell
   python boring-core/tools/bump.py --dir E:\ung-159-112 --branch <branch> `
     --with-installer --pgo --jobs 8
   python boring-core/tools/bump.py --dir E:\ung-159-112 --status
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
     `security_audit.py`, `pytest -n auto`) + `look` (`icon_identity.py`)
     alongside `headless` (`smoke_all.py --jobs 8`, `compat_matrix.py`,
     `check_site_breakage.py --headless`).
   - **Wave B (serial desktop):** `window` (`run_window_pass.py --skip 4-net-audit`).
   - **Wave C (parallel):** `net` (`net_audit.py --all --seconds 90 --jobs 8`)
     alongside `package` (`mini_installer`, `package.py`,
     `branded_string_check.py --leftovers`, `check_package.py`).
3. Run the offline update-resilience suite and refresh the public scorecard:
   ```powershell
   python boring-core/tools/verify_update_recovery.py
   # After running bench_compare.py, bench_protection.py, and compat_matrix.py:
   python boring-core/tools/make_scorecard.py `
     --perf E:\tmp\bench-r6.json `
     --protection E:\tmp\bench-protection-r6.json `
     --compat E:\tmp\compat-r6.json `
     --markdown E:\tmp\scorecard-r6.md `
     --html E:\tmp\scorecard-r6.html
   ```

Confirm Release 6 closes the Release 5 warm-startup (`+33.09%`) and JS/DOM
workload (`+21.29%`) gaps while holding `100%` protection (`0` unexpected
external hosts) and `7/7` compatibility.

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

## Part 2: Chromium 160 Patch-Consolidation Plan (`110 -> 95-101` Patches)

Keeping security updates under 48 hours depends on staying well below our
patch-budget ceiling and collapsing stacked single-file diffs on busy Chromium
hubs.

### Current Chromium 159 baseline (`patch_budget.py`)

Measured directly from `python boring-core/tools/patch_budget.py --markdown --top 25`:

| Metric | Chromium 159 Value |
| --- | --- |
| Active patches / ceiling | `110 / 110` (0 headroom) |
| Total hunks / ceiling | `1,051 / 1,100` |
| Source split | `84` in `patches/159/`, `26` shared in `patches/` |
| Upstream files touched | `341` unique (`495` total file refs, `82` overlapping files) |
| Total diff churn | `+10,054 / -1,368` (`11,422` changed lines) |
| High-churn patches | `63` |
| Automated consolidation candidates | `13` (`7` exact-match groups saving `9` patches + `6` single-file subset pairs saving up to `6` patches) |

### Phase A: Exact-match merges (`110 -> 101` patches, saves `9` patches)

Do Phase A first on a dedicated pre-160 cleanup branch. Every group below
exclusively touches the exact same 1-3 upstream file(s), so merging removes
context-order friction with minimal risk:

| # | Kind | Target Upstream File(s) | Patches to Merge | Saves | Hunks | Lines |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 1 | `exact_same_file` | `chrome/browser/ui/views/location_bar/location_bar_view.cc` | `omnibox-shape.patch`, `location-bar-focus-glow.patch`, `location-bar-test-hook.patch` | 2 | 5 | 49 |
| 2 | `exact_same_file` | `chrome/browser/ui/tabs/tab_features.cc` | `chrome-ui-tab-helpers.patch`, `phone-banner-tab-helper.patch`, `folder-copy-start.patch` | 2 | 11 | 34 |
| 3 | `exact_same_file` | `chrome/app/vector_icons/BUILD.gn` | `protection-icon.patch`, `compiled-icons.patch` | 1 | 2 | 53 |
| 4 | `exact_same_file` | `chrome/browser/chrome_content_browser_client.cc` | `chrome-browser-client.patch`, `scam-guards-clipboard.patch` | 1 | 5 | 32 |
| 5 | `exact_file_set` | `chrome/browser/ui/webui/BUILD.gn`, `chrome/browser/ui/webui/chrome_web_ui_configs.cc` | `ai-webui-config.patch`, `takeover-webui-config.patch` | 1 | 6 | 15 |
| 6 | `exact_file_set` | `chrome/browser/ui/views/tabs/common/horizontal_tab_style_views.cc`, `chrome/browser/ui/views/tabs/tab.cc` | `tab-underline.patch`, `tab-center-content.patch` | 1 | 11 | 93 |
| 7 | `exact_file_set` | `chrome/browser/ui/layout_constants.cc`, `chrome/browser/ui/tabs/tab_style.cc`, `chrome/browser/ui/views/tabs/common/horizontal_tab_style_views.cc` | `tab-mock-metrics.patch`, `tab-chrome-sizes.patch` | 1 | 16 | 138 |

Total Phase A reduction: **9 patches removed (`110 -> 101`)**.

### Phase B: Single-file subset merges (`101 -> 95` patches, saves up to `6` patches)

After Phase A passes `apply.py --restore` + `apply.py` + full tests, fold these
6 single-file patches into their overlapping small host patches:

| # | Kind | Overlapping File | Patches to Fold | Saves | Hunks | Lines |
| ---: | --- | --- | --- | ---: | ---: | ---: |
| 8 | `subset_single_file` | `chrome/browser/ui/tabs/BUILD.gn` | `chrome-ui-build-gn.patch` -> `takeover-tab-helper.patch` | 1 | 4 | 7 |
| 9 | `subset_single_file` | `chrome/app/chrome_command_ids.h` | `reader-command-id.patch` -> `protection-menu.patch` | 1 | 5 | 19 |
| 10 | `subset_single_file` | `chrome/browser/ui/views/tabs/common/horizontal_tab_style_views.cc` | `tab-connected.patch` -> `tab-center-content.patch` (or Phase A #6 merged patch) | 1 | 6 | 40 |
| 11 | `subset_single_file` | `chrome/browser/ui/toolbar/app_menu_model.cc` | `app-menu-rows.patch` -> `protection-menu.patch` | 1 | 7 | 50 |
| 12 | `subset_single_file` | `chrome/browser/ui/tabs/tab_style.cc` | `tab-separator-pinned.patch` -> `tab-shape.patch` | 1 | 8 | 65 |
| 13 | `subset_single_file` | `chrome/browser/ui/views/toolbar/browser_app_menu_button.cc` | `app-menu-test-hook.patch` -> `app-menu-icon.patch` | 1 | 5 | 28 |

Notes on ordering:
- Candidates #9 and #11 both fold into `protection-menu.patch` (one owns
  `chrome_command_ids.h`, the other owns `app_menu_model.cc`), keeping menu
  wiring in a single cohesive patch.
- Candidate #10 folds cleanly into the Phase A #6 tab-style patch on
  `horizontal_tab_style_views.cc`.
- Total Phase A + Phase B reduction: **15 patches removed (`110 -> 95`)**.

### Highest-overlap Chromium 160 rebase hotspots to watch

Even after shrinking to `95-101` patches, the busiest multi-patch upstream
files from `patch_budget.py` remain the primary conflict surfaces on a major
milestone jump:

| Upstream File | Current Stack | Total Hunks | Focus During M160 Rebase |
| --- | ---: | ---: | --- |
| `chrome/browser/ui/views/location_bar/location_bar_view.cc` | 9 patches | 37 | Phase A #1 drops stack from 9 -> 7 immediately |
| `chrome/browser/ui/layout_constants.cc` | 9 patches | 21 | Phase A #7 drops stack from 9 -> 8; audit layout enum changes first |
| `chrome/browser/ui/views/tabs/common/horizontal_tab_style_views.cc` | 7 patches | 21 | Phase A #6/#7 + Phase B #10 drop stack from 7 -> 4 |
| `chrome/browser/ui/views/toolbar/BUILD.gn` | 6 patches | 15 | Keep new Boring targets under `//components/boring/core` to avoid extra GN hunks |
| `chrome/browser/ui/views/toolbar/toolbar_view.cc` | 6 patches | 15 | Verify `toolbar-buttons` / `toolbar-quick-buttons` hunk ordering after upstream refactors |
| `chrome/app/chrome_command_ids.h` | 6 patches | 6 | Phase B #9 drops stack from 6 -> 5; check IDC range collisions |

### Safe consolidation workflow and budget ratchet

1. **Never consolidate during an urgent security point-release.** Execute Phase
   A and Phase B on a dedicated branch against a known-good Chromium 159 tree
   before staging Chromium 160.
2. **Mechanical merge per group (zero behavioral change):**
   - Apply the series cleanly, regenerate the single combined diff against
     pristine (`bump.py --write-port` or `make_patch.py`), remove superseded
     entries from `boring-core/patches/series`, and delete superseded `.patch`
     files from both `boring-core/patches/` and `boring-core/patches/159/` so
     zero orphans remain.
   - Verify byte-identical patched tree state before and after each merge
     (`apply.py --restore` followed by `apply.py --patch-set 159`).
3. **Gate every consolidation PR:**
   - `python boring-core/tools/patch_budget.py --check` (0 orphans, 0 missing,
     lower patch count),
   - `python boring-core/tools/security_audit.py --repo . --strict` (`10/10`),
   - `python boring-core/tools/check_connections.py`,
   - `pytest -n auto boring-core/tools/tests`.
4. **Ratchet the ceiling down as soon as each phase merges:**
   - After Phase A lands (`101` patches), lower `DEFAULT_MAX_PATCHES` in
     `boring-core/tools/patch_budget.py` from `110` to `102`.
   - After Phase B lands (`95` patches), lower `DEFAULT_MAX_PATCHES` to `98`.
   - Keep all new Release 6+ features inside `boring-core/components/boring/*`
     (wired via `group("wave4_modules")` or existing hooks) so Chromium 160
     starts at `<= 98` patches and security updates stay under 48 hours.

# Maintainer Action Backlog

Prioritized, public-safe checklist of actions that require the repository
maintainer personally: manual GitHub environment approvals, legal CLAs,
external signing and audit applications, local PGO release compilation and
verification, and long-term hardware or platform decisions.

Everything listed below is intentionally outside automated CI because it
requires maintainer identity, protected credentials, hardware, or a public
release decision. See [RELEASE_6_CHECKLIST.md](RELEASE_6_CHECKLIST.md) for the
full Release 6 build/gate runbook, [SIGNING.md](SIGNING.md) for Authenticode
signing readiness, and [LIMITATIONS.md](LIMITATIONS.md) for current
shipped-versus-staged status.

| Priority | Track | Blocking / Depends On |
| --- | --- | --- |
| **P0** | Immediate 5-minute manual clicks | Unblocks daily scam/adblock list refreshes, WinGet merge, and SignPath review |
| **P1** | Cloud fuzzing & opt-in signed channels | Confirms live Linux fuzzers and publishes initial signed `packs` and `scriptlets` tags |
| **P1** | Release 6 (`159.0.8154.112.1`) compile, gate & ship | Moves staged Release 6 source through PGO compile, full gate, Sandbox upgrade, and public release |
| **P2** | External partnerships, hardware & platform strategy | Commercial/grant applications, ARM64 hardware, and multi-OS roadmap decisions |

---

## P0: Immediate 5-Minute Manual Clicks (Unblock Users & Distribution Today)

- [ ] **Approve the pending daily `lists` workflow run in the `lists` environment:**
  open [Actions run `50795426691`](https://github.com/JD-D3V/boring-web-browser/actions/runs/50795426691)
  and approve the `publish` job in the reviewer-gated `lists` environment
  ([.github/workflows/lists.yml](../../.github/workflows/lists.yml)) so
  `BORING_LIST_SIGNING_KEY` signs and uploads the new bundle to the rolling
  `lists` release tag, refreshing public scam and adblock lists from Dec 1 to
  current daily updates (including PhishDestroy Content Active alongside CERT
  Polska and DurableNapkin).
- [ ] **Sign the Microsoft CLA on the WinGet submission PR:**
  open [microsoft/winget-pkgs#494588](https://github.com/microsoft/winget-pkgs/pull/494588)
  and complete the Microsoft Contributor License Agreement prompt so WinGet
  maintainers can merge `JD-D3V.BoringBrowser`.
- [ ] **Submit the SignPath Foundation open-source code signing application:**
  follow [SIGNING.md](SIGNING.md) and apply at <https://signpath.org/> with
  links to this repository, [LICENSE](../../LICENSE),
  [SECURITY.md](../../SECURITY.md),
  [docs/download/privacy.html](../download/privacy.html), and
  [docs/portfolio/SIGNING.md](SIGNING.md).
  - **Already live on `main`:** `MIT` license, `SECURITY.md` with private
    GitHub Security Advisories, public privacy policy, commit-SHA-pinned SLSA
    build provenance (`actions/attest-build-provenance`) in
    [.github/workflows/release.yml](../../.github/workflows/release.yml),
    independent read-only verification on GitHub-hosted `windows-latest` via
    [.github/workflows/signpath-verify.yml](../../.github/workflows/signpath-verify.yml),
    and gated opt-in two-pass SignPath signing (`boring-inner-binaries` ->
    repack -> `boring-installer`, `signing-policy-slug: release-signing`,
    pinned `signpath/github-action-submit-signing-request`).
  - **During application review:** confirm SignPath Foundation's requirements
    for the dedicated self-hosted Windows build runner
    (`[self-hosted, windows, chromium-build]`) and set up SignPath approver
    roles with hardware-key / TOTP MFA.
  - **Strictly after formal approval:** configure the
    `SIGNPATH_ORGANIZATION_ID` repository variable (plus optional
    `SIGNPATH_PROJECT_SLUG`, which defaults to `boring-web-browser`) and the
    `SIGNPATH_API_TOKEN` repository secret (keeping `BORING_SIGN_THUMBPRINT`
    unset since the two signing backends are mutually exclusive), verify the
    first signed release with `signpath-verify.yml` (`require_signed=true`,
    `require_attestation=true`), and only then publish SignPath Foundation's
    required Code Signing Policy attribution in [README.md](../../README.md)
    and [docs/download/privacy.html](../download/privacy.html).

---

## P1: Publish Opt-In Signed Channels & Verify Cloud Fuzzing

- [ ] **Verify live cloud fuzzing (`.github/workflows/fuzz.yml`):**
  trigger [.github/workflows/fuzz.yml](../../.github/workflows/fuzz.yml) once
  via `workflow_dispatch` on `main` (Actions UI or
  `gh workflow run fuzz.yml --ref main`, defaults `cpp_fuzz_seconds=30` and
  `go_fuzz_seconds=15`) and confirm all three GitHub-hosted `ubuntu-latest`
  jobs pass:
  - `cpp-libfuzzer`: all 21 C++ parsers under `libFuzzer` + ASan + UBSan
    (`boring-core/tools/fuzz/run_fuzz.py --mode libfuzzer`),
  - `go-fuzz`: Go `sync-server` fuzz targets (`FuzzParseBearerToken`,
    `FuzzHandleCommandProtobuf`, `FuzzChainIDValidation`,
    `FuzzStorePutGetApply`),
  - `rust-ffi-fuzz`: Rust `boring_adblock` FFI adversarial smoke suite
    (`cargo test --locked --test ffi_fuzz_smoke`).
- [ ] **Publish the first ECDSA-signed language and dictionary packs (`packs` tag):**
  trigger [.github/workflows/packs.yml](../../.github/workflows/packs.yml) via
  `workflow_dispatch` on `main` with an `assets_url` HTTPS archive containing
  the pre-staged Bergamot WASM runtime/translation models and Hunspell `.bdic`
  dictionaries (optionally test with `dry_run=true` first, or
  `allow_partial=true` to stage a subset of curated pairs/dictionaries). Once
  the `build` job validates WASM magic, `BDic` headers/MD5 checksums, and
  `schema_version: 1` manifest integrity, approve the `publish` job in the
  `lists` environment to sign `packs.json` -> `packs.json.sig` with ECDSA
  P-256 and upload to the `packs` release tag.
- [ ] **Publish the first reviewed ECDSA-signed uBO scriptlet hot-update (`scriptlets` tag):**
  trigger [.github/workflows/scriptlets.yml](../../.github/workflows/scriptlets.yml)
  via `workflow_dispatch` on `main` (which builds `resources.json` from the
  pinned uBlock Origin release in `get_ubo_resources.py`, enforces the 2 MB
  cap, and validates via Rust `boring_resources_new`), then approve the
  `publish` job in the `lists` environment to sign `scriptlets.json` ->
  `scriptlets.json.sig` and publish the `scriptlets` tag (kept strictly
  separate from the daily `lists` release).

---

## P1: Release 6 (`159.0.8154.112.1`) Public Compile, Verification & Ship

Follow the full command-by-command build sequence in
[RELEASE_6_CHECKLIST.md](RELEASE_6_CHECKLIST.md). Keep Release 5
(`159.0.8154.58.1`) and staged Release 6 strictly separate until every gate
below passes.

- [ ] **Sync, re-apply 44-patch stack, pre-flight, and run 7-10h PGO compile:**
  - Sync the main local checkout with `origin/main` and keep `TMP` / `TEMP`
    off `C:`.
  - Confirm `python boring-core/tools/patch_budget.py --check` (`44 / 110`
    active patches, `956 / 1,100` hunks, `-66` vs Release 5, 0 orphans) and
    re-apply the patch stack cleanly to the Chromium `159.0.8154.112` build
    tree (`apply.py --patch-set 159` or `bump.py`).
  - Run the strict PGO pre-compile flight check and confirm `READY`:
    ```powershell
    python boring-core/tools/pre_compile_check.py --tree <tree> --arch x64 --pgo --strict --markdown
    ```
  - Run the 7-10h official PGO compile (`chrome`, `chromedriver`,
    `mini_installer`, and `components/boring:boring_unittests`) via
    `bump.py --with-installer --pgo --jobs 8` and `joblock.py` /
    `build_chrome.bat` (never a bare `ninja` from PATH), then verify PE
    hardening (`ASLR`, `High-Entropy VA`, `DEP (NX)`, `GUARD_CF`,
    `CET_COMPAT`) with `security_audit.py --out-dir <tree>\build\src\out\Default --repo . --markdown -`.
- [ ] **Run full Release Gate (`--stage all`) plus live performance and scorecard gates:**
  - Run `python boring-core/tools/release_gate.py --tree <tree> --out-dir out\Default --stage all --jobs 8`,
    covering Wave A (`unit` with `check_connections.py`, `patch_budget.py`,
    `security_audit.py`, `pytest`, and auto-detected `boring_unittests.exe`,
    plus `look` and `headless` with `smoke_all.py`, 10-check `compat_matrix.py`,
    and `check_site_breakage.py`), Wave B (serial headful visual pass
    `run_window_pass.py`), and Wave C (`net_audit.py --all --seconds 90` +
    `package` with `mini_installer`, `package.py`,
    `branded_string_check.py --leftovers`, `validate_admx.py`, and
    `check_package.py`).
  - Run live `bench_compare.py --preset r6-vs-chrome --headless`,
    `bench_protection.py --headless`, `bench_scam.py`,
    `perf_regression_gate.py` (against
    `boring-core/tools/testdata/perf_baseline_r5.json`), and 4-pillar
    `make_scorecard.py --scam` to verify Release 6 closes the Release 5
    warm-startup and JS/DOM gaps with zero regressions.
- [ ] **Run Windows Sandbox upgrade test, publish `v159.0.8154.112.1`, update channels, and close Issue #1:**
  - Run the clean Windows 11 Sandbox in-place upgrade test
    (`159.0.8154.58.1 -> 159.0.8154.112.1`) via
    `boring-core/tools/test_update_local.py` (confirming all 7 updater cases,
    profile/bookmark/Protection toggle survival, and clean install/uninstall).
  - Record `159.0.8154.112-1.1` in `boring-core/UPSTREAM_VERSION`, build the
    draft release via
    [.github/workflows/release.yml](../../.github/workflows/release.yml) (with
    SLSA provenance attestations and SignPath two-pass signing if approved, or
    honestly labeled unsigned), publish tag `v159.0.8154.112.1`, and confirm
    [.github/workflows/signpath-verify.yml](../../.github/workflows/signpath-verify.yml)
    passes on `windows-latest`.
  - Publish the signed `appcast.xml` to `gh-pages` only after the GitHub
    Release assets are live, update
    [docs/download/index.html](../download/index.html) (and shipped status in
    [README.md](../../README.md) and [LIMITATIONS.md](LIMITATIONS.md)),
    regenerate WinGet (`boring-core/tools/make_winget.py`) and Scoop
    (`packaging/scoop/make_scoop.py`) manifests with exact final Release 6
    SHA-256 checksums, submit the updated WinGet/Scoop manifests, and close
    [Issue #1](https://github.com/JD-D3V/boring-web-browser/issues/1).

---

## P2: External Partnerships, Hardware & Long-Term Strategic Decisions

- [ ] **Widevine CDM licensing inquiry:**
  evaluate and initiate a commercial Google Widevine CDM licensing agreement
  if native DRM playback is pursued. Until or unless a commercial Widevine
  license and CDM distribution agreement is in place, the opt-in Microsoft Edge
  handoff (`components/boring/drm_handoff/`) remains the zero-cost fallback
  documented in [LIMITATIONS.md](LIMITATIONS.md).
- [ ] **Independent third-party security audit grant:**
  once Release 6 ships, apply for open-source security audit funding (for
  example OSTIF, NLnet, or Sovereign Tech Fund) covering
  `boring-core/components/boring/`, the Rust `boring_adblock` FFI boundary,
  `BSYNC01` encrypted BYO-folder and self-hosted sync (`folder_sync_crypto`
  and `sync-server/`), and Ed25519/ECDSA P-256 update verification.
- [ ] **Windows ARM64 hardware verification:**
  build and test `python boring-core/tools/bump.py --arch arm64` and
  [.github/workflows/release.yml](../../.github/workflows/release.yml)
  (`arch=arm64`, which already configures `vcvarsamd64_arm64.bat`,
  `appcast-arm64.xml`, `check_package.py --arch arm64`, and ARM64 SLSA
  attestations) on Snapdragon X / ARM64 Windows hardware or an ARM64 VM,
  because x64 build hosts only check ARM64 PE outputs structurally and cannot
  run native smoke, headful visual, or Windows Sandbox upgrade verification.
- [ ] **macOS, Linux, and Mobile platform decisions:**
  decide whether to fund an Apple Developer Program membership and Developer ID
  certificate for macOS signing and notarization, select a Linux build host /
  packaging target (AppImage, Flatpak, or distro packages) and maintainer
  commitment, and define the Android/iOS companion roadmap beyond the
  standalone read-only `boring-vault-cli` (`sync-server/cmd/boring-vault-cli/`)
  vault exporter.

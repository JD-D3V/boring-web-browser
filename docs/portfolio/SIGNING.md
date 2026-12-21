# Code signing & SignPath Foundation readiness

Status: **Not yet code signed.** Release 5 binaries and installers are unsigned,
so Microsoft Defender SmartScreen shows an "Unknown publisher" warning on first
run. Do not advise users to disable SmartScreen or Defender; verify
`SHA256SUMS.txt` until Authenticode signing is active.

Authenticode signing proves publisher identity and detects post-build tampering.
It does **not** prove software is bug-free or replace a security audit, and it
works alongside our existing `SHA256SUMS.txt` checksums, WinSparkle Ed25519
update signatures, and ECDSA P-256 blocklist signatures.

## What is already wired in this repository

The release pipeline is already structured for two-pass Authenticode signing so
both the portable zip and the installer ship signed binaries:

1. **Signing helper (`boring-core/tools/sign_windows.py`):** wraps Windows SDK
   `signtool.exe` with SHA-256 file digests (`/fd sha256`), RFC 3161
   timestamping (`/tr` + `/td sha256`, retrying up to 4 times on timestamp
   server rate limits), log redaction for secrets, `--dry-run`, `--from-manifest`,
   and full-chain verification (`signtool verify /pa /all`).
2. **Credential backends already supported by `sign_windows.py`:**
   - Windows certificate store thumbprint (`BORING_SIGN_THUMBPRINT`, optional
     `BORING_SIGN_STORE` and `BORING_SIGN_MACHINE_STORE`) for hardware tokens /
     KSP certificates.
   - PKCS#12 file (`BORING_SIGN_PFX` + `BORING_SIGN_PFX_PASSWORD`).
   - Microsoft Trusted Signing / Azure Artifact Signing (`BORING_SIGN_DLIB` +
     `BORING_SIGN_DMDF`, automatically selecting
     `http://timestamp.acs.microsoft.com`).
3. **Two-pass signing hooks in `.github/workflows/release.yml`:**
   - **Pass 1 (before packaging):** signs our own compiled binaries
     (`chrome.exe`, `chrome.dll`, `chrome_elf.dll`, `boring_adblock.dll`,
     `setup.exe`, and any optional built helper binaries such as
     `chrome_proxy.exe`, `chrome_pwa_launcher.exe`, `chrome_wer.dll`,
     `chromedriver.exe`, `notification_helper.exe`, `elevation_service.exe`,
     `elevated_tracing_service.exe`, `libEGL.dll`, `libGLESv2.dll`,
     `vk_swiftshader.dll`, `vulkan-1.dll`). Third-party Microsoft and vendor
     redistributables are skipped so their original publisher signatures are
     preserved.
   - **Repack & package:** rebuilds `mini_installer` around the signed inner
     binaries and runs `package.py` so both the installer payload and the
     portable zip contain signed executables.
   - **Pass 2 (after packaging, before checksums and appcast):** signs the
     outer `BoringBrowser_<version>_installer_x64.exe`, runs
     `sign_windows.py --verify`, and only then writes `SHA256SUMS.txt`
     (`rename_release.py`) and the Ed25519-signed `appcast.xml`
     (`make_appcast.py`) over the final signed bytes.
4. **Package verification (`boring-core/tools/check_package.py`):** inspects
   `Get-AuthenticodeSignature` on shipped binaries and fails on any status other
   than `NotSigned` or `Valid` (`HashMismatch`, `NotTrusted`, and similar fail
   immediately).

## SignPath Foundation readiness checklist

[SignPath Foundation](https://signpath.org/) provides free Authenticode code
signing for qualifying open-source projects using a DigiCert-backed certificate
managed in SignPath.io, without storing private keys on developer machines.

### Prerequisites already met

- [x] **OSI-approved open-source license:** `MIT` ([LICENSE](../../LICENSE)) for
  Boring Browser code, with `BSD-3-Clause` upstream notices and third-party
  licences shipped in every package.
- [x] **Public source repository and release metadata:** all patches, build
  tooling, and workflows live in `JD-D3V/boring-web-browser`, and each release
  records exact commit SHAs (`boring_sha`, `ungoogled_sha`,
  `ungoogled_chromium_sha`, `workflow_run`) in `build-info.json`.
- [x] **Public privacy policy:** published at
  [docs/download/privacy.html](../download/privacy.html) and backed by a
  9-scenario automated network audit before release.
- [x] **Security disclosure policy:** published at [SECURITY.md](../../SECURITY.md)
  with private GitHub Security Advisories enabled.
- [x] **Two-pass binary signing order & verification tooling:** implemented in
  `sign_windows.py`, `release.yml`, and `check_package.py`.

### Remaining items before applying to SignPath Foundation

- [ ] **Build provenance & CI traceability:** enable GitHub Actions SLSA build
  provenance attestations (`actions/attest-build-provenance`) on release
  artifacts so each unsigned artifact bundle submitted for signing maps back to
  a signed GitHub Actions run and commit SHA.
- [ ] **Self-hosted runner review note:** Chromium builds exceed GitHub-hosted
  runner disk and time limits, so `release.yml` runs on a dedicated self-hosted
  Windows runner (`[self-hosted, windows, chromium-build]`). Before applying,
  document runner isolation (dedicated build account, clean release checkout,
  `joblock.py` single-owner leasing, pinned action SHAs, manual workflow
  dispatch only) and confirm SignPath Foundation's requirements for self-hosted
  Chromium builds vs. Artifact Configuration policies.
- [ ] **SignPath signing workflow integration:** SignPath.io signs artifacts
  remotely via `signpath/github-action-submit-signing-request` rather than
  exposing a local certificate thumbprint to `signtool.exe`. Plan how Pass 1
  inner binaries (or a staged inner-binary archive) and the Pass 2 outer
  installer are submitted, approved, downloaded, verified, repacked, and hashed
  before `rename_release.py` and `make_appcast.py` run.
- [ ] **Approver & MFA setup:** configure SignPath roles (Submitter = GitHub
  Actions CI, Approver = maintainer with hardware-key / TOTP MFA; add a trusted
  reviewer if SignPath requires two-person approval for the chosen policy).
- [ ] **Publish the required Code Signing Policy section:** once accepted, add
  SignPath Foundation's required attribution ("Free code signing provided by
  SignPath.io, certificate by SignPath Foundation"), team role list, and link
  to the privacy policy in `README.md` and `docs/download/privacy.html`. Do not
  publish SignPath attribution before approval.
- [ ] **Submit application:** apply at <https://signpath.org/> with links to
  this repository, `LICENSE`, `SECURITY.md`, `docs/download/privacy.html`, and
  this document.

## Fallback signing options

If SignPath Foundation is unable to cover a self-hosted Chromium runner or is
delayed, two alternatives already fit `sign_windows.py`:

| Option | Fits `sign_windows.py` | Trade-offs |
| --- | --- | --- |
| **SignPath Foundation** | Needs `signpath/github-action-submit-signing-request` step in `release.yml` | Free for qualifying OSS; no local private key; requires application review and explicit self-hosted runner approval. |
| **Microsoft Trusted Signing (Azure Artifact Signing)** | Already supported via `BORING_SIGN_DLIB` + `BORING_SIGN_DMDF` | Paid monthly service with identity verification; short-lived cloud certificates and strong SmartScreen integration; availability depends on Microsoft's regional/individual developer eligibility. |
| **Commercial OV/EV token or cloud HSM (e.g. Certum OSS)** | Already supported via `BORING_SIGN_THUMBPRINT` | Annual fee; hardware token or cloud HSM stays under maintainer control; OV certificates still build SmartScreen reputation over initial downloads. |

## Verification checklist for the first signed release

Complete every check before removing "not code signed" notices from `README.md`,
`docs/download/`, `docs/portfolio/LIMITATIONS.md`, WinGet manifests, or Scoop
templates:

1. **Verify inner and outer Authenticode chains** (including RFC 3161
   countersignatures):
   ```powershell
   python boring-core/tools/sign_windows.py --verify `
     dist\BoringBrowser_<version>_installer_x64.exe `
     <out>\chrome.exe <out>\chrome.dll <out>\chrome_elf.dll `
     <out>\boring_adblock.dll <out>\setup.exe
   ```
2. **Confirm PowerShell signature status is `Valid`** (not `NotSigned` or
   `UnknownError`) on the installer and on extracted binaries from both the
   installer and the portable zip:
   ```powershell
   Get-AuthenticodeSignature -LiteralPath dist\BoringBrowser_<version>_installer_x64.exe |
     Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
   ```
3. **Confirm third-party binaries were not re-signed** (VC++ runtime and other
   vendor DLLs retain their original publisher certificates).
4. **Run package gate:** `python boring-core/tools/check_package.py --zip ... --installer ...`
   reports `Valid` Authenticode status and zero problems.
5. **Confirm post-signing integrity artifacts:** `SHA256SUMS.txt` matches the
   final signed installer and portable zip bytes, and `appcast.xml`'s Ed25519
   signature verifies against the signed installer bytes.
6. **Clean Windows Sandbox test:** install from the signed installer on a clean
   Windows 11 Sandbox, verify publisher name in UAC/SmartScreen/File Properties,
   and verify an in-app WinSparkle update installs cleanly.
7. **Update public docs and manifests** only after the signed release is live
   and verified: update `README.md`, `docs/download/{index,known-issues,privacy}.html`,
   `docs/portfolio/LIMITATIONS.md`, `packaging/winget/`, and `packaging/scoop/`.

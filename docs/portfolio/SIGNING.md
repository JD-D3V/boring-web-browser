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
   - Supports two mutually exclusive opt-in backends (unsigned builds remain the
     default whenever neither backend is configured):
     - **SignPath.io remote two-pass flow** (gated strictly on both
       `vars.SIGNPATH_ORGANIZATION_ID != ''` and `secrets.SIGNPATH_API_TOKEN != ''`):
       - **Pass 1 (before packaging):** zips the manifest-listed inner binaries
         (`chrome.exe`, `chrome.dll`, `chrome_elf.dll`, `boring_adblock.dll`,
         `setup.exe`, and any optional built helper binaries) into
         `inner-unsigned.zip`, uploads the workflow artifact, submits it via
         pinned `signpath/github-action-submit-signing-request`
         (`artifact-configuration-slug: boring-inner-binaries`,
         `signing-policy-slug: release-signing`, `wait-for-completion: true`),
         extracts only manifest-listed basenames back into `%OUT%`, and runs
         `sign_windows.py --verify --from-manifest`.
       - **Repack & package:** rebuilds `mini_installer` around the signed inner
         binaries and runs `package.py --cpu-arch <64bit|arm>` so both the
         installer payload and the portable zip contain signed executables.
       - **Pass 2 (after packaging, before checksums and appcast):** submits the
         outer installer (`artifact-configuration-slug: boring-installer`,
         `signing-policy-slug: release-signing`, `wait-for-completion: true`),
         replaces `PKG_INSTALLER` with the signed output, and verifies the chain
         with `sign_windows.py --verify`.
     - **Local certificate thumbprint path** (`BORING_SIGN_THUMBPRINT`): runs
       `sign_windows.py` directly across the exact same Pass 1 -> repack ->
       package -> Pass 2 -> verify sequence.
   - Third-party Microsoft and vendor redistributables are skipped in both
     backends so their original publisher signatures are preserved.
   - Only after Pass 2 verification succeeds do `rename_release.py`
     (`SHA256SUMS.txt`), `check_package.py`, `make_appcast.py` (Ed25519 +
     `boring:sha256` over the final signed bytes), and
     `actions/attest-build-provenance` run.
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
  `sign_windows.py`, `release.yml`, `signpath-verify.yml`, and `check_package.py`.
- [x] **Build provenance & CI traceability:** GitHub Actions SLSA build
  provenance attestations (`actions/attest-build-provenance`, pinned by commit
  SHA) are enabled in `release.yml` for finalized release artifacts and verified
  independently on GitHub-hosted `windows-latest` runners via
  `.github/workflows/signpath-verify.yml`.
- [x] **SignPath two-pass signing workflow integration (opt-in, gated):**
  `release.yml` wires pinned `signpath/github-action-submit-signing-request`
  for Pass 1 (`boring-inner-binaries`) and Pass 2 (`boring-installer`) with
  `signing-policy-slug: release-signing` and `wait-for-completion: true`,
  strictly gated on `vars.SIGNPATH_ORGANIZATION_ID` and
  `secrets.SIGNPATH_API_TOKEN` and mutually exclusive with
  `BORING_SIGN_THUMBPRINT`. Unsigned and local-certificate release paths remain
  unchanged until SignPath approves.

### Remaining items before applying to SignPath Foundation

- [ ] **Self-hosted runner review confirmation:** Chromium builds exceed
  GitHub-hosted runner disk and time limits, so `release.yml` runs on a
  dedicated self-hosted Windows runner (`[self-hosted, windows, chromium-build]`).
  Runner isolation controls already in place: manual `workflow_dispatch` only
  (never triggered by PRs or forks), single-owner `joblock.py` + concurrency
  group (`ung-build-tree`), commit-SHA-pinned signing and attestation actions,
  draft-only release upload, and independent verification on GitHub-hosted
  `windows-latest` via `signpath-verify.yml`. Confirm SignPath Foundation's
  requirements for self-hosted Chromium builds vs. Artifact Configuration
  policies during application review.
- [ ] **Approver & MFA setup:** configure SignPath roles (Submitter = GitHub
  Actions CI, Approver = maintainer with hardware-key / TOTP MFA; add a trusted
  reviewer if SignPath requires two-person approval for the chosen policy).
- [ ] **Publish the required Code Signing Policy section:** once accepted, add
  SignPath Foundation's required attribution, team role list, and link to the
  privacy policy in `README.md` and `docs/download/privacy.html`. Do not
  publish SignPath Foundation attribution before formal approval.
- [ ] **Submit application:** apply at <https://signpath.org/> with links to
  this repository, `LICENSE`, `SECURITY.md`, `docs/download/privacy.html`, and
  this document.

## Fallback signing options

If SignPath Foundation is unable to cover a self-hosted Chromium runner or is
delayed, two alternatives already fit `sign_windows.py`:

| Option | Fits `sign_windows.py` | Trade-offs |
| --- | --- | --- |
| **SignPath Foundation** | Wired in `release.yml` (opt-in two-pass via pinned `signpath/github-action-submit-signing-request`) | Free for qualifying OSS; no local private key; requires application review and explicit self-hosted runner approval. |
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

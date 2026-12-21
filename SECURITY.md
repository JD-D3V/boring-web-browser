# Security Policy

Boring Browser is a solo-maintained Windows browser built on
[ungoogled-chromium](https://github.com/ungoogled-software/ungoogled-chromium)
and Chromium. This page explains how to report security or privacy problems
privately, which release line receives updates, and how we handle fixes.

## Reporting a vulnerability privately

Do **not** open a public GitHub issue, pull request, or discussion for a
security or privacy vulnerability.

Report vulnerabilities privately through GitHub's private Security Advisory
form:

- <https://github.com/JD-D3V/boring-web-browser/security/advisories/new>

Private advisories can be read only by the repository maintainer (JD) and
GitHub. No separate security email address is published for this project.

### What to include

To help reproduce and triage the issue quickly, please include:

- Boring Browser version (from Settings, About, for example `159.0.8154.58.1`)
  and Windows version (`winver`).
- Whether you use the installer or the portable zip, and any relevant settings
  on the Protection page.
- Step-by-step reproduction instructions or a minimal proof of concept.
- Expected security or privacy impact (for example: sandbox weakening, updater
  or blocklist signature bypass, unexpected background network connection, or a
  bypass of a Boring Browser guard).

Do **not** include passwords, session cookies, API keys, or real browser
profiles in a report.

### Response and disclosure

This is a one-person open-source project with no paid bug bounty program.

- **Acknowledgement:** target within 72 hours (best effort).
- **Coordination:** triage, fix verification, and disclosure timing are handled
  in the private GitHub Security Advisory thread.
- **Public credit:** if you want credit in the published advisory and release
  notes after a fix ships, say how you would like to be listed.

## Supported versions

Only the **latest published release line** on Windows x64 is supported. Older
Chromium branches do not receive backported security fixes.

| Release line | Chromium base | Status |
| --- | --- | --- |
| Release 5 (`159.0.8154.58.1` and newer `159.x`) | Chromium 159 | Supported |
| Releases 1 to 4 (`153.x` through `158.x`) | Chromium 153 to 158 | Unsupported |

Installed copies check `https://jd-d3v.github.io/boring-web-browser/appcast.xml`
once a day for Ed25519-signed updates and install them only after you confirm.
Portable zip copies do not auto-update; check the
[GitHub Releases](https://github.com/JD-D3V/boring-web-browser/releases) page
for newer builds.

## Security update targets

Because Boring Browser layers patches onto `ungoogled-chromium-windows`,
Chromium security fixes ship after upstream Chromium and
`ungoogled-chromium-windows` publish their corresponding tags.

- **Compatible minor Chromium point releases** (same major milestone, such as
  `159.0.8154.58-1.1` to a newer `159.0.8154.x-1.1` security update):
  **<48 hours target** from the `ungoogled-chromium-windows` tag becoming
  available.
- **Major Chromium milestone rebases** (such as `159` to `160`, where patches
  and Chromium UI changes must be rebased and re-verified through the release
  gate): **best-effort fast follow** once `ungoogled-chromium-windows` tags the
  milestone.
- **Critical Boring-layer bugs or active release defects:** prioritized ahead
  of feature work. If a published release must be pulled before a replacement
  is ready, it is marked withdrawn on GitHub Releases and on the download site's
  [Privacy & notices](https://jd-d3v.github.io/boring-web-browser/privacy.html)
  page.

These are honest solo-maintainer targets, not a contractual SLA. An out-of-date
Chromium engine loses safety every week; if a Boring Browser update is ever
delayed, check the Releases page or switch to a mainstream browser until a new
build ships.

## Scope

### In scope (report here privately)

- Vulnerabilities in Boring Browser's own code and patch layer:
  `boring-core/components/boring/`, `boring-core/chromium_src/`,
  `boring-core/rust/`, and `boring-core/patches/`.
- Any Boring Browser patch or default that weakens Chromium's sandbox or site
  isolation (keeping both intact is a hard invariant).
- Updater security (`components/boring/update/`, WinSparkle Ed25519 signature
  checks, `appcast.xml` handling) and blocklist update security
  (`components/boring/lists/`, ECDSA P-256 signature and downgrade checks).
- Unexpected background network connections or privacy regressions (DNS,
  WebRTC, tracking-parameter stripping, fingerprint noise, "Forget this
  session", Site Passport RDAP behavior, or bundled `chromium-web-store`
  handling).
- Memory safety bugs or crashes in the Rust adblock FFI boundary
  (`boring-core/rust/`), or bypasses of Boring-specific defenses (scam warning
  and "No way past scam warnings", screen-takeover guard, remote-control /
  clipboard-command / look-alike domain guards, native messaging host gating).
- Security bugs in release tooling or distribution manifests under
  `boring-core/tools/` and `packaging/`.

### Upstream vulnerabilities (report upstream)

- **Core Chromium engine bugs** (Blink, V8, Skia, networking, GPU, PDFium, or
  Chromium sandbox bugs that also reproduce in stock Chromium): report directly
  to the [Google Vulnerability Reward Program / Chromium Security Team](https://bughunters.google.com/)
  so all Chromium users get a fix. If an upstream security fix is already
  published and Boring Browser has not shipped it yet, you may open a normal
  issue or private advisory pointing to the upstream release.
- **ungoogled-chromium bugs** that reproduce in stock
  `ungoogled-chromium` or `ungoogled-chromium-windows`: report to
  [ungoogled-chromium](https://github.com/ungoogled-software/ungoogled-chromium/security)
  or [ungoogled-chromium-windows](https://github.com/ungoogled-software/ungoogled-chromium-windows).
- **Third-party libraries** (`adblock-rust`, WinSparkle, `chromium-web-store`):
  report to the upstream project, and let us know privately if Boring Browser
  ships a vulnerable pinned version.

### Known limits (not treated as security vulnerabilities)

See [docs/portfolio/LIMITATIONS.md](docs/portfolio/LIMITATIONS.md) for the full
list. In particular:

- **Unsigned installers / SmartScreen warnings:** releases are not Authenticode
  code signed yet. Verify `SHA256SUMS.txt` before running an installer, and see
  [docs/portfolio/SIGNING.md](docs/portfolio/SIGNING.md) for the signing
  roadmap.
- **Scam blocklist coverage:** the built-in scam list (CERT Polska and
  DurableNapkin) is thin outside Poland, and Quad9 only blocks reported
  domains. A newly registered or unreported phishing site getting through is a
  documented limit rather than a vulnerability.
- **CSS viewport media queries:** script-level screen-size spoofing does not
  hide the real viewport size from CSS media queries.
- **No independent audit:** Boring Browser has not undergone a third-party
  security audit.

## Verifying downloads and updates

- **Manual downloads:** compare the installer or portable zip against
  `SHA256SUMS.txt` on the matching GitHub Release before running it.
- **In-app updates:** installed copies verify an Ed25519 signature in
  `appcast.xml` against the public key compiled into `browser_updater.cc`
  before running any downloaded installer.
- **Blocking list updates:** weekly list refreshes verify an ECDSA P-256
  manifest signature and reject lists older than the ones already installed.

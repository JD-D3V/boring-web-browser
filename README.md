# the boring web browser

A plain, private Windows browser. It is Chromium's engine, de-Googled by
ungoogled-chromium, with a small patch layer on top for blocking, privacy
defaults and a calmer UI. It is not a new engine.

<!-- R4 CHECK: draft written while the .107 compile ran. Sources: LEDGER-r4 items 15 to 18, 21, 22;
     r4 build progress158.md and progress107.md; Google's Stable update post of 2026-12-01 says
     "This update includes 229 security fixes". r4-fill-fields.py removes these notes when run with its checked flag. -->

## Release 4

- Chromium 158.0.8127.107, via ungoogled-chromium 158.0.8127.107-1.1.
- Windows x64 only.
- Not code signed. SmartScreen will warn. Do not turn it off; check the
  SHA-256 from the release page instead.
- Downloads: the [release 4 page](https://github.com/JD-D3V/boring-web-browser/releases/tag/v158.0.8127.107.1),
  with the installer, the zip and `SHA256SUMS.txt`.
- Installer SHA-256: `@@R4_SHA256_INSTALLER@@`

New in release 4:

- Chromium 158.0.8127.107. Google's post for that Chrome update lists
  229 security fixes.
- Check registration date, on the Passport of a site that is new to you.
  One press asks the registry of the site's ending (such as .com) when
  the site was registered. Nothing is sent until you press it.
- Block lists never go back to lists older than the ones the browser
  came with.
- Forget this session deletes the files that hold your closed tabs, the
  last session and this session's tab groups at once, not at the next
  start.
- The look-alike warning also catches a known site's address put in
  front of another site's name, such as `paypal.com.account-check.xyz`,
  and says which site it really is.
- Icons, buttons and text that sat off centre or at the wrong size are
  fixed in the window, pop-ups, side tabs, Settings and the browser's own
  pages.
- Settings, Search engine and the password manager no longer ask sites
  for their icons. In release 3 they did, even with everything turned
  off. With Google as the search engine, the menus have no "Search this
  tab with Image Search" row, and the browser makes no AI Mode request
  at start.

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
EdDSA signature from our key. A copy run from the zip does not update;
use the installer for updates. The daily check can be turned off on the
Protection page.

## Not yet

- A broad scam list. The built-in one comes from CERT Polska and
  DurableNapkin only, so it is thin outside Poland. It updates with the
  block lists, when a lists release is published.
- Widevine, so no Netflix or other DRM video.
- Sync. `sync-server/` is a separate Go server the browser does not use.
- Tor windows.
- Code signing.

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
| `boring-core/patches/` (@@R4_PATCH_COUNT@@ patches) | Ours. UI shape, settings, new pages, privacy defaults, packaging |
| `boring-core/components/boring/` | Ours. Blocking, per-site blocking off, Protection page, new tab, welcome, reader, summaries, tracking parameters, updater glue, Chrome and Edge import, store helper setup, accounts, the Passport's rules and its registration date check, Earlier tabs' list |
| `boring-core/chromium_src/` | Ours. Files copied into the Chromium tree: the Bar, the Passport, the Shelf, Earlier tabs, the accounts button, colours and icons |
| Store helper | [chromium-web-store](https://github.com/NeverDecaf/chromium-web-store) by NeverDecaf, bundled with its self-update address removed and its check interval set to 5 hours |
| `boring-core/rust/` | Ours. Wraps the third-party `adblock` crate |
| `boring-core/tools/` | Ours. Apply, rebase, smoke tests, packaging |

HTTPS-first, secure DNS, WebRTC routing and the canvas, text and size
noise are Chromium and ungoogled-chromium features. Our part is turning them on by
default and showing them on the Protection page. The sandbox is never
turned off.

## Building

Windows only. Needs Visual Studio 2022 with C++, ATL and MFC, the Windows
11 SDK with Debugging Tools, Python 3.11+, Git, 7-Zip, ninja, Rust, and
about 100 GB free on an SSD.

1. Build [ungoogled-chromium-windows](https://github.com/ungoogled-software/ungoogled-chromium-windows)
   at tag `158.0.8127.107-1.1` with its own `build.py`.
   `--patch-set 158` below picks our patches rebased for Chromium 158.
2. Fetch the updater DLL, then apply our layer:

   ```
   python boring-core/tools/get_winsparkle.py
   python boring-core/tools/apply.py --patch-set 158 --src <checkout>\build\src
   ```

3. Build, from a VS developer prompt:

   ```
   set DEPOT_TOOLS_WIN_TOOLCHAIN=0
   cd <checkout>\build\src
   ninja -C out\Default chrome chromedriver mini_installer
   ```

4. Run a headless smoke check, for example
   `python boring-core/tools/smoke_scam.py`.

The full suite (`python boring-core/tools/smoke_all.py`) includes native
Windows checks. In a dedicated Windows test session, set
`BORING_ALLOW_HEADFUL=1` before running the suite or native capture tools.
Native browser windows can take focus even when positioned off screen.
Without that opt-in, the suite runs headless checks, reports native checks
as blocked, and returns a failing status. Build and release CI also require
that opt-in in their test session to complete the full suite.

More detail is in [docs/portfolio/BUILD.md](docs/portfolio/BUILD.md).

## Screenshots

<!-- R4 CHECK: fresh pictures of the Release 4 build would go here, in place of the four below
     (same names in docs/portfolio/images, new profile, Soft white). Until then the text says Release 3. -->

Captured from the Release 3 build (Chromium 157.0.8103.50) on a new
profile, in the Soft white Look.

| | |
| --- | --- |
| ![New tab](docs/portfolio/images/ntp-light.png) | ![Welcome](docs/portfolio/images/welcome.png) |
| New tab | Welcome |
| ![Settings](docs/portfolio/images/settings-menu.png) | ![An ordinary page](docs/portfolio/images/browsing.png) |
| Settings, Appearance | An ordinary page |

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
- The logo "B" is set in UnifrakturCook Bold, SIL Open Font License 1.1
  (copyright 2010 j. 'mach' wust; copyright 2009 Peter Wiegel). The font
  and its licence are in `boring-core/branding/source/`. The browser does
  not load the font.
- Chromium, ungoogled-chromium and their third-party parts keep their own
  licences. Their notices ship with the browser.

## More

- [docs/portfolio/ARCHITECTURE.md](docs/portfolio/ARCHITECTURE.md)
- [docs/portfolio/BUILD.md](docs/portfolio/BUILD.md)
- [docs/portfolio/LIMITATIONS.md](docs/portfolio/LIMITATIONS.md)

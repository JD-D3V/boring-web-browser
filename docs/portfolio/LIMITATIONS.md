# Limitations, plainly

What this release does not do, or has not proven yet.

## What was tested

Release 4 is built on Chromium 158.0.8127.107.

The test suite passed on the release build on Windows 11 26H2 (build 26300): 1,479 unit tests passed (8 skipped on this PC) and 50 headless smoke checks passed (Widevine is marked n/a). In the real-window pass with windows kept off screen, 34 steps passed and the screen takeover step passed with its pointer-lock check skipped. A network audit (9 runs of 90 seconds each: a control run plus 8 scenarios) saw nothing contacted with everything off, saved accounts, Google as the search engine, or every page of Settings and the browser's own pages with a saved password, and reached only `dns.quad9.net` on default runs (plus `github.com` and `release-assets.githubusercontent.com` during the forced list check). On clean Windows 11 24H2 (build 26100.10251) in Windows Sandbox, both a fresh install of the packaged release 4 installer (25 checks, 0 fail: install, first run, browse, settings persist, ad-block, scam-warning and sandbox smokes, and removal) and an update from release 3 through the browser's own updater (54 checks, 0 fail, setup exit 0: signature checks, settings and open tabs carried over, smokes, and removal) passed.

Not tested: pointer lock, which needs a real person to click. Button hover
on the toolbar and full screen with side tabs were checked in the code only;
they need a real mouse and keyboard. The check for challenge loops on outside
sites last ran on Chromium 157.0.8103.38.

Start time and memory were measured beside release 3 on a test build of
this release, with the runs taken in turn: no difference beyond the spread
between runs.

## Updates are new

Installed copies check once a day for a new release, using WinSparkle and
a fixed feed at `https://jd-d3v.github.io/boring-web-browser/appcast.xml`. A new release
installs only after you agree, and only with a valid EdDSA signature from
our key. A copy run from the zip does not update. In a Sandbox test with a
throwaway key, the prompt, download and signature check worked, and
tampered or wrongly signed installers were refused. Updating from release 2
to release 3 passed in a Sandbox run on release 3's final build (51
checks), and after release 3 was published, a clean Sandbox with release 2
was offered it from the live feed, downloaded it from GitHub and installed
it. Updating from release 3 to release 4 was tested in Windows Sandbox on clean Windows 11 24H2 (build 26100.10251) from a test feed on the same machine and passed (one run, 54 checks, 0 fail, setup exit 0): the check, prompt, download, signature check and install worked, the updated browser reports Chromium 158.0.8127.107, saved settings and open tabs carried over, and an altered or wrongly signed update was refused. If it fails, an out-of-date
Chromium gets less safe every week, so check the release page yourself.

## Unsigned

There is no code-signing certificate. SmartScreen will warn when you run
the installer. Do not turn SmartScreen or Defender off. Signing is planned
for a later release. A signature identifies the publisher; it does not prove
the software is safe.

## The scam list is thin

Scam and phishing blocking needs a list we are allowed to pass on. The
feeds we tried first (URLhaus, OpenPhish) allow access but not
redistribution inside an installer. The list that ships uses only the two
we have permission for: the CERT Polska Warning List and the DurableNapkin
Scam Blocklist. CERT Polska's list is aimed at Polish users, so coverage is
thin elsewhere. The list updates with the block lists, when a lists
release is published.

A site on the list opens a warning page. Secure DNS through Quad9 also
refuses to look up known malware and phishing domains, and a site it
blocks shows the same warning page, with "Go back to safety" and no way
through. That works only while Quad9 is the secure DNS provider. It is in
addition to the built-in list, which is still thin outside Poland. New or
unreported sites get through, and changing secure DNS away from Quad9
removes that part.

## No Widevine

Widevine needs a licence from Google. Netflix and other DRM video will not
play.

## Blocking lists update rarely

The ad and tracker lists can update between releases: about once a week
the browser looks for a published lists release on the project's GitHub
page, and uses the newest one only if its signature checks out. The project
publishes lists releases from time to time, so they can be weeks apart. The
browser takes a published release only when it is newer than the lists it
already has, the ones it came with included. Release 3 did not compare
them. EasyList and EasyPrivacy are used under their own licence terms.

## Extensions, spelling and import are new

- Chrome Web Store extensions update only through the built-in store
  helper, not through Chromium. Remove the helper and they stop getting
  updates. The helper itself changes only with a browser update.
- The helper asks Google's extension update service about your store
  extensions every 5 hours. The privacy page lists what it sends.
- Spellcheck uses Windows' checker first. On a PC that has English
  spelling data, the bundled English (US) dictionary cannot be shown to
  load, because Windows does the work.
- Import reads Chrome and Edge from their usual folders on this computer.
  It never takes passwords or cookies.

Installing from the Web Store, spellcheck and import each passed a test on
the final build. An extension updating through the helper was not tested.

## The new window is new

Release 3 brings a new look and new parts: the Bar, accounts, the
Passport, the Shelf, side tabs and Earlier tabs. Each has its own smoke
test on the built browser. Some parts were not tested in a running
browser:

- Pinned and grouped tabs never moving to Earlier is checked in the code
  only. No test can pin or group a tab without sending input.
- The Shelf's tab groups, reading list and bookmarks rows, and the pinned
  tiles in side tabs.
- Leaving an installed store theme alone when a profile is upgraded from
  Release 2 is checked by unit tests that read the source, not in a
  running browser.
- Outlook mail, Outlook calendar and OneDrive were opened from Your
  accounts only while signed out.
- Ctrl+K is pressed through a test hook, not as a real key.
- Forget this session clearing "Pick up where you left off" on an open
  new tab page is tested through a history deletion from Settings, which
  uses the same code.

The Passport works from what is on this computer. It cannot tell who
runs a site. On a site that is new to you, Check registration date asks
the registry of the site's ending when the site was registered, only when
you press it. Endings whose registry has no public server in IANA's list
(among them .de, .io, .co, .eu, .it and .es) get no button, and some
registries leave the date out or do not answer. An old date does not mean
a site is safe. Its rules and their limits:

- "Known site" means you marked the site, or visited it on two or more
  earlier days. A day counts only for a visit you started, or one from
  before this tab first showed the site. A visit a site made by itself in
  another tab before that still counts.
- "You have visited this site N times" counts every visit, so a page can
  raise it by loading itself again. It does not decide Known site.
- The card details row looks for card fields marked the standard way. A
  page can hide its fields from it.
- "I know this site" marks stay after history is deleted. Forget this site
  in the Passport removes one.

Earlier tabs keeps each tab's address and title, not its scroll position
or anything typed into it.

## Release 4 fixes and what they leave

- Forget this session deletes the files that hold recently closed tabs,
  the last session and this session's tab groups at once. In release 3 the
  closed tabs file stayed until the next start. Tab groups from before the
  session stay, with the pages they had when the browser started.
- The look-alike warning knows about 100 brand names. It now catches a
  brand's address put in front of another site's name, written out or
  misspelt, and a brand in front of a site named only with sign-in words.
  It still misses a brand name alone in front of an ordinary site's name,
  a brand inside a longer word, and one-letter typos. Translated pages and
  school library gateways that show another site's address are not
  warned about.
- The alignment of icons, buttons and text was measured in the window,
  pop-ups, side tabs, Settings and the browser's own pages, and the faults
  found were fixed. The measuring tools take pictures of windows kept off
  screen, so a real screen at another size or scale can still show
  something off.

## Not in this release

- Sync. `sync-server/` is a separate Go server. The browser does not use it.
- Tor windows.

## Privacy is measured, not promised

ungoogled-chromium removes Google's background calls, and this project adds
no telemetry. The browser still contacts some services on its own, such as
Quad9 for DNS. Each release lists what a network audit saw on that build.
That audit covers the paths it exercised, not every code path. The parts
added in release 3 make no connection of their own, except the Passport's
Check registration date button when you press it; the audit has a run with
accounts in the list for that.

Release 3's audit missed something: opening Settings, Search engine asked
five search engines for their icons, and opening the password manager
asked each site with a saved password, even with everything turned off.
We found it after release 3 was out. Release 4 fixes it, and the audit now
opens every page of Settings and the browser's own pages, with a saved
password, and checks that nothing is contacted.

The common screen size reaches scripts only. A page that uses CSS media
queries such as device-width can still read the real screen size.

Page summaries are off until you pick a provider. A remote provider
receives the page text.

## One maintainer

No support promise, no fixed update schedule.

# Limitations, plainly

What this release does not do, or has not proven yet.

## What was tested

Release 3 is built on Chromium 157.0.8103.50.

The whole test suite passed on the final build: 68 test scripts and 976 unit
tests (23 more are skipped on this PC). The 31 steps that need a real window also passed on the final build,
with the windows kept off screen. A network audit (90 seconds per scenario)
saw nothing contacted with everything off, and nothing contacted by saved
accounts. The installer, a first run, use and removal were tested on a clean
Windows 11 install in Windows Sandbox, and the update from release 2 passed
there on the final build.

Not tested: pointer lock, which needs a real person to click. Button hover
on the toolbar and full screen with side tabs were checked in the code only;
they need a real mouse and keyboard. The check for challenge loops on outside
sites last ran on the build before the new look, on Chromium 157.0.8103.38;
the fingerprint code has not changed since.

That clean install found a real bug: the ad block engine needed the
Visual C++ runtime, so on a PC without it blocking was silently off.
It was fixed and re-tested before release.

## Updates are new

Installed copies check once a day for a new release, using WinSparkle and
a fixed feed at `https://jd-d3v.github.io/boring-web-browser/appcast.xml`. A new release
installs only after you agree, and only with a valid EdDSA signature from
our key. A copy run from the zip does not update. In a Sandbox test with a
throwaway key, the prompt, download and signature check worked, and
tampered or wrongly signed installers were refused. Updating from release 2
to release 3 then passed in a Sandbox run on the final build (51 checks):
the update installed, the browser reports Chromium 157.0.8103.50 and the
release 2 profile kept its settings.
The update came from a test feed on the same machine, not from our site,
so an update over the internet is not proven. If it fails, an out-of-date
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
thin elsewhere. The list changes only with a browser update.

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
browser does not compare a published release with the lists it shipped
with: about a week after install it switches to the newest published one,
even if that one is older. EasyList and EasyPrivacy are used under their own licence terms.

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

The Passport works only from what is on this computer. It cannot tell how
old a site is or who runs it. Its rules and their limits:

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

## Not in this release

- Sync. `sync-server/` is a separate Go server. The browser does not use it.
- Tor windows.

## Privacy is measured, not promised

ungoogled-chromium removes Google's background calls, and this project adds
no telemetry. The browser still contacts some services on its own, such as
Quad9 for DNS. Each release lists what a network audit saw on that build.
That audit covers the paths it exercised, not every code path. Release 3's
new parts add no connection of their own; the audit has a run with
accounts in the list for that.

The common screen size reaches scripts only. A page that uses CSS media
queries such as device-width can still read the real screen size.

Page summaries are off until you pick a provider. A remote provider
receives the page text.

## One maintainer

No support promise, no fixed update schedule.

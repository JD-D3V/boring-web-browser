# Demo recording plan

A short screen recording of the built browser, for people who would
rather not run an unsigned build themselves. This is a plan,
not a finished recording; nothing here has been recorded yet.

## Ground rules for recording

- Record on a clean or disposable profile, never the developer's real
  browsing profile, bookmarks, history, or saved passwords.
- No personal data, email addresses, real accounts, or API keys visible
  on screen at any point, including in the omnibox history dropdown,
  window title, or taskbar.
- No signing keys, tokens, GitHub credentials, or file paths that reveal
  the local machine's username or directory layout beyond what's already
  public in this repo.
- Capture the browser window itself, not the whole desktop, to avoid
  accidentally showing other open windows or notifications.
- Use test sites for anything that needs a real page (a blocked-site
  demo uses a Quad9 test domain, not a live malicious site).

## Target length

3 to 5 minutes total. Short scenes, no narration filler. A silent
recording with on-screen captions is acceptable if voiceover isn't
practical; captions should use the same plain, calm tone as the rest of
the project (no marketing language).

## Scenes

1. **Launch and new tab** (~15s). Cold start to the new tab page. Shows
   startup time and the actual new-tab UI (pinned sites, "Pick up where
   you left off", the Protection line; the address field is the search).

2. **Ordinary browsing with protection on** (~30s). Navigate to a couple
   of ordinary sites. Shows the toolbar's Protected button with its tick,
   and the Passport chip in the address field (New to you on a first
   visit), nothing intrusive.

3. **Protection page** (~30s). Open it from the toolbar. Show the rows
   for ads and trackers, dangerous sites (Quad9), HTTPS-first, WebRTC,
   fingerprint noise and updates.

4. **A blocked dangerous site** (~20s). Open the scam list's test address,
   not a live malicious site, and show the warning page. Note honestly that
   no scam list is antivirus and brand-new sites can still get through
   (Release 5 uses CERT Polska and DurableNapkin; Release 6 adds PhishDestroy
   Content Active on a daily schedule).

5. **The plain switches** (~20s). On the Protection page, show Stop screen
   takeovers and Hide sponsored results (both on), and turn on No way past
   scam warnings (off by default, offered on the welcome screen). Show the
   continue anyway link disappear from the warning page.

6. **Reader mode** (~20s). Open a normal article page, trigger reader
   mode from the toolbar, show the clean, decluttered result.

7. **AI summary, on click only** (~30s). Trigger a page summary manually.
   Show the honest label naming which model/provider is being used before
   the request goes out, and the result. Make clear this only ran because
   it was clicked, not automatically.

8. **Settings overview** (~20s). A quick scroll through the settings
   navigation, showing it's a normal, readable settings surface, not
   hiding anything unusual.

9. **Close** (~10s). A title card: Release 6, Chromium 159.0.8154.112
   (or shipped Release 5, Chromium 159.0.8154.58 if recorded before Release 6
   compiles), unsigned, link to this repo.

## What must not be on screen

- Any real email, real bookmark, real saved password, or real browsing
  history.
- Any API key, token, or signing material, even blurred (re-record
  instead of blurring; blurring text can fail).
- Any window other than the browser itself.
- Any live scam or phishing URL. Use a designated test URL from the
  project's own test fixtures, not a real malicious site, even for
  demonstration.
- Anything that implies the browser is safe to use as a daily driver.
  Keep any caption/voiceover consistent with LIMITATIONS.md.
- **Your own IP address.** This is not hypothetical. A capture queued for
  the README turned out to be a Google "unusual traffic" interstitial,
  not the search page it was labelled as, and that page prints the
  visitor's IP address in the body text. It was caught by looking at the
  picture before shipping it. Bot checks, error pages and "about this
  page" panels all do this.
- The "controlled by automated test software" infobar. Capture with
  `capture_native.py`, which switches it off by default.

Look at every frame before it ships. A screenshot is not verified by the
filename somebody gave it: the one above was called `google-search.png`
and was not a search page at all.

## Where it would go

Once recorded, this would be linked from the README as the primary way to
see the browser working, alongside the static screenshots. It does not
replace them; some reviewers will want a still image over a video.

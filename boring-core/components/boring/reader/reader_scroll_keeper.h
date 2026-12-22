// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_READER_READER_SCROLL_KEEPER_H_
#define COMPONENTS_BORING_READER_READER_SCROLL_KEEPER_H_

#include <cstdint>
#include <string>
#include <string_view>

#include "base/memory/weak_ptr.h"
#include "components/boring/reader/reader_prefs.h"
#include "content/public/browser/web_contents_observer.h"
#include "content/public/browser/web_contents_user_data.h"

class GURL;

namespace base {
class Value;
}  // namespace base

namespace content {
class WebContents;
}  // namespace content

namespace boring {

// A small script that reads, from the page a person is looking at, which
// paragraph they have reached. Run it in the live page before asking for
// reader view. It returns a dictionary of hash, chars and progress, or
// null when it cannot tell.
extern const char kReaderAnchorScript[];

// Profile-local JSON filename storing Reader Mode typography, theme,
// column-width, and TTS preferences read by ReaderScrollKeeper.
inline constexpr std::string_view kReaderPrefsFileName = "Boring Reader Prefs";

// Opens reader view where the reader already was, rather than back at
// the top of the article, and injects saved ReaderPrefs CSS into
// chrome-distiller:// pages inside an isolated world.
//
// The two pages have different markup, so there is no shared scroll
// position to carry over. What does survive is the text: the paragraph
// someone is reading says the same thing in both. So we remember a hash
// of that paragraph, and once the distilled page is up we find the
// paragraph that matches and scroll to it.
class ReaderScrollKeeper
    : public content::WebContentsObserver,
      public content::WebContentsUserData<ReaderScrollKeeper> {
 public:
  ~ReaderScrollKeeper() override;

  ReaderScrollKeeper(const ReaderScrollKeeper&) = delete;
  ReaderScrollKeeper& operator=(const ReaderScrollKeeper&) = delete;

  // Takes the result of kReaderAnchorScript and remembers it for the next
  // distilled page in this tab. A null or unreadable result is ignored for
  // scrolling (leaving reader view opening at the top as before), while still
  // attaching ReaderScrollKeeper so saved ReaderPrefs CSS is injected once the
  // distilled page finishes loading.
  static void Remember(content::WebContents* web_contents,
                       const base::Value& anchor);

  // Builds the isolated-world JavaScript snippet that injects or updates
  // <style id="boring-reader-prefs"> with strictly escaped CSS text.
  static std::string BuildStylesheetInjectionScript(
      const reader::ReaderPrefs& prefs);
  static std::string BuildStylesheetInjectionScriptForCss(std::string_view css);

  // content::WebContentsObserver:
  void DocumentOnLoadCompletedInPrimaryMainFrame() override;

 private:
  friend class content::WebContentsUserData<ReaderScrollKeeper>;

  explicit ReaderScrollKeeper(content::WebContents* web_contents);

  void LoadAndInjectReaderPrefs(content::WebContents* contents,
                                const GURL& committed_url);
  void OnReaderPrefsLoaded(const GURL& expected_url, reader::ReaderPrefs prefs);

  // Set when a place has been remembered and the reader page has not yet
  // loaded. Cleared once used, or once the tab goes somewhere else.
  bool has_remembered_place_ = false;
  int32_t paragraph_hash_ = 0;
  int paragraph_length_ = 0;
  double progress_into_paragraph_ = 0;

  base::WeakPtrFactory<ReaderScrollKeeper> weak_factory_{this};

  WEB_CONTENTS_USER_DATA_KEY_DECL();
};

}  // namespace boring

#endif  // COMPONENTS_BORING_READER_READER_SCROLL_KEEPER_H_

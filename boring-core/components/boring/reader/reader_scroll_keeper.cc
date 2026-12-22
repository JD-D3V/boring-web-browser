// Copyright 2026 boring. BSD style license.

#include "components/boring/reader/reader_scroll_keeper.h"

#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/values.h"
#include "components/boring/reader/reader_prefs.h"
#include "components/web_distiller/core/url_constants.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "content/public/common/isolated_world_ids.h"
#include "url/gurl.h"

namespace boring {

namespace {

// The same isolated world the rest of our scripts use. See
// components/boring/serp/serp_tab_helper.cc for why the value is worked
// out this way rather than included from the chrome layer.
constexpr int32_t kBoringWorldId = content::ISOLATED_WORLD_ID_CONTENT_END + 3;

// Paragraphs shorter than this are skipped. Short lines repeat too often
// in an article ("Advertisement", a byline) to identify a place reliably.
constexpr int kShortestUsefulParagraph = 40;

// Leaves a little air above the paragraph so it does not sit jammed
// against the top edge.
constexpr int kBreathingRoomPx = 24;

// Finds the matching paragraph and scrolls to it. The article arrives a
// piece at a time, so if it is not there yet we keep looking for a few
// seconds rather than giving up on the first try.
constexpr char kScrollScript[] = R"((function() {
  var targetHash = %HASH%;
  var targetLength = %CHARS%;
  var progressIntoParagraph = %PROGRESS%;

  function normalized(text) {
    return (text || '').replace(/\s+/g, ' ').trim();
  }

  function hashOf(text) {
    var accumulated = 0;
    for (var i = 0; i < text.length; i++) {
      accumulated = ((accumulated << 5) - accumulated + text.charCodeAt(i)) | 0;
    }
    return accumulated;
  }

  function scrollToRememberedParagraph() {
    var paragraphs = document.querySelectorAll('p');
    for (var i = 0; i < paragraphs.length; i++) {
      var text = normalized(paragraphs[i].innerText);
      // Compare the cheap length first. Hashing every paragraph is waste.
      if (text.length !== targetLength) continue;
      if (hashOf(text) !== targetHash) continue;
      var rect = paragraphs[i].getBoundingClientRect();
      var targetY =
          window.scrollY + rect.top + (rect.height * progressIntoParagraph);
      window.scrollTo(0, Math.max(0, targetY - %ROOM%));
      return true;
    }
    return false;
  }

  if (scrollToRememberedParagraph()) return;
  var attempts = 0;
  var retryTimer = setInterval(function() {
    attempts++;
    if (scrollToRememberedParagraph() || attempts > 50) {
      clearInterval(retryTimer);
    }
  }, 100);
})())";

std::string Substitute(std::string text,
                       const std::string& marker,
                       const std::string& value) {
  const size_t marker_pos = text.find(marker);
  if (marker_pos != std::string::npos) {
    text.replace(marker_pos, marker.size(), value);
  }
  return text;
}

// Strictly escapes arbitrary CSS text into a safe JavaScript double-quoted
// string literal so no quote, control character, closing tag sequence, or
// Unicode line terminator can ever break out of the string literal.
std::string QuoteCssForJsStringLiteral(std::string_view css) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(css.size() + 32);
  out.push_back('"');
  for (size_t i = 0; i < css.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(css[i]);
    if (c == 0xE2 && i + 2 < css.size() &&
        static_cast<unsigned char>(css[i + 1]) == 0x80) {
      const unsigned char b2 = static_cast<unsigned char>(css[i + 2]);
      if (b2 == 0xA8) {
        out.append("\\u2028");
        i += 2;
        continue;
      }
      if (b2 == 0xA9) {
        out.append("\\u2029");
        i += 2;
        continue;
      }
    }
    switch (c) {
      case '\\':
        out.append("\\\\");
        break;
      case '"':
        out.append("\\\"");
        break;
      case '\'':
        out.append("\\u0027");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\r':
        out.append("\\r");
        break;
      case '\t':
        out.append("\\t");
        break;
      case '<':
        out.append("\\u003c");
        break;
      case '>':
        out.append("\\u003e");
        break;
      case '/':
        out.append("\\u002f");
        break;
      default:
        if (c < 0x20 || c == 0x7F) {
          out.append("\\u00");
          out.push_back(kHex[(c >> 4) & 0x0F]);
          out.push_back(kHex[c & 0x0F]);
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

// Strictly read-only background loader for `<Profile>/Boring Reader Prefs`.
// Never creates, modifies, or quarantines files on disk, so OTR/Incognito
// profiles safely inherit the base profile's saved reader typography/theme
// with zero disk writes.
reader::ReaderPrefs ReadReaderPrefsOnIoThread(const base::FilePath& path) {
  if (path.empty()) {
    return reader::ReaderPrefs{};
  }
  std::string contents;
  if (!base::ReadFileToStringWithMaxSize(path, &contents,
                                         reader::kMaxJsonPayloadBytes)) {
    return reader::ReaderPrefs{};
  }
  return reader::ParseReaderPrefs(contents).prefs;
}

}  // namespace

// Walks the paragraphs to find the first one still on screen, and works
// out how far into it the reader has got.
const char kReaderAnchorScript[] = R"((function() {
  function normalized(text) {
    return (text || '').replace(/\s+/g, ' ').trim();
  }

  function hashOf(text) {
    var accumulated = 0;
    for (var i = 0; i < text.length; i++) {
      accumulated = ((accumulated << 5) - accumulated + text.charCodeAt(i)) | 0;
    }
    return accumulated;
  }

  var paragraphs = document.querySelectorAll('p');
  for (var i = 0; i < paragraphs.length; i++) {
    var rect = paragraphs[i].getBoundingClientRect();
    // Rects are measured from the viewport, so a bottom at or above zero
    // means this paragraph has already been scrolled past.
    if (rect.height <= 0) continue;
    if (rect.bottom <= 0) continue;
    var text = normalized(paragraphs[i].innerText);
    if (text.length < 40) continue;

    // How far into this paragraph the reader has got. Zero means its top
    // is still on screen.
    var progressIntoParagraph = 0;
    if (rect.top < 0) {
      progressIntoParagraph = Math.min(1, (-rect.top) / rect.height);
    }
    return {
      hash: hashOf(text),
      chars: text.length,
      progress: progressIntoParagraph
    };
  }
  return null;
})())";

ReaderScrollKeeper::ReaderScrollKeeper(content::WebContents* web_contents)
    : content::WebContentsObserver(web_contents),
      content::WebContentsUserData<ReaderScrollKeeper>(*web_contents) {}

ReaderScrollKeeper::~ReaderScrollKeeper() = default;

// static
void ReaderScrollKeeper::Remember(content::WebContents* web_contents,
                                  const base::Value& anchor) {
  if (!web_contents) {
    return;
  }
  // Always attach so DocumentOnLoadCompletedInPrimaryMainFrame() injects saved
  // ReaderPrefs CSS on the upcoming chrome-distiller:// page even when no
  // scroll anchor was captured (e.g. top of a short article).
  CreateForWebContents(web_contents);
  ReaderScrollKeeper* keeper = FromWebContents(web_contents);
  if (!keeper) {
    return;
  }
  keeper->has_remembered_place_ = false;
  if (!anchor.is_dict()) {
    return;  // Nothing to go on; reader view opens at the top as before.
  }
  const base::DictValue& anchor_fields = anchor.GetDict();
  const std::optional<int> paragraph_hash = anchor_fields.FindInt("hash");
  const std::optional<int> paragraph_length = anchor_fields.FindInt("chars");
  const std::optional<double> progress = anchor_fields.FindDouble("progress");
  if (!paragraph_hash || !paragraph_length ||
      *paragraph_length < kShortestUsefulParagraph) {
    return;
  }

  keeper->paragraph_hash_ = static_cast<int32_t>(*paragraph_hash);
  keeper->paragraph_length_ = *paragraph_length;
  keeper->progress_into_paragraph_ = progress.value_or(0.0);
  keeper->has_remembered_place_ = true;
}

// static
std::string ReaderScrollKeeper::BuildStylesheetInjectionScript(
    const reader::ReaderPrefs& prefs) {
  return BuildStylesheetInjectionScriptForCss(
      reader::GenerateReaderStylesheet(prefs));
}

// static
std::string ReaderScrollKeeper::BuildStylesheetInjectionScriptForCss(
    std::string_view css) {
  std::string script;
  script.reserve(css.size() + 320);
  script.append("(function(){var css=");
  script.append(QuoteCssForJsStringLiteral(css));
  script.append(
      ";var parent=document.head||document.documentElement;"
      "if(!parent)return;"
      "var style=document.getElementById('boring-reader-prefs');"
      "if(!style){style=document.createElement('style');"
      "style.id='boring-reader-prefs';parent.appendChild(style);}"
      "style.textContent=css;})()");
  return script;
}

void ReaderScrollKeeper::DocumentOnLoadCompletedInPrimaryMainFrame() {
  content::WebContents* contents = web_contents();
  if (!contents || contents->IsBeingDestroyed()) {
    return;
  }
  // Only ever act on the reader page. Any other navigation means the
  // person went somewhere else, and the remembered place is stale.
  const GURL committed_url = contents->GetLastCommittedURL();
  if (!committed_url.SchemeIs(web_distiller::kWebDistillerScheme)) {
    has_remembered_place_ = false;
    return;
  }

  LoadAndInjectReaderPrefs(contents, committed_url);

  if (!has_remembered_place_) {
    return;
  }
  has_remembered_place_ = false;

  content::RenderFrameHost* rfh = contents->GetPrimaryMainFrame();
  if (!rfh || !rfh->IsRenderFrameLive()) {
    return;
  }

  std::string script(kScrollScript);
  script = Substitute(std::move(script), "%HASH%",
                      base::NumberToString(paragraph_hash_));
  script = Substitute(std::move(script), "%CHARS%",
                      base::NumberToString(paragraph_length_));
  script = Substitute(std::move(script), "%PROGRESS%",
                      base::NumberToString(progress_into_paragraph_));
  script = Substitute(std::move(script), "%ROOM%",
                      base::NumberToString(kBreathingRoomPx));

  rfh->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(script), base::NullCallback(), kBoringWorldId);
}

void ReaderScrollKeeper::LoadAndInjectReaderPrefs(
    content::WebContents* contents,
    const GURL& committed_url) {
  content::BrowserContext* context = contents->GetBrowserContext();
  // BrowserContext::GetPath() returns the base profile directory even for
  // OTR/Incognito profiles (OffTheRecordProfileImpl::GetPath delegates to its
  // original profile). ReadReaderPrefsOnIoThread is strictly read-only.
  const base::FilePath prefs_path =
      (context && !context->GetPath().empty())
          ? context->GetPath().AppendASCII(kReaderPrefsFileName)
          : base::FilePath();

  base::ThreadPool::PostTaskAndReplyWithResult(
      FROM_HERE,
      {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
       base::TaskShutdownBehavior::CONTINUE_ON_SHUTDOWN},
      base::BindOnce(&ReadReaderPrefsOnIoThread, prefs_path),
      base::BindOnce(&ReaderScrollKeeper::OnReaderPrefsLoaded,
                     weak_factory_.GetWeakPtr(), committed_url));
}

void ReaderScrollKeeper::OnReaderPrefsLoaded(const GURL& expected_url,
                                             reader::ReaderPrefs prefs) {
  content::WebContents* contents = web_contents();
  if (!contents || contents->IsBeingDestroyed()) {
    return;
  }
  const GURL& current_url = contents->GetLastCommittedURL();
  if (!current_url.SchemeIs(web_distiller::kWebDistillerScheme) ||
      current_url != expected_url) {
    return;
  }
  content::RenderFrameHost* rfh = contents->GetPrimaryMainFrame();
  if (!rfh || !rfh->IsRenderFrameLive()) {
    return;
  }
  const std::string script = BuildStylesheetInjectionScript(prefs);
  if (script.empty()) {
    return;
  }
  rfh->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(script), base::NullCallback(), kBoringWorldId);
}

WEB_CONTENTS_USER_DATA_KEY_IMPL(ReaderScrollKeeper);

}  // namespace boring

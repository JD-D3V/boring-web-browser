// Copyright 2026 boring. BSD style license.

#include "components/boring/guards/clipboard_guard.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "components/boring/guards/shell_command.h"

#if !defined(BORING_CLIPBOARD_GUARD_STANDALONE)
#include "base/command_line.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/json/string_escape.h"
#include "base/logging.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/strings/utf_string_conversions.h"
#include "base/supports_user_data.h"
#include "base/time/time.h"
#include "base/timer/timer.h"
#include "components/boring/guards/guard_infobar.h"
#include "components/boring/guards/guards_policy.h"
#include "components/boring/guards/notification_guard_tab_helper.h"
#include "components/boring/guards/qr_url_guard.h"
#include "components/boring/scam/phone/phone_scam_tab_helper.h"  // nogncheck
#include "components/boring/scam/takeover/takeover_tab_helper.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/render_widget_host_view.h"
#include "content/public/browser/web_contents.h"
#include "net/base/url_util.h"
#include "ui/base/clipboard/clipboard.h"
#include "ui/base/clipboard/clipboard_buffer.h"
#include "ui/base/ime/text_input_client.h"
#include "ui/base/ime/text_input_type.h"
#include "ui/display/types/display_constants.h"
#include "url/gurl.h"
#endif  // !defined(BORING_CLIPBOARD_GUARD_STANDALONE)

namespace boring {
namespace guards {

namespace {

constexpr char kNoticeUtf8[] =
    "This page tried to copy a command. Real sites do not ask you to "
    "paste commands into Windows.";
constexpr char kStrongNoticeUtf8[] =
    "This page tried to copy a command, and it looks like a scam. Do not "
    "paste it. Close the tab.";

// What goes on the clipboard in its place. If it is pasted into the Run
// box, Windows says it cannot find it, and nothing runs.
constexpr char kReplacementUtf8[] =
    "Blocked: this page tried to copy a command.";

constexpr char kHijackReplacementUtf8[] =
    "Blocked: this page tried to replace what you copied.";

constexpr char kHijackCryptoNoticeUtf8[] =
    "This page tried to swap a cryptocurrency address while you copied it. "
    "Do not paste it.";
constexpr char kHijackIbanNoticeUtf8[] =
    "This page tried to swap a bank IBAN while you copied it. Do not paste "
    "it.";
constexpr char kHijackBlockedNoticeUtf8[] =
    "This page tried to alter what you copied with hidden content. Do not "
    "paste it.";
constexpr char kHijackSuspiciousNoticeUtf8[] =
    "This page changed the text you copied. Check it carefully before "
    "pasting.";

bool LooksLikeCommandUtf8(std::string_view text) {
  // Any length: shell_command.cc looks at both ends of long text, so
  // padding does not hide a command.
  return !text.empty() && LooksLikeShellCommand(text);
}

std::string FormatHijackWarning(
    const clipboard_shield::HijackAnalysis& analysis,
    bool strong_context) {
  std::string out;
  if (strong_context) {
    out.append("This tab looked like a scam. ");
  }
  if (analysis.HasReason(clipboard_shield::HijackReason::kCryptoAddressSwapped)) {
    out.append(kHijackCryptoNoticeUtf8);
    return out;
  }
  if (analysis.HasReason(clipboard_shield::HijackReason::kIbanAddressSwapped)) {
    out.append(kHijackIbanNoticeUtf8);
    return out;
  }
  if (analysis.verdict == clipboard_shield::HijackVerdict::kBlockedHijack) {
    if (!analysis.warning_detail.empty()) {
      out.append(analysis.warning_detail);
    } else {
      out.append(kHijackBlockedNoticeUtf8);
    }
    return out;
  }
  out.append(kHijackSuspiciousNoticeUtf8);
  return out;
}

#if !defined(BORING_CLIPBOARD_GUARD_STANDALONE)

// Test hook, like --boring-guards-test-answer: copies from pages are logged
// and dropped instead of written, so a smoke test never touches the
// person's real clipboard. Does nothing unless the switch is given, and then
// only for a page on localhost.
constexpr char kTestClipboardSwitch[] = "boring-guards-test-clipboard";

constexpr char kAutoClearStateUserDataKey[] =
    "boring_guards_clipboard_auto_clear_state";

// RAII buffer scrubber so temporary UTF-8 / UTF-16 clipboard copies are wiped
// immediately before returning on every exit path.
class ScopedUtf8Cleanse {
 public:
  explicit ScopedUtf8Cleanse(std::string* target) : target_(target) {}
  ScopedUtf8Cleanse(const ScopedUtf8Cleanse&) = delete;
  ScopedUtf8Cleanse& operator=(const ScopedUtf8Cleanse&) = delete;
  ~ScopedUtf8Cleanse() { clipboard_shield::CleanseString(target_); }

 private:
  raw_ptr<std::string> target_;
};

void CleanseUtf16String(std::u16string* value) {
  if (!value) {
    return;
  }
  if (!value->empty()) {
    clipboard_shield::CleanseMemory(value->data(),
                                    value->size() * sizeof(char16_t));
  }
  value->clear();
  value->shrink_to_fit();
}

// Per-BrowserContext digest-verified clipboard auto-clear scheduler.
// Stores ONLY the SHA-256 digest of the sensitive clipboard entry (never
// plaintext) and cancels timers + scrubs the digest on shutdown.
class ClipboardAutoClearState : public base::SupportsUserData::Data {
 public:
  static ClipboardAutoClearState* ForContext(content::BrowserContext* context) {
    if (!context) {
      return nullptr;
    }
    auto* existing = static_cast<ClipboardAutoClearState*>(
        context->GetUserData(kAutoClearStateUserDataKey));
    if (existing) {
      return existing;
    }
    auto owned = std::make_unique<ClipboardAutoClearState>();
    ClipboardAutoClearState* raw = owned.get();
    context->SetUserData(kAutoClearStateUserDataKey, std::move(owned));
    return raw;
  }

  ClipboardAutoClearState() = default;
  ClipboardAutoClearState(const ClipboardAutoClearState&) = delete;
  ClipboardAutoClearState& operator=(const ClipboardAutoClearState&) = delete;

  ~ClipboardAutoClearState() override {
    clear_timer_.Stop();
    active_plan_.Clear();
  }

  void Schedule(clipboard_shield::ClipboardAutoClearPlan plan) {
    clear_timer_.Stop();
    active_plan_.Clear();
    ++generation_;
    if (!plan.active) {
      return;
    }
    const base::TimeDelta delay = base::Seconds(plan.ttl_seconds);
    active_plan_ = std::move(plan);
    clear_timer_.Start(
        FROM_HERE, delay,
        base::BindOnce(&ClipboardAutoClearState::OnTimerFired,
                       weak_factory_.GetWeakPtr(), generation_));
  }

 private:
  void OnTimerFired(uint64_t expected_generation) {
    if (expected_generation != generation_ || !active_plan_.active) {
      return;
    }
    ui::Clipboard* clipboard = ui::Clipboard::GetForCurrentThread();
    if (!clipboard) {
      active_plan_.Clear();
      return;
    }
    clipboard->ReadText(
        ui::ClipboardBuffer::kCopyPaste, /*data_dst=*/std::nullopt,
        base::BindOnce(&ClipboardAutoClearState::OnClipboardRead,
                       weak_factory_.GetWeakPtr(), expected_generation));
  }

  void OnClipboardRead(uint64_t expected_generation,
                       std::u16string current_text) {
    std::string current_utf8 = base::UTF16ToUTF8(current_text);
    CleanseUtf16String(&current_text);
    ScopedUtf8Cleanse cleanse_utf8(&current_utf8);

    if (expected_generation != generation_ || !active_plan_.active) {
      return;
    }
    const int64_t now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();
    const clipboard_shield::AutoClearDecision decision =
        active_plan_.EvaluateAt(now_ms, current_utf8);

    switch (decision) {
      case clipboard_shield::AutoClearDecision::kClearClipboard:
        if (ui::Clipboard* clipboard = ui::Clipboard::GetForCurrentThread()) {
          clipboard->Clear(ui::ClipboardBuffer::kCopyPaste);
        }
        active_plan_.Clear();
        break;
      case clipboard_shield::AutoClearDecision::kWaitNotExpired: {
        const int64_t remaining_ms =
            active_plan_.clear_at_ms > now_ms
                ? (active_plan_.clear_at_ms - now_ms)
                : 1000;
        clear_timer_.Start(
            FROM_HERE, base::Milliseconds(remaining_ms),
            base::BindOnce(&ClipboardAutoClearState::OnTimerFired,
                           weak_factory_.GetWeakPtr(), expected_generation));
        break;
      }
      case clipboard_shield::AutoClearDecision::kSkipClipboardChanged:
      case clipboard_shield::AutoClearDecision::kSkipAlreadyCleared:
      case clipboard_shield::AutoClearDecision::kNoPlanActive:
        active_plan_.Clear();
        break;
    }
  }

  clipboard_shield::ClipboardAutoClearPlan active_plan_;
  base::OneShotTimer clear_timer_;
  uint64_t generation_ = 0;
  base::WeakPtrFactory<ClipboardAutoClearState> weak_factory_{this};
};

content::RenderWidgetHostView* ResolveSourceWidgetView(
    const content::ClipboardEndpoint& source,
    content::WebContents* web_contents) {
  if (content::RenderFrameHost* rfh = source.render_frame_host()) {
    if (content::RenderWidgetHostView* view = rfh->GetView()) {
      return view;
    }
  }
  return web_contents ? web_contents->GetRenderWidgetHostView() : nullptr;
}

clipboard_shield::CopyContext ExtractCopyContext(
    const content::ClipboardEndpoint& source,
    content::WebContents* web_contents) {
  clipboard_shield::CopyContext copy_context;
  if (content::RenderWidgetHostView* view =
          ResolveSourceWidgetView(source, web_contents)) {
    if (ui::TextInputClient* input_client = view->GetTextInputClient()) {
      copy_context.from_password_field =
          (input_client->GetTextInputType() == ui::TEXT_INPUT_TYPE_PASSWORD);
    }
  }
  return copy_context;
}

bool LooksLikeSingleUrlPayload(std::string_view raw) {
  while (!raw.empty() && static_cast<unsigned char>(raw.front()) <= 0x20) {
    raw.remove_prefix(1);
  }
  while (!raw.empty() && static_cast<unsigned char>(raw.back()) <= 0x20) {
    raw.remove_suffix(1);
  }
  if (raw.size() < 5 || raw.size() > 2048) {
    return false;
  }

  // Extract lowercased scheme while stripping ASCII tab/CR/LF control chars
  // (matching WHATWG URL parsing and qr_url_guard.cc).
  std::string scheme;
  size_t colon = std::string_view::npos;
  for (size_t i = 0; i < raw.size() && scheme.size() <= 16; ++i) {
    const char c = raw[i];
    if (c == '\t' || c == '\r' || c == '\n') {
      continue;
    }
    if (c == ':') {
      colon = i;
      break;
    }
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
        (!scheme.empty() &&
         ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'))) {
      scheme.push_back((c >= 'A' && c <= 'Z')
                           ? static_cast<char>(c - 'A' + 'a')
                           : c);
    } else {
      return false;
    }
  }
  if (colon == std::string_view::npos || scheme.empty()) {
    return false;
  }

  if (scheme == "javascript" || scheme == "data" || scheme == "blob" ||
      scheme == "file" || scheme == "vbscript" || scheme == "view-source") {
    return raw.find("\n\n") == std::string_view::npos;
  }
  if (scheme == "http" || scheme == "https") {
    if (colon + 3 >= raw.size() || raw[colon + 1] != '/' ||
        raw[colon + 2] != '/') {
      return false;
    }
    for (char c : raw) {
      if (static_cast<unsigned char>(c) <= 0x20) {
        return false;
      }
    }
    return true;
  }
  return false;
}

bool IsPrivateIpOnlyUrlDanger(const DestinationRiskReport& report) {
  if (report.level != DestinationRiskLevel::kDanger) {
    return false;
  }
  const uint32_t raw_ip_bit =
      static_cast<uint32_t>(DestinationRiskFlag::kRawIpHost);
  if (report.flags != raw_ip_bit) {
    return false;
  }
  const std::string_view h = report.host;
  if (h == "127.0.0.1" || h == "::1" || h == "[::1]" ||
      h.starts_with("127.") || h.starts_with("10.") ||
      h.starts_with("192.168.") || h.starts_with("169.254.")) {
    return true;
  }
  if (h.starts_with("172.")) {
    const size_t dot = h.find('.', 4);
    if (dot != std::string_view::npos && dot > 4 && dot <= 6) {
      int second = 0;
      for (size_t i = 4; i < dot; ++i) {
        if (h[i] < '0' || h[i] > '9') {
          return false;
        }
        second = second * 10 + (h[i] - '0');
      }
      return second >= 16 && second <= 31;
    }
  }
  return false;
}

#endif  // !defined(BORING_CLIPBOARD_GUARD_STANDALONE)

}  // namespace

ClipboardCopyAssessment AssessClipboardCopy(
    std::string_view selected_utf8,
    std::string_view clipboard_text_utf8,
    std::string_view clipboard_html_utf8,
    bool strong_context,
    clipboard_shield::CopyContext copy_context,
    int64_t now_ms,
    clipboard_shield::ClipboardAutoClearPolicy auto_clear_policy) {
  ClipboardCopyAssessment out;

  // 1. Existing ClickFix / FileFix shell-command guard takes precedence so
  //    shell one-liners copied with or without a selection are always caught.
  if (LooksLikeCommandUtf8(clipboard_text_utf8) ||
      LooksLikeCommandUtf8(clipboard_html_utf8)) {
    out.blocked = true;
    out.show_warning = true;
    out.is_command = true;
    out.warning_message = strong_context ? kStrongNoticeUtf8 : kNoticeUtf8;
    out.replacement_text = kReplacementUtf8;
    return out;
  }

  // 2. Copy-hijack / pastejacking detector (crypto address swap, IBAN swap,
  //    bidi/ANSI/CR-overwrite/hidden-newline injection on selected copies).
  if (!selected_utf8.empty() && !clipboard_text_utf8.empty()) {
    out.hijack = clipboard_shield::AnalyzeCopyHijack(selected_utf8,
                                                     clipboard_text_utf8);
    if (out.hijack.verdict ==
        clipboard_shield::HijackVerdict::kBlockedHijack) {
      out.blocked = true;
      out.show_warning = true;
      out.is_hijack = true;
      out.warning_message = FormatHijackWarning(out.hijack, strong_context);
      out.replacement_text = kHijackReplacementUtf8;
      return out;
    }
    if (out.hijack.verdict == clipboard_shield::HijackVerdict::kSuspicious) {
      out.show_warning = true;
      out.is_hijack = true;
      out.warning_message = FormatHijackWarning(out.hijack, strong_context);
    }
  }

  // 3. Digest-checked auto-clear plan for sensitive secrets (password fields,
  //    API keys/tokens, BIP-39 seed phrases, payment cards). Stores only the
  //    SHA-256 digest and never logs or persists plaintext.
  if (!clipboard_text_utf8.empty()) {
    out.auto_clear_plan = clipboard_shield::CreateAutoClearPlan(
        clipboard_text_utf8, now_ms, copy_context, auto_clear_policy);
    out.is_sensitive = out.auto_clear_plan.active;
  }

  return out;
}

bool ShouldRedactClipboardTextForLog(
    std::string_view clipboard_text_utf8,
    clipboard_shield::CopyContext copy_context) {
  clipboard_shield::SensitiveClassification sensitive =
      clipboard_shield::ClassifySensitiveClipboard(clipboard_text_utf8,
                                                   copy_context);
  const bool should_redact = sensitive.is_sensitive;
  clipboard_shield::CleanseMemory(sensitive.content_sha256.data(),
                                  sensitive.content_sha256.size());
  return should_redact;
}

#if !defined(BORING_CLIPBOARD_GUARD_STANDALONE)

std::optional<std::u16string> CheckClipboardCopy(
    const content::ClipboardEndpoint& source,
    const ui::ClipboardMetadata& metadata,
    const content::ClipboardPasteData& data) {
  content::WebContents* web_contents = source.web_contents();
  if (!web_contents || !IsEnabled(web_contents->GetBrowserContext()) ||
      !web_contents->GetLastCommittedURL().SchemeIsHTTPOrHTTPS()) {
    return std::nullopt;
  }

  std::string selected_utf8;
  ScopedUtf8Cleanse cleanse_selected(&selected_utf8);
  if (content::RenderWidgetHostView* view =
          ResolveSourceWidgetView(source, web_contents)) {
    std::u16string selected16 = view->GetSelectedText();
    selected_utf8 = base::UTF16ToUTF8(selected16);
    CleanseUtf16String(&selected16);
  }
  const clipboard_shield::CopyContext copy_context =
      ExtractCopyContext(source, web_contents);

  std::string text_utf8 = base::UTF16ToUTF8(data.text);
  ScopedUtf8Cleanse cleanse_text(&text_utf8);
  std::string html_utf8 = base::UTF16ToUTF8(data.html);
  ScopedUtf8Cleanse cleanse_html(&html_utf8);

  const bool fullscreen = web_contents->IsFullscreen();
  const bool strong =
      fullscreen || TakeoverTabHelper::LooksLikeScam(web_contents);
  const int64_t now_ms = base::Time::Now().InMillisecondsSinceUnixEpoch();

  ClipboardCopyAssessment assessment = AssessClipboardCopy(
      selected_utf8, text_utf8, html_utf8, strong, copy_context, now_ms);

  if (assessment.show_warning) {
    if (fullscreen) {
      // The bar is part of the browser window, which a fullscreen page
      // covers. The block on going back in is let go when this leaves
      // scope: this is a one-time exit.
      std::optional<base::ScopedClosureRunner> drop =
          web_contents->ForSecurityDropFullscreen(display::kInvalidDisplayId);
    }
    GuardInfoBarDelegate::Show(
        web_contents,
        {.message = base::UTF8ToUTF16(assessment.warning_message),
         .safe_label = {},
         .risk_label = {}},
        GuardInfoBarDelegate::Answered());
  }

  if (assessment.show_warning || assessment.blocked) {
    content::BrowserContext* context = web_contents->GetBrowserContext();
    const GURL page_url = web_contents->GetLastCommittedURL();
    if (context && !context->IsOffTheRecord() && page_url.is_valid() &&
        page_url.SchemeIsHTTPOrHTTPS() && page_url.has_host()) {
      const char* action = assessment.is_command
                               ? "command_blocked"
                               : (assessment.blocked ? "hijack_blocked"
                                                     : "hijack_warned");
      RecordSafetyLogEventAsync(context->GetPath(), /*is_off_the_record=*/false,
                                SafetyEventCategory::kClipboardGuard,
                                page_url.GetHost(), action);
    }
  }

  if (assessment.blocked) {
    return base::UTF8ToUTF16(assessment.replacement_text);
  }

  // Inspect single-URL / suspicious copied payloads (data:, javascript:,
  // @-credential spoofs, open-redirect chains, punycode spoofs) through the
  // tab's QR/URL destination guard.
  if (!assessment.show_warning && LooksLikeSingleUrlPayload(text_utf8)) {
    const DestinationRiskReport preview = AnalyzeDestinationUrl(text_utf8);
    const bool show_url_bar = !IsPrivateIpOnlyUrlDanger(preview);
    NotificationGuardTabHelper::InspectDestinationUrl(
        web_contents, text_utf8, /*is_qr_payload=*/false,
        /*show_infobar_on_danger=*/show_url_bar);
  }

  if (assessment.auto_clear_plan.active) {
    if (ClipboardAutoClearState* state = ClipboardAutoClearState::ForContext(
            web_contents->GetBrowserContext())) {
      state->Schedule(std::move(assessment.auto_clear_plan));
    }
  }

  return std::nullopt;
}

bool SwallowClipboardCopyForTest(const content::ClipboardEndpoint& source,
                                 const ui::ClipboardMetadata& metadata,
                                 const content::ClipboardPasteData& data) {
  if (!base::CommandLine::ForCurrentProcess()->HasSwitch(
          kTestClipboardSwitch)) {
    return false;
  }
  // Only for a page on localhost: a copy from a real site is never held back
  // by the switch.
  content::WebContents* web_contents = source.web_contents();
  if (!web_contents || !net::IsLocalhost(web_contents->GetLastCommittedURL()) ||
      !web_contents->GetPrimaryMainFrame() ||
      web_contents->GetPrimaryMainFrame()->IsErrorDocument()) {
    return false;
  }
  // What would have gone on the clipboard, as a JSON string so a command
  // that runs over several lines stays on one log line. Never log plaintext
  // sensitive secrets (API keys, seed phrases, cards, or password fields).
  // Capture copy context before CheckClipboardCopy() so an infobar or
  // fullscreen exit cannot alter input focus before redaction runs.
  const clipboard_shield::CopyContext copy_context =
      ExtractCopyContext(source, web_contents);
  std::optional<std::u16string> replacement =
      CheckClipboardCopy(source, metadata, data);
  if (replacement) {
    LOG(INFO) << "boring-guards: clipboard: "
              << base::GetQuotedJSONString(base::UTF16ToUTF8(*replacement));
    return true;
  }
  std::string text_utf8 = base::UTF16ToUTF8(data.text);
  ScopedUtf8Cleanse cleanse_text(&text_utf8);
  if (ShouldRedactClipboardTextForLog(text_utf8, copy_context)) {
    LOG(INFO) << "boring-guards: clipboard: \"[redacted-sensitive]\"";
  } else {
    LOG(INFO) << "boring-guards: clipboard: "
              << base::GetQuotedJSONString(text_utf8);
  }
  return true;
}

#endif  // !defined(BORING_CLIPBOARD_GUARD_STANDALONE)

}  // namespace guards
}  // namespace boring

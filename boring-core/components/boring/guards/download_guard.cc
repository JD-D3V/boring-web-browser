// Copyright 2026 boring. BSD style license.

#include "components/boring/guards/download_guard.h"

#include <cstdint>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#if !defined(BORING_DOWNLOAD_GUARD_STANDALONE) || \
    defined(BORING_DOWNLOAD_GUARD_WITH_BINARY_INSPECTOR)
#define BORING_DOWNLOAD_GUARD_HAS_BINARY_INSPECTOR 1
#include "components/boring/downloads/binary_inspector.h"
#endif

#if !defined(BORING_DOWNLOAD_GUARD_STANDALONE)
#include "base/files/file_path.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/strings/utf_string_conversions.h"
#include "base/supports_user_data.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "build/build_config.h"
#include "components/boring/guards/guard_infobar.h"
#include "components/boring/guards/guards_policy.h"
#include "components/boring/guards/remote_access_tools.h"
#include "components/boring/scam/phone/phone_scam_tab_helper.h"  // nogncheck
#include "components/boring/scam/takeover/takeover_tab_helper.h"
#include "components/download/public/common/download_item.h"
#include "components/infobars/content/content_infobar_manager.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/download_item_utils.h"
#include "content/public/browser/web_contents.h"
#include "net/base/filename_util.h"
#include "url/gurl.h"
#endif  // !defined(BORING_DOWNLOAD_GUARD_STANDALONE)

namespace boring {
namespace guards {

namespace {

char ToLowerAscii(char c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool EndsWithIgnoreCaseAscii(std::string_view text, std::string_view suffix) {
  if (text.size() < suffix.size()) {
    return false;
  }
  const size_t start = text.size() - suffix.size();
  for (size_t i = 0; i < suffix.size(); ++i) {
    if (ToLowerAscii(text[start + i]) != ToLowerAscii(suffix[i])) {
      return false;
    }
  }
  return true;
}

std::string PathToUtf8ForExtensionCheck(const std::filesystem::path& path) {
  const std::u8string u8 = path.filename().u8string();
  return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

#if defined(BORING_DOWNLOAD_GUARD_HAS_BINARY_INSPECTOR)
// Peeks the first 4 bytes of a regular file >= 64 bytes strictly off the UI
// thread to detect disguised Windows PE ("MZ") or ShellLink (0x0000004C)
// binaries saved under benign extensions such as .pdf, .jpg, or .docx.
bool PeekFileHasDisguisedExecutableMagic(
    const std::filesystem::path& file_path) {
  std::error_code ec;
  if (!std::filesystem::is_regular_file(file_path, ec) || ec) {
    return false;
  }
  const uint64_t file_size = std::filesystem::file_size(file_path, ec);
  if (ec || file_size < 64u) {
    return false;
  }
  std::ifstream in(file_path, std::ios::binary);
  if (!in.is_open()) {
    return false;
  }
  unsigned char magic[4] = {0, 0, 0, 0};
  in.read(reinterpret_cast<char*>(magic), sizeof(magic));
  if (in.gcount() < 4) {
    return false;
  }
  const bool is_mz = (magic[0] == 'M' && magic[1] == 'Z');
  const bool is_lnk = (magic[0] == 0x4Cu && magic[1] == 0x00u &&
                       magic[2] == 0x00u && magic[3] == 0x00u);
  return is_mz || is_lnk;
}
#endif  // defined(BORING_DOWNLOAD_GUARD_HAS_BINARY_INSPECTOR)

#if !defined(BORING_DOWNLOAD_GUARD_STANDALONE)

using download::DownloadItem;

constexpr char kCompletedDownloadObserverKey[] =
    "boring_guards_completed_download_observer";

constexpr char16_t kQuestion[] =
    u"Scammers ask people to install this so they can control the "
    u"computer. Only continue if you started this yourself.";
constexpr char16_t kStrongQuestion[] =
    u"This tab looked like a scam. Scammers ask people to install this so "
    u"they can control the computer. Do not continue.";
constexpr char16_t kDoubleExtQuestion[] =
    u"This file looks like a document, but it is actually a program that can "
    u"run on your computer. Only continue if you trust the sender.";
constexpr char16_t kDoubleExtStrongQuestion[] =
    u"This tab looked like a scam. This file looks like a document, but it is "
    u"a program that can run on your computer. Do not continue.";
constexpr char16_t kLureQuestion[] =
    u"This file type is often used in scams to run hidden commands on Windows. "
    u"Only continue if you expected this exact file.";
constexpr char16_t kLureStrongQuestion[] =
    u"This tab looked like a scam. This file type can run hidden commands on "
    u"Windows. Do not continue.";
constexpr char16_t kStop[] = u"Don't download";
constexpr char16_t kGoOn[] = u"Download anyway";
constexpr char16_t kArchiveDelete[] = u"Delete file";
constexpr char16_t kArchiveKeep[] = u"Keep anyway";

const char16_t* QuestionFor(DownloadThreatKind kind, bool strong) {
  switch (kind) {
    case DownloadThreatKind::kDoubleExtensionDisguise:
      return strong ? kDoubleExtStrongQuestion : kDoubleExtQuestion;
    case DownloadThreatKind::kSuspiciousLureExtension:
      return strong ? kLureStrongQuestion : kLureQuestion;
    case DownloadThreatKind::kRemoteAccessTool:
    case DownloadThreatKind::kNone:
      return strong ? kStrongQuestion : kQuestion;
  }
}

const char* SafetyLogActionFor(DownloadThreatKind kind) {
  switch (kind) {
    case DownloadThreatKind::kDoubleExtensionDisguise:
      return "double_ext_held";
    case DownloadThreatKind::kSuspiciousLureExtension:
      return "lure_download_held";
    case DownloadThreatKind::kRemoteAccessTool:
    case DownloadThreatKind::kNone:
      return "rmm_download_held";
  }
}

void RecordDownloadSafetyLogEvent(content::WebContents* web_contents,
                                  const GURL& download_url,
                                  std::string_view action) {
  content::BrowserContext* context =
      web_contents ? web_contents->GetBrowserContext() : nullptr;
  if (!context || context->IsOffTheRecord()) {
    return;
  }
  std::string host;
  if (download_url.is_valid() && download_url.SchemeIsHTTPOrHTTPS() &&
      download_url.has_host()) {
    host = download_url.GetHost();
  } else {
    const GURL page_url = web_contents->GetLastCommittedURL();
    if (page_url.is_valid() && page_url.SchemeIsHTTPOrHTTPS() &&
        page_url.has_host()) {
      host = page_url.GetHost();
    }
  }
  RecordSafetyLogEventAsync(context->GetPath(), /*is_off_the_record=*/false,
                            SafetyEventCategory::kDownloadBlock,
                            std::move(host), std::string(action));
}

// A download waiting for an answer to its bar. It owns itself and ends
// with the answer, or when the download ends some other way.
class HeldDownload : public DownloadItem::Observer {
 public:
  explicit HeldDownload(DownloadItem* item) : item_(item) {
    item_->AddObserver(this);
  }

  ~HeldDownload() override {
    if (item_) {
      item_->RemoveObserver(this);
    }
  }

  // Puts the bar up. False if it could not be.
  bool Ask(content::WebContents* web_contents,
           DownloadThreatKind kind,
           bool strong) {
    showing_ = true;
    bar_ = GuardInfoBarDelegate::Show(
        web_contents,
        {.message = QuestionFor(kind, strong),
         .safe_label = kStop,
         .risk_label = kGoOn},
        base::BindOnce(&HeldDownload::OnAnswer, weak_factory_.GetWeakPtr()));
    showing_ = false;
    return !!bar_;
  }

  void set_proceed(base::OnceClosure proceed) { proceed_ = std::move(proceed); }

  // DownloadItem::Observer:
  void OnDownloadUpdated(DownloadItem* download) override {
    // Finished, failed or cancelled from somewhere else: nothing is left
    // to ask about.
    if (download->GetState() != DownloadItem::IN_PROGRESS) {
      Release();
    }
  }

  void OnDownloadDestroyed(DownloadItem* download) override {
    download->RemoveObserver(this);
    item_ = nullptr;
    Release();
  }

 private:
  void OnAnswer(BarAnswer answer) {
    // A bar that is refused unanswered reports itself as dismissed
    // before Ask() has returned.
    if (showing_ || done_) {
      return;
    }
    done_ = true;
    if (answer == BarAnswer::kRisk && proceed_) {
      std::move(proceed_).Run();
    } else {
      // The safe button, or a tab closed with no answer.
      item_->Cancel(/*user_cancel=*/true);
    }
    delete this;
  }

  void Release() {
    if (done_) {
      return;
    }
    done_ = true;
    if (bar_) {
      bar_->Close();
    }
    delete this;
  }

  raw_ptr<DownloadItem> item_;
  base::OnceClosure proceed_;
  base::WeakPtr<GuardInfoBarDelegate> bar_;
  bool showing_ = false;
  bool done_ = false;
  base::WeakPtrFactory<HeldDownload> weak_factory_{this};
};

// Attached once per regular DownloadItem via SupportsUserData. When the
// download completes, runs Windows MotW :Zone.Identifier hygiene and bounded
// ZIP Central Directory inspection off the UI thread on ThreadPool.
class CompletedDownloadObserver : public base::SupportsUserData::Data,
                                  public DownloadItem::Observer {
 public:
  static void Attach(DownloadItem* item, content::WebContents* web_contents) {
    if (!item || item->GetUserData(kCompletedDownloadObserverKey)) {
      return;
    }
    item->SetUserData(kCompletedDownloadObserverKey,
                      std::make_unique<CompletedDownloadObserver>(
                          item, web_contents));
  }

  CompletedDownloadObserver(DownloadItem* item,
                            content::WebContents* web_contents)
      : item_(item),
        web_contents_(web_contents ? web_contents->GetWeakPtr() : nullptr) {
    item_->AddObserver(this);
  }

  CompletedDownloadObserver(const CompletedDownloadObserver&) = delete;
  CompletedDownloadObserver& operator=(const CompletedDownloadObserver&) =
      delete;

  ~CompletedDownloadObserver() override {
    if (item_) {
      item_->RemoveObserver(this);
      item_ = nullptr;
    }
    if (bar_) {
      bar_->Close();
    }
  }

  // DownloadItem::Observer:
  void OnDownloadUpdated(DownloadItem* download) override {
    if (started_post_check_ || download->GetState() != DownloadItem::COMPLETE) {
      return;
    }
    started_post_check_ = true;

    base::FilePath file_path = download->GetTargetFilePath();
    if (file_path.empty()) {
      file_path = download->GetFullPath();
    }
    if (file_path.empty()) {
      return;
    }

    content::WebContents* live_wc =
        content::DownloadItemUtils::GetWebContents(download);
    if (live_wc) {
      web_contents_ = live_wc->GetWeakPtr();
    }

    content::WebContents* wc = web_contents_.get();
    const bool is_network_download = !download->GetURL().SchemeIsFile();
    const bool guards_enabled = !wc || IsEnabled(wc->GetBrowserContext());
    const bool looks_like_scam = wc && TakeoverTabHelper::LooksLikeScam(wc);

    const std::string path_utf8 = file_path.AsUTF8Unsafe();
    const bool inspect_archive =
        guards_enabled && IsInspectableZipArchivePath(path_utf8);
#if defined(BORING_DOWNLOAD_GUARD_HAS_BINARY_INSPECTOR)
    const int64_t received_bytes = download->GetReceivedBytes();
    const int64_t total_bytes = download->GetTotalBytes();
    const bool inspect_binary =
        guards_enabled &&
        (downloads::IsInspectableBinaryPath(path_utf8) ||
         (!inspect_archive && (received_bytes >= 64 || total_bytes >= 64 ||
                               (received_bytes == 0 && total_bytes == 0))));
#else
    const bool inspect_binary = false;
#endif
    const bool inspect_content = inspect_archive || inspect_binary;
#if BUILDFLAG(IS_WIN)
    const bool apply_motw_hygiene = is_network_download;
#else
    const bool apply_motw_hygiene = false;
#endif
    if (!inspect_content && !apply_motw_hygiene) {
      return;
    }

    const std::filesystem::path std_path(file_path.value());
    base::ThreadPool::PostTaskAndReplyWithResult(
        FROM_HERE,
        {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
         base::TaskShutdownBehavior::CONTINUE_ON_SHUTDOWN},
        base::BindOnce(&InspectAndSanitizeCompletedDownload, std_path,
                       is_network_download, apply_motw_hygiene,
                       inspect_content, looks_like_scam),
        base::BindOnce(&CompletedDownloadObserver::OnPostCheckComplete,
                       weak_factory_.GetWeakPtr(), web_contents_));
  }

  void OnDownloadDestroyed(DownloadItem* download) override {
    download->RemoveObserver(this);
    item_ = nullptr;
    weak_factory_.InvalidateWeakPtrs();
    if (bar_) {
      bar_->Close();
    }
  }

 private:
  void OnPostCheckComplete(base::WeakPtr<content::WebContents> wc,
                           CompletedDownloadSafetyReport report) {
    if (!report.should_warn || report.warning_message.empty() || !wc ||
        !IsEnabled(wc->GetBrowserContext())) {
      return;
    }
    RecordDownloadSafetyLogEvent(
        wc.get(), item_ ? item_->GetURL() : GURL(),
        report.is_dangerous ? "dangerous_download_warned"
                            : "caution_download_warned");
    const std::u16string message = base::UTF8ToUTF16(report.warning_message);
    if (report.is_dangerous && item_) {
      bar_ = GuardInfoBarDelegate::Show(
          wc.get(),
          {.message = message,
           .safe_label = kArchiveDelete,
           .risk_label = kArchiveKeep},
          base::BindOnce(&CompletedDownloadObserver::OnArchiveBarAnswer,
                         weak_factory_.GetWeakPtr()));
      return;
    }
    bar_ = GuardInfoBarDelegate::Show(
        wc.get(), {.message = message, .safe_label = {}, .risk_label = {}},
        GuardInfoBarDelegate::Answered());
  }

  void OnArchiveBarAnswer(BarAnswer answer) {
    bar_.reset();
    if (answer == BarAnswer::kSafe && item_) {
      item_->DeleteFile(base::DoNothing());
    }
  }

  raw_ptr<DownloadItem> item_;
  base::WeakPtr<content::WebContents> web_contents_;
  base::WeakPtr<GuardInfoBarDelegate> bar_;
  bool started_post_check_ = false;
  base::WeakPtrFactory<CompletedDownloadObserver> weak_factory_{this};
};

#endif  // !defined(BORING_DOWNLOAD_GUARD_STANDALONE)

}  // namespace

bool IsInspectableZipArchivePath(std::string_view path_or_name) {
  while (!path_or_name.empty()) {
    const unsigned char tail = static_cast<unsigned char>(path_or_name.back());
    if (tail == ' ' || tail == '\t' || tail == '\r' || tail == '\n' ||
        tail == '.') {
      path_or_name.remove_suffix(1);
    } else {
      break;
    }
  }
  if (path_or_name.size() < 5) {
    return false;
  }
  return EndsWithIgnoreCaseAscii(path_or_name, ".zip") ||
         EndsWithIgnoreCaseAscii(path_or_name, ".zipx") ||
         EndsWithIgnoreCaseAscii(path_or_name, ".jar");
}

std::string FormatArchiveWarningMessage(
    const downloads::ArchiveInspectionResult& result,
    bool looks_like_scam) {
  if (result.verdict != downloads::ArchiveVerdict::kDangerous &&
      result.verdict != downloads::ArchiveVerdict::kCaution) {
    return {};
  }

  std::string message;
  if (looks_like_scam) {
    message.append("This tab looked like a scam. ");
  }

  const uint32_t flags = result.threat_flags;
  if ((flags & downloads::kThreatZipBombSuspected) != 0u) {
    message.append(
        "This archive expands to an unusually large size and may be a zip "
        "bomb. Do not extract it unless you trust the sender.");
  } else if ((flags & downloads::kThreatPathTraversal) != 0u) {
    message.append(
        "This archive contains paths that try to write files outside your "
        "downloads folder. Do not extract it.");
  } else if ((flags & (downloads::kThreatBidiSpoofing |
                       downloads::kThreatNullByteInName)) != 0u) {
    message.append(
        "This archive uses hidden characters to disguise a file name inside "
        "it. Do not open files from it.");
  } else if ((flags & downloads::kThreatDoubleExtension) != 0u) {
    message.append(
        "This archive contains a program disguised as a document. Only open "
        "it if you trust the sender.");
  } else if ((flags & downloads::kThreatEncryptedExecutable) != 0u) {
    message.append(
        "This password-protected archive contains a program or script that "
        "can run on your computer. Only open it if you trust the sender.");
  } else if ((flags & downloads::kThreatHiddenExecutable) != 0u) {
    message.append(
        "This archive contains a program or script that can run on your "
        "computer. Only extract it if you expected a program.");
  } else if ((flags & downloads::kThreatEncryptedEntry) != 0u) {
    message.append(
        "This archive is password-protected, so its contents could not be "
        "fully checked. Only open it if you trust the sender.");
  } else if ((flags & downloads::kThreatEntryLimitExceeded) != 0u) {
    message.append(
        "This archive has too many files to inspect completely. Only extract "
        "it if you trust the sender.");
  } else if (!result.summary.empty()) {
    message.append(result.summary);
  } else {
    message.append(
        "This archive contains suspicious files. Only open it if you trust "
        "the sender.");
  }
  return message;
}

CompletedDownloadSafetyReport InspectAndSanitizeCompletedDownload(
    const std::filesystem::path& file_path,
    bool is_network_download,
    bool apply_motw_hygiene,
    bool inspect_archive,
    bool looks_like_scam) {
  CompletedDownloadSafetyReport report;
  if (file_path.empty()) {
    return report;
  }

  if (apply_motw_hygiene && is_network_download) {
    downloads::MotwSanitizeOptions motw_options;
    motw_options.url_mode = downloads::MotwUrlPrivacyMode::kCollapseToOrigin;
    motw_options.min_zone_id = downloads::kInternetZoneId;
    report.sanitized_motw = downloads::SanitizeFileZoneIdentifier(
        file_path, &report.motw_result, motw_options);
  }

  const std::string filename_utf8 = PathToUtf8ForExtensionCheck(file_path);
  if (inspect_archive && IsInspectableZipArchivePath(filename_utf8)) {
    downloads::ArchiveInspectOptions archive_options;
    archive_options.max_entries = downloads::kMaxEntries;
    archive_options.max_central_directory_bytes =
        downloads::kMaxCentralDirectoryBytes;
    archive_options.max_file_bytes = downloads::kMaxArchiveFileBytes;

    report.archive_result =
        downloads::InspectZipFile(file_path, archive_options);
    report.inspected_archive = true;
    report.is_dangerous =
        (report.archive_result.verdict ==
         downloads::ArchiveVerdict::kDangerous) ||
        ((report.archive_result.threat_flags &
          downloads::kThreatZipBombSuspected) != 0u);
    report.should_warn =
        report.is_dangerous ||
        (report.archive_result.verdict == downloads::ArchiveVerdict::kCaution);
    if (report.should_warn) {
      report.warning_message =
          FormatArchiveWarningMessage(report.archive_result, looks_like_scam);
    }
  }
#if defined(BORING_DOWNLOAD_GUARD_HAS_BINARY_INSPECTOR)
  else if (inspect_archive &&
           (downloads::IsInspectableBinaryPath(filename_utf8) ||
            PeekFileHasDisguisedExecutableMagic(file_path))) {
    const downloads::BinaryInspectionReport binary_report =
        downloads::InspectBinaryFile(file_path, /*compute_sha256=*/false);
    if (binary_report.risk_level == downloads::BinaryRiskLevel::kDangerous ||
        binary_report.risk_level == downloads::BinaryRiskLevel::kCaution) {
      report.is_dangerous =
          (binary_report.risk_level == downloads::BinaryRiskLevel::kDangerous);
      report.should_warn = true;
      std::string message;
      if (looks_like_scam) {
        message.append("This tab looked like a scam. ");
      }
      if (!binary_report.summary.empty()) {
        message.append(binary_report.summary);
      } else if (report.is_dangerous) {
        message.append(
            "This downloaded file contains suspicious executable or command "
            "content. Do not open it unless you trust the sender.");
      } else {
        message.append(
            "This downloaded file requires caution before opening.");
      }
      if (report.is_dangerous) {
        message.append(" Only open it if you trust the sender.");
      }
      report.warning_message = std::move(message);
    }
  }
#endif  // defined(BORING_DOWNLOAD_GUARD_HAS_BINARY_INSPECTOR)

  return report;
}

#if !defined(BORING_DOWNLOAD_GUARD_STANDALONE)

bool HoldRemoteAccessDownload(DownloadItem* item, base::OnceClosure* proceed) {
  // Only a download that has not chosen a place yet: not one being
  // resumed, and not one the browser makes for itself.
  if (!item->GetTargetFilePath().empty() || item->IsTransient() ||
      item->IsSavePackageDownload()) {
    return false;
  }
  content::WebContents* web_contents =
      content::DownloadItemUtils::GetWebContents(item);

  // Attach post-download Windows MotW hygiene and bounded ZIP archive
  // inspection to every regular download, whether or not it is held below.
  CompletedDownloadObserver::Attach(item, web_contents);

  // With no tab there is nowhere to show the bar, so it goes on as it was.
  if (!web_contents || !IsEnabled(web_contents->GetBrowserContext()) ||
      !infobars::ContentInfoBarManager::FromWebContents(web_contents)) {
    return false;
  }
  // The name Chromium would save it under, without the type lookup that
  // is not allowed on this thread.
  const std::string file_name =
      net::GenerateFileName(item->GetURL(), item->GetContentDisposition(),
                            std::string(), item->GetSuggestedFilename(),
                            std::string(), "download")
          .AsUTF8Unsafe();
  const DownloadRiskAssessment risk =
      ClassifySuspiciousDownload(file_name, item->GetURL().host());
  if (risk.kind == DownloadThreatKind::kNone) {
    return false;
  }

  auto* held = new HeldDownload(item);
  if (!held->Ask(web_contents, risk.kind,
                 TakeoverTabHelper::LooksLikeScam(web_contents))) {
    delete held;
    return false;
  }
  RecordDownloadSafetyLogEvent(web_contents, item->GetURL(),
                               SafetyLogActionFor(risk.kind));
  held->set_proceed(std::move(*proceed));
  return true;
}

#endif  // !defined(BORING_DOWNLOAD_GUARD_STANDALONE)

}  // namespace guards
}  // namespace boring

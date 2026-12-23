// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/toolbar/boring_reader_button.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/files/important_file_writer.h"
#include "base/functional/bind.h"
#include "base/functional/callback_helpers.h"
#include "base/path_service.h"
#include "base/strings/stringprintf.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "base/values.h"
#include "chrome/app/vector_icons/vector_icons.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/reader_mode/tab_utils.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "chrome/common/chrome_isolated_world_ids.h"
#include "chrome/common/chrome_paths.h"
#include "components/boring/reader/article_archiver.h"
#include "components/boring/reader/reader_scroll_keeper.h"
#include "components/tabs/public/tab_interface.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/page.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "ui/base/clipboard/clipboard_buffer.h"
#include "ui/base/clipboard/scoped_clipboard_writer.h"
#include "ui/base/data_transfer_policy/data_transfer_endpoint.h"
#include "ui/base/metadata/metadata_impl_macros.h"
#include "ui/shell_dialogs/select_file_policy.h"
#include "ui/shell_dialogs/selected_file_info.h"
#include "ui/views/accessibility/view_accessibility.h"
#include "url/gurl.h"

namespace {

std::string FormatUtcIso8601(base::Time time) {
  base::Time::Exploded exploded;
  time.UTCExplode(&exploded);
  if (!exploded.HasValidValues()) {
    return {};
  }
  return base::StringPrintf("%04d-%02d-%02dT%02d:%02d:%02dZ", exploded.year,
                            exploded.month, exploded.day_of_month,
                            exploded.hour, exploded.minute, exploded.second);
}

// Executes strictly off the UI thread on a MayBlock ThreadPool worker.
// Writes archived article content atomically via temp file + replace.
void WriteArchiveAtomicallyOnWorker(base::FilePath target_path,
                                    std::string content) {
  if (target_path.empty() || target_path.ReferencesParent() ||
      content.empty()) {
    return;
  }
  const base::FilePath parent_dir = target_path.DirName();
  if (!parent_dir.empty() && !base::CreateDirectory(parent_dir)) {
    return;
  }
  base::ImportantFileWriter::WriteFileAtomically(target_path, content);
}

}  // namespace

BoringReaderButton::BoringReaderButton(BrowserWindowInterface* browser)
    : ToolbarButton(base::BindRepeating(&BoringReaderButton::OnPressed,
                                        base::Unretained(this)),
                    CreateArchiveMenuModel(),
                    nullptr),
      browser_(browser) {
  SetVectorIcon(kMenuBookIcon);
  SetTooltipText(u"Read this page without the clutter");
  GetViewAccessibility().SetName(u"Reader view");
  // Nothing is worth reading until a page says so.
  SetVisible(false);

  // ToolbarView::Update never reaches us with a tab, so follow the
  // window's own active tab signal instead.
  tab_changed_ = browser_->RegisterActiveTabDidChange(base::BindRepeating(
      [](BoringReaderButton* self, BrowserWindowInterface*) {
        self->FollowActiveTab();
      },
      base::Unretained(this)));
  FollowActiveTab();
}

BoringReaderButton::~BoringReaderButton() {
  ClearPendingMenu();
  CancelPendingFileDialog();
  StopWatching();
}

std::unique_ptr<ui::SimpleMenuModel>
BoringReaderButton::CreateArchiveMenuModel() {
  auto model = std::make_unique<ui::SimpleMenuModel>(this);
  model->AddItem(kCmdOpenReaderView, u"Open Reader view");
  model->AddSeparator(ui::NORMAL_SEPARATOR);
  model->AddItem(kCmdSaveMarkdown, u"Save article as Markdown (.md)");
  model->AddItem(kCmdSaveOfflineHtml, u"Save offline HTML (.html)");
  model->AddItem(kCmdCopyMarkdown, u"Copy clean Markdown");
  return model;
}

void BoringReaderButton::StopWatching() {
  if (tab_) {
    web_distiller::RemoveObserver(tab_.get(), this);
  }
  tab_ = nullptr;
}

void BoringReaderButton::FollowActiveTab() {
  tabs::TabInterface* active = browser_->GetActiveTabInterface();
  content::WebContents* tab = active ? active->GetContents() : nullptr;
  if (tab_.get() == tab) {
    ShowIfArticle();
    return;
  }
  StopWatching();
  if (tab) {
    tab_ = tab->GetWeakPtr();
    web_distiller::AddObserver(tab, this);
  }
  Observe(tab);
  ShowIfArticle();
}

void BoringReaderButton::PrimaryPageChanged(content::Page& page) {
  ShowIfArticle();
}

void BoringReaderButton::OnResult(
    const web_distiller::DistillabilityResult& result) {
  ShowIfArticle();
}

bool BoringReaderButton::ShouldShowMenu() {
  return tab_ && tab_->GetLastCommittedURL().SchemeIsHTTPOrHTTPS();
}

bool BoringReaderButton::IsCommandIdEnabled(int command_id) const {
  if (!tab_) {
    return false;
  }
  switch (command_id) {
    case kCmdOpenReaderView:
      return true;
    case kCmdSaveMarkdown:
    case kCmdSaveOfflineHtml:
    case kCmdCopyMarkdown:
      return tab_->GetLastCommittedURL().SchemeIsHTTPOrHTTPS();
    default:
      return false;
  }
}

void BoringReaderButton::ExecuteCommand(int command_id, int event_flags) {
  switch (command_id) {
    case kCmdOpenReaderView:
      OnPressed();
      break;
    case kCmdSaveMarkdown:
      StartArchiveAction(ArchiveAction::kSaveMarkdown);
      break;
    case kCmdSaveOfflineHtml:
      StartArchiveAction(ArchiveAction::kSaveOfflineHtml);
      break;
    case kCmdCopyMarkdown:
      StartArchiveAction(ArchiveAction::kCopyMarkdown);
      break;
    default:
      break;
  }
}

void BoringReaderButton::ShowIfArticle() {
  bool article = false;
  if (tab_) {
    const std::optional<web_distiller::DistillabilityResult> result =
        web_distiller::GetLatestResult(tab_.get());
    // A page that produces no verdict of its own, like chrome://version,
    // leaves the last page's verdict sitting there, so check the answer
    // is about the page we are actually on before believing it.
    if (result.has_value() && result->url == tab_->GetLastCommittedURL()) {
      // The classifier is strict about what it calls distillable, and
      // says no to plenty of things worth reading: a long Wikipedia
      // article comes back distillable 0, long article 1. Offer reader
      // view for either, since a long page is exactly where it helps.
      article = result->is_distillable || result->is_long_article;
    }
  }
  if (GetVisible() != article) {
    SetVisible(article);
    PreferredSizeChanged();
  }
}

void BoringReaderButton::OnPressed() {
  if (!tab_) {
    return;
  }
  content::WebContents* contents = tab_.get();
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  if (!frame) {
    DistillCurrentPageAndViewIfSuccessful(contents, base::DoNothing());
    return;
  }
  // Ask the live page which paragraph has been reached, then open reader
  // view there instead of back at the top of the article. The same thing
  // the right click entry does, so both ways in behave alike.
  base::WeakPtr<content::WebContents> weak = contents->GetWeakPtr();
  frame->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(std::string(boring::kReaderAnchorScript)),
      base::BindOnce(
          [](base::WeakPtr<content::WebContents> contents, base::Value result) {
            if (!contents) {
              return;
            }
            boring::ReaderScrollKeeper::Remember(contents.get(), result);
            DistillCurrentPageAndViewIfSuccessful(contents.get(),
                                                  base::DoNothing());
          },
          weak),
      ISOLATED_WORLD_ID_CHROME_INTERNAL);
}

void BoringReaderButton::StartArchiveAction(ArchiveAction action) {
  if (!tab_) {
    return;
  }
  content::WebContents* contents = tab_.get();
  const GURL committed_url = contents->GetLastCommittedURL();
  if (!committed_url.SchemeIsHTTPOrHTTPS()) {
    return;
  }
  content::RenderFrameHost* frame = contents->GetPrimaryMainFrame();
  if (!frame) {
    return;
  }

  frame->ExecuteJavaScriptInIsolatedWorld(
      base::UTF8ToUTF16(std::string(boring::reader::kArticleExtractScript)),
      base::BindOnce(&BoringReaderButton::OnArticleExtracted,
                     weak_factory_.GetWeakPtr(), action, committed_url,
                     contents->GetWeakPtr()),
      ISOLATED_WORLD_ID_CHROME_INTERNAL);
}

void BoringReaderButton::OnArticleExtracted(
    ArchiveAction action,
    GURL expected_url,
    base::WeakPtr<content::WebContents> contents,
    base::Value result) {
  if (!contents || !expected_url.SchemeIsHTTPOrHTTPS() ||
      contents->GetLastCommittedURL() != expected_url) {
    return;
  }

  boring::reader::ArticlePayload payload;
  if (const base::DictValue* dict = result.GetIfDict()) {
    if (const std::string* title = dict->FindString("title")) {
      payload.title = *title;
    }
    if (const std::string* byline = dict->FindString("byline")) {
      payload.byline = *byline;
    }
    if (const std::string* url = dict->FindString("url")) {
      payload.source_url = *url;
    }
    if (const std::string* html = dict->FindString("html")) {
      payload.html = *html;
    }
  }
  if (payload.title.empty()) {
    payload.title = base::UTF16ToUTF8(contents->GetTitle());
  }
  if (payload.source_url.empty()) {
    payload.source_url = expected_url.spec();
  }
  payload.saved_at_iso8601 = FormatUtcIso8601(base::Time::Now());

  if (action == ArchiveAction::kCopyMarkdown) {
    const boring::reader::ArchiveOutput archived =
        boring::reader::ArchiveToMarkdown(payload);
    if (!archived.ok || archived.content.empty()) {
      return;
    }

    Profile* profile = browser_ ? browser_->GetProfile() : nullptr;
    const bool is_otr =
        (profile && profile->IsOffTheRecord()) ||
        (contents->GetBrowserContext() &&
         contents->GetBrowserContext()->IsOffTheRecord());

    ui::DataTransferEndpointOptions dte_options;
    dte_options.off_the_record = is_otr;
    auto data_src = std::make_unique<ui::DataTransferEndpoint>(expected_url,
                                                               dte_options);
    ui::ScopedClipboardWriter scw(ui::ClipboardBuffer::kCopyPaste,
                                  std::move(data_src));
    if (is_otr) {
      scw.MarkAsOffTheRecord();
    }
    scw.WriteText(base::UTF8ToUTF16(archived.content));
    return;
  }

  if (action == ArchiveAction::kSaveMarkdown) {
    boring::reader::ArchiveOutput archived =
        boring::reader::ArchiveToMarkdown(payload);
    if (!archived.ok || archived.content.empty()) {
      return;
    }
    PromptSaveArchiveFile(contents.get(), std::move(archived.content),
                          std::move(archived.suggested_filename),
                          FILE_PATH_LITERAL("md"),
                          u"Save article as Markdown");
    return;
  }

  if (action == ArchiveAction::kSaveOfflineHtml) {
    boring::reader::ArchiveOutput archived =
        boring::reader::ArchiveToOfflineHtml(payload);
    if (!archived.ok || archived.content.empty()) {
      return;
    }
    PromptSaveArchiveFile(contents.get(), std::move(archived.content),
                          std::move(archived.suggested_filename),
                          FILE_PATH_LITERAL("html"),
                          u"Save offline HTML article");
  }
}

void BoringReaderButton::PromptSaveArchiveFile(
    content::WebContents* contents,
    std::string content,
    std::string suggested_filename,
    base::FilePath::StringType extension,
    std::u16string dialog_title) {
  CancelPendingFileDialog();
  if (!contents || content.empty()) {
    return;
  }

  const std::string safe_name =
      boring::reader::SanitizeArchiveFilename(suggested_filename);
  base::FilePath default_dir;
  base::PathService::Get(chrome::DIR_DEFAULT_DOWNLOADS, &default_dir);
  const base::FilePath default_path =
      default_dir.empty()
          ? base::FilePath::FromUTF8Unsafe(safe_name)
          : default_dir.Append(base::FilePath::FromUTF8Unsafe(safe_name));

  select_file_dialog_ = ui::SelectFileDialog::Create(this, nullptr);
  if (!select_file_dialog_) {
    return;
  }

  pending_save_content_ = std::move(content);
  pending_save_extension_ = std::move(extension);

  ui::SelectFileDialog::FileTypeInfo file_types;
  file_types.extensions = {{pending_save_extension_}};
  file_types.allowed_paths = ui::SelectFileDialog::FileTypeInfo::NATIVE_PATH;
  select_file_dialog_->SelectFile(
      ui::SelectFileDialog::SELECT_SAVEAS_FILE, dialog_title, default_path,
      &file_types, 1, pending_save_extension_,
      contents->GetTopLevelNativeWindow(), nullptr);
}

void BoringReaderButton::CancelPendingFileDialog() {
  if (select_file_dialog_) {
    select_file_dialog_->ListenerDestroyed();
    select_file_dialog_.reset();
  }
  pending_save_content_.clear();
  pending_save_extension_.clear();
}

void BoringReaderButton::FileSelected(const ui::SelectedFileInfo& file,
                                      int index) {
  std::string content = std::move(pending_save_content_);
  base::FilePath::StringType extension = std::move(pending_save_extension_);
  CancelPendingFileDialog();

  base::FilePath target_path =
      !file.local_path.empty() ? file.local_path : file.file_path;
  if (target_path.empty() || target_path.ReferencesParent() ||
      content.empty()) {
    return;
  }
  if (target_path.Extension().empty() && !extension.empty()) {
    target_path = target_path.AddExtension(extension);
  }

  base::ThreadPool::PostTask(
      FROM_HERE,
      {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
       base::TaskShutdownBehavior::BLOCK_SHUTDOWN},
      base::BindOnce(&WriteArchiveAtomicallyOnWorker, std::move(target_path),
                     std::move(content)));
}

void BoringReaderButton::FileSelectionCanceled() {
  CancelPendingFileDialog();
}

BEGIN_METADATA(BoringReaderButton)
END_METADATA

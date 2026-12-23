// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_UI_VIEWS_TOOLBAR_BORING_READER_BUTTON_H_
#define CHROME_BROWSER_UI_VIEWS_TOOLBAR_BORING_READER_BUTTON_H_

#include <memory>
#include <string>

#include "base/callback_list.h"
#include "base/files/file_path.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "chrome/browser/ui/views/toolbar/toolbar_button.h"
#include "components/web_distiller/content/browser/distillable_page_utils.h"
#include "content/public/browser/web_contents_observer.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "ui/menus/simple_menu_model.h"
#include "ui/shell_dialogs/select_file_dialog.h"
#include "url/gurl.h"

class BrowserWindowInterface;

namespace base {
class Value;
}

namespace content {
class WebContents;
}

// Opens reader view on pages that have an article in them. Until now the
// only way in was the right click menu, which people do not find. The
// button shows itself only where it would do something, so it is not a
// dead control on every other page. Right-click or long-press opens calm
// offline article archiver actions (save Markdown, save offline HTML, or
// copy clean Markdown).
class BoringReaderButton : public ToolbarButton,
                           public content::WebContentsObserver,
                           public web_distiller::DistillabilityObserver,
                           public ui::SimpleMenuModel::Delegate,
                           public ui::SelectFileDialog::Listener {
  METADATA_HEADER(BoringReaderButton, ToolbarButton)

 public:
  explicit BoringReaderButton(BrowserWindowInterface* browser);

  BoringReaderButton(const BoringReaderButton&) = delete;
  BoringReaderButton& operator=(const BoringReaderButton&) = delete;

  ~BoringReaderButton() override;

  // content::WebContentsObserver:
  // A page that produces no verdict of its own leaves the last one
  // standing, so the button has to be told a new page arrived.
  void PrimaryPageChanged(content::Page& page) override;

  // web_distiller::DistillabilityObserver:
  void OnResult(const web_distiller::DistillabilityResult& result) override;

  // ToolbarButton:
  bool ShouldShowMenu() override;

  // ui::SimpleMenuModel::Delegate:
  bool IsCommandIdEnabled(int command_id) const override;
  void ExecuteCommand(int command_id, int event_flags) override;

  // ui::SelectFileDialog::Listener:
  void FileSelected(const ui::SelectedFileInfo& file, int index) override;
  void FileSelectionCanceled() override;

 private:
  enum ArchiveCommandId {
    kCmdOpenReaderView = 1,
    kCmdSaveMarkdown = 2,
    kCmdSaveOfflineHtml = 3,
    kCmdCopyMarkdown = 4,
  };

  enum class ArchiveAction {
    kSaveMarkdown,
    kSaveOfflineHtml,
    kCopyMarkdown,
  };

  std::unique_ptr<ui::SimpleMenuModel> CreateArchiveMenuModel();

  // Points us at whichever tab the window is showing now.
  void FollowActiveTab();

  // Whether the page in `tab_` is worth reading in reader view. The
  // answer arrives after the page loads, which is why we observe.
  void ShowIfArticle();

  void OnPressed();

  // Triggers isolated-world article extraction on HTTP(S) pages only.
  void StartArchiveAction(ArchiveAction action);

  void OnArticleExtracted(ArchiveAction action,
                          GURL expected_url,
                          base::WeakPtr<content::WebContents> contents,
                          base::Value result);

  void PromptSaveArchiveFile(content::WebContents* contents,
                             std::string content,
                             std::string suggested_filename,
                             base::FilePath::StringType extension,
                             std::u16string dialog_title);

  void CancelPendingFileDialog();

  // Stops listening to whatever tab we were following.
  void StopWatching();

  const raw_ptr<BrowserWindowInterface> browser_;
  base::WeakPtr<content::WebContents> tab_;
  base::CallbackListSubscription tab_changed_;

  scoped_refptr<ui::SelectFileDialog> select_file_dialog_;
  std::string pending_save_content_;
  base::FilePath::StringType pending_save_extension_;

  base::WeakPtrFactory<BoringReaderButton> weak_factory_{this};
};

#endif  // CHROME_BROWSER_UI_VIEWS_TOOLBAR_BORING_READER_BUTTON_H_

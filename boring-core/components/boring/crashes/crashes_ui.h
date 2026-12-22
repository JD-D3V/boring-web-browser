// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_CRASHES_CRASHES_UI_H_
#define COMPONENTS_BORING_CRASHES_CRASHES_UI_H_

#include "content/public/browser/web_ui_controller.h"
#include "content/public/browser/webui_config.h"

namespace boring {

// Host name and URL of the local-only privacy-safe crash inspector:
// chrome://boring-crashes
inline constexpr char kBoringCrashesHost[] = "boring-crashes";
inline constexpr char kBoringCrashesUrl[] = "chrome://boring-crashes";

// Strictly local-only crash inspector displaying bounded Crashpad minidump
// metadata and SessionRecoveryStore crash-loop history, with zero upload
// buttons and zero network requests.
class BoringCrashesUI : public content::WebUIController {
 public:
  explicit BoringCrashesUI(content::WebUI* web_ui);
  ~BoringCrashesUI() override;

  BoringCrashesUI(const BoringCrashesUI&) = delete;
  BoringCrashesUI& operator=(const BoringCrashesUI&) = delete;
};

class BoringCrashesUIConfig
    : public content::DefaultWebUIConfig<BoringCrashesUI> {
 public:
  BoringCrashesUIConfig();
};

}  // namespace boring

#endif  // COMPONENTS_BORING_CRASHES_CRASHES_UI_H_

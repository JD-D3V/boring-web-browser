// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PROTECTION_PROTECTION_UI_H_
#define COMPONENTS_BORING_PROTECTION_PROTECTION_UI_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "content/public/browser/web_ui_controller.h"
#include "content/public/browser/webui_config.h"

namespace content {
class BrowserContext;
}

namespace boring {

// The host name of the page: chrome://boring-protection
inline constexpr char kBoringProtectionHost[] = "boring-protection";

// GN-cycle-free Safe Restore Picker bridge declarations implemented in
// chrome/browser/ui/views/boring/boring_session_recovery_bridge.cc (built into
// chrome/browser/ui/views/toolbar:impl, mirroring memory_saver.h).
struct SafeRestoreTab {
  std::string url;
  std::string title;
  bool pinned = false;
  std::string tab_group_id;
  uint64_t window_id = 0;
};

struct SafeRestoreState {
  bool available = false;
  bool picker_active = false;
  bool crash_loop_detected = false;
  bool used_previous_backup = false;
  size_t recent_crash_count = 0;
  int64_t captured_at_ms = 0;
  std::vector<SafeRestoreTab> tabs;
};

SafeRestoreState GetSafeRestoreState(content::BrowserContext* context);
size_t RestoreSelectedSessionTabs(content::BrowserContext* context,
                                  const std::vector<std::string>& urls);
void DismissSafeRestorePicker(content::BrowserContext* context);

// Shows whether scam and ad blocking are really working right now, and
// holds the switches for screen takeovers, scam warnings, sponsored
// results, folder copy, encrypted BYO-folder sync, reading comfort
// accessibility presets, safe session recovery, and password/passkey health.
// A failure is shown as a failure. The page never claims protection that
// is not there.
class BoringProtectionUI : public content::WebUIController {
 public:
  explicit BoringProtectionUI(content::WebUI* web_ui);
  ~BoringProtectionUI() override;

  BoringProtectionUI(const BoringProtectionUI&) = delete;
  BoringProtectionUI& operator=(const BoringProtectionUI&) = delete;
};

class BoringProtectionUIConfig
    : public content::DefaultWebUIConfig<BoringProtectionUI> {
 public:
  BoringProtectionUIConfig();
};

}  // namespace boring

#endif  // COMPONENTS_BORING_PROTECTION_PROTECTION_UI_H_

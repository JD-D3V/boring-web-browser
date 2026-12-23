// Copyright 2026 boring. BSD style license.

#ifndef CHROME_BROWSER_AUTOCOMPLETE_BORING_BAR_PROVIDER_H_
#define CHROME_BROWSER_AUTOCOMPLETE_BORING_BAR_PROVIDER_H_

#include <string>
#include <vector>

#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "base/task/sequenced_task_runner.h"
#include "components/boring/search/search_bangs.h"
#include "components/omnibox/browser/autocomplete_provider.h"

class AutocompleteInput;
class AutocompleteProviderClient;
class Profile;

// The Bar's own rows (design/v12-compiled, screen C06): local zero-telemetry
// !bang search shortcuts, things to do under "Do", the profile's other open
// tabs under "Open tabs" and Settings pages under "Settings". Worked out on
// the machine from fixed tables, a cached off-UI-thread custom bang store,
// and the open tabs; it makes no network request and is done when Start
// returns.
class BoringBarProvider : public AutocompleteProvider {
 public:
  // The additional info keys a row carries: the Do row's id (read by
  // chrome/browser/ui/omnibox/boring_bar_run.cc) and the row's glyph (read
  // by the results page's handler). Both are values from our own tables,
  // never page text.
  static constexpr char kDoKey[] = "boring.do";
  static constexpr char kIconKey[] = "boring.icon";

  BoringBarProvider(AutocompleteProviderClient* client, Profile* profile);
  BoringBarProvider(const BoringBarProvider&) = delete;
  BoringBarProvider& operator=(const BoringBarProvider&) = delete;

  void Start(const AutocompleteInput& input, bool minimal_changes) override;

 private:
  ~BoringBarProvider() override;

  bool AddSearchBangRows(const AutocompleteInput& input);
  void ScheduleCustomBangsLoad();
  void OnCustomBangsLoaded(boring::BangStoreLoadResult result);

  void AddDoRows(const std::vector<std::u16string>& words);
  void AddSettingsRows(const std::vector<std::u16string>& words);
  void AddOpenTabRows(const AutocompleteInput& input,
                      const std::vector<std::u16string>& words);

  raw_ptr<AutocompleteProviderClient> client_;
  raw_ptr<Profile> profile_;
  scoped_refptr<base::SequencedTaskRunner> bang_io_task_runner_;
  boring::CustomBangStore custom_bangs_;
  bool custom_bangs_load_started_ = false;
  bool custom_bangs_loaded_ = false;
  base::WeakPtrFactory<BoringBarProvider> weak_factory_{this};
};

#endif  // CHROME_BROWSER_AUTOCOMPLETE_BORING_BAR_PROVIDER_H_

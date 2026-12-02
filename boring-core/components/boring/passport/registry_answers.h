// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_PASSPORT_REGISTRY_ANSWERS_H_
#define COMPONENTS_BORING_PASSPORT_REGISTRY_ANSWERS_H_

#include <optional>
#include <string>

#include "base/functional/function_ref.h"
#include "base/memory/raw_ptr.h"
#include "base/scoped_observation.h"
#include "base/supports_user_data.h"
#include "base/time/time.h"
#include "base/values.h"
#include "components/boring/passport/registry_rules.h"
#include "components/history/core/browser/history_service.h"
#include "components/history/core/browser/history_service_observer.h"

namespace content {
class BrowserContext;
}

namespace boring::passport {

// The registries' answers for the names the person asked about, so a press
// is not needed twice. One per profile, owned by it.
//
// A list of names someone looked up is history, so it goes when history
// does: any deletion the person makes empties all of it. Delete browsing
// data and Forget this session, whatever the range, call ForgetAll from the
// browsing data remover (passport.patch); one entry on the History page
// comes through the observer here. Forget this site drops that name. An
// entry lasts 30 days at most. A normal profile keeps them in its settings
// (prefs::kPassportRegistryDates); a private or guest window only in memory,
// separate from the normal profile's.
class RegistryAnswers : public base::SupportsUserData::Data,
                        public history::HistoryServiceObserver {
 public:
  // Made on first use.
  static RegistryAnswers* Get(content::BrowserContext* context);

  explicit RegistryAnswers(content::BrowserContext* context);
  RegistryAnswers(const RegistryAnswers&) = delete;
  RegistryAnswers& operator=(const RegistryAnswers&) = delete;
  ~RegistryAnswers() override;

  // Follows the deletions of `history` from now on. Called for every tab
  // (boring_passport_tab_helper.cc), so it is in place before the person can
  // open anything that deletes history. Only the first call does anything.
  // Not enough for a time range: one with no visit in it is not told.
  void WatchHistory(history::HistoryService* history);

  // An answer that still holds, if there is one.
  std::optional<RegistryAnswer> Find(const std::string& domain) const;

  // Keeps `answer`, unless it is kNoAnswer, or something was forgotten since
  // `epoch` was read: an answer still on its way then must not come back.
  void Keep(const std::string& domain, const RegistryAnswer& answer, int epoch);
  int epoch() const { return epoch_; }

  void Forget(const std::string& domain);
  void ForgetAll();

 private:
  const base::DictValue& All() const;
  void Edit(base::FunctionRef<void(base::DictValue&)> edit);

  // history::HistoryServiceObserver:
  void OnHistoryDeletions(history::HistoryService* history_service,
                          const history::DeletionInfo& deletion_info) override;
  void HistoryServiceBeingDeleted(
      history::HistoryService* history_service) override;

  const raw_ptr<content::BrowserContext> context_;
  const bool in_memory_;
  base::DictValue memory_;
  int epoch_ = 0;
  base::ScopedObservation<history::HistoryService,
                          history::HistoryServiceObserver>
      history_observation_{this};
};

}  // namespace boring::passport

#endif  // COMPONENTS_BORING_PASSPORT_REGISTRY_ANSWERS_H_

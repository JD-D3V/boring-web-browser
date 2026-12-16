// Copyright 2026 boring. BSD style license.

#include "components/boring/passport/registry_answers.h"

#include <memory>
#include <utility>

#include "base/json/values_util.h"
#include "components/boring/core/boring_prefs.h"
#include "components/history/core/browser/history_types.h"
#include "components/prefs/pref_service.h"
#include "components/prefs/scoped_user_pref_update.h"
#include "components/user_prefs/user_prefs.h"
#include "content/public/browser/browser_context.h"

namespace boring::passport {

namespace {

// The key it is stored under on the profile: an address of our own.
const void* const kUserDataKey = &kUserDataKey;

// When it was asked, and the date the registry gave, if it gave one.
constexpr char kAsked[] = "asked";
constexpr char kRegistered[] = "registered";

// A name can lapse and be registered again, and a registry that says nothing
// about a name that is hours old may say more tomorrow.
constexpr base::TimeDelta kKeepDate = base::Days(30);
constexpr base::TimeDelta kKeepNoDate = base::Days(1);
constexpr size_t kMaxAnswers = 200;

int64_t Seconds(base::Time time) {
  return (time - base::Time::UnixEpoch()).InSeconds();
}

// The answer an entry holds, or nothing once it has run out or if it is not
// one of ours.
std::optional<RegistryAnswer> Read(const base::Value& entry, base::Time now) {
  const base::DictValue* fields = entry.GetIfDict();
  if (!fields) {
    return std::nullopt;
  }
  const std::optional<base::Time> asked =
      base::ValueToTime(fields->Find(kAsked));
  if (!asked || *asked > now) {
    return std::nullopt;
  }
  const base::Value* registered = fields->Find(kRegistered);
  RegistryAnswer answer;
  if (!registered) {
    answer.kind = RegistryAnswer::Kind::kNoDate;
    return now - *asked < kKeepNoDate ? std::make_optional(answer)
                                      : std::nullopt;
  }
  const std::optional<int64_t> seconds = base::ValueToInt64(registered);
  if (!seconds || !RegistrationDateBelievable(*seconds, Seconds(now)) ||
      now - *asked >= kKeepDate) {
    return std::nullopt;
  }
  answer.kind = RegistryAnswer::Kind::kDate;
  answer.registered = *seconds;
  return answer;
}

void DropOld(base::DictValue& answers, base::Time now) {
  for (auto it = answers.begin(); it != answers.end();) {
    it = Read(it->second, now) ? std::next(it) : answers.erase(it);
  }
}

}  // namespace

// static
RegistryAnswers* RegistryAnswers::Get(content::BrowserContext* context) {
  if (auto* existing = context->GetUserData(kUserDataKey)) {
    return static_cast<RegistryAnswers*>(existing);
  }
  auto owned = std::make_unique<RegistryAnswers>(context);
  RegistryAnswers* answers = owned.get();
  context->SetUserData(kUserDataKey, std::move(owned));
  return answers;
}

RegistryAnswers::RegistryAnswers(content::BrowserContext* context)
    : context_(context), in_memory_(context->IsOffTheRecord()) {
  // What ran out while the browser was closed does not stay on disk.
  if (!All().empty()) {
    Edit([](base::DictValue& answers) { DropOld(answers, base::Time::Now()); });
  }
}

RegistryAnswers::~RegistryAnswers() = default;

void RegistryAnswers::WatchHistory(history::HistoryService* history) {
  if (history && !history_observation_.IsObserving()) {
    history_observation_.Observe(history);
  }
}

std::optional<RegistryAnswer> RegistryAnswers::Find(
    const std::string& domain) const {
  const base::Value* entry = All().Find(domain);
  return entry ? Read(*entry, base::Time::Now()) : std::nullopt;
}

void RegistryAnswers::Keep(const std::string& domain,
                           const RegistryAnswer& answer,
                           int epoch) {
  if (domain.empty() || epoch != epoch_ ||
      answer.kind == RegistryAnswer::Kind::kNoAnswer) {
    return;
  }
  const base::Time now = base::Time::Now();
  base::DictValue entry;
  entry.Set(kAsked, base::TimeToValue(now));
  if (answer.kind == RegistryAnswer::Kind::kDate) {
    entry.Set(kRegistered, base::Int64ToValue(answer.registered));
  }
  Edit([&](base::DictValue& answers) {
    DropOld(answers, now);
    // Full: the one asked longest ago makes room.
    while (answers.size() >= kMaxAnswers && !answers.contains(domain)) {
      auto oldest = answers.begin();
      base::Time oldest_time = base::Time::Max();
      for (auto it = answers.begin(); it != answers.end(); ++it) {
        const base::Time asked =
            base::ValueToTime(it->second.GetDict().Find(kAsked))
                .value_or(base::Time());
        if (asked < oldest_time) {
          oldest = it;
          oldest_time = asked;
        }
      }
      answers.erase(oldest);
    }
    answers.Set(domain, std::move(entry));
  });
}

void RegistryAnswers::Forget(const std::string& domain) {
  ++epoch_;
  if (All().contains(domain)) {
    Edit([&](base::DictValue& answers) { answers.Remove(domain); });
  }
}

void RegistryAnswers::ForgetAll() {
  ++epoch_;
  if (!All().empty()) {
    Edit([](base::DictValue& answers) { answers.clear(); });
  }
}

const base::DictValue& RegistryAnswers::All() const {
  return in_memory_ ? memory_
                    : user_prefs::UserPrefs::Get(context_)->GetDict(
                          prefs::kPassportRegistryDates);
}

void RegistryAnswers::Edit(base::FunctionRef<void(base::DictValue&)> edit) {
  if (in_memory_) {
    edit(memory_);
    return;
  }
  ScopedDictPrefUpdate update(user_prefs::UserPrefs::Get(context_),
                              prefs::kPassportRegistryDates);
  edit(*update);
}

void RegistryAnswers::OnHistoryDeletions(
    history::HistoryService* history_service,
    const history::DeletionInfo& deletion_info) {
  // History running out by age is nobody's choice, and entries here run out
  // sooner. Everything else empties the list, whatever it was about.
  if (!deletion_info.is_from_expiration()) {
    ForgetAll();
  }
}

void RegistryAnswers::HistoryServiceBeingDeleted(
    history::HistoryService* history_service) {
  history_observation_.Reset();
}

}  // namespace boring::passport

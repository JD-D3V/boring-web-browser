// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SEARCH_SEARCH_BANGS_H_
#define COMPONENTS_BORING_SEARCH_SEARCH_BANGS_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace boring {

// Pure C++20 local zero-telemetry omnibox search bangs (!w, !gh, !mdn, etc.)
// and custom user bang store (<Profile>/Boring Search Bangs).
//
// Design guarantees:
//   - 100% local offline URL expansion; never contacts any third-party
//     redirector service.
//   - Strict HTTPS-only template validation rejecting http://, javascript:,
//     data:, file:, embedded credentials (@), control/whitespace chars,
//     private/loopback/link-local IPv4, non-Global-Unicast IPv6, and
//     oversized templates.
//   - RFC 3986 percent-encoding of query parameters on single-pass template
//     expansion with strict output length bounds.
//   - Atomic disk persistence (<Profile>/Boring Search Bangs) with
//     `.corrupt.bak` quarantine and strict OTR read-only guarantees (zero
//     disk writes in Off-The-Record mode).
//   - Zero //chrome/, //content/, or //base/ dependencies so standalone probes
//     and libFuzzer targets compile and execute the exact production code.

inline constexpr uint32_t kSearchBangsSchemaVersion = 1u;
inline constexpr std::string_view kCustomBangsFileName = "Boring Search Bangs";
inline constexpr size_t kMaxCustomBangs = 100u;
inline constexpr size_t kMaxBangTriggerLength = 24u;
inline constexpr size_t kMaxBangNameLength = 80u;
inline constexpr size_t kMaxBangCategoryLength = 40u;
inline constexpr size_t kMaxBangTemplateLength = 1024u;
inline constexpr size_t kMaxBangQueryLength = 2048u;
inline constexpr size_t kMaxExpandedUrlLength = 8192u;
inline constexpr size_t kMaxCustomBangsFileBytes = 256u * 1024u;
inline constexpr size_t kDefaultMaxPrefixSuggestions = 8u;

struct SearchBang {
  SearchBang();
  SearchBang(const SearchBang&);
  SearchBang& operator=(const SearchBang&);
  SearchBang(SearchBang&&) noexcept;
  SearchBang& operator=(SearchBang&&) noexcept;
  ~SearchBang();

  bool operator==(const SearchBang& other) const = default;

  // Lowercase trigger without the leading '!' (e.g., "w", "gh", "mdn").
  std::string trigger;
  // Human-readable engine display name (e.g., "Wikipedia", "GitHub").
  std::string name;
  // Validated HTTPS URL template containing {searchTerms} or %s.
  std::string url_template;
  // Canonical lowercase host extracted from url_template (e.g., "github.com").
  std::string host;
  // Short UI category label (e.g., "Reference", "Code", "Custom").
  std::string category;
  // True when defined by the user in <Profile>/Boring Search Bangs.
  bool is_custom = false;
};

enum class BangTemplateError {
  kOk = 0,
  kEmpty,
  kTooLong,
  kControlOrWhitespace,
  kInvalidScheme,
  kMissingPlaceholder,
  kPlaceholderInHost,
  kEmbeddedCredentials,
  kInvalidHost,
  kInvalidPort,
  kPrivateOrLoopbackHost,
  kNonGlobalUnicastIpv6,
};

struct BangTemplateValidation {
  BangTemplateError error = BangTemplateError::kOk;
  std::string normalized_template;
  std::string host;

  bool ok() const { return error == BangTemplateError::kOk; }
};

enum class BangInputKind {
  kNone = 0,
  kPrefix,
  kQuery,
};

struct ParsedBangInput {
  BangInputKind kind = BangInputKind::kNone;
  // Normalized lowercase trigger or trigger prefix (without leading '!').
  std::string trigger;
  // Trimmed search query when kind == kQuery; empty otherwise.
  std::string query;
  // True when input was "!<trigger> " with trailing space and empty query.
  bool has_trailing_space = false;
};

struct BangExpansionResult {
  bool ok = false;
  SearchBang bang;
  std::string query;
  std::string expanded_url;
};

enum class BangAddStatus {
  kOk = 0,
  kInvalidTrigger,
  kInvalidName,
  kInvalidTemplate,
  kCapacityExceeded,
};

enum class BangStoreParseStatus {
  kOk = 0,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kCorrupt,
};

enum class BangStoreIoStatus {
  kOk = 0,
  kNotFound,
  kRecoveredPartial,
  kNewerSchemaVersion,
  kCorrupt,
  kReadOnlyRejected,
  kIoError,
};

struct BangStoreSaveOptions {
  // When true (Incognito / Guest), SaveCustomBangsFile strictly refuses all
  // disk writes and returns kReadOnlyRejected.
  bool is_off_the_record = false;
  // When false (after loading a newer schema version), refuses to clobber
  // the file on disk and returns kNewerSchemaVersion.
  bool can_safely_overwrite = true;
};

struct BangStoreLoadOptions {
  // When true (Incognito / Guest), LoadCustomBangsFile is strictly read-only
  // and never creates .corrupt.bak files or modifies disk.
  bool is_off_the_record = false;
  // When true (and !is_off_the_record), copies corrupt or partially damaged
  // files to `<path>.corrupt.bak` before returning recovered state.
  bool quarantine_corrupt_file = true;
};

// In-memory store of validated custom user search bangs (capped at
// kMaxCustomBangs = 100, deterministically ordered by lowercase trigger).
class CustomBangStore {
 public:
  CustomBangStore();
  CustomBangStore(const CustomBangStore&);
  CustomBangStore& operator=(const CustomBangStore&);
  CustomBangStore(CustomBangStore&&) noexcept;
  CustomBangStore& operator=(CustomBangStore&&) noexcept;
  ~CustomBangStore();

  bool operator==(const CustomBangStore& other) const = default;

  size_t size() const { return bangs_.size(); }
  bool empty() const { return bangs_.empty(); }
  const std::vector<SearchBang>& bangs() const { return bangs_; }

  // Adds a new custom bang or updates an existing custom bang with the same
  // normalized trigger. Validates trigger, display name, and HTTPS template.
  BangAddStatus AddOrUpdate(std::string_view trigger,
                            std::string_view name,
                            std::string_view url_template,
                            std::string_view category = "Custom");

  bool Remove(std::string_view trigger);
  void Clear();

  std::optional<SearchBang> Find(std::string_view trigger) const;

 private:
  std::vector<SearchBang> bangs_;
};

struct BangStoreParseResult {
  BangStoreParseStatus status = BangStoreParseStatus::kOk;
  CustomBangStore store;
  uint64_t parsed_schema_version = kSearchBangsSchemaVersion;
  size_t dropped_entries = 0u;

  bool ok() const { return status == BangStoreParseStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != BangStoreParseStatus::kNewerSchemaVersion;
  }
};

struct BangStoreLoadResult {
  BangStoreIoStatus status = BangStoreIoStatus::kOk;
  CustomBangStore store;
  uint64_t parsed_schema_version = kSearchBangsSchemaVersion;
  size_t dropped_entries = 0u;
  // Populated when a damaged file was copied to `<path>.corrupt.bak`.
  std::string backup_path;

  bool ok() const { return status == BangStoreIoStatus::kOk; }
  bool can_safely_overwrite() const {
    return status != BangStoreIoStatus::kNewerSchemaVersion &&
           status != BangStoreIoStatus::kIoError &&
           status != BangStoreIoStatus::kReadOnlyRejected;
  }
};

// Normalizes a raw bang trigger by trimming ASCII whitespace, removing a
// single optional leading '!', and lowercasing ASCII letters.
std::string NormalizeBangTrigger(std::string_view raw_trigger);

// True if `trigger` (after NormalizeBangTrigger) is 1..24 chars, starts with
// ASCII [a-z0-9], and contains only [a-z0-9_-].
bool IsValidBangTrigger(std::string_view trigger);

// Strictly validates a bang URL template:
//   - Non-empty and <= kMaxBangTemplateLength (1024 bytes)
//   - Printable ASCII only (no whitespace, control chars, NUL, backslash,
//     quotes, angle brackets, or backticks)
//   - Strictly https:// scheme (rejects http://, javascript:, data:, file:,
//     etc.)
//   - Must contain {searchTerms} or %s strictly after the authority/host
//   - Rejects embedded credentials (@), invalid ports, localhost / *.localhost
//     / *.local / *.internal, private/loopback/link-local/reserved IPv4
//     (including octal/hex/integer shorthand), and non-Global-Unicast IPv6.
BangTemplateValidation ValidateBangTemplate(std::string_view url_template);

// RFC 3986 percent-encoder (Section 2.3 unreserved chars A-Z, a-z, 0-9, '-',
// '.', '_', '~' pass through unchanged; all other bytes encode as %XX using
// uppercase hex digits).
std::string PercentEncodeRfc3986(std::string_view text);

// Parses raw omnibox input for leading !bang syntax:
//   - "!" / "!g" / "!gh" / "!gh " -> BangInputKind::kPrefix
//   - "!gh chromium omnibox"      -> BangInputKind::kQuery
//   - anything else               -> BangInputKind::kNone
ParsedBangInput ParseBangInput(std::string_view input);

// Returns the curated offline HTTPS bang catalog (~25 high-utility bangs).
std::vector<SearchBang> GetCuratedSearchBangs();
size_t GetCuratedSearchBangCount();

// Looks up a bang by trigger (with or without leading '!'). Custom bangs in
// `custom_store` take precedence over curated bangs with the same trigger.
std::optional<SearchBang> FindSearchBang(
    std::string_view trigger,
    const CustomBangStore* custom_store = nullptr);

// Expands `trigger` + `query` into a validated HTTPS destination URL using
// RFC 3986 percent-encoding. Returns ok == false if the trigger is unknown,
// the query is empty after trimming, or the expanded URL exceeds bounds.
BangExpansionResult ExpandBangQuery(
    std::string_view trigger,
    std::string_view query,
    const CustomBangStore* custom_store = nullptr);

// Convenience wrapper combining ParseBangInput + ExpandBangQuery for omnibox
// input like "!w quantum computing".
BangExpansionResult ExpandBangInput(
    std::string_view input,
    const CustomBangStore* custom_store = nullptr);

// Returns up to `max_results` matching bangs for instant '!' discovery
// (e.g., "!", "!g", "!md", "!gh "). Custom bangs override curated bangs with
// identical triggers and are never duplicated.
std::vector<SearchBang> MatchBangPrefix(
    std::string_view input,
    const CustomBangStore* custom_store = nullptr,
    size_t max_results = kDefaultMaxPrefixSuggestions);

// Returns `<profile_dir>/Boring Search Bangs` encoded as UTF-8.
std::string CustomBangsPathUtf8(std::string_view profile_dir_utf8);

// Canonical deterministic UTF-8 JSON serializer for CustomBangStore.
std::string SerializeCustomBangs(const CustomBangStore& store);

// Bounded, exception-free JSON parser for CustomBangStore payloads.
BangStoreParseResult ParseCustomBangsJson(std::string_view json);

// Atomically persists `store` to `file_path_utf8` using flush + atomic rename.
// Strictly refuses writes when options.is_off_the_record is true.
BangStoreIoStatus SaveCustomBangsFile(
    std::string_view file_path_utf8,
    const CustomBangStore& store,
    const BangStoreSaveOptions& options = {});

// Loads `file_path_utf8` into a validated CustomBangStore, optionally
// quarantining corrupt/partial files to `<path>.corrupt.bak` when not OTR.
BangStoreLoadResult LoadCustomBangsFile(
    std::string_view file_path_utf8,
    const BangStoreLoadOptions& options = {});

}  // namespace boring

#endif  // COMPONENTS_BORING_SEARCH_SEARCH_BANGS_H_

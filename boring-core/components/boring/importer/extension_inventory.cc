// Copyright 2026 boring. BSD style license.

#include "components/boring/importer/extension_inventory.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "components/boring/importer/chromium_profile_rules.h"
#include "components/boring/importer/firefox_profile_discovery.h"

#if !defined(BORING_IMPORTER_STANDALONE)
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/threading/scoped_blocking_call.h"
#include "components/boring/importer/chromium_profiles.h"
#include "components/user_data_importer/common/importer_data_types.h"
#endif

namespace boring {

namespace {

constexpr size_t kMaxJsonNestingDepth = 20;
constexpr size_t kMaxExtensionNameLength = 128;

// Boring Browser's own bundled Chromium Web Store helper extension ID and
// Chrome's built-in Web Store app ID; never surface either as a third-party
// migration suggestion.
constexpr std::string_view kBundledWebStoreExtensionId =
    "ocaahdebbfolfmndjeplogmgcagdmblk";
constexpr std::string_view kChromeBuiltinWebStoreAppId =
    "ahfgeienlihckogmohjhadlkjgocpleb";

// Explicit user-click Chrome Web Store detail prefix (never fetched
// automatically; only opened when the user clicks an item link).
constexpr std::string_view kChromeWebStoreDetailPrefix =
    "https://chromewebstore.google.com/detail/";

struct BuiltInCapabilityRule {
  const char* id_or_empty;
  const char* lower_name_or_empty;
  const char* note;
};

constexpr BuiltInCapabilityRule kBuiltInRules[] = {
    {"cjpalhdlnbpafiamejdnhcphjbkeiagm", "ublock origin",
     "Already built into Boring Browser ad and tracker blocking."},
    {"ddkjiahejlhfcafbddmgiahcphecmpfh", "ublock origin lite",
     "Already built into Boring Browser ad and tracker blocking."},
    {"ublock0@raymondhill.net", nullptr,
     "Already built into Boring Browser ad and tracker blocking."},
    {"pkehgijcmpdhfbdbbnkijodmdjhbjlgp", "privacy badger",
     "Already built into Boring Browser tracker protection."},
    {"jid1-mnnxcxisbpnsxq@jetpack", nullptr,
     "Already built into Boring Browser tracker protection."},
    {"fhcgjolkccmbidfldomjliifgaodjagh", "cookie autodelete",
     "Already built into Boring Browser ephemeral site storage."},
    {"cookieautodelete@kennydo.com", nullptr,
     "Already built into Boring Browser ephemeral site storage."},
    {"eimadpbcbfnmbkopoojfekhnkhdbieeh", "dark reader",
     "Already covered by Boring Browser dark appearance and Reader view."},
    {"addon@darkreader.org", nullptr,
     "Already covered by Boring Browser dark appearance and Reader view."},
};

struct FirefoxToCwsMapping {
  const char* firefox_id_lower;
  const char* cws_id;
};

// Curated well-known cross-browser Firefox add-on IDs mapped to their verified
// 32-character Chrome Web Store IDs (all validated through
// IsValidChromeWebStoreId before emitting links).
constexpr FirefoxToCwsMapping kKnownFirefoxToCws[] = {
    {"{446900e4-71c2-419f-a6a7-df9c091e268b}",
     "nngceckbapebfimnlniiiahkandclblb"},  // Bitwarden
    {"{d634138d-c276-4fc8-924b-40a0ea21d284}",
     "aeblfdkhhhdcdjpifhhbdiojplfjncoa"},  // 1Password
    {"keepassxc-browser@keepassxc.org",
     "oboonakemofpalcgghocfoadofidjkkk"},  // KeePassXC-Browser
    {"78272b6fa58f4a1abaac99321d503a20@proton.me",
     "ghmbeldphafepmbegfdlkpapadhbakde"},  // Proton Pass
    {"sponsorblocker@ajay.app",
     "mnjggcdmjocbbbhaepdhchncahnbgone"},  // SponsorBlock
    {"{7a7a4a92-a2a0-41d1-9fd7-1e92480d612d}",
     "clngdbkpkpeebahjckkjfobafhncgmne"},  // Stylus
};

std::string ToLowerAscii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (unsigned char c : input) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string CleanDisplayText(std::string_view raw,
                             std::string_view fallback = {}) {
  std::string cleaned = CleanProfileLabel(raw, fallback);
  if (cleaned.size() > kMaxExtensionNameLength) {
    cleaned.resize(kMaxExtensionNameLength);
  }
  return cleaned;
}

std::string LookupFirefoxCwsId(std::string_view firefox_id) {
  const std::string lower = ToLowerAscii(firefox_id);
  for (const FirefoxToCwsMapping& entry : kKnownFirefoxToCws) {
    if (lower == entry.firefox_id_lower &&
        IsValidChromeWebStoreId(entry.cws_id)) {
      return entry.cws_id;
    }
  }
  return std::string();
}

// ---------------------------------------------------------------------------
// Minimal bounded pure-C++20 JSON parser so both Chromium and standalone C++20
// unit tests run the exact same production parser on Preferences / extensions.
// ---------------------------------------------------------------------------

struct JsonValue;
using JsonArray = std::vector<JsonValue>;
using JsonObject = std::map<std::string, JsonValue, std::less<>>;

struct JsonValue {
  std::variant<std::monostate, bool, int64_t, double, std::string, JsonArray,
               JsonObject>
      data;

  bool is_bool() const { return std::holds_alternative<bool>(data); }
  bool is_int() const { return std::holds_alternative<int64_t>(data); }
  bool is_string() const { return std::holds_alternative<std::string>(data); }
  bool is_array() const { return std::holds_alternative<JsonArray>(data); }
  bool is_object() const { return std::holds_alternative<JsonObject>(data); }

  bool as_bool() const { return std::get<bool>(data); }
  int64_t as_int() const { return std::get<int64_t>(data); }
  const std::string& as_string() const { return std::get<std::string>(data); }
  const JsonArray& as_array() const { return std::get<JsonArray>(data); }
  const JsonObject& as_object() const { return std::get<JsonObject>(data); }

  const JsonValue* Find(std::string_view key) const {
    if (!is_object()) {
      return nullptr;
    }
    const JsonObject& obj = as_object();
    const auto it = obj.find(key);
    return it == obj.end() ? nullptr : &it->second;
  }

  std::optional<std::string_view> FindString(std::string_view key) const {
    const JsonValue* v = Find(key);
    if (v && v->is_string()) {
      return std::string_view(v->as_string());
    }
    return std::nullopt;
  }

  std::optional<int64_t> FindInt(std::string_view key) const {
    const JsonValue* v = Find(key);
    if (v && v->is_int()) {
      return v->as_int();
    }
    return std::nullopt;
  }

  std::optional<bool> FindBool(std::string_view key) const {
    const JsonValue* v = Find(key);
    if (v && v->is_bool()) {
      return v->as_bool();
    }
    return std::nullopt;
  }
};

class BoundedJsonParser {
 public:
  explicit BoundedJsonParser(std::string_view input) : input_(input) {}

  std::optional<JsonValue> Parse() {
    SkipWhitespace();
    std::optional<JsonValue> root = ParseValue(0);
    if (!root) {
      return std::nullopt;
    }
    SkipWhitespace();
    if (pos_ != input_.size()) {
      return std::nullopt;
    }
    return root;
  }

 private:
  void SkipWhitespace() {
    while (pos_ < input_.size()) {
      const char c = input_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  static void AppendUtf8(uint32_t cp, std::string* out) {
    if (cp <= 0x7Fu) {
      out->push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
      out->push_back(static_cast<char>(0xC0u | (cp >> 6)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
      out->push_back(static_cast<char>(0xE0u | (cp >> 12)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
      out->push_back(static_cast<char>(0xF0u | (cp >> 18)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
      out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }

  bool ParseHex4(uint16_t* out) {
    if (pos_ + 4 > input_.size()) {
      return false;
    }
    uint16_t val = 0;
    for (size_t i = 0; i < 4; ++i) {
      const char c = input_[pos_++];
      uint16_t digit = 0;
      if (c >= '0' && c <= '9') {
        digit = static_cast<uint16_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        digit = static_cast<uint16_t>(10 + (c - 'a'));
      } else if (c >= 'A' && c <= 'F') {
        digit = static_cast<uint16_t>(10 + (c - 'A'));
      } else {
        return false;
      }
      val = static_cast<uint16_t>((val << 4) | digit);
    }
    *out = val;
    return true;
  }

  std::optional<std::string> ParseString() {
    if (pos_ >= input_.size() || input_[pos_] != '"') {
      return std::nullopt;
    }
    ++pos_;
    std::string out;
    while (pos_ < input_.size()) {
      const unsigned char c = static_cast<unsigned char>(input_[pos_++]);
      if (c == '"') {
        return out;
      }
      if (c < 0x20u) {
        return std::nullopt;
      }
      if (c == '\\') {
        if (pos_ >= input_.size()) {
          return std::nullopt;
        }
        const char esc = input_[pos_++];
        switch (esc) {
          case '"':
          case '\\':
          case '/':
            out.push_back(esc);
            break;
          case 'b':
            out.push_back('\b');
            break;
          case 'f':
            out.push_back('\f');
            break;
          case 'n':
            out.push_back('\n');
            break;
          case 'r':
            out.push_back('\r');
            break;
          case 't':
            out.push_back('\t');
            break;
          case 'u': {
            uint16_t unit = 0;
            if (!ParseHex4(&unit)) {
              return std::nullopt;
            }
            uint32_t cp = unit;
            if (unit >= 0xD800u && unit <= 0xDBFFu) {
              if (pos_ + 2 <= input_.size() && input_[pos_] == '\\' &&
                  input_[pos_ + 1] == 'u') {
                pos_ += 2;
                uint16_t low = 0;
                if (!ParseHex4(&low) || low < 0xDC00u || low > 0xDFFFu) {
                  return std::nullopt;
                }
                cp = 0x10000u +
                     ((static_cast<uint32_t>(unit - 0xD800u) << 10) |
                      static_cast<uint32_t>(low - 0xDC00u));
              }
            }
            AppendUtf8(cp, &out);
            break;
          }
          default:
            return std::nullopt;
        }
      } else {
        out.push_back(static_cast<char>(c));
      }
    }
    return std::nullopt;
  }

  std::optional<JsonValue> ParseNumber() {
    const size_t start = pos_;
    bool is_float = false;
    bool negative = false;
    if (pos_ < input_.size() && input_[pos_] == '-') {
      negative = true;
      ++pos_;
    }
    if (pos_ >= input_.size() || !std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
      return std::nullopt;
    }
    uint64_t mag = 0;
    bool overflow = false;
    if (input_[pos_] == '0') {
      ++pos_;
    } else {
      while (pos_ < input_.size() &&
             std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
        const uint64_t digit = static_cast<uint64_t>(input_[pos_] - '0');
        if (mag > (UINT64_MAX - digit) / 10) {
          overflow = true;
        } else {
          mag = mag * 10 + digit;
        }
        ++pos_;
      }
    }
    if (pos_ < input_.size() && input_[pos_] == '.') {
      is_float = true;
      ++pos_;
      if (pos_ >= input_.size() ||
          !std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
        return std::nullopt;
      }
      while (pos_ < input_.size() &&
             std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
        ++pos_;
      }
    }
    if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
      is_float = true;
      ++pos_;
      if (pos_ < input_.size() &&
          (input_[pos_] == '+' || input_[pos_] == '-')) {
        ++pos_;
      }
      if (pos_ >= input_.size() ||
          !std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
        return std::nullopt;
      }
      while (pos_ < input_.size() &&
             std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
        ++pos_;
      }
    }
    JsonValue val;
    if (is_float || overflow || mag > static_cast<uint64_t>(INT64_MAX)) {
      val.data = 0.0;
      (void)start;
    } else {
      val.data = negative ? -static_cast<int64_t>(mag)
                          : static_cast<int64_t>(mag);
    }
    return val;
  }

  std::optional<JsonValue> ParseValue(size_t depth) {
    if (depth > kMaxJsonNestingDepth) {
      return std::nullopt;
    }
    SkipWhitespace();
    if (pos_ >= input_.size()) {
      return std::nullopt;
    }
    const char c = input_[pos_];
    if (c == '"') {
      std::optional<std::string> s = ParseString();
      if (!s) {
        return std::nullopt;
      }
      JsonValue v;
      v.data = std::move(*s);
      return v;
    }
    if (c == '{') {
      ++pos_;
      JsonObject obj;
      SkipWhitespace();
      if (pos_ < input_.size() && input_[pos_] == '}') {
        ++pos_;
        JsonValue v;
        v.data = std::move(obj);
        return v;
      }
      while (pos_ < input_.size()) {
        SkipWhitespace();
        std::optional<std::string> key = ParseString();
        if (!key) {
          return std::nullopt;
        }
        SkipWhitespace();
        if (pos_ >= input_.size() || input_[pos_] != ':') {
          return std::nullopt;
        }
        ++pos_;
        std::optional<JsonValue> value = ParseValue(depth + 1);
        if (!value) {
          return std::nullopt;
        }
        obj.insert_or_assign(std::move(*key), std::move(*value));
        SkipWhitespace();
        if (pos_ < input_.size() && input_[pos_] == ',') {
          ++pos_;
          continue;
        }
        if (pos_ < input_.size() && input_[pos_] == '}') {
          ++pos_;
          JsonValue v;
          v.data = std::move(obj);
          return v;
        }
        return std::nullopt;
      }
      return std::nullopt;
    }
    if (c == '[') {
      ++pos_;
      JsonArray arr;
      SkipWhitespace();
      if (pos_ < input_.size() && input_[pos_] == ']') {
        ++pos_;
        JsonValue v;
        v.data = std::move(arr);
        return v;
      }
      while (pos_ < input_.size()) {
        std::optional<JsonValue> item = ParseValue(depth + 1);
        if (!item) {
          return std::nullopt;
        }
        arr.push_back(std::move(*item));
        SkipWhitespace();
        if (pos_ < input_.size() && input_[pos_] == ',') {
          ++pos_;
          continue;
        }
        if (pos_ < input_.size() && input_[pos_] == ']') {
          ++pos_;
          JsonValue v;
          v.data = std::move(arr);
          return v;
        }
        return std::nullopt;
      }
      return std::nullopt;
    }
    if (c == 't' && input_.substr(pos_, 4) == "true") {
      pos_ += 4;
      JsonValue v;
      v.data = true;
      return v;
    }
    if (c == 'f' && input_.substr(pos_, 5) == "false") {
      pos_ += 5;
      JsonValue v;
      v.data = false;
      return v;
    }
    if (c == 'n' && input_.substr(pos_, 4) == "null") {
      pos_ += 4;
      return JsonValue{};
    }
    if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
      return ParseNumber();
    }
    return std::nullopt;
  }

  std::string_view input_;
  size_t pos_ = 0;
};

bool IsSkippedFirefoxLocation(std::string_view location) {
  return location == "app-builtin" || location == "app-builtin-addons" ||
         location == "app-system-defaults" ||
         location == "app-system-addons" || location == "app-global";
}

bool IsChromiumInternalLocation(int64_t location) {
  // Chromium extensions::mojom::ManifestLocation:
  //   5 = kComponent, 10 = kExternalComponent
  return location == 5 || location == 10;
}

}  // namespace

const char* ExtensionDispositionToString(
    ExtensionMigrationDisposition disposition) {
  switch (disposition) {
    case ExtensionMigrationDisposition::kBuiltIn:
      return "built_in";
    case ExtensionMigrationDisposition::kChromeWebStoreLink:
      return "store_link";
    case ExtensionMigrationDisposition::kManualSearch:
      return "manual_search";
  }
  return "manual_search";
}

bool IsValidChromeWebStoreId(std::string_view id) {
  if (id.size() != kChromeWebStoreIdLength) {
    return false;
  }
  for (char c : id) {
    if (c < 'a' || c > 'p') {
      return false;
    }
  }
  return true;
}

std::string BuildChromeWebStoreUrl(std::string_view extension_id) {
  if (!IsValidChromeWebStoreId(extension_id)) {
    return std::string();
  }
  std::string url;
  url.reserve(kChromeWebStoreDetailPrefix.size() + extension_id.size());
  url.append(kChromeWebStoreDetailPrefix);
  url.append(extension_id);
  return url;
}

std::optional<std::string> MatchBuiltInCapability(
    std::string_view extension_id,
    std::string_view extension_name) {
  const std::string lower_id = ToLowerAscii(extension_id);
  const std::string lower_name = ToLowerAscii(CleanDisplayText(extension_name));
  for (const BuiltInCapabilityRule& rule : kBuiltInRules) {
    if (rule.id_or_empty && !lower_id.empty() &&
        lower_id == rule.id_or_empty) {
      return std::string(rule.note);
    }
    if (rule.lower_name_or_empty && !lower_name.empty() &&
        lower_name == rule.lower_name_or_empty) {
      return std::string(rule.note);
    }
  }
  return std::nullopt;
}

std::vector<InstalledExtensionRecord> ParseChromiumPreferencesExtensions(
    std::string_view preferences_json,
    std::string_view browser_name,
    std::string_view profile_label) {
  std::vector<InstalledExtensionRecord> out;
  if (preferences_json.empty() ||
      preferences_json.size() > kMaxExtensionJsonBytes) {
    return out;
  }

  BoundedJsonParser parser(preferences_json);
  const std::optional<JsonValue> root = parser.Parse();
  if (!root || !root->is_object()) {
    return out;
  }
  const JsonValue* extensions_obj = root->Find("extensions");
  const JsonValue* settings_obj =
      extensions_obj ? extensions_obj->Find("settings") : nullptr;
  if (!settings_obj || !settings_obj->is_object()) {
    return out;
  }

  const std::string clean_browser = CleanDisplayText(browser_name);
  const std::string clean_profile = CleanDisplayText(profile_label);

  for (const auto& [ext_id, entry] : settings_obj->as_object()) {
    if (out.size() >= kMaxExtensionInventoryItems) {
      break;
    }
    if (!entry.is_object() || !IsValidChromeWebStoreId(ext_id) ||
        ext_id == kBundledWebStoreExtensionId ||
        ext_id == kChromeBuiltinWebStoreAppId) {
      continue;
    }
    if (const std::optional<int64_t> state = entry.FindInt("state");
        state && *state == 0) {
      continue;
    }
    if (const std::optional<int64_t> loc = entry.FindInt("location");
        loc && IsChromiumInternalLocation(*loc)) {
      continue;
    }
    if (entry.FindBool("was_installed_by_default").value_or(false)) {
      continue;
    }
    const JsonValue* manifest = entry.Find("manifest");
    if (!manifest || !manifest->is_object()) {
      continue;
    }
    // Skip themes (manifest.theme) and legacy hosted apps without extension UX.
    if (manifest->Find("theme") != nullptr) {
      continue;
    }
    const std::optional<std::string_view> raw_name =
        manifest->FindString("name");
    if (!raw_name || raw_name->empty()) {
      continue;
    }
    std::string display_name = CleanDisplayText(*raw_name);
    if (display_name.empty()) {
      continue;
    }
    if (display_name.rfind("__MSG_", 0) == 0) {
      // Localized placeholder without resolved locale bundle: fall back to a
      // concise readable label referencing the validated ID prefix.
      display_name = "Extension " + ext_id.substr(0, 8);
    }

    InstalledExtensionRecord record;
    record.id = ext_id;
    record.name = std::move(display_name);
    record.browser_name = clean_browser;
    record.profile_label = clean_profile;
    record.from_firefox = false;

    if (std::optional<std::string> built_in =
            MatchBuiltInCapability(record.id, record.name)) {
      record.disposition = ExtensionMigrationDisposition::kBuiltIn;
      record.built_in_note = std::move(*built_in);
    } else {
      record.store_url = BuildChromeWebStoreUrl(record.id);
      record.disposition = record.store_url.empty()
                               ? ExtensionMigrationDisposition::kManualSearch
                               : ExtensionMigrationDisposition::kChromeWebStoreLink;
    }
    out.push_back(std::move(record));
  }
  return out;
}

std::vector<InstalledExtensionRecord> ParseFirefoxExtensionsJson(
    std::string_view extensions_json,
    std::string_view profile_label) {
  std::vector<InstalledExtensionRecord> out;
  if (extensions_json.empty() ||
      extensions_json.size() > kMaxExtensionJsonBytes) {
    return out;
  }

  BoundedJsonParser parser(extensions_json);
  const std::optional<JsonValue> root = parser.Parse();
  if (!root || !root->is_object()) {
    return out;
  }
  const JsonValue* addons = root->Find("addons");
  if (!addons || !addons->is_array()) {
    return out;
  }

  const std::string clean_profile = CleanDisplayText(profile_label);

  for (const JsonValue& addon : addons->as_array()) {
    if (out.size() >= kMaxExtensionInventoryItems) {
      break;
    }
    if (!addon.is_object()) {
      continue;
    }
    const std::optional<std::string_view> type = addon.FindString("type");
    if (!type || *type != "extension") {
      continue;
    }
    if (addon.FindBool("hidden").value_or(false)) {
      continue;
    }
    if (const std::optional<bool> active = addon.FindBool("active");
        active && !*active) {
      continue;
    }
    if (const std::optional<std::string_view> loc =
            addon.FindString("location");
        loc && IsSkippedFirefoxLocation(*loc)) {
      continue;
    }

    const std::optional<std::string_view> raw_id = addon.FindString("id");
    if (!raw_id || raw_id->empty()) {
      continue;
    }
    const std::string clean_id = CleanDisplayText(*raw_id);
    if (clean_id.empty()) {
      continue;
    }

    std::string_view raw_name;
    if (const JsonValue* locale = addon.Find("defaultLocale");
        locale && locale->is_object()) {
      if (const std::optional<std::string_view> n = locale->FindString("name")) {
        raw_name = *n;
      }
    }
    if (raw_name.empty()) {
      if (const std::optional<std::string_view> n = addon.FindString("name")) {
        raw_name = *n;
      }
    }
    const std::string display_name = CleanDisplayText(raw_name, clean_id);
    if (display_name.empty()) {
      continue;
    }

    InstalledExtensionRecord record;
    record.id = clean_id;
    record.name = display_name;
    record.browser_name = "Mozilla Firefox";
    record.profile_label = clean_profile;
    record.from_firefox = true;

    if (std::optional<std::string> built_in =
            MatchBuiltInCapability(record.id, record.name)) {
      record.disposition = ExtensionMigrationDisposition::kBuiltIn;
      record.built_in_note = std::move(*built_in);
    } else {
      const std::string mapped_cws = LookupFirefoxCwsId(record.id);
      if (!mapped_cws.empty()) {
        record.store_url = BuildChromeWebStoreUrl(mapped_cws);
        record.disposition =
            record.store_url.empty()
                ? ExtensionMigrationDisposition::kManualSearch
                : ExtensionMigrationDisposition::kChromeWebStoreLink;
      } else {
        record.disposition = ExtensionMigrationDisposition::kManualSearch;
      }
    }
    out.push_back(std::move(record));
  }
  return out;
}

std::vector<InstalledExtensionRecord> DeduplicateExtensionInventory(
    std::vector<InstalledExtensionRecord> records) {
  std::vector<InstalledExtensionRecord> deduped;
  std::set<std::string> seen_keys;

  for (InstalledExtensionRecord& record : records) {
    if (deduped.size() >= kMaxExtensionInventoryItems) {
      break;
    }
    // Deduplicate identical extensions across profiles/browsers by validated
    // store URL, or by built-in note + lowercase name, or by lowercase ID.
    std::string key;
    if (record.disposition == ExtensionMigrationDisposition::kBuiltIn) {
      key = "builtin:" + ToLowerAscii(record.name);
    } else if (!record.store_url.empty()) {
      key = "url:" + record.store_url;
    } else {
      key = "id:" + ToLowerAscii(record.id);
    }
    if (!seen_keys.insert(key).second) {
      continue;
    }
    deduped.push_back(std::move(record));
  }

  std::stable_sort(
      deduped.begin(), deduped.end(),
      [](const InstalledExtensionRecord& a, const InstalledExtensionRecord& b) {
        auto rank = [](ExtensionMigrationDisposition d) {
          switch (d) {
            case ExtensionMigrationDisposition::kBuiltIn:
              return 0;
            case ExtensionMigrationDisposition::kChromeWebStoreLink:
              return 1;
            case ExtensionMigrationDisposition::kManualSearch:
              return 2;
          }
          return 2;
        };
        const int ra = rank(a.disposition);
        const int rb = rank(b.disposition);
        if (ra != rb) {
          return ra < rb;
        }
        return ToLowerAscii(a.name) < ToLowerAscii(b.name);
      });
  return deduped;
}

#if !defined(BORING_IMPORTER_STANDALONE)
std::vector<InstalledExtensionRecord> ScanInstalledBrowserExtensions() {
  base::ScopedBlockingCall scoped_blocking_call(FROM_HERE,
                                                base::BlockingType::MAY_BLOCK);
  std::vector<InstalledExtensionRecord> all;

  // 1. Read-only scan of Chromium-based browsers' Preferences files.
  std::vector<user_data_importer::SourceProfile> chromium_profiles;
  DetectChromiumProfiles(&chromium_profiles);
  for (const user_data_importer::SourceProfile& profile : chromium_profiles) {
    if (all.size() >= kMaxExtensionInventoryItems) {
      break;
    }
    const base::FilePath prefs_path =
        profile.source_path.Append(FILE_PATH_LITERAL("Preferences"));
    std::string prefs_json;
    if (!base::ReadFileToStringWithMaxSize(prefs_path, &prefs_json,
                                           kMaxExtensionJsonBytes)) {
      continue;
    }
    std::vector<InstalledExtensionRecord> found =
        ParseChromiumPreferencesExtensions(
            prefs_json, base::UTF16ToUTF8(profile.importer_name),
            base::UTF16ToUTF8(profile.profile));
    for (InstalledExtensionRecord& item : found) {
      all.push_back(std::move(item));
    }
  }

  // 2. Read-only scan of Windows Firefox (standard + MSIX Store)
  // extensions.json files.
  for (const FirefoxProfileCandidate& ff : DetectWindowsFirefoxProfiles()) {
    if (all.size() >= kMaxExtensionInventoryItems) {
      break;
    }
    if (!ff.has_extensions) {
      continue;
    }
    const base::FilePath ext_path =
        base::FilePath::FromUTF8Unsafe(ff.profile_path)
            .Append(FILE_PATH_LITERAL("extensions.json"));
    std::string ext_json;
    if (!base::ReadFileToStringWithMaxSize(ext_path, &ext_json,
                                           kMaxExtensionJsonBytes)) {
      continue;
    }
    std::vector<InstalledExtensionRecord> found =
        ParseFirefoxExtensionsJson(ext_json, ff.profile_name);
    for (InstalledExtensionRecord& item : found) {
      all.push_back(std::move(item));
    }
  }

  return DeduplicateExtensionInventory(std::move(all));
}
#endif

}  // namespace boring

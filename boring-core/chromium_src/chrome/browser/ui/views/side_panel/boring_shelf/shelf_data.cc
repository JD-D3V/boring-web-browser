// Copyright 2026 boring. BSD style license.

#include "chrome/browser/ui/views/side_panel/boring_shelf/shelf_data.h"

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <memory>
#include <utility>
#include <vector>

#include "base/files/file.h"
#include "base/files/file_util.h"
#include "base/i18n/case_conversion.h"
#include "base/i18n/time_formatting.h"
#include "base/path_service.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/values.h"
#include "build/build_config.h"
#include "chrome/app/vector_icons/vector_icons.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/ui/views/boring/boring_earlier_tabs_service.h"
#include "chrome/common/chrome_paths.h"
#include "chrome/common/pref_names.h"
#include "components/boring/downloads/archive_inspector.h"
#include "components/boring/downloads/binary_inspector.h"
#include "components/boring/downloads/download_hygiene.h"
#include "components/boring/newtab/newtab_ui.h"
#include "components/prefs/pref_service.h"
#include "components/url_formatter/elide_url.h"
#include "third_party/boringssl/src/include/openssl/sha.h"
#include "third_party/icu/source/common/unicode/unistr.h"
#include "third_party/icu/source/common/unicode/utf16.h"
#include "third_party/icu/source/i18n/unicode/datefmt.h"

namespace boring::shelf {

namespace {

constexpr size_t kMaxTitleLength = 200;

// The weekday as the locale writes it short ("Mon"), or an empty string.
std::u16string WeekdayName(base::Time then) {
  UErrorCode status = U_ZERO_ERROR;
  std::unique_ptr<icu::DateFormat> format(
      icu::DateFormat::createInstanceForSkeleton(icu::UnicodeString("EEE"),
                                                 status));
  if (U_FAILURE(status) || !format) {
    return std::u16string();
  }
  icu::UnicodeString out;
  format->format(then.InMillisecondsFSinceUnixEpoch(), out);
  return std::u16string(
      reinterpret_cast<const char16_t*>(out.getBuffer()),
      static_cast<size_t>(out.length()));
}

// What the new tab page puts in a pinned site's mark: the first character of
// its name, upper case, or "?" when there is no name. The page does it with
// (name || "?").charAt(0).toUpperCase(); this takes a whole character where
// a name starts with a surrogate pair.
std::u16string TileMark(const std::u16string& name) {
  if (name.empty()) {
    return u"?";
  }
  const size_t length =
      (name.size() > 1 && U16_IS_LEAD(name[0]) && U16_IS_TRAIL(name[1])) ? 2
                                                                         : 1;
  return base::i18n::ToUpper(std::u16string_view(name).substr(0, length));
}

bool EndsWithIgnoreCaseAscii(std::string_view text, std::string_view suffix) {
  if (text.size() < suffix.size()) {
    return false;
  }
  const size_t start = text.size() - suffix.size();
  for (size_t i = 0; i < suffix.size(); ++i) {
    char a = text[start + i];
    char b = suffix[i];
    if (a >= 'A' && a <= 'Z') {
      a = static_cast<char>(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
      b = static_cast<char>(b - 'A' + 'a');
    }
    if (a != b) {
      return false;
    }
  }
  return true;
}

bool IsZipFamilyPath(std::string_view name) {
  while (!name.empty()) {
    const unsigned char tail = static_cast<unsigned char>(name.back());
    if (tail == ' ' || tail == '\t' || tail == '\r' || tail == '\n' ||
        tail == '.') {
      name.remove_suffix(1);
    } else {
      break;
    }
  }
  return EndsWithIgnoreCaseAscii(name, ".zip") ||
         EndsWithIgnoreCaseAscii(name, ".zipx") ||
         EndsWithIgnoreCaseAscii(name, ".jar");
}

// Hardware-accelerated (SHA-NI via BoringSSL) streaming SHA-256 over a regular
// file bounded to `max_bytes`. Returns empty on error or oversize file.
std::string ComputeFileSha256BoringSsl(const std::filesystem::path& path,
                                       uint64_t max_bytes) {
  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    return {};
  }
  SHA256_CTX ctx;
  if (SHA256_Init(&ctx) != 1) {
    return {};
  }
  std::vector<uint8_t> chunk(65536u);
  uint64_t total_read = 0u;
  while (in.good()) {
    in.read(reinterpret_cast<char*>(chunk.data()),
            static_cast<std::streamsize>(chunk.size()));
    const std::streamsize got = in.gcount();
    if (got <= 0) {
      break;
    }
    const uint64_t got_u64 = static_cast<uint64_t>(got);
    if (got_u64 > max_bytes - total_read) {
      return {};
    }
    if (SHA256_Update(&ctx, chunk.data(), static_cast<size_t>(got)) != 1) {
      return {};
    }
    total_read += got_u64;
  }
  if (in.bad()) {
    return {};
  }
  std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
  if (SHA256_Final(digest.data(), &ctx) != 1) {
    return {};
  }
  return EncodeRawSha256Hex(std::string_view(
      reinterpret_cast<const char*>(digest.data()), digest.size()));
}

}  // namespace

DownloadSafetySnapshot::DownloadSafetySnapshot() = default;
DownloadSafetySnapshot::DownloadSafetySnapshot(const DownloadSafetySnapshot&) =
    default;
DownloadSafetySnapshot::DownloadSafetySnapshot(DownloadSafetySnapshot&&) =
    default;
DownloadSafetySnapshot& DownloadSafetySnapshot::operator=(
    const DownloadSafetySnapshot&) = default;
DownloadSafetySnapshot& DownloadSafetySnapshot::operator=(
    DownloadSafetySnapshot&&) = default;
DownloadSafetySnapshot::~DownloadSafetySnapshot() = default;

WorkspaceExportWriteResult::WorkspaceExportWriteResult() = default;
WorkspaceExportWriteResult::WorkspaceExportWriteResult(
    const WorkspaceExportWriteResult&) = default;
WorkspaceExportWriteResult::WorkspaceExportWriteResult(
    WorkspaceExportWriteResult&&) = default;
WorkspaceExportWriteResult& WorkspaceExportWriteResult::operator=(
    const WorkspaceExportWriteResult&) = default;
WorkspaceExportWriteResult& WorkspaceExportWriteResult::operator=(
    WorkspaceExportWriteResult&&) = default;
WorkspaceExportWriteResult::~WorkspaceExportWriteResult() = default;

WorkspaceImportFileResult::WorkspaceImportFileResult() = default;
WorkspaceImportFileResult::WorkspaceImportFileResult(
    const WorkspaceImportFileResult&) = default;
WorkspaceImportFileResult::WorkspaceImportFileResult(
    WorkspaceImportFileResult&&) = default;
WorkspaceImportFileResult& WorkspaceImportFileResult::operator=(
    const WorkspaceImportFileResult&) = default;
WorkspaceImportFileResult& WorkspaceImportFileResult::operator=(
    WorkspaceImportFileResult&&) = default;
WorkspaceImportFileResult::~WorkspaceImportFileResult() = default;

std::u16string ShelfTitle(std::u16string_view title, const GURL& url) {
  // A page controls its title, so it is flattened to one plain line: every
  // run of white space, new lines and tabs included, becomes one space, and
  // control characters go. Bidi marks are left to the label, which handles
  // direction the way the tab strip does.
  std::u16string text;
  text.reserve(title.size());
  for (char16_t c : title) {
    if (c < 0x20 || c == 0x7f) {
      text.push_back(u' ');
    } else {
      text.push_back(c);
    }
  }
  text = std::u16string(base::CollapseWhitespace(text, true));
  if (text.size() > kMaxTitleLength) {
    text.resize(kMaxTitleLength);
  }
  if (text.empty()) {
    text = url_formatter::FormatUrlForSecurityDisplay(
        url, url_formatter::SchemeDisplay::OMIT_HTTP_AND_HTTPS);
  }
  return text;
}

std::u16string TabCountText(size_t count) {
  return count == 1 ? u"1 tab"
                    : base::NumberToString16(count) + u" tabs";
}

std::u16string ShowAllText(size_t count) {
  return u"Show all " + base::NumberToString16(count);
}

std::u16string AgeText(base::Time now, base::Time then) {
  if (then.is_null()) {
    return std::u16string();
  }
  const base::Time today = now.LocalMidnight();
  if (then >= today) {
    return u"Today";
  }
  if (then >= today - base::Days(6)) {
    return WeekdayName(then);
  }
  return base::TimeFormatShortDate(then);
}

EarlierState GetEarlierState(Profile* profile) {
  // boring: item 16. The profile's Earlier list; off and empty for a private
  // or guest window, which have none.
  EarlierState state;
  boring::earlier::EarlierTabsService* service =
      boring::earlier::EarlierTabsService::Get(profile);
  if (!service) {
    return state;
  }
  state.enabled = service->IsEnabled();
  state.total = service->count();
  const base::Time now = base::Time::Now();
  for (const boring::earlier::EarlierEntry& entry : service->entries()) {
    if (state.newest.size() >= kMaxEarlierRows) {
      break;
    }
    ShelfItem item;
    item.title = ShelfTitle(entry.title, entry.url);
    item.meta = AgeText(now, entry.last_used);
    item.icon = &kBoringDocIcon;
    item.url = entry.url;
    item.kind = ShelfKind::kEarlier;
    item.id = entry.id;
    state.newest.push_back(std::move(item));
  }
  return state;
}

std::vector<ShelfItem> PinnedItems(Profile* profile) {
  std::vector<ShelfItem> items;
  const base::ListValue& list =
      profile->GetPrefs()->GetList(boring::kNewTabShortcutsPref);
  for (const base::Value& entry : list) {
    if (items.size() >= kMaxPinned) {
      break;
    }
    const base::DictValue* dict = entry.GetIfDict();
    if (!dict) {
      continue;
    }
    const std::string* url_text = dict->FindString("url");
    if (!url_text) {
      continue;
    }
    GURL url(*url_text);
    // The list is ours, but it is data in a file: only web addresses open.
    if (!url.is_valid() || !url.SchemeIsHTTPOrHTTPS()) {
      continue;
    }
    const std::string* title = dict->FindString("title");
    ShelfItem item;
    item.title =
        ShelfTitle(title ? base::UTF8ToUTF16(*title) : std::u16string(), url);
    item.icon = &kBoringLinkIcon;
    item.mark = TileMark(item.title);
    item.url = url;
    item.kind = ShelfKind::kPinned;
    items.push_back(std::move(item));
  }
  return items;
}

std::string EncodeRawSha256Hex(std::string_view raw_hash) {
  if (raw_hash.size() != 32u) {
    return {};
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64u);
  for (unsigned char b : raw_hash) {
    out.push_back(kHex[(b >> 4u) & 0x0Fu]);
    out.push_back(kHex[b & 0x0Fu]);
  }
  return out;
}

std::u16string FormatShortSha256(std::string_view sha256_hex) {
  if (sha256_hex.size() <= 16u) {
    return base::UTF8ToUTF16(sha256_hex);
  }
  std::string short_hex;
  short_hex.reserve(19u);
  short_hex.append(sha256_hex.substr(0u, 8u));
  short_hex.append("...");
  short_hex.append(sha256_hex.substr(sha256_hex.size() - 8u));
  return base::UTF8ToUTF16(short_hex);
}

std::u16string FormatMotwStatusLabel(DownloadMotwState state, int zone_id) {
  switch (state) {
    case DownloadMotwState::kProtectedInternetZone:
      return u"MotW: Internet zone (ZoneId=3)";
    case DownloadMotwState::kProtectedRestrictedZone:
      return u"MotW: Restricted zone (ZoneId=4)";
    case DownloadMotwState::kWeakOrMissing:
      if (zone_id >= 0 && zone_id < boring::downloads::kInternetZoneId) {
        return u"MotW: Weak zone (ZoneId=" +
               base::NumberToString16(zone_id) + u")";
      }
      return u"MotW: Missing or unverified";
    case DownloadMotwState::kNotApplicable:
      return u"MotW: Not applicable";
    case DownloadMotwState::kUnknown:
      return u"MotW: Unknown";
  }
  return u"MotW: Unknown";
}

std::u16string FormatDownloadRiskLabel(
    boring::downloads::BinaryRiskLevel level) {
  switch (level) {
    case boring::downloads::BinaryRiskLevel::kSafe:
      return u"Clean";
    case boring::downloads::BinaryRiskLevel::kCaution:
      return u"Caution";
    case boring::downloads::BinaryRiskLevel::kDangerous:
      return u"High risk";
  }
  return u"Clean";
}

DownloadSafetySnapshot InspectDownloadFileOffThread(
    std::string guid,
    base::FilePath file_path,
    std::string chromium_raw_hash,
    int64_t total_bytes,
    bool is_network_download,
    base::Time download_end_time) {
  DownloadSafetySnapshot snapshot;
  snapshot.guid = std::move(guid);
  snapshot.file_path = std::move(file_path);
  snapshot.file_name =
      ShelfTitle(snapshot.file_path.BaseName().AsUTF16Unsafe(), GURL());
  snapshot.total_bytes = total_bytes;

  if (snapshot.file_path.empty()) {
    snapshot.risk_level = boring::downloads::BinaryRiskLevel::kCaution;
    snapshot.summary = "Download file path is unavailable.";
    return snapshot;
  }

  const std::filesystem::path std_path(snapshot.file_path.value());
  std::error_code ec;
  snapshot.file_exists = std::filesystem::is_regular_file(std_path, ec) && !ec;
  if (!snapshot.file_exists) {
    snapshot.sha256_hex = EncodeRawSha256Hex(chromium_raw_hash);
    snapshot.motw_state = DownloadMotwState::kUnknown;
    snapshot.risk_level = boring::downloads::BinaryRiskLevel::kCaution;
    snapshot.summary = "File is no longer on disk.";
    return snapshot;
  }

  const uint64_t disk_size = std::filesystem::file_size(std_path, ec);
  if (!ec) {
    base::File::Info file_info;
    const bool size_and_mtime_match =
        chromium_raw_hash.size() == 32u && total_bytes >= 0 &&
        disk_size == static_cast<uint64_t>(total_bytes) &&
        !download_end_time.is_null() &&
        base::GetFileInfo(snapshot.file_path, &file_info) &&
        file_info.size == total_bytes &&
        (file_info.last_modified - download_end_time).magnitude() <=
            base::Seconds(5);
    if (size_and_mtime_match) {
      snapshot.sha256_hex = EncodeRawSha256Hex(chromium_raw_hash);
    } else if (disk_size <= boring::downloads::kMaxSha256FileBytes) {
      snapshot.sha256_hex = ComputeFileSha256BoringSsl(
          std_path, boring::downloads::kMaxSha256FileBytes);
      if (snapshot.sha256_hex.empty()) {
        snapshot.sha256_hex = boring::downloads::ComputeFileSha256Hex(
            std_path, boring::downloads::kMaxSha256FileBytes);
      }
    } else {
      snapshot.sha256_skipped_too_large = true;
    }
  }
  if (snapshot.sha256_hex.empty()) {
    snapshot.sha256_hex = EncodeRawSha256Hex(chromium_raw_hash);
  }

#if BUILDFLAG(IS_WIN)
  if (!is_network_download) {
    snapshot.motw_state = DownloadMotwState::kNotApplicable;
  } else if (auto ads_path =
                 boring::downloads::BuildZoneIdentifierStreamPath(std_path)) {
    std::ifstream ads_in(*ads_path, std::ios::binary);
    if (!ads_in.is_open()) {
      snapshot.motw_state = DownloadMotwState::kWeakOrMissing;
    } else {
      std::vector<char> buf(boring::downloads::kMaxMotwInputBytes + 1u);
      ads_in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
      const std::streamsize got = ads_in.gcount();
      std::string raw_ini;
      if (got > 0) {
        raw_ini.assign(buf.data(), static_cast<size_t>(got));
      }
      boring::downloads::MotwSanitizeOptions opts;
      opts.url_mode = boring::downloads::MotwUrlPrivacyMode::kCollapseToOrigin;
      opts.min_zone_id = boring::downloads::kInternetZoneId;
      const boring::downloads::MotwSanitizeResult motw =
          boring::downloads::SanitizeZoneIdentifier(raw_ini, opts);
      snapshot.motw_zone_id = motw.original_zone_id;
      snapshot.motw_host_origin = motw.sanitized_host_url;
      if (motw.original_zone_id == boring::downloads::kRestrictedSitesZoneId &&
          !motw.zone_id_enforced) {
        snapshot.motw_state = DownloadMotwState::kProtectedRestrictedZone;
      } else if (motw.original_zone_id == boring::downloads::kInternetZoneId &&
                 !motw.zone_id_enforced) {
        snapshot.motw_state = DownloadMotwState::kProtectedInternetZone;
      } else {
        snapshot.motw_state = DownloadMotwState::kWeakOrMissing;
      }
    }
  } else {
    snapshot.motw_state = DownloadMotwState::kWeakOrMissing;
  }
#else
  snapshot.motw_state = DownloadMotwState::kNotApplicable;
#endif

  const std::string name_utf8 = snapshot.file_path.BaseName().AsUTF8Unsafe();
  if (IsZipFamilyPath(name_utf8)) {
    const boring::downloads::ArchiveInspectionResult zip_res =
        boring::downloads::InspectZipFile(std_path);
    const bool zip_dangerous =
        zip_res.verdict == boring::downloads::ArchiveVerdict::kDangerous ||
        ((zip_res.threat_flags & boring::downloads::kThreatZipBombSuspected) !=
         0u);
    if (zip_dangerous) {
      snapshot.risk_level = boring::downloads::BinaryRiskLevel::kDangerous;
    } else if (zip_res.verdict == boring::downloads::ArchiveVerdict::kCaution ||
               zip_res.verdict ==
                   boring::downloads::ArchiveVerdict::kCorruptOrTruncated) {
      snapshot.risk_level = boring::downloads::BinaryRiskLevel::kCaution;
    } else {
      snapshot.risk_level = boring::downloads::BinaryRiskLevel::kSafe;
    }
    snapshot.summary = zip_res.summary;
    const size_t max_items = std::min<size_t>(zip_res.warnings.size(), 4u);
    for (size_t i = 0; i < max_items; ++i) {
      snapshot.findings.push_back(zip_res.warnings[i]);
    }
  } else {
    const boring::downloads::BinaryInspectionReport bin_res =
        boring::downloads::InspectBinaryFile(std_path,
                                             /*compute_sha256=*/false);
    snapshot.risk_level = bin_res.risk_level;
    snapshot.summary = bin_res.summary;
    snapshot.has_authenticode_table = bin_res.has_authenticode_table;
    const size_t max_items = std::min<size_t>(bin_res.findings.size(), 4u);
    for (size_t i = 0; i < max_items; ++i) {
      snapshot.findings.push_back(bin_res.findings[i]);
    }
    if (!bin_res.extracted_target.empty() && snapshot.findings.size() < 5u) {
      snapshot.findings.push_back("Target: " + bin_res.extracted_target);
    }
    if (!bin_res.extracted_args.empty() && snapshot.findings.size() < 6u) {
      snapshot.findings.push_back("Args: " + bin_res.extracted_args);
    }
  }

  return snapshot;
}

bool DeleteDownloadFileOffThread(const base::FilePath& file_path) {
  if (file_path.empty()) {
    return false;
  }
  if (!base::PathExists(file_path)) {
    return true;
  }
  if (base::DirectoryExists(file_path)) {
    return false;
  }
  return base::DeleteFile(file_path);
}

boring::notes::NotesLoadResult LoadNotesOffThread(base::FilePath profile_dir,
                                                  bool is_off_the_record) {
  boring::notes::NotesLoadResult out;
  out.store.set_off_the_record(is_off_the_record);
  if (is_off_the_record) {
    out.store.set_can_safely_overwrite(false);
    out.status = boring::notes::NotesIoStatus::kOffTheRecordRefused;
    return out;
  }
  if (profile_dir.empty()) {
    out.store.set_load_error_read_only(true);
    out.status = boring::notes::NotesIoStatus::kIoError;
    return out;
  }
  boring::notes::NotesLoadOptions opts;
  opts.is_off_the_record = false;
  opts.quarantine_corrupt_file = true;
  return boring::notes::LoadNotesFile(
      boring::notes::NotesFilePathUtf8(profile_dir.AsUTF8Unsafe()), opts);
}

boring::notes::NotesIoStatus SaveNotesOffThread(base::FilePath profile_dir,
                                                boring::notes::NotesStore store,
                                                bool is_off_the_record,
                                                bool can_safely_overwrite) {
  if (is_off_the_record || store.is_off_the_record()) {
    return boring::notes::NotesIoStatus::kOffTheRecordRefused;
  }
  if (!can_safely_overwrite || !store.can_safely_overwrite()) {
    return boring::notes::NotesIoStatus::kNewerSchemaVersion;
  }
  if (profile_dir.empty()) {
    return boring::notes::NotesIoStatus::kIoError;
  }
  boring::notes::NotesSaveOptions opts;
  opts.is_off_the_record = false;
  opts.can_safely_overwrite = true;
  return boring::notes::SaveNotesFile(
      boring::notes::NotesFilePathUtf8(profile_dir.AsUTF8Unsafe()), store,
      opts);
}

boring::workspaces::WorkspaceExportBundle BuildWorkspaceExportBundle(
    const boring::workspaces::WorkspaceModel& model,
    std::string_view only_workspace_id) {
  boring::workspaces::WorkspaceExportBundle bundle;
  bundle.schema_version = boring::workspaces::kWorkspaceExportSchemaVersion;
  bundle.exported_at_ms =
      base::Time::Now().InMillisecondsSinceUnixEpoch();

  for (const boring::workspaces::Workspace& ws : model.workspaces()) {
    if (!only_workspace_id.empty() && ws.id != only_workspace_id) {
      continue;
    }
    if (bundle.workspaces.size() >=
        boring::workspaces::kMaxImportedWorkspaces) {
      break;
    }
    boring::workspaces::ExportedWorkspace out_ws;
    out_ws.id = ws.id;
    out_ws.name = ws.name;
    out_ws.icon_id = ws.icon_id;
    out_ws.accent_id = ws.accent_id;
    out_ws.is_default = ws.is_default;

    for (boring::workspaces::TabId tid : ws.tab_ids) {
      if (out_ws.tabs.size() >=
          boring::workspaces::kMaxImportedTabsPerWorkspace) {
        break;
      }
      const boring::workspaces::WorkspaceTab* tab = model.FindTab(tid);
      if (!tab) {
        continue;
      }
      const std::string clean_url =
          boring::workspaces::SanitizeExportUrl(tab->url);
      if (clean_url.empty()) {
        continue;
      }
      boring::workspaces::ExportedTab out_tab;
      out_tab.url = clean_url;
      out_tab.title = tab->title;
      out_tab.pinned = tab->pinned;
      if (!tab->group_id.empty()) {
        if (const boring::workspaces::WorkspaceTabGroup* grp =
                model.FindGroup(tab->group_id)) {
          out_tab.group_title = grp->title;
        }
      }
      out_ws.tabs.push_back(std::move(out_tab));
    }
    bundle.workspaces.push_back(std::move(out_ws));
  }
  return bundle;
}

base::FilePath ResolveWorkspaceExportDirectory(Profile* profile) {
  if (!profile || profile->IsOffTheRecord() || !profile->IsRegularProfile()) {
    return base::FilePath();
  }
  if (PrefService* prefs = profile->GetPrefs()) {
    const base::FilePath configured =
        prefs->GetFilePath(prefs::kDownloadDefaultDirectory);
    if (!configured.empty()) {
      return configured;
    }
  }
  base::FilePath downloads_dir;
  if (base::PathService::Get(chrome::DIR_DEFAULT_DOWNLOADS, &downloads_dir) &&
      !downloads_dir.empty()) {
    return downloads_dir;
  }
  return base::FilePath();
}

WorkspaceExportWriteResult ExportWorkspacesOffThread(
    boring::workspaces::WorkspaceExportBundle bundle,
    boring::workspaces::WorkspaceExportFormat format,
    base::FilePath target_dir,
    std::string label,
    bool is_off_the_record) {
  WorkspaceExportWriteResult result;
  if (is_off_the_record) {
    result.error = "Export is disabled in private windows.";
    return result;
  }
  if (target_dir.empty()) {
    result.error = "Downloads folder is unavailable.";
    return result;
  }
  const std::string filename =
      boring::workspaces::SanitizeWorkspaceExportFilename(label, format);
  const base::FilePath out_path =
      target_dir.Append(base::FilePath::FromUTF8Unsafe(filename));
  const std::string payload =
      boring::workspaces::ExportWorkspaces(bundle, format);
  if (!boring::workspaces::WriteWorkspaceExportFileAtomically(
          out_path.AsUTF8Unsafe(), payload)) {
    result.error = "Could not write workspace export file.";
    return result;
  }
  result.ok = true;
  result.output_path = out_path;
  return result;
}

WorkspaceImportFileResult ReadAndImportWorkspaceFileOffThread(
    base::FilePath file_path,
    bool is_off_the_record) {
  WorkspaceImportFileResult result;
  if (is_off_the_record) {
    result.error = "Import is disabled in private windows.";
    return result;
  }
  if (file_path.empty()) {
    result.error = "Enter a workspace file path to import.";
    return result;
  }
  std::string content;
  bool too_large = false;
  if (!boring::workspaces::ReadWorkspaceImportFileBounded(
          file_path.AsUTF8Unsafe(), &content, &too_large)) {
    result.error = too_large ? "File exceeds the 2 MB import limit."
                             : "Could not read workspace file.";
    return result;
  }
  result.import_result = boring::workspaces::ImportWorkspaceAuto(content);
  if (!result.import_result.ok()) {
    switch (result.import_result.status) {
      case boring::workspaces::WorkspaceImportStatus::kInputTooLarge:
        result.error = "File exceeds the 2 MB import limit.";
        break;
      case boring::workspaces::WorkspaceImportStatus::kUnsupportedSchemaVersion:
        result.error = "Workspace file uses an unsupported newer version.";
        break;
      case boring::workspaces::WorkspaceImportStatus::kEmpty:
        result.error = "No workspaces or web links found in file.";
        break;
      default:
        result.error = "Workspace file could not be parsed.";
        break;
    }
    return result;
  }
  result.ok = true;
  return result;
}

}  // namespace boring::shelf

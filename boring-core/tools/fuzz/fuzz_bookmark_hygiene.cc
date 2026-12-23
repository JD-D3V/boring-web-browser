// Copyright 2026 boring. BSD style license.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "components/boring/bookmarks/bookmark_hygiene.h"
#include "tools/fuzz/standalone_driver.h"

namespace {

bool AsciiStartsWithNoCase(std::string_view text, std::string_view prefix) {
  if (text.size() < prefix.size()) {
    return false;
  }
  for (size_t i = 0u; i < prefix.size(); ++i) {
    char a = text[i];
    char b = prefix[i];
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

void VerifyUrlCleanerInvariants(std::string_view raw) {
  const std::string cleaned = boring::CleanBookmarkTrackingParams(raw);
  // Idempotency: cleaning twice must yield identical output.
  if (boring::CleanBookmarkTrackingParams(cleaned) != cleaned) {
    std::abort();
  }
  // Bookmarklets and non-HTTP(S) URLs must NEVER be modified.
  const bool is_http = AsciiStartsWithNoCase(raw, "http://");
  const bool is_https = AsciiStartsWithNoCase(raw, "https://");
  if (boring::IsBookmarkletUrl(raw) || (!is_http && !is_https)) {
    if (cleaned != raw) {
      std::abort();
    }
    if (boring::CanonicalizeBookmarkUrlForDedup(raw, true) != raw) {
      std::abort();
    }
  }
  // Plain http:// must NEVER be silently upgraded to https://.
  if (is_http && AsciiStartsWithNoCase(cleaned, "https://")) {
    std::abort();
  }
  // #fragment must always be preserved verbatim on HTTP(S) URLs.
  if (is_http || is_https) {
    const size_t hash_raw = raw.find('#');
    if (hash_raw != std::string_view::npos) {
      const std::string_view frag = raw.substr(hash_raw);
      if (cleaned.size() < frag.size() ||
          std::string_view(cleaned).substr(cleaned.size() - frag.size()) !=
              frag) {
        std::abort();
      }
    }
  }
  // Canonicalization must be idempotent on HTTP(S) URLs.
  const std::string canon = boring::CanonicalizeBookmarkUrlForDedup(raw, true);
  if (boring::CanonicalizeBookmarkUrlForDedup(canon, true) != canon) {
    std::abort();
  }
  // Exercise insecure http:// auditor safely on arbitrary input.
  const bool insecure = boring::IsInsecurePublicHttpUrl(raw);
  if (insecure && !is_http) {
    std::abort();
  }
}

void VerifyPlanAndUndoInvariants(
    const std::vector<boring::BookmarkNodeSnapshot>& snapshot) {
  // OTR mode must strictly refuse planning with zero mutations.
  boring::BookmarkHygieneOptions otr_opts;
  otr_opts.is_off_the_record = true;
  const boring::BookmarkHygienePlan otr_plan =
      boring::BuildBookmarkHygienePlan(snapshot, otr_opts);
  if (otr_plan.ok ||
      otr_plan.error != boring::HygienePlanError::kOffTheRecordRejected ||
      otr_plan.has_changes()) {
    std::abort();
  }

  boring::BookmarkHygieneOptions opts;
  const boring::BookmarkHygienePlan plan =
      boring::BuildBookmarkHygienePlan(snapshot, opts);
  if (!plan.ok) {
    if (plan.has_changes()) {
      std::abort();
    }
    return;
  }

  std::unordered_map<int64_t, const boring::BookmarkNodeSnapshot*> by_id;
  for (const auto& node : snapshot) {
    by_id.emplace(node.id, &node);
  }

  // Permanent roots must NEVER be modified or removed.
  for (const auto& c : plan.urls_to_clean) {
    const auto it = by_id.find(c.node_id);
    if (it == by_id.end() || it->second->is_permanent_root ||
        it->second->is_folder || boring::IsBookmarkletUrl(it->second->url)) {
      std::abort();
    }
    if (c.old_url == c.new_url) {
      std::abort();
    }
  }
  for (const auto& d : plan.duplicates_to_remove) {
    const auto it = by_id.find(d.node_id);
    if (it == by_id.end() || it->second->is_permanent_root ||
        it->second->is_folder) {
      std::abort();
    }
  }

  // Empty folders must be strictly bottom-up (no parent removed before child).
  std::unordered_set<int64_t> removed_folders_seen;
  for (const auto& f : plan.empty_folders_to_remove) {
    const auto it = by_id.find(f.node_id);
    if (it == by_id.end() || it->second->is_permanent_root ||
        !it->second->is_folder) {
      std::abort();
    }
    if (removed_folders_seen.contains(f.parent_id)) {
      std::abort();
    }
    removed_folders_seen.insert(f.node_id);
  }

  // Undo record must have folders strictly top-down (parent before child) and
  // serialize/parse round-trip identically.
  const boring::BookmarkHygieneUndoRecord undo =
      boring::BuildUndoRecordFromPlan(plan, 1700000000000LL);
  std::unordered_set<int64_t> undo_removed_set;
  for (const auto& f : undo.removed_folders) {
    undo_removed_set.insert(f.original_id);
  }
  std::unordered_set<int64_t> undo_restored_seen;
  for (const auto& f : undo.removed_folders) {
    if (undo_removed_set.contains(f.parent_id) &&
        !undo_restored_seen.contains(f.parent_id)) {
      std::abort();
    }
    undo_restored_seen.insert(f.original_id);
  }

  const std::string json = boring::SerializeBookmarkHygieneUndo(undo);
  const boring::BookmarkHygieneUndoParseResult reparsed =
      boring::ParseBookmarkHygieneUndoJson(json);
  if (!reparsed.ok() || reparsed.record != undo) {
    std::abort();
  }

  // Apply -> Undo in-memory round-trip must restore exact unique node IDs/URLs.
  const auto after_apply = boring::ApplyHygienePlanToSnapshot(snapshot, plan);
  const auto after_undo = boring::ApplyUndoRecordToSnapshot(after_apply, undo);

  std::map<int64_t, std::string> orig_urls;
  std::set<int64_t> orig_ids;
  for (const auto& n : snapshot) {
    if (orig_ids.insert(n.id).second && !n.is_folder) {
      orig_urls[n.id] = n.url;
    }
  }
  std::map<int64_t, std::string> restored_urls;
  std::set<int64_t> restored_ids;
  for (const auto& n : after_undo) {
    if (restored_ids.insert(n.id).second && !n.is_folder) {
      restored_urls[n.id] = n.url;
    }
  }
  if (orig_ids != restored_ids || orig_urls != restored_urls) {
    std::abort();
  }
}

std::vector<boring::BookmarkNodeSnapshot> BuildSnapshotFromBytes(
    const uint8_t* data,
    size_t size) {
  std::vector<boring::BookmarkNodeSnapshot> nodes;
  // Permanent roots: 0 (root), 1 (Bookmarks bar), 2 (Other bookmarks).
  {
    boring::BookmarkNodeSnapshot root;
    root.id = 0;
    root.parent_id = 0;
    root.is_folder = true;
    root.title = "Root";
    root.is_permanent_root = true;
    nodes.push_back(std::move(root));

    boring::BookmarkNodeSnapshot bar;
    bar.id = 1;
    bar.parent_id = 0;
    bar.is_folder = true;
    bar.title = "Bookmarks bar";
    bar.is_permanent_root = true;
    bar.is_bookmark_bar = true;
    nodes.push_back(std::move(bar));

    boring::BookmarkNodeSnapshot other;
    other.id = 2;
    other.parent_id = 0;
    other.is_folder = true;
    other.title = "Other bookmarks";
    other.is_permanent_root = true;
    nodes.push_back(std::move(other));
  }

  static constexpr const char* kSampleUrls[] = {
      "https://example.invalid/?utm_source=news&id=1",
      "HTTPS://EXAMPLE.INVALID:443?id=1&fbclid=abc",
      "https://www.youtube.com/watch?v=dQw4w9WgXcQ&si=share123#t=10",
      "https://www.instagram.com/p/abc/?igshid=xyz",
      "https://www.google.com/search?q=boring&ei=123&ved=456",
      "https://x.com/user/status/1?ref_src=twsrc&ref_url=https://a.invalid",
      "https://mail.example.invalid/unsubscribe?ck_subscriber_id=42&mkt_tok=99",
      "http://public.example.invalid:80/page",
      "http://127.0.0.1:8080/dev",
      "javascript:void(location.href='https://a.invalid/?utm_source=x')",
  };

  size_t pos = 0u;
  int64_t next_id = 3;
  const size_t max_generated = 48u;
  while (pos + 4u <= size && nodes.size() < max_generated) {
    const uint8_t flags = data[pos++];
    const uint8_t parent_sel = data[pos++];
    const uint8_t url_sel = data[pos++];
    const uint8_t title_len = static_cast<uint8_t>(data[pos++] % 16u);

    boring::BookmarkNodeSnapshot node;
    node.id = next_id++;
    node.is_folder = (flags & 0x01u) != 0u;
    node.is_permanent_root = false;
    // Allow occasional cyclic/deep parent references to stress cycle/depth
    // guards, while mostly anchoring into valid existing folders.
    if ((flags & 0x80u) != 0u && nodes.size() > 3u) {
      node.parent_id = static_cast<int64_t>(parent_sel % (nodes.size() + 2u));
    } else {
      std::vector<int64_t> folder_ids;
      for (const auto& existing : nodes) {
        if (existing.is_folder) {
          folder_ids.push_back(existing.id);
        }
      }
      node.parent_id = folder_ids[parent_sel % folder_ids.size()];
    }
    node.date_added_ms =
        1700000000000LL + static_cast<int64_t>(flags) * 1000LL;
    node.index_in_parent = static_cast<size_t>(flags & 0x0Fu);

    if (title_len > 0u) {
      node.title.reserve(title_len);
      for (uint8_t k = 0u; k < title_len && pos < size; ++k) {
        const char ch = static_cast<char>(0x20u + (data[pos++] % 95u));
        node.title.push_back(ch);
      }
    }
    if (!node.is_folder) {
      node.url = kSampleUrls[url_sel % std::size(kSampleUrls)];
    }
    nodes.push_back(std::move(node));
  }
  return nodes;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::string_view input(reinterpret_cast<const char*>(data), size);
  const std::string_view bounded =
      input.substr(0u, size < 4096u ? size : 4096u);

  // 1. Tracking-param cleaner, canonicalizer, and insecure http:// invariants.
  VerifyUrlCleanerInvariants(bounded);

  // 2. Undo JSON parser + serialization round-trip invariants.
  const boring::BookmarkHygieneUndoParseResult parsed =
      boring::ParseBookmarkHygieneUndoJson(input);
  if (parsed.status == boring::BookmarkHygieneUndoParseStatus::kOk ||
      parsed.status ==
          boring::BookmarkHygieneUndoParseStatus::kRecoveredPartial) {
    const std::string serialized =
        boring::SerializeBookmarkHygieneUndo(parsed.record);
    const boring::BookmarkHygieneUndoParseResult reparsed =
        boring::ParseBookmarkHygieneUndoJson(serialized);
    if (!reparsed.ok() || reparsed.record != parsed.record) {
      std::abort();
    }
  }

  // 3. Tree scan, duplicate/empty-folder planner, and apply/undo round-trip.
  const std::vector<boring::BookmarkNodeSnapshot> snapshot =
      BuildSnapshotFromBytes(data, size);
  VerifyPlanAndUndoInvariants(snapshot);

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds;

  // Tracking-param & canonicalizer seeds.
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://example.invalid/article?UTM_SOURCE=mail&fbclid=1&id=7#top"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://user:pass@Example.Invalid:443?utm_medium=&gclid#sec?utm_a=1"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://www.instagram.com/p/123/?igshid=abc&igsh=def&keep=1"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://youtu.be/abc123?si=share&t=42"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://www.google.co.uk/search?q=test&ei=1&ved=2"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://x.com/user/status/9?ref_src=twsrc&ref_url=https://t.invalid"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://lists.example.invalid/unsubscribe?ck_subscriber_id=1&mkt_tok=2"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "https://mail.example.invalid/emailwebview?mkt_tok=keep"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "javascript:alert('https://a.invalid/?utm_source=keep&fbclid=1')"));
  seeds.push_back(boring::fuzz::BytesFromString("http://127.0.0.1:8080/app"));
  seeds.push_back(
      boring::fuzz::BytesFromString("http://public.example.invalid/legacy"));

  // Valid, partial-corrupt, newer-schema, and invalid undo JSON seeds.
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":1,\"created_at_ms\":1700000000000,"
      "\"cleaned_urls\":[{\"node_id\":5,\"old_url\":\"https://a.invalid/?utm_a=1\","
      "\"new_url\":\"https://a.invalid/\"}],"
      "\"removed_folders\":[{\"original_id\":4,\"parent_id\":2,"
      "\"index_in_parent\":0,\"date_added_ms\":1000,\"title\":\"Old\"}],"
      "\"removed_bookmarks\":[{\"original_id\":6,\"parent_id\":4,"
      "\"index_in_parent\":0,\"date_added_ms\":2000,\"title\":\"Dup\","
      "\"url\":\"https://a.invalid/\"}]}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":99,\"created_at_ms\":1,"
      "\"cleaned_urls\":[],\"removed_folders\":[],\"removed_bookmarks\":[]}"));
  seeds.push_back(boring::fuzz::BytesFromString(
      "{\"schema_version\":1,\"cleaned_urls\":[{\"node_id\":1,"
      "\"old_url\":\"https://ok.invalid/?fbclid=1\",\"new_url\":\"https://ok.invalid/\"},"
      "{\"bad\":true},42],\"removed_folders\":[],\"removed_bookmarks\":[]}"));
  seeds.push_back(boring::fuzz::BytesFromString("{truncated"));

  // Binary tree synthesis seeds (folders, duplicates, cascading empties, cycles).
  seeds.push_back({0x01, 0x02, 0x00, 0x04, 'F', 'o', 'l', 'd', 0x00, 0x03, 0x00,
                   0x03, 'D', 'u', 'p', 0x00, 0x01, 0x01, 0x04, 'K', 'e', 'e',
                   'p'});
  seeds.push_back({0x81, 0x03, 0x00, 0x01, 'A', 0x81, 0x04, 0x00, 0x01, 'B'});

  // Verify oversize (> 10 MiB) undo JSON guard directly.
  {
    std::string huge(boring::kMaxBookmarkHygieneUndoBytes + 64u, ' ');
    const boring::BookmarkHygieneUndoParseResult huge_res =
        boring::ParseBookmarkHygieneUndoJson(huge);
    if (huge_res.status != boring::BookmarkHygieneUndoParseStatus::kTooLarge ||
        !huge_res.record.empty()) {
      std::abort();
    }
  }

  return boring::fuzz::RunStandaloneFuzzer("fuzz_bookmark_hygiene", seeds, argc,
                                           argv, 1500, 0x23e0b00cULL);
}
#endif

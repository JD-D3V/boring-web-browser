// Copyright 2026 boring. BSD style license.

#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/session_guard/named_sessions_store.h"
#include "tools/fuzz/standalone_driver.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  namespace sg = boring::session_guard;

  const std::string_view input(reinterpret_cast<const char*>(data), size);

  // 1. Fuzz JSON parser, bounds, OTR stripping, credential stripping, schema
  //    guard, deterministic serialization round-trip, and Markdown export.
  const sg::NamedSessionsParseResult parsed = sg::ParseNamedSessionsJson(input);

  if (parsed.status == sg::NamedSessionsStatus::kNewerSchemaVersion &&
      parsed.can_safely_overwrite()) {
    std::abort();
  }

  if (parsed.has_usable_data()) {
    if (parsed.sessions.size() > sg::kMaxNamedSessions) {
      std::abort();
    }
    for (const sg::NamedSession& session : parsed.sessions) {
      std::string err;
      if (!session.CheckInvariants(&err)) {
        std::abort();
      }
      if (session.WindowCount() > sg::kMaxNamedSessionWindows ||
          session.TabCount() > sg::kMaxNamedSessionTabs ||
          session.name.size() > sg::kMaxNamedSessionNameBytes) {
        std::abort();
      }
      for (const sg::SessionWindow& win : session.snapshot.windows) {
        if (win.is_incognito) {
          std::abort();
        }
        for (const sg::SessionTab& tab : win.tabs) {
          if (!tab.url.starts_with("http://") &&
              !tab.url.starts_with("https://")) {
            std::abort();
          }
        }
      }
      const std::string md = sg::ExportSessionMarkdown(session);
      if (md.empty() || md.find("](javascript:") != std::string::npos ||
          md.find("](data:") != std::string::npos ||
          md.find("](file:") != std::string::npos ||
          md.find("](chrome:") != std::string::npos) {
        std::abort();
      }
    }

    bool truncated = false;
    const std::string serialized =
        sg::SerializeNamedSessions(parsed.sessions, &truncated);
    if (serialized.size() > sg::kMaxNamedSessionsFileBytes) {
      std::abort();
    }
    const sg::NamedSessionsParseResult reparsed =
        sg::ParseNamedSessionsJson(serialized);
    if (!reparsed.ok()) {
      std::abort();
    }
    if (!truncated) {
      if (!(reparsed.sessions == parsed.sessions)) {
        std::abort();
      }
    } else {
      // Compact input expanded past 4 MiB: must preserve an exact prefix and
      // stay strictly idempotent on second-pass canonical serialization.
      if (reparsed.sessions.size() >= parsed.sessions.size()) {
        std::abort();
      }
      for (size_t i = 0; i < reparsed.sessions.size(); ++i) {
        if (!(reparsed.sessions[i] == parsed.sessions[i])) {
          std::abort();
        }
      }
      bool second_truncated = false;
      const std::string second_ser =
          sg::SerializeNamedSessions(reparsed.sessions, &second_truncated);
      if (second_truncated || second_ser != serialized) {
        std::abort();
      }
    }
  }

  // 2. Fuzz session name sanitization directly.
  const size_t name_slice = size < 512 ? size : 512;
  const std::string clean_name =
      sg::SanitizeNamedSessionName(input.substr(0, name_slice));
  if (clean_name.size() > sg::kMaxNamedSessionNameBytes) {
    std::abort();
  }
  for (unsigned char c : clean_name) {
    if (c < 0x20u || c == 0x7Fu) {
      std::abort();
    }
  }

  // 3. Exercise in-memory NamedSessionsStore mutations and OTR refusal.
  if (!parsed.sessions.empty()) {
    const sg::NamedSession& first = parsed.sessions.front();

    sg::NamedSessionsStore mem_store("", /*is_off_the_record=*/false);
    const auto saved = mem_store.SaveSession(
        clean_name.empty() ? "Fuzz Session" : clean_name, first.snapshot, 1000,
        /*persist_to_disk=*/false);
    if (saved.ok()) {
      std::string store_err;
      if (!mem_store.CheckInvariants(&store_err)) {
        std::abort();
      }
      if (saved.session.has_value()) {
        if (!mem_store.FindSession(saved.session->id).has_value()) {
          std::abort();
        }
        (void)mem_store.RenameSession(saved.session->id, "Renamed Fuzz", 2000,
                                      /*persist_to_disk=*/false);
        if (mem_store.DeleteSession(saved.session->id,
                                    /*persist_to_disk=*/false) !=
            sg::NamedSessionsStatus::kOk) {
          std::abort();
        }
      }
    }

    // OTR store must strictly refuse all mutations and never expose sessions.
    sg::NamedSessionsStore otr_store("", /*is_off_the_record=*/true);
    const auto otr_save = otr_store.SaveSession(
        "Private", first.snapshot, 1000, /*persist_to_disk=*/false);
    if (otr_save.status != sg::NamedSessionsStatus::kOffTheRecordRefused ||
        !otr_store.ListSessions().empty() ||
        otr_store.FindSession("Private").has_value()) {
      std::abort();
    }
  }

  return 0;
}

#if !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
int main(int argc, char** argv) {
  std::vector<std::vector<uint8_t>> seeds = {
      boring::fuzz::BytesFromString(
          "{\"schema_version\":1,\"sessions\":[{\"id\":\"sess_1\","
          "\"name\":\"Work Sprint\",\"created_at_ms\":1000,"
          "\"updated_at_ms\":2000,\"snapshot\":{\"schema_version\":1,"
          "\"snapshot_seq\":1,\"captured_at_ms\":2000,"
          "\"active_window_index\":0,\"windows\":[{\"window_id\":1,"
          "\"workspace_id\":\"\",\"active_tab_index\":0,\"tabs\":[{"
          "\"url\":\"https://example.invalid/docs\",\"title\":\"Docs\","
          "\"pinned\":true,\"tab_group_id\":\"\",\"workspace_id\":\"\","
          "\"container_id\":\"\",\"last_active_ms\":2000}]}]}}]}"),
      boring::fuzz::BytesFromString(
          "{\"schema_version\":1,\"sessions\":[{\"id\":\"bad id!\","
          "\"name\":\"Leak https://alice:secret@vault.example.invalid/x\","
          "\"snapshot\":{\"windows\":[{\"window_id\":1,\"is_incognito\":true,"
          "\"tabs\":[{\"url\":\"https://private.example.invalid/\"}]},"
          "{\"window_id\":2,\"tabs\":["
          "{\"url\":\"https://bob:pw@example.invalid:443/ok\"},"
          "{\"url\":\"javascript:alert(1)\"},"
          "{\"url\":\"data:text/html,hi\"},"
          "{\"url\":\"file:///C:/Windows/win.ini\"},"
          "{\"url\":\"chrome://settings\"}]}]}}]}"),
      boring::fuzz::BytesFromString(
          "{\"schema_version\":99,\"sessions\":[]}"),
      boring::fuzz::BytesFromString(
          "{\"schema_version\":1,\"sessions\":[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]"
          "]]]]]]]]]]]]}"),
      boring::fuzz::BytesFromString(
          "{\"schema_version\":1,\"sessions\":[{\"name\":\"\\uD83D\\uDE00\","
          "\"snapshot\":{\"windows\":[{\"tabs\":[{\"url\":"
          "\"http://[::1]:8080/a(b)\",\"title\":\"[bad](link)\"}]}]}}]}"),
  };

  return boring::fuzz::RunStandaloneFuzzer("fuzz_named_sessions", seeds, argc,
                                           argv, 1500, 0x23f5e551ULL);
}
#endif

// Copyright 2026 boring. BSD style license.
// Standalone C++20 probe exercising the real production update policy,
// strict 5-part version comparator, pinned HTTPS URL validator, attribute
// validators, and failure-recovery state machine
// (`components/boring/update/update_policy.cc`).
// See boring-core/tools/tests/test_update_recovery.py.

#include <cstdint>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "components/boring/update/update_policy.h"

namespace upd = boring::update;

namespace {

int HexVal(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

std::string FromHexStr(std::string_view hex) {
  if (hex == "-") {
    return {};
  }
  std::string out;
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    const int hi = HexVal(hex[i]);
    const int lo = HexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      break;
    }
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return out;
}

std::string ToHexStr(std::string_view s) {
  if (s.empty()) {
    return "-";
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(s.size() * 2);
  for (unsigned char c : s) {
    out.push_back(kHex[(c >> 4) & 0x0F]);
    out.push_back(kHex[c & 0x0F]);
  }
  return out;
}

upd::UpdateFailureKind ParseFailureKind(std::string_view name) {
  if (name == "feed_unreachable") {
    return upd::UpdateFailureKind::kFeedUnreachable;
  }
  if (name == "stale_feed") {
    return upd::UpdateFailureKind::kStaleFeed;
  }
  if (name == "downgrade_blocked") {
    return upd::UpdateFailureKind::kDowngradeBlocked;
  }
  if (name == "same_chromium_blocked") {
    return upd::UpdateFailureKind::kSameChromiumBlocked;
  }
  if (name == "invalid_url") {
    return upd::UpdateFailureKind::kInvalidUrl;
  }
  if (name == "signature_mismatch") {
    return upd::UpdateFailureKind::kSignatureMismatch;
  }
  if (name == "digest_mismatch") {
    return upd::UpdateFailureKind::kDigestMismatch;
  }
  if (name == "partial_download") {
    return upd::UpdateFailureKind::kPartialDownload;
  }
  if (name == "installer_failed") {
    return upd::UpdateFailureKind::kInstallerFailed;
  }
  return upd::UpdateFailureKind::kNone;
}

}  // namespace

int main() {
  upd::UpdateRecoveryState state;
  std::string line;
  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty()) {
      continue;
    }
    std::istringstream in(line);
    std::string op;
    in >> op;

    if (op == "PARSE_VERSION") {
      std::string hex;
      in >> hex;
      const auto parsed = upd::ParseBoringVersion(FromHexStr(hex));
      if (!parsed.has_value()) {
        std::cout << "INVALID\n";
      } else {
        std::cout << "OK " << upd::FormatBoringVersion(*parsed) << " "
                  << upd::FormatChromiumVersion(parsed->chromium) << " "
                  << parsed->boring_release << "\n";
      }
    } else if (op == "UPGRADE") {
      std::string cur_hex;
      std::string cand_hex;
      in >> cur_hex >> cand_hex;
      const auto decision = upd::EvaluateVersionUpgrade(FromHexStr(cur_hex),
                                                        FromHexStr(cand_hex));
      std::cout << upd::DecisionToString(decision) << "\n";
    } else if (op == "FEED_URL") {
      std::string url_hex;
      int allow_local = 0;
      in >> url_hex >> allow_local;
      const auto decision =
          upd::ValidateFeedUrl(FromHexStr(url_hex), allow_local != 0);
      std::cout << upd::DecisionToString(decision) << "\n";
    } else if (op == "ENCLOSURE_URL") {
      std::string url_hex;
      int allow_local = 0;
      in >> url_hex >> allow_local;
      const auto decision =
          upd::ValidateEnclosureUrl(FromHexStr(url_hex), allow_local != 0);
      std::cout << upd::DecisionToString(decision) << "\n";
    } else if (op == "PUBKEY") {
      std::string hex;
      in >> hex;
      std::cout << (upd::IsValidEd25519PublicKeyBase64(FromHexStr(hex)) ? 1 : 0)
                << "\n";
    } else if (op == "SIG") {
      std::string hex;
      in >> hex;
      std::cout << (upd::IsValidEd25519SignatureBase64(FromHexStr(hex)) ? 1 : 0)
                << "\n";
    } else if (op == "SHA256") {
      std::string hex;
      in >> hex;
      std::cout << (upd::IsValidSha256Hex(FromHexStr(hex)) ? 1 : 0) << "\n";
    } else if (op == "SHA256_EQ") {
      std::string a_hex;
      std::string b_hex;
      in >> a_hex >> b_hex;
      std::cout << (upd::Sha256HexEquals(FromHexStr(a_hex), FromHexStr(b_hex))
                        ? 1
                        : 0)
                << "\n";
    } else if (op == "OFFER") {
      std::string cur_hex;
      std::string cand_hex;
      std::string feed_hex;
      std::string enc_hex;
      std::string sig_hex;
      std::string sha_hex;
      uint64_t expected_len = 0;
      int64_t pub_ts = 0;
      int64_t now_ts = 0;
      int allow_local = 0;
      in >> cur_hex >> cand_hex >> feed_hex >> enc_hex >> sig_hex >> sha_hex >>
          expected_len >> pub_ts >> now_ts >> allow_local;

      const std::string cur = FromHexStr(cur_hex);
      const std::string cand = FromHexStr(cand_hex);
      const std::string feed = FromHexStr(feed_hex);
      const std::string enc = FromHexStr(enc_hex);
      const std::string sig = FromHexStr(sig_hex);
      const std::string sha = FromHexStr(sha_hex);

      upd::UpdateOffer offer;
      offer.current_version = cur;
      offer.candidate_version = cand;
      offer.feed_url = feed;
      offer.enclosure_url = enc;
      offer.ed25519_signature = sig;
      offer.expected_sha256 = sha;
      offer.expected_length_bytes = expected_len;
      offer.feed_published_unix_seconds = pub_ts;
      offer.now_unix_seconds = now_ts;

      upd::UpdatePolicyConfig cfg;
      cfg.allow_localhost_http = (allow_local != 0);

      const auto result = upd::ValidateUpdateOffer(offer, cfg);
      std::cout << (result.allowed() ? 1 : 0) << " "
                << upd::DecisionToString(result.decision) << " "
                << ToHexStr(result.detail) << "\n";
    } else if (op == "STALE") {
      int64_t pub_ts = 0;
      int64_t now_ts = 0;
      in >> pub_ts >> now_ts;
      std::cout << (upd::IsFeedStale(pub_ts, now_ts) ? 1 : 0) << "\n";
    } else if (op == "BACKOFF") {
      uint32_t failures = 0;
      in >> failures;
      std::cout << upd::ComputeBackoffSeconds(failures) << "\n";
    } else if (op == "BACKOFF_MAX_U32") {
      std::cout << upd::ComputeBackoffSeconds(
                       std::numeric_limits<uint32_t>::max())
                << "\n";
    } else if (op == "REC_RESET") {
      std::string ver_hex;
      in >> ver_hex;
      state = upd::UpdateRecoveryState{};
      state.last_known_good_version = FromHexStr(ver_hex);
      std::cout << upd::RecoveryPhaseToString(state.phase) << " "
                << state.consecutive_failures << "\n";
    } else if (op == "REC_FAIL") {
      std::string kind_str;
      int64_t now_ts = 0;
      std::string cand_hex;
      in >> kind_str >> now_ts >> cand_hex;
      upd::RecordUpdateFailure(state, ParseFailureKind(kind_str), now_ts,
                               FromHexStr(cand_hex));
      std::cout << upd::RecoveryPhaseToString(state.phase) << " "
                << upd::FailureKindToString(state.last_failure) << " "
                << state.consecutive_failures << " "
                << state.next_retry_unix_seconds << " "
                << (state.profile_intact ? 1 : 0) << " "
                << ToHexStr(upd::FormatRecoveryStatusMessage(state)) << " "
                << ToHexStr(upd::FormatRecoveryGuidance(state)) << "\n";
    } else if (op == "REC_SUCCESS") {
      std::string ver_hex;
      int64_t pub_ts = 0;
      int64_t now_ts = 0;
      in >> ver_hex >> pub_ts >> now_ts;
      upd::RecordUpdateSuccess(state, FromHexStr(ver_hex), pub_ts, now_ts);
      std::cout << upd::RecoveryPhaseToString(state.phase) << " "
                << state.consecutive_failures << " "
                << state.next_retry_unix_seconds << " "
                << ToHexStr(state.last_known_good_version) << " "
                << ToHexStr(upd::FormatRecoveryStatusMessage(state)) << " "
                << ToHexStr(upd::FormatRecoveryGuidance(state)) << "\n";
    } else if (op == "REC_CAN_RETRY") {
      int64_t now_ts = 0;
      in >> now_ts;
      std::cout << (upd::CanAutoRetryNow(state, now_ts) ? 1 : 0) << "\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}

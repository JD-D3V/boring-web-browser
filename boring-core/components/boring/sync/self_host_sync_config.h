// Copyright 2026 boring. BSD style license.

#ifndef COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_CONFIG_H_
#define COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_CONFIG_H_

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace boring::sync {

// Pure C++20 configuration, endpoint/token validation, healthz parsing, and
// bounded protobuf wire encoding/decoding for Boring Browser's opt-in
// self-hosted sync-server (/healthz and /v1/command/).
//
// Zero Chromium headers and zero network I/O so standalone C++20 tests compile
// and execute the exact production rules directly.

// Matches sync-server/server/server.go (`const minTokenLength = 16`).
inline constexpr size_t kMinBearerTokenLength = 16;
inline constexpr size_t kMaxBearerTokenLength = 512;
inline constexpr size_t kMaxEndpointUrlLength = 2048;

// Matches sync-server/server/server.go (`DefaultMaxBodyBytes = 4 << 20`).
inline constexpr size_t kMaxSelfHostRequestBytes = 4 * 1024 * 1024;
inline constexpr size_t kMaxSelfHostResponseBytes = 4 * 1024 * 1024;
inline constexpr size_t kMaxHealthzResponseBytes = 16 * 1024;

// EntitySpecifics field number 1 (`encrypted`: EncryptedData) so sync-server's
// dataTypeOf() deterministically maps every Boring encrypted vault entity to
// data type 1 without exposing any plaintext bookmark or preference fields.
inline constexpr int32_t kVaultSyncDataTypeId = 1;
inline constexpr char kVaultSyncEntityId[] = "boring-encrypted-vault-v1";
inline constexpr char kVaultSyncEntityName[] = "boring-encrypted-vault-v1";
inline constexpr char kVaultSyncKeyName[] = "BSYNC01";

// Sync requests NEVER run automatically or unsolicited.
inline constexpr bool kAllowUnsolicitedSyncRequests = false;

struct EndpointValidationResult {
  bool valid = false;
  bool is_loopback = false;
  std::string normalized_base_url;
  std::string healthz_url;
  std::string command_url;
  std::string host;
  std::string error;
};

struct TokenValidationResult {
  bool valid = false;
  std::string error;
};

struct DecodedSyncResponse {
  bool ok = false;
  int32_t error_code = 100;  // SyncEnums_UNKNOWN
  bool birthday_mismatch = false;
  std::string error_message;
  std::string store_birthday;
  bool commit_success = false;
  int64_t committed_version = 0;
  bool has_vault = false;
  int64_t vault_version = 0;
  std::string vault_blob_base64;
};

// Strictly validates and normalizes a self-hosted sync server endpoint URL:
//   - Allows https:// for valid remote or loopback hosts.
//   - Allows http:// ONLY for exact IPv4/IPv6 loopback literals:
//     http://127.0.0.1[:port][/path] and http://[::1][:port][/path].
//   - Blocks *.google.com (and googleapis/googleusercontent/metadata),
//     userinfo (@), query parameters (?), fragments (#), control characters,
//     path traversal (..), and unspecified/cloud-metadata IPs.
EndpointValidationResult ValidateSelfHostSyncUrl(std::string_view raw_url);

// Validates a self-hosted sync bearer token: length in [16, 512], printable
// non-whitespace ASCII only (prevents HTTP header injection).
TokenValidationResult ValidateBearerToken(std::string_view token);

// True only when |http_status| is 200 and |body| is a bounded JSON object
// containing `"status": "ok"`.
bool ParseHealthzResponse(int http_status, std::string_view body);

// Encodes a sync_pb::ClientToServerMessage (COMMIT) carrying a base64-encoded
// BSYNC01 encrypted vault inside EntitySpecifics.encrypted.
std::vector<uint8_t> EncodeVaultCommitRequest(std::string_view vault_b64,
                                              std::string_view store_birthday,
                                              int64_t timestamp_ms);

// Encodes a sync_pb::ClientToServerMessage (GET_UPDATES) requesting encrypted
// vault updates for kVaultSyncDataTypeId.
std::vector<uint8_t> EncodeVaultGetUpdatesRequest(
    std::string_view store_birthday);

// Parses a bounded sync_pb::ClientToServerResponse returned by
// sync-server's POST /v1/command/ endpoint.
DecodedSyncResponse DecodeVaultSyncResponse(std::span<const uint8_t> wire);

}  // namespace boring::sync

#endif  // COMPONENTS_BORING_SYNC_SELF_HOST_SYNC_CONFIG_H_

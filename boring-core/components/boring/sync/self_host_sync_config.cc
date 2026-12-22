// Copyright 2026 boring. BSD style license.

#include "components/boring/sync/self_host_sync_config.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace boring::sync {

namespace {

constexpr size_t kMaxDnsHostLength = 253;
constexpr size_t kMaxDnsLabelLength = 63;
constexpr size_t kMaxProtoNestingDepth = 8;

// Blocked domains (suffix-matched at label boundaries, never written as URLs).
constexpr std::string_view kBlockedHostSuffixes[] = {
    "google.com",
    "googleapis.com",
    "googleusercontent.com",
    "metadata.google.internal",
};

bool IsAsciiSpace(unsigned char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view TrimAscii(std::string_view s) {
  size_t start = 0;
  while (start < s.size() &&
         IsAsciiSpace(static_cast<unsigned char>(s[start]))) {
    ++start;
  }
  size_t end = s.size();
  while (end > start &&
         IsAsciiSpace(static_cast<unsigned char>(s[end - 1]))) {
    --end;
  }
  return s.substr(start, end - start);
}

std::string ToLowerAscii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (unsigned char c : input) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

bool MatchesDomainOrSubdomain(std::string_view host, std::string_view suffix) {
  if (host == suffix) {
    return true;
  }
  return host.size() > suffix.size() &&
         host[host.size() - suffix.size() - 1] == '.' &&
         host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool IsBlockedHost(std::string_view lower_host) {
  for (std::string_view suffix : kBlockedHostSuffixes) {
    if (MatchesDomainOrSubdomain(lower_host, suffix)) {
      return true;
    }
  }
  return false;
}

bool ParseIpv4Strict(std::string_view host, std::array<uint8_t, 4>* out) {
  if (host.empty() || host.size() > 15) {
    return false;
  }
  size_t pos = 0;
  for (size_t part = 0; part < 4; ++part) {
    const size_t dot = host.find('.', pos);
    if (part < 3 && dot == std::string_view::npos) {
      return false;
    }
    if (part == 3 && dot != std::string_view::npos) {
      return false;
    }
    const std::string_view seg =
        part < 3 ? host.substr(pos, dot - pos) : host.substr(pos);
    if (seg.empty() || seg.size() > 3) {
      return false;
    }
    if (seg.size() > 1 && seg[0] == '0') {
      return false;
    }
    unsigned value = 0;
    for (char c : seg) {
      if (c < '0' || c > '9') {
        return false;
      }
      value = value * 10u + static_cast<unsigned>(c - '0');
    }
    if (value > 255u) {
      return false;
    }
    (*out)[part] = static_cast<uint8_t>(value);
    pos = dot + 1;
  }
  return true;
}

bool IsValidPort(std::string_view port) {
  if (port.empty() || port.size() > 5) {
    return false;
  }
  unsigned value = 0;
  for (char c : port) {
    if (c < '0' || c > '9') {
      return false;
    }
    value = value * 10u + static_cast<unsigned>(c - '0');
  }
  return value >= 1u && value <= 65535u;
}

bool IsValidIpv6Literal(std::string_view addr) {
  if (addr.size() < 2 || addr.size() > 45) {
    return false;
  }
  if (addr.find(':') == std::string_view::npos) {
    return false;
  }
  size_t double_colon_count = 0;
  for (size_t i = 0; i < addr.size(); ++i) {
    const char c = addr[i];
    const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                    c == ':' || c == '.';
    if (!ok) {
      return false;
    }
    if (c == ':' && i + 1 < addr.size() && addr[i + 1] == ':') {
      ++double_colon_count;
      if (i + 2 < addr.size() && addr[i + 2] == ':') {
        return false;
      }
    }
  }
  return double_colon_count <= 1;
}

bool IsBlockedIpv6Literal(std::string_view lower_addr) {
  if (lower_addr == "::" || lower_addr == "0:0:0:0:0:0:0:0") {
    return true;
  }
  // Block IPv4-mapped unspecified / metadata addresses.
  if (lower_addr.find("169.254.169.254") != std::string_view::npos ||
      lower_addr.find("::ffff:0.") != std::string_view::npos) {
    return true;
  }
  return false;
}

bool IsValidDnsHost(std::string_view host) {
  if (host.empty() || host.size() > kMaxDnsHostLength) {
    return false;
  }
  if (host.front() == '.' || host.back() == '.') {
    return false;
  }
  size_t label_count = 0;
  size_t start = 0;
  bool last_label_all_digits = false;
  while (start < host.size()) {
    const size_t dot = host.find('.', start);
    const std::string_view label = dot == std::string_view::npos
                                       ? host.substr(start)
                                       : host.substr(start, dot - start);
    if (label.empty() || label.size() > kMaxDnsLabelLength) {
      return false;
    }
    if (label.front() == '-' || label.back() == '-') {
      return false;
    }
    bool all_digits = true;
    for (char c : label) {
      const bool ok =
          (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
      if (!ok) {
        return false;
      }
      if (c < '0' || c > '9') {
        all_digits = false;
      }
    }
    last_label_all_digits = all_digits;
    ++label_count;
    if (dot == std::string_view::npos) {
      break;
    }
    start = dot + 1;
  }
  if (last_label_all_digits) {
    return false;
  }
  if (label_count < 2 && host != "localhost") {
    return false;
  }
  return true;
}

bool ValidateAndNormalizePath(std::string_view raw_path,
                              std::string* normalized_out) {
  if (raw_path.empty() || raw_path == "/") {
    normalized_out->clear();
    return true;
  }
  if (raw_path.front() != '/') {
    return false;
  }
  // Reject double slashes and unsafe characters.
  if (raw_path.find("//") != std::string_view::npos) {
    return false;
  }
  for (unsigned char c : raw_path) {
    if (c <= 0x20u || c == 0x7Fu || c == '\\' || c == '<' || c == '>' ||
        c == '"' || c == '\'' || c == '`' || c == '?' || c == '#') {
      return false;
    }
  }
  std::string_view work = raw_path;
  while (!work.empty() && work.back() == '/') {
    work.remove_suffix(1);
  }
  // Check every path segment for "." or ".." traversal.
  size_t pos = 1;
  while (pos <= work.size()) {
    const size_t next = work.find('/', pos);
    const std::string_view seg = next == std::string_view::npos
                                     ? work.substr(pos)
                                     : work.substr(pos, next - pos);
    if (seg.empty() || seg == "." || seg == "..") {
      return false;
    }
    if (next == std::string_view::npos) {
      break;
    }
    pos = next + 1;
  }

  // Strip known sync-server suffixes (/v1/command, /v1, /healthz) so users
  // pasting either the server root or the /v1 command URL get consistent
  // /healthz and /v1/command/ paths.
  auto strip_suffix = [&work](std::string_view suffix) {
    if (work.size() >= suffix.size() &&
        work.compare(work.size() - suffix.size(), suffix.size(), suffix) == 0) {
      work.remove_suffix(suffix.size());
      return true;
    }
    return false;
  };
  if (!strip_suffix("/v1/command")) {
    if (!strip_suffix("/v1")) {
      strip_suffix("/healthz");
    }
  }

  *normalized_out = std::string(work);
  return true;
}

// ---------------------------------------------------------------------------
// Minimal bounded protobuf wire encoder/decoder matching sync-server/protocol.
// ---------------------------------------------------------------------------

void AppendVarint(uint64_t value, std::vector<uint8_t>* out) {
  while (value >= 0x80u) {
    out->push_back(static_cast<uint8_t>((value & 0x7Fu) | 0x80u));
    value >>= 7;
  }
  out->push_back(static_cast<uint8_t>(value));
}

void AppendTag(uint32_t field_number,
               uint32_t wire_type,
               std::vector<uint8_t>* out) {
  AppendVarint((static_cast<uint64_t>(field_number) << 3) | wire_type, out);
}

void AppendVarintField(uint32_t field_number,
                       uint64_t value,
                       std::vector<uint8_t>* out) {
  AppendTag(field_number, 0u, out);
  AppendVarint(value, out);
}

void AppendBytesField(uint32_t field_number,
                      std::span<const uint8_t> bytes,
                      std::vector<uint8_t>* out) {
  AppendTag(field_number, 2u, out);
  AppendVarint(bytes.size(), out);
  out->insert(out->end(), bytes.begin(), bytes.end());
}

void AppendStringField(uint32_t field_number,
                       std::string_view text,
                       std::vector<uint8_t>* out) {
  AppendTag(field_number, 2u, out);
  AppendVarint(text.size(), out);
  out->insert(out->end(), text.begin(), text.end());
}

class ProtoReader {
 public:
  explicit ProtoReader(std::span<const uint8_t> data) : data_(data) {}

  bool eof() const { return pos_ >= data_.size(); }

  bool ReadVarint(uint64_t* out) {
    uint64_t result = 0;
    unsigned shift = 0;
    while (pos_ < data_.size() && shift < 64) {
      const uint8_t b = data_[pos_++];
      result |= static_cast<uint64_t>(b & 0x7Fu) << shift;
      if ((b & 0x80u) == 0) {
        *out = result;
        return true;
      }
      shift += 7;
    }
    return false;
  }

  bool ReadTag(uint32_t* field_number, uint32_t* wire_type) {
    uint64_t key = 0;
    if (!ReadVarint(&key) || key == 0) {
      return false;
    }
    const uint64_t num = key >> 3;
    if (num == 0 || num > 0x1FFFFFFFu) {
      return false;
    }
    *field_number = static_cast<uint32_t>(num);
    *wire_type = static_cast<uint32_t>(key & 0x7u);
    return true;
  }

  bool ReadLengthDelimited(std::span<const uint8_t>* out) {
    uint64_t len = 0;
    if (!ReadVarint(&len) || len > data_.size() - pos_) {
      return false;
    }
    *out = data_.subspan(pos_, static_cast<size_t>(len));
    pos_ += static_cast<size_t>(len);
    return true;
  }

  bool SkipField(uint32_t field_number, uint32_t wire_type, size_t depth) {
    if (depth > kMaxProtoNestingDepth) {
      return false;
    }
    switch (wire_type) {
      case 0: {
        uint64_t ignored = 0;
        return ReadVarint(&ignored);
      }
      case 1:
        if (data_.size() - pos_ < 8) {
          return false;
        }
        pos_ += 8;
        return true;
      case 2: {
        std::span<const uint8_t> ignored;
        return ReadLengthDelimited(&ignored);
      }
      case 3: {
        // Start group: skip until matching end group (wire type 4).
        while (!eof()) {
          uint32_t inner_num = 0;
          uint32_t inner_wire = 0;
          if (!ReadTag(&inner_num, &inner_wire)) {
            return false;
          }
          if (inner_wire == 4) {
            return inner_num == field_number;
          }
          if (!SkipField(inner_num, inner_wire, depth + 1)) {
            return false;
          }
        }
        return false;
      }
      case 5:
        if (data_.size() - pos_ < 4) {
          return false;
        }
        pos_ += 4;
        return true;
      default:
        return false;
    }
  }

 private:
  std::span<const uint8_t> data_;
  size_t pos_ = 0;
};

std::string SpanToString(std::span<const uint8_t> bytes) {
  return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

bool ParseEncryptedData(std::span<const uint8_t> bytes,
                        std::string* key_name_out,
                        std::string* blob_out,
                        size_t depth) {
  if (depth > kMaxProtoNestingDepth) {
    return false;
  }
  ProtoReader reader(bytes);
  while (!reader.eof()) {
    uint32_t num = 0;
    uint32_t wire = 0;
    if (!reader.ReadTag(&num, &wire)) {
      return false;
    }
    if (num == 1 && wire == 2) {
      std::span<const uint8_t> val;
      if (!reader.ReadLengthDelimited(&val)) {
        return false;
      }
      *key_name_out = SpanToString(val);
    } else if (num == 2 && wire == 2) {
      std::span<const uint8_t> val;
      if (!reader.ReadLengthDelimited(&val)) {
        return false;
      }
      *blob_out = SpanToString(val);
    } else if (!reader.SkipField(num, wire, depth + 1)) {
      return false;
    }
  }
  return true;
}

bool ParseEntitySpecifics(std::span<const uint8_t> bytes,
                          std::string* key_name_out,
                          std::string* blob_out,
                          size_t depth) {
  if (depth > kMaxProtoNestingDepth) {
    return false;
  }
  ProtoReader reader(bytes);
  while (!reader.eof()) {
    uint32_t num = 0;
    uint32_t wire = 0;
    if (!reader.ReadTag(&num, &wire)) {
      return false;
    }
    if (num == 1 && wire == 2) {
      std::span<const uint8_t> enc;
      if (!reader.ReadLengthDelimited(&enc) ||
          !ParseEncryptedData(enc, key_name_out, blob_out, depth + 1)) {
        return false;
      }
    } else if (!reader.SkipField(num, wire, depth + 1)) {
      return false;
    }
  }
  return true;
}

bool ParseCommitResponse(std::span<const uint8_t> bytes,
                         bool* commit_success_out,
                         int64_t* committed_version_out,
                         size_t depth) {
  if (depth > kMaxProtoNestingDepth) {
    return false;
  }
  ProtoReader reader(bytes);
  while (!reader.eof()) {
    uint32_t num = 0;
    uint32_t wire = 0;
    if (!reader.ReadTag(&num, &wire)) {
      return false;
    }
    // CommitResponse.EntryResponse is a proto2 group (field 1, wire type 3..4).
    if (num == 1 && wire == 3) {
      uint64_t resp_type = 0;
      int64_t version = 0;
      bool saw_end = false;
      while (!reader.eof()) {
        uint32_t gnum = 0;
        uint32_t gwire = 0;
        if (!reader.ReadTag(&gnum, &gwire)) {
          return false;
        }
        if (gwire == 4) {
          if (gnum != 1) {
            return false;
          }
          saw_end = true;
          break;
        }
        if (gnum == 2 && gwire == 0) {
          if (!reader.ReadVarint(&resp_type)) {
            return false;
          }
        } else if (gnum == 6 && gwire == 0) {
          uint64_t v = 0;
          if (!reader.ReadVarint(&v)) {
            return false;
          }
          version = static_cast<int64_t>(v);
        } else if (!reader.SkipField(gnum, gwire, depth + 1)) {
          return false;
        }
      }
      if (!saw_end) {
        return false;
      }
      if (resp_type == 1) {  // CommitResponse_SUCCESS
        *commit_success_out = true;
        *committed_version_out = std::max(*committed_version_out, version);
      }
    } else if (!reader.SkipField(num, wire, depth + 1)) {
      return false;
    }
  }
  return true;
}

bool ParseGetUpdatesResponse(std::span<const uint8_t> bytes,
                             bool* has_vault_out,
                             int64_t* vault_version_out,
                             std::string* vault_blob_out,
                             size_t depth) {
  if (depth > kMaxProtoNestingDepth) {
    return false;
  }
  ProtoReader reader(bytes);
  while (!reader.eof()) {
    uint32_t num = 0;
    uint32_t wire = 0;
    if (!reader.ReadTag(&num, &wire)) {
      return false;
    }
    if (num == 1 && wire == 2) {
      std::span<const uint8_t> entity_bytes;
      if (!reader.ReadLengthDelimited(&entity_bytes)) {
        return false;
      }
      ProtoReader er(entity_bytes);
      std::string id;
      int64_t version = 0;
      bool deleted = false;
      std::string key_name;
      std::string blob;
      while (!er.eof()) {
        uint32_t enum_id = 0;
        uint32_t ewire = 0;
        if (!er.ReadTag(&enum_id, &ewire)) {
          return false;
        }
        if (enum_id == 1 && ewire == 2) {
          std::span<const uint8_t> val;
          if (!er.ReadLengthDelimited(&val)) {
            return false;
          }
          id = SpanToString(val);
        } else if (enum_id == 4 && ewire == 0) {
          uint64_t v = 0;
          if (!er.ReadVarint(&v)) {
            return false;
          }
          version = static_cast<int64_t>(v);
        } else if (enum_id == 18 && ewire == 0) {
          uint64_t d = 0;
          if (!er.ReadVarint(&d)) {
            return false;
          }
          deleted = (d != 0);
        } else if (enum_id == 21 && ewire == 2) {
          std::span<const uint8_t> spec;
          if (!er.ReadLengthDelimited(&spec) ||
              !ParseEntitySpecifics(spec, &key_name, &blob, depth + 1)) {
            return false;
          }
        } else if (!er.SkipField(enum_id, ewire, depth + 1)) {
          return false;
        }
      }
      if (!deleted && !blob.empty() &&
          (id == kVaultSyncEntityId || key_name == kVaultSyncKeyName)) {
        if (!*has_vault_out || version >= *vault_version_out) {
          *has_vault_out = true;
          *vault_version_out = version;
          *vault_blob_out = std::move(blob);
        }
      }
    } else if (!reader.SkipField(num, wire, depth + 1)) {
      return false;
    }
  }
  return true;
}

}  // namespace

EndpointValidationResult ValidateSelfHostSyncUrl(std::string_view raw_url) {
  EndpointValidationResult result;
  const std::string_view trimmed = TrimAscii(raw_url);
  if (trimmed.empty()) {
    result.error = "Enter your self-hosted sync server address.";
    return result;
  }
  if (trimmed.size() > kMaxEndpointUrlLength) {
    result.error = "Server address is too long.";
    return result;
  }
  for (unsigned char c : trimmed) {
    if (c <= 0x20u || c == 0x7Fu || c == '\\' || c == '<' || c == '>' ||
        c == '"' || c == '\'' || c == '`') {
      result.error =
          "Server address contains spaces or unsupported characters.";
      return result;
    }
  }
  if (trimmed.find('?') != std::string_view::npos ||
      trimmed.find('#') != std::string_view::npos) {
    result.error =
        "Query parameters and fragments are not allowed in the sync address.";
    return result;
  }

  const size_t scheme_sep = trimmed.find("://");
  if (scheme_sep == std::string_view::npos) {
    result.error = "Include https:// (or http://127.0.0.1 for local testing).";
    return result;
  }

  const std::string scheme = ToLowerAscii(trimmed.substr(0, scheme_sep));
  const bool is_https = (scheme == "https");
  const bool is_http = (scheme == "http");
  if (!is_https && !is_http) {
    result.error =
        "Only https:// addresses (or local http://127.0.0.1 / http://[::1]) "
        "are allowed.";
    return result;
  }

  const std::string_view after_scheme = trimmed.substr(scheme_sep + 3);
  if (after_scheme.empty()) {
    result.error = "Server address is missing a host name.";
    return result;
  }

  const size_t slash = after_scheme.find('/');
  const std::string_view authority =
      slash == std::string_view::npos ? after_scheme
                                      : after_scheme.substr(0, slash);
  const std::string_view raw_path =
      slash == std::string_view::npos ? std::string_view()
                                      : after_scheme.substr(slash);

  if (authority.empty()) {
    result.error = "Server address is missing a host name.";
    return result;
  }
  if (authority.find('@') != std::string_view::npos) {
    result.error =
        "Credentials in the URL are not allowed. Use the bearer token field.";
    return result;
  }

  std::string canonical_host;
  std::string canonical_authority;
  std::string_view port_part;
  bool is_loopback = false;

  if (authority.front() == '[') {
    const size_t close = authority.find(']');
    if (close == std::string_view::npos || close <= 1) {
      result.error = "Invalid IPv6 host syntax.";
      return result;
    }
    const std::string lower_ip = ToLowerAscii(authority.substr(1, close - 1));
    if (!IsValidIpv6Literal(lower_ip) || IsBlockedIpv6Literal(lower_ip)) {
      result.error = "Unsupported or blocked IPv6 host address.";
      return result;
    }
    const std::string_view rest = authority.substr(close + 1);
    if (!rest.empty()) {
      if (rest.front() != ':' || !IsValidPort(rest.substr(1))) {
        result.error = "Invalid port number.";
        return result;
      }
      port_part = rest.substr(1);
    }
    is_loopback = (lower_ip == "::1");
    canonical_host = lower_ip;
    canonical_authority = "[" + lower_ip + "]";
  } else {
    const size_t colon = authority.find(':');
    std::string_view host_part = authority;
    if (colon != std::string_view::npos) {
      if (authority.find(':', colon + 1) != std::string_view::npos) {
        result.error = "Bracket IPv6 addresses like [::1].";
        return result;
      }
      port_part = authority.substr(colon + 1);
      if (!IsValidPort(port_part)) {
        result.error = "Invalid port number.";
        return result;
      }
      host_part = authority.substr(0, colon);
    }
    if (host_part.empty()) {
      result.error = "Server address is missing a host name.";
      return result;
    }

    std::string lower_host = ToLowerAscii(host_part);
    std::array<uint8_t, 4> ipv4{};
    if (ParseIpv4Strict(lower_host, &ipv4)) {
      // Block unspecified 0.0.0.0/8 and cloud metadata 169.254.169.254.
      if (ipv4[0] == 0 || (ipv4[0] == 169 && ipv4[1] == 254 && ipv4[2] == 169 &&
                           ipv4[3] == 254)) {
        result.error = "Blocked IP address.";
        return result;
      }
      is_loopback = (ipv4[0] == 127 && ipv4[1] == 0 && ipv4[2] == 0 &&
                     ipv4[3] == 1);
      canonical_host = lower_host;
      canonical_authority = lower_host;
    } else {
      if (!lower_host.empty() && lower_host.back() == '.') {
        lower_host.pop_back();
      }
      if (!IsValidDnsHost(lower_host)) {
        result.error = "Enter a valid server domain or loopback IP address.";
        return result;
      }
      if (IsBlockedHost(lower_host)) {
        result.error =
            "Google-hosted domains cannot be used for self-hosted sync.";
        return result;
      }
      canonical_host = lower_host;
      canonical_authority = lower_host;
    }
  }

  if (is_http && !is_loopback) {
    result.error =
        "Use https:// for remote servers. Plain http:// is allowed only for "
        "127.0.0.1 or [::1].";
    return result;
  }

  std::string normalized_path;
  if (!ValidateAndNormalizePath(raw_path, &normalized_path)) {
    result.error = "Server path is invalid.";
    return result;
  }

  std::string base = scheme + "://" + canonical_authority;
  if (!port_part.empty()) {
    base.push_back(':');
    base.append(port_part);
  }
  base.append(normalized_path);

  result.valid = true;
  result.is_loopback = is_loopback;
  result.host = canonical_host;
  result.normalized_base_url = base;
  result.healthz_url = base + "/healthz";
  result.command_url = base + "/v1/command/";
  return result;
}

TokenValidationResult ValidateBearerToken(std::string_view token) {
  TokenValidationResult result;
  if (token.size() < kMinBearerTokenLength) {
    result.error = "Bearer token must be at least 16 characters.";
    return result;
  }
  if (token.size() > kMaxBearerTokenLength) {
    result.error = "Bearer token is too long (512 characters max).";
    return result;
  }
  for (unsigned char c : token) {
    if (c < 0x21u || c > 0x7Eu) {
      result.error =
          "Bearer token must contain printable ASCII characters with no "
          "spaces or line breaks.";
      return result;
    }
  }
  result.valid = true;
  return result;
}

bool ParseHealthzResponse(int http_status, std::string_view body) {
  if (http_status != 200 || body.empty() ||
      body.size() > kMaxHealthzResponseBytes) {
    return false;
  }
  const std::string_view trimmed = TrimAscii(body);
  if (trimmed.size() < 2 || trimmed.front() != '{' || trimmed.back() != '}') {
    return false;
  }
  const size_t key_pos = trimmed.find("\"status\"");
  if (key_pos == std::string_view::npos) {
    return false;
  }
  size_t pos = key_pos + 8;
  while (pos < trimmed.size() &&
         IsAsciiSpace(static_cast<unsigned char>(trimmed[pos]))) {
    ++pos;
  }
  if (pos >= trimmed.size() || trimmed[pos] != ':') {
    return false;
  }
  ++pos;
  while (pos < trimmed.size() &&
         IsAsciiSpace(static_cast<unsigned char>(trimmed[pos]))) {
    ++pos;
  }
  return trimmed.compare(pos, 4, "\"ok\"") == 0;
}

std::vector<uint8_t> EncodeVaultCommitRequest(std::string_view vault_b64,
                                              std::string_view store_birthday,
                                              int64_t timestamp_ms) {
  // EncryptedData { key_name = "BSYNC01", blob = vault_b64 }
  std::vector<uint8_t> encrypted_data;
  AppendStringField(1, kVaultSyncKeyName, &encrypted_data);
  AppendStringField(2, vault_b64, &encrypted_data);

  // EntitySpecifics { encrypted = encrypted_data }
  std::vector<uint8_t> specifics;
  AppendBytesField(1, encrypted_data, &specifics);

  // SyncEntity
  std::vector<uint8_t> entity;
  AppendStringField(1, kVaultSyncEntityId, &entity);
  if (timestamp_ms > 0) {
    AppendVarintField(5, static_cast<uint64_t>(timestamp_ms), &entity);
    AppendVarintField(6, static_cast<uint64_t>(timestamp_ms), &entity);
  }
  AppendStringField(7, kVaultSyncEntityName, &entity);
  AppendBytesField(21, specifics, &entity);

  // CommitMessage { entries = [entity] }
  std::vector<uint8_t> commit;
  AppendBytesField(1, entity, &commit);

  // ClientToServerMessage
  std::vector<uint8_t> msg;
  AppendStringField(1, "", &msg);   // required share
  AppendVarintField(3, 1u, &msg);   // required message_contents = COMMIT (1)
  AppendBytesField(4, commit, &msg);
  if (!store_birthday.empty()) {
    AppendStringField(7, store_birthday, &msg);
  }
  return msg;
}

std::vector<uint8_t> EncodeVaultGetUpdatesRequest(
    std::string_view store_birthday) {
  // DataTypeProgressMarker { data_type_id = kVaultSyncDataTypeId }
  std::vector<uint8_t> marker;
  AppendVarintField(1, static_cast<uint64_t>(kVaultSyncDataTypeId), &marker);

  // GetUpdatesMessage { from_progress_marker = [marker] }
  std::vector<uint8_t> get_updates;
  AppendBytesField(6, marker, &get_updates);

  // ClientToServerMessage
  std::vector<uint8_t> msg;
  AppendStringField(1, "", &msg);  // required share
  AppendVarintField(3, 2u, &msg);  // required message_contents = GET_UPDATES (2)
  AppendBytesField(5, get_updates, &msg);
  if (!store_birthday.empty()) {
    AppendStringField(7, store_birthday, &msg);
  }
  return msg;
}

DecodedSyncResponse DecodeVaultSyncResponse(std::span<const uint8_t> wire) {
  DecodedSyncResponse out;
  if (wire.empty() || wire.size() > kMaxSelfHostResponseBytes) {
    out.error_message = "Empty or oversized sync server response.";
    return out;
  }

  ProtoReader reader(wire);
  bool saw_error_code = false;
  while (!reader.eof()) {
    uint32_t num = 0;
    uint32_t wire_type = 0;
    if (!reader.ReadTag(&num, &wire_type)) {
      out.error_message = "Malformed protobuf response from sync server.";
      return out;
    }
    if (num == 1 && wire_type == 2) {
      std::span<const uint8_t> commit_bytes;
      if (!reader.ReadLengthDelimited(&commit_bytes) ||
          !ParseCommitResponse(commit_bytes, &out.commit_success,
                               &out.committed_version, 1)) {
        out.error_message = "Malformed commit response from sync server.";
        return out;
      }
    } else if (num == 2 && wire_type == 2) {
      std::span<const uint8_t> gu_bytes;
      if (!reader.ReadLengthDelimited(&gu_bytes) ||
          !ParseGetUpdatesResponse(gu_bytes, &out.has_vault, &out.vault_version,
                                   &out.vault_blob_base64, 1)) {
        out.error_message = "Malformed updates response from sync server.";
        return out;
      }
    } else if (num == 4 && wire_type == 0) {
      uint64_t code = 100;
      if (!reader.ReadVarint(&code)) {
        out.error_message = "Malformed error code in sync server response.";
        return out;
      }
      out.error_code = static_cast<int32_t>(code);
      saw_error_code = true;
    } else if (num == 5 && wire_type == 2) {
      std::span<const uint8_t> msg;
      if (!reader.ReadLengthDelimited(&msg)) {
        out.error_message = "Malformed error message in sync server response.";
        return out;
      }
      out.error_message = SpanToString(msg);
    } else if (num == 6 && wire_type == 2) {
      std::span<const uint8_t> bday;
      if (!reader.ReadLengthDelimited(&bday)) {
        out.error_message = "Malformed birthday in sync server response.";
        return out;
      }
      out.store_birthday = SpanToString(bday);
    } else if (!reader.SkipField(num, wire_type, 1)) {
      out.error_message = "Unreadable field in sync server response.";
      return out;
    }
  }

  out.birthday_mismatch = (saw_error_code && out.error_code == 2);
  out.ok = saw_error_code && out.error_code == 0;
  return out;
}

}  // namespace boring::sync

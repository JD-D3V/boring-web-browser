// Standalone C++20 probe exercising the real production profile discovery
// rules in components/boring/importer/chromium_profile_rules.cc against real
// temporary directory layouts on disk. See test_importer_profiles.py.

#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "components/boring/importer/chromium_profile_rules.h"

namespace fs = std::filesystem;

namespace {

// Minimal JSON extractor for Local State's profile.info_cache used only by
// this offline test probe (production Chromium uses base::JSONReader).
class SimpleJson {
 public:
  explicit SimpleJson(std::string_view s) : s_(s) {}

  std::vector<boring::LocalStateProfileEntry> ExtractInfoCache() {
    std::vector<boring::LocalStateProfileEntry> out;
    const size_t cache_pos = s_.find("\"info_cache\"");
    if (cache_pos == std::string_view::npos) {
      return out;
    }
    pos_ = s_.find('{', cache_pos + 12);
    if (pos_ == std::string_view::npos) {
      return out;
    }
    ++pos_;
    while (true) {
      SkipWs();
      if (Eof() || s_[pos_] == '}') {
        break;
      }
      if (s_[pos_] != '"') {
        break;
      }
      std::string key;
      if (!ReadString(&key)) {
        break;
      }
      SkipWs();
      if (Eof() || s_[pos_] != ':') {
        break;
      }
      ++pos_;
      SkipWs();
      std::string display_name;
      if (!Eof() && s_[pos_] == '{') {
        if (!ReadProfileDict(&display_name)) {
          break;
        }
      } else {
        if (!SkipValue()) {
          break;
        }
      }
      boring::LocalStateProfileEntry entry;
      entry.folder_key = std::move(key);
      entry.display_name = std::move(display_name);
      out.push_back(std::move(entry));
      SkipWs();
      if (!Eof() && s_[pos_] == ',') {
        ++pos_;
      }
    }
    return out;
  }

 private:
  bool Eof() const { return pos_ >= s_.size(); }

  void SkipWs() {
    while (!Eof() &&
           (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' ||
            s_[pos_] == '\n')) {
      ++pos_;
    }
  }

  bool ReadString(std::string* out) {
    out->clear();
    if (Eof() || s_[pos_] != '"') {
      return false;
    }
    ++pos_;
    while (!Eof()) {
      const char c = s_[pos_++];
      if (c == '"') {
        return true;
      }
      if (c == '\\') {
        if (Eof()) {
          return false;
        }
        const char esc = s_[pos_++];
        switch (esc) {
          case 'n':
            out->push_back('\n');
            break;
          case 'r':
            out->push_back('\r');
            break;
          case 't':
            out->push_back('\t');
            break;
          default:
            out->push_back(esc);
            break;
        }
      } else {
        out->push_back(c);
      }
    }
    return false;
  }

  bool SkipValue() {
    SkipWs();
    if (Eof()) {
      return false;
    }
    if (s_[pos_] == '"') {
      std::string dummy;
      return ReadString(&dummy);
    }
    if (s_[pos_] == '{' || s_[pos_] == '[') {
      const char open = s_[pos_++];
      const char close = open == '{' ? '}' : ']';
      int depth = 1;
      while (!Eof() && depth > 0) {
        if (s_[pos_] == '"') {
          std::string dummy;
          if (!ReadString(&dummy)) {
            return false;
          }
          continue;
        }
        if (s_[pos_] == open) {
          ++depth;
        } else if (s_[pos_] == close) {
          --depth;
        }
        ++pos_;
      }
      return depth == 0;
    }
    while (!Eof() && s_[pos_] != ',' && s_[pos_] != '}' && s_[pos_] != ']') {
      ++pos_;
    }
    return true;
  }

  bool ReadProfileDict(std::string* name_out) {
    if (Eof() || s_[pos_] != '{') {
      return false;
    }
    ++pos_;
    while (true) {
      SkipWs();
      if (Eof()) {
        return false;
      }
      if (s_[pos_] == '}') {
        ++pos_;
        return true;
      }
      std::string field;
      if (!ReadString(&field)) {
        return false;
      }
      SkipWs();
      if (Eof() || s_[pos_] != ':') {
        return false;
      }
      ++pos_;
      SkipWs();
      if (field == "name" && !Eof() && s_[pos_] == '"') {
        if (!ReadString(name_out)) {
          return false;
        }
      } else {
        if (!SkipValue()) {
          return false;
        }
      }
      SkipWs();
      if (!Eof() && s_[pos_] == ',') {
        ++pos_;
      }
    }
  }

  std::string_view s_;
  size_t pos_ = 0;
};

class DiskProfileFs final : public boring::ProfileFs {
 public:
  bool DirectoryExists(std::string_view path) const override {
    std::error_code ec;
    return fs::is_directory(fs::path(std::string(path)), ec);
  }

  bool PathExists(std::string_view path) const override {
    std::error_code ec;
    return fs::exists(fs::path(std::string(path)), ec);
  }

  std::vector<boring::LocalStateProfileEntry> ReadLocalStateProfiles(
      std::string_view user_data_dir) const override {
    const fs::path local_state =
        fs::path(std::string(user_data_dir)) / "Local State";
    std::ifstream in(local_state, std::ios::binary);
    if (!in) {
      return {};
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    const std::string text = buf.str();
    SimpleJson parser(text);
    return parser.ExtractInfoCache();
  }
};

const boring::BrowserSourceSpec* FindSource(std::string_view id) {
  for (const auto& s : boring::KnownBrowserSources()) {
    if (id == s.id) {
      return &s;
    }
  }
  return nullptr;
}

}  // namespace

int main() {
  DiskProfileFs disk_fs;
  std::string line;
  while (std::getline(std::cin, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    if (line.empty()) {
      continue;
    }
    const size_t sp = line.find(' ');
    const std::string cmd = sp == std::string::npos ? line : line.substr(0, sp);
    const std::string arg =
        sp == std::string::npos ? std::string() : line.substr(sp + 1);

    if (cmd == "SOURCES") {
      for (const auto& s : boring::KnownBrowserSources()) {
        std::cout << s.id << "|" << s.name << "|" << s.dir_switch << "|"
                  << (s.root == boring::BrowserAppDataRoot::kRoaming ? "roaming"
                                                                     : "local")
                  << "|" << s.relative_path << "|"
                  << (s.layout == boring::ProfileLayout::kRootOrMultiProfile
                          ? "root_or_multi"
                          : "multi")
                  << "\n";
      }
      std::cout << "END\n";
    } else if (cmd == "SAFE") {
      std::cout << (boring::IsSafeProfileFolderName(arg) ? "1" : "0") << "\n";
    } else if (cmd == "LABEL") {
      const size_t bar = arg.find('|');
      const std::string raw =
          bar == std::string::npos ? arg : arg.substr(0, bar);
      const std::string fb =
          bar == std::string::npos ? std::string() : arg.substr(bar + 1);
      std::cout << boring::CleanProfileLabel(raw, fb) << "\n";
    } else if (cmd == "NORM") {
      std::cout << boring::NormalizeProfilePathKey(arg) << "\n";
    } else if (cmd == "DISCOVER") {
      std::vector<std::pair<const boring::BrowserSourceSpec*, std::string>>
          dirs;
      std::stringstream ss(arg);
      std::string pair;
      while (std::getline(ss, pair, '|')) {
        const size_t eq = pair.find('=');
        if (eq == std::string::npos) {
          continue;
        }
        const std::string id = pair.substr(0, eq);
        const std::string dir = pair.substr(eq + 1);
        if (const auto* spec = FindSource(id)) {
          dirs.emplace_back(spec, dir);
        }
      }
      const auto profiles = boring::DiscoverAllProfiles(dirs, disk_fs);
      for (const auto& p : profiles) {
        std::cout << p.browser_id << "|" << p.importer_name << "|"
                  << p.profile_label << "|" << p.services_supported << "|"
                  << p.source_path << "\n";
      }
      std::cout << "END\n";
    } else {
      std::cout << "UNKNOWN\n";
    }
  }
  return 0;
}

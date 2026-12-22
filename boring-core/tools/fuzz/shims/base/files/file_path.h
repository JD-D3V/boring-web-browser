// Copyright 2026 boring. BSD style license.

#ifndef TOOLS_FUZZ_SHIMS_BASE_FILES_FILE_PATH_H_
#define TOOLS_FUZZ_SHIMS_BASE_FILES_FILE_PATH_H_

#include <filesystem>
#include <string>
#include <string_view>

namespace base {

class FilePath {
 public:
  FilePath() = default;
  explicit FilePath(std::string path) : path_(std::move(path)) {}

  static FilePath FromUTF8Unsafe(std::string_view utf8) {
    return FilePath(std::string(utf8));
  }

  bool empty() const { return path_.empty(); }

  FilePath DirName() const {
    return FilePath(std::filesystem::path(path_).parent_path().string());
  }

  const std::string& value() const { return path_; }

 private:
  std::string path_;
};

}  // namespace base

#endif  // TOOLS_FUZZ_SHIMS_BASE_FILES_FILE_PATH_H_

// Copyright 2026 boring. BSD style license.

#ifndef TOOLS_FUZZ_SHIMS_BASE_FILES_FILE_UTIL_H_
#define TOOLS_FUZZ_SHIMS_BASE_FILES_FILE_UTIL_H_

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <string>

#include "base/files/file_path.h"

namespace base {

inline bool DirectoryExists(const FilePath& path) {
  std::error_code ec;
  return std::filesystem::is_directory(std::filesystem::path(path.value()), ec);
}

inline bool ReadFileToStringWithMaxSize(const FilePath& path,
                                        std::string* contents,
                                        size_t max_size) {
  if (!contents) {
    return false;
  }
  contents->clear();
  std::error_code ec;
  const auto sz = std::filesystem::file_size(path.value(), ec);
  if (ec || sz > max_size) {
    return false;
  }
  std::ifstream in(path.value(), std::ios::binary);
  if (!in) {
    return false;
  }
  contents->assign((std::istreambuf_iterator<char>(in)),
                   std::istreambuf_iterator<char>());
  return contents->size() <= max_size;
}

}  // namespace base

#endif  // TOOLS_FUZZ_SHIMS_BASE_FILES_FILE_UTIL_H_

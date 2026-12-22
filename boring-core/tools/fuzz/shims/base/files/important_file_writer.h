// Copyright 2026 boring. BSD style license.

#ifndef TOOLS_FUZZ_SHIMS_BASE_FILES_IMPORTANT_FILE_WRITER_H_
#define TOOLS_FUZZ_SHIMS_BASE_FILES_IMPORTANT_FILE_WRITER_H_

#include <fstream>
#include <string_view>

#include "base/files/file_path.h"

namespace base {

class ImportantFileWriter {
 public:
  static bool WriteFileAtomically(const FilePath& path, std::string_view data) {
    std::ofstream out(path.value(), std::ios::binary | std::ios::trunc);
    if (!out) {
      return false;
    }
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    return out.good();
  }
};

}  // namespace base

#endif  // TOOLS_FUZZ_SHIMS_BASE_FILES_IMPORTANT_FILE_WRITER_H_

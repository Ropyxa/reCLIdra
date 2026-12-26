#ifndef RECLIDRA_BASE_MAPPED_FILE_H_
#define RECLIDRA_BASE_MAPPED_FILE_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace reclidra::base {

struct FileFingerprint {
  uint64_t file_size = 0;
  uint64_t last_write_ticks = 0;

  [[nodiscard]] constexpr bool operator==(
      const FileFingerprint& other) const noexcept {
    return file_size == other.file_size &&
           last_write_ticks == other.last_write_ticks;
  }
  [[nodiscard]] constexpr bool operator!=(
      const FileFingerprint& other) const noexcept {
    return !(*this == other);
  }
};

// Read-only memory-mapped file with zero WinAPI leakage in the header.
class MappedFile {
 public:
  MappedFile() = default;
  ~MappedFile();

  MappedFile(const MappedFile&) = delete;
  MappedFile& operator=(const MappedFile&) = delete;

  MappedFile(MappedFile&& other) noexcept;
  MappedFile& operator=(MappedFile&& other) noexcept;

  // Opens and maps the file at `utf8_path`. On failure, populates `error_out`
  // (when non-null) and returns std::nullopt.
  [[nodiscard]] static std::optional<MappedFile> Open(
      std::string_view utf8_path, std::string* error_out = nullptr);

  void Close() noexcept;

  [[nodiscard]] bool is_open() const noexcept { return view_ != nullptr; }
  [[nodiscard]] size_t size() const noexcept { return size_; }
  [[nodiscard]] const FileFingerprint& fingerprint() const noexcept {
    return fingerprint_;
  }
  [[nodiscard]] std::span<const uint8_t> bytes() const noexcept {
    if (view_ == nullptr || size_ == 0) {
      return {};
    }
    return {static_cast<const uint8_t*>(view_), size_};
  }

 private:
  void* file_handle_ = nullptr;
  void* mapping_handle_ = nullptr;
  const void* view_ = nullptr;
  size_t size_ = 0;
  FileFingerprint fingerprint_{};
};

// Queries file size and last-write timestamp on disk without mapping the file.
[[nodiscard]] std::optional<FileFingerprint> QueryFileFingerprint(
    std::string_view utf8_path) noexcept;

// Reads up to `max_bytes` from the start of `utf8_path` without holding an open
// mapping. Returns std::nullopt if the file cannot be opened.
[[nodiscard]] std::optional<std::vector<uint8_t>> ReadFilePrefix(
    std::string_view utf8_path, size_t max_bytes);

// Returns the directory containing the current executable (UTF-8).
[[nodiscard]] std::string GetExecutableDirectory();

// Returns the sanitized filename stem (without extension) from a path.
[[nodiscard]] std::string GetSanitizedFileStem(std::string_view path);

// Returns the value of an environment variable in UTF-8, if set and non-empty.
[[nodiscard]] std::optional<std::string> GetEnvVar(std::string_view name);

}  // namespace reclidra::base

#endif  // RECLIDRA_BASE_MAPPED_FILE_H_

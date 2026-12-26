#ifndef RECLIDRA_PE_MINIDUMP_H_
#define RECLIDRA_PE_MINIDUMP_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace reclidra::pe {

struct MinidumpXmm128 {
  uint64_t low = 0;
  uint64_t high = 0;
};

struct MinidumpContextX64 {
  bool valid = false;
  bool has_xmm = false;
  uint32_t context_flags = 0;
  uint32_t mx_csr = 0;
  uint32_t eflags = 0;

  uint64_t rax = 0;
  uint64_t rcx = 0;
  uint64_t rdx = 0;
  uint64_t rbx = 0;
  uint64_t rsp = 0;
  uint64_t rbp = 0;
  uint64_t rsi = 0;
  uint64_t rdi = 0;
  uint64_t r8 = 0;
  uint64_t r9 = 0;
  uint64_t r10 = 0;
  uint64_t r11 = 0;
  uint64_t r12 = 0;
  uint64_t r13 = 0;
  uint64_t r14 = 0;
  uint64_t r15 = 0;
  uint64_t rip = 0;

  std::array<MinidumpXmm128, 16> xmm{};
};

struct MinidumpMemoryRange {
  uint64_t start_va = 0;
  uint64_t size = 0;
  size_t file_offset = 0;
};

struct MinidumpThread {
  uint32_t thread_id = 0;
  uint64_t teb_va = 0;
  uint64_t stack_start_va = 0;
  uint64_t stack_size = 0;
  MinidumpContextX64 context;
};

struct MinidumpModule {
  uint64_t base_va = 0;
  uint32_t size_of_image = 0;
  uint32_t time_date_stamp = 0;
  uint32_t checksum = 0;
  std::string full_path;
  std::string short_name;
  std::string pdb_path;
};

struct MinidumpException {
  uint32_t thread_id = 0;
  uint32_t exception_code = 0;
  uint32_t exception_flags = 0;
  uint64_t exception_address = 0;
  uint32_t num_params = 0;
  std::array<uint64_t, 15> params{};
  MinidumpContextX64 context;
};

// Returns true if `prefix` starts with the 4-byte `'MDMP'` signature.
[[nodiscard]] bool IsMinidumpBytes(std::span<const uint8_t> prefix) noexcept;

// Read-only Windows x64 Minidump (`MDMP`) parser over a memory-mapped byte
// span. Zero WinAPI or DbgHelp dependency.
class Minidump {
 public:
  [[nodiscard]] static std::optional<Minidump> Parse(
      std::span<const uint8_t> raw_bytes, std::string* error_out = nullptr);

  [[nodiscard]] uint32_t time_date_stamp() const noexcept {
    return time_date_stamp_;
  }
  [[nodiscard]] uint64_t flags() const noexcept { return flags_; }
  [[nodiscard]] uint16_t processor_architecture() const noexcept {
    return processor_arch_;
  }

  [[nodiscard]] const std::optional<MinidumpException>& exception()
      const noexcept {
    return exception_;
  }
  [[nodiscard]] const std::vector<MinidumpThread>& threads() const noexcept {
    return threads_;
  }
  [[nodiscard]] const std::vector<MinidumpModule>& modules() const noexcept {
    return modules_;
  }
  [[nodiscard]] const std::vector<MinidumpMemoryRange>& memory_ranges()
      const noexcept {
    return memory_ranges_;
  }

  [[nodiscard]] const MinidumpModule* FindModuleByVa(
      uint64_t va) const noexcept;
  [[nodiscard]] const MinidumpThread* FindThreadById(
      uint32_t thread_id) const noexcept;

  // Returns a contiguous slice of captured dump memory starting at `va` (up to
  // `max_len` bytes), or an empty span if `va` is not present in the dump.
  [[nodiscard]] std::span<const uint8_t> ReadMemory(
      uint64_t va, size_t max_len) const noexcept;

  [[nodiscard]] std::optional<uint64_t> ReadU64(uint64_t va) const noexcept;
  [[nodiscard]] std::optional<uint32_t> ReadU32(uint64_t va) const noexcept;

 private:
  std::span<const uint8_t> raw_;
  uint32_t time_date_stamp_ = 0;
  uint64_t flags_ = 0;
  uint16_t processor_arch_ = 0;
  std::optional<MinidumpException> exception_;
  std::vector<MinidumpThread> threads_;
  std::vector<MinidumpModule> modules_;
  std::vector<MinidumpMemoryRange> memory_ranges_;
};

}  // namespace reclidra::pe

#endif  // RECLIDRA_PE_MINIDUMP_H_

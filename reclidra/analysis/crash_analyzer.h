#ifndef RECLIDRA_ANALYSIS_CRASH_ANALYZER_H_
#define RECLIDRA_ANALYSIS_CRASH_ANALYZER_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "reclidra/analysis/disassembler.h"
#include "reclidra/pe/minidump.h"

namespace reclidra::analysis {

struct CrashAnalysisOptions {
  std::optional<uint32_t> thread_id;
  size_t max_frames = 48;
  size_t disasm_insns = 12;
  // Directory of the target binary on disk (used to locate sibling DLLs such
  // as `physfs.dll` or `reClausewitz.dll` for automatic export/.pdata loading).
  std::string target_dir;
};

struct CrashRegisterInfo {
  std::string name;
  uint64_t value = 0;
  std::string annotation;
};

struct CrashXmmInfo {
  std::string name;
  uint64_t low = 0;
  uint64_t high = 0;
  float f32_0 = 0.0f;
  double f64_0 = 0.0;
};

struct CrashStackFrame {
  uint32_t index = 0;
  bool exact_unwind = false;
  uint64_t instruction_va = 0;
  uint64_t stack_ptr_va = 0;
  std::string module_name;
  uint32_t module_rva = 0;
  uint32_t func_begin_rva = 0;
  uint32_t func_offset = 0;
  std::string symbol;
  std::string export_offset;
};

struct CrashDisasmLine {
  uint64_t va = 0;
  uint32_t rva = 0;
  bool is_fault_ip = false;
  std::string bytes_hex;
  std::string text;
  std::string comment;
};

struct CrashReport {
  bool has_exception = false;
  uint32_t thread_id = 0;
  uint32_t total_threads = 0;
  uint32_t total_modules = 0;

  uint32_t exception_code = 0;
  std::string exception_name;
  uint64_t exception_address = 0;
  std::string access_operation;  // "READ", "WRITE", "EXEC", or empty
  std::optional<uint64_t> access_target_va;

  std::string primary_module_name;
  uint64_t primary_module_base = 0;
  bool primary_timestamp_mismatch = false;

  std::string fault_location;
  uint32_t eflags = 0;
  std::vector<CrashRegisterInfo> registers;
  std::vector<CrashXmmInfo> xmm_registers;
  std::vector<CrashDisasmLine> disasm;
  std::vector<CrashStackFrame> frames;
  std::vector<uint64_t> stack_preview_qwords;
  uint64_t stack_preview_base_va = 0;
};

// Analyzes a parsed Windows x64 `Minidump`, symbolizing addresses against the
// primary binary's `AnnotationContext` (if provided) as well as any local DLLs
// listed in `ModuleListStream` found on disk.
[[nodiscard]] CrashReport AnalyzeCrashMinidump(
    const pe::Minidump& dmp, const AnnotationContext* primary_ctx = nullptr,
    std::string_view primary_exe_path = "",
    const CrashAnalysisOptions& options = {});

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_CRASH_ANALYZER_H_

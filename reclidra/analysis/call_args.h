#ifndef RECLIDRA_ANALYSIS_CALL_ARGS_H_
#define RECLIDRA_ANALYSIS_CALL_ARGS_H_

#include <cstdint>
#include <string>
#include <vector>

#include "reclidra/analysis/disassembler.h"

namespace reclidra::analysis {

struct CallStackArg {
  uint32_t caller_offset = 0;  // e.g. 0x20 for 5th arg before CALL pushes RIP
  uint32_t width_bits = 0;     // 8, 16, 32, 64, 128
  bool is_float = false;
  std::string value;
};

struct CallArgsInfo {
  std::string rcx;
  std::string rdx;
  std::string r8;
  std::string r9;

  // Per-slot metadata (0..3) observed at the callsite:
  // `slot_bits`: 8/16/32/64/128, or 0 if only a width-neutral XMM copy was
  // seen.
  uint32_t slot_bits[4] = {};
  bool slot_is_float[4] = {};
  std::vector<CallStackArg> stack_args;

  [[nodiscard]] bool Empty() const noexcept {
    return rcx.empty() && rdx.empty() && r8.empty() && r9.empty() &&
           stack_args.empty();
  }

  // Formats non-empty arguments as a compact string, e.g.
  // `rcx=[this], rdx="foo", r8=0x10, [rsp+0x20]=1`.
  [[nodiscard]] std::string FormatCompact() const;
};

// Performs a short intra-block backward slice (up to ~32 instructions before
// `call_rva`) to recover x64 fastcall register arguments (`rcx`/`xmm0`..`r9`/
// `xmm3`) and outgoing stack arguments (`[rsp+0x20..]`).
[[nodiscard]] CallArgsInfo ExtractCallArgs(const AnnotationContext& ctx,
                                           uint32_t call_rva);

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_CALL_ARGS_H_

#include "reclidra/analysis/function_signature.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cstdio>
#include <map>
#include <unordered_set>

#include "reclidra/analysis/call_args.h"
#include "reclidra/base/hex.h"

namespace reclidra::analysis {
namespace {

struct IntRegInfo {
  int slot = -1;      // 0=rcx, 1=rdx, 2=r8, 3=r9
  uint32_t bits = 0;  // 8, 16, 32, 64
  const char* name = "";
};

[[nodiscard]] IntRegInfo ClassifyIntArgReg(ZydisRegister reg) noexcept {
  switch (reg) {
    case ZYDIS_REGISTER_RCX:
      return {0, 64, "rcx"};
    case ZYDIS_REGISTER_ECX:
      return {0, 32, "ecx"};
    case ZYDIS_REGISTER_CX:
      return {0, 16, "cx"};
    case ZYDIS_REGISTER_CL:
      return {0, 8, "cl"};
    case ZYDIS_REGISTER_CH:
      return {0, 8, "ch"};
    case ZYDIS_REGISTER_RDX:
      return {1, 64, "rdx"};
    case ZYDIS_REGISTER_EDX:
      return {1, 32, "edx"};
    case ZYDIS_REGISTER_DX:
      return {1, 16, "dx"};
    case ZYDIS_REGISTER_DL:
      return {1, 8, "dl"};
    case ZYDIS_REGISTER_DH:
      return {1, 8, "dh"};
    case ZYDIS_REGISTER_R8:
      return {2, 64, "r8"};
    case ZYDIS_REGISTER_R8D:
      return {2, 32, "r8d"};
    case ZYDIS_REGISTER_R8W:
      return {2, 16, "r8w"};
    case ZYDIS_REGISTER_R8B:
      return {2, 8, "r8b"};
    case ZYDIS_REGISTER_R9:
      return {3, 64, "r9"};
    case ZYDIS_REGISTER_R9D:
      return {3, 32, "r9d"};
    case ZYDIS_REGISTER_R9W:
      return {3, 16, "r9w"};
    case ZYDIS_REGISTER_R9B:
      return {3, 8, "r9b"};
    default:
      return {};
  }
}

[[nodiscard]] int ClassifyXmmArgReg(ZydisRegister reg) noexcept {
  switch (reg) {
    case ZYDIS_REGISTER_XMM0:
      return 0;
    case ZYDIS_REGISTER_XMM1:
      return 1;
    case ZYDIS_REGISTER_XMM2:
      return 2;
    case ZYDIS_REGISTER_XMM3:
      return 3;
    default:
      return -1;
  }
}

[[nodiscard]] const char* CanonicalIntRegName(int slot) noexcept {
  switch (slot) {
    case 0:
      return "rcx";
    case 1:
      return "rdx";
    case 2:
      return "r8";
    case 3:
      return "r9";
    default:
      return "?";
  }
}

[[nodiscard]] const char* CanonicalXmmRegName(int slot) noexcept {
  switch (slot) {
    case 0:
      return "xmm0";
    case 1:
      return "xmm1";
    case 2:
      return "xmm2";
    case 3:
      return "xmm3";
    default:
      return "?";
  }
}

[[nodiscard]] bool IsSelfZeroing(const ZydisDecodedInstruction& insn,
                                 const ZydisDecodedOperand* operands) noexcept {
  if (insn.operand_count_visible < 2) {
    return false;
  }
  const bool zero_op = insn.mnemonic == ZYDIS_MNEMONIC_XOR ||
                       insn.mnemonic == ZYDIS_MNEMONIC_SUB ||
                       insn.mnemonic == ZYDIS_MNEMONIC_PXOR ||
                       insn.mnemonic == ZYDIS_MNEMONIC_XORPS ||
                       insn.mnemonic == ZYDIS_MNEMONIC_XORPD ||
                       insn.mnemonic == ZYDIS_MNEMONIC_VPXOR ||
                       insn.mnemonic == ZYDIS_MNEMONIC_VXORPS ||
                       insn.mnemonic == ZYDIS_MNEMONIC_VXORPD;
  if (!zero_op) {
    return false;
  }
  if (operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
      operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
      operands[0].reg.value == operands[1].reg.value) {
    return true;
  }
  return false;
}

[[nodiscard]] bool IsXmmRegister(ZydisRegister reg) noexcept {
  return reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM15;
}

[[nodiscard]] int XmmRegisterIndex(ZydisRegister reg) noexcept {
  if (reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM15) {
    return static_cast<int>(reg - ZYDIS_REGISTER_XMM0);
  }
  return -1;
}

[[nodiscard]] bool IsNeutralXmmRegCopy(
    const ZydisDecodedInstruction& insn,
    const ZydisDecodedOperand* operands) noexcept {
  if (insn.operand_count_visible < 2 ||
      operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
      operands[1].type != ZYDIS_OPERAND_TYPE_REGISTER ||
      !IsXmmRegister(operands[0].reg.value) ||
      !IsXmmRegister(operands[1].reg.value)) {
    return false;
  }
  switch (insn.mnemonic) {
    case ZYDIS_MNEMONIC_MOVAPS:
    case ZYDIS_MNEMONIC_MOVUPS:
    case ZYDIS_MNEMONIC_MOVAPD:
    case ZYDIS_MNEMONIC_MOVUPD:
    case ZYDIS_MNEMONIC_MOVDQA:
    case ZYDIS_MNEMONIC_MOVDQU:
    case ZYDIS_MNEMONIC_VMOVAPS:
    case ZYDIS_MNEMONIC_VMOVUPS:
    case ZYDIS_MNEMONIC_VMOVAPD:
    case ZYDIS_MNEMONIC_VMOVUPD:
      return true;
    default:
      return false;
  }
}

// Classifies an instruction operating on a tracked XMM value:
//   32  = scalar single-precision float (*ss, comiss, cvtss2*, ...)
//   64  = scalar double-precision (*sd, comisd, cvtsd2*, ...)
//   128 = explicit packed vector operation (addps, mulps, shufps, 128B mem)
//   0   = width-neutral (reg-to-reg movaps, or bitwise xorps/andps sign mask)
[[nodiscard]] uint32_t ClassifyXmmUsageBits(const ZydisDecodedInstruction& insn,
                                            const ZydisDecodedOperand* operands,
                                            bool as_source_operand) noexcept {
  if (IsNeutralXmmRegCopy(insn, operands)) {
    return 0;
  }
  switch (insn.mnemonic) {
    case ZYDIS_MNEMONIC_MOVSS:
    case ZYDIS_MNEMONIC_ADDSS:
    case ZYDIS_MNEMONIC_SUBSS:
    case ZYDIS_MNEMONIC_MULSS:
    case ZYDIS_MNEMONIC_DIVSS:
    case ZYDIS_MNEMONIC_COMISS:
    case ZYDIS_MNEMONIC_UCOMISS:
    case ZYDIS_MNEMONIC_CVTSS2SI:
    case ZYDIS_MNEMONIC_CVTTSS2SI:
    case ZYDIS_MNEMONIC_MINSS:
    case ZYDIS_MNEMONIC_MAXSS:
    case ZYDIS_MNEMONIC_SQRTSS:
    case ZYDIS_MNEMONIC_MOVD:
      return 32;
    case ZYDIS_MNEMONIC_CVTSS2SD:
      return as_source_operand ? 32 : 64;
    case ZYDIS_MNEMONIC_CVTSI2SS:
      return 32;
    case ZYDIS_MNEMONIC_MOVSD:
    case ZYDIS_MNEMONIC_ADDSD:
    case ZYDIS_MNEMONIC_SUBSD:
    case ZYDIS_MNEMONIC_MULSD:
    case ZYDIS_MNEMONIC_DIVSD:
    case ZYDIS_MNEMONIC_COMISD:
    case ZYDIS_MNEMONIC_UCOMISD:
    case ZYDIS_MNEMONIC_CVTSD2SI:
    case ZYDIS_MNEMONIC_CVTTSD2SI:
    case ZYDIS_MNEMONIC_MINSD:
    case ZYDIS_MNEMONIC_MAXSD:
    case ZYDIS_MNEMONIC_SQRTSD:
    case ZYDIS_MNEMONIC_MOVQ:
      return 64;
    case ZYDIS_MNEMONIC_CVTSD2SS:
      return as_source_operand ? 64 : 32;
    case ZYDIS_MNEMONIC_CVTSI2SD:
      return 64;
    // Bitwise XMM ops are frequently emitted by MSVC on scalar floats/doubles
    // for sign negation (`xorps`) and `fabs` (`andps`). Treat as width-neutral.
    case ZYDIS_MNEMONIC_XORPS:
    case ZYDIS_MNEMONIC_XORPD:
    case ZYDIS_MNEMONIC_PXOR:
    case ZYDIS_MNEMONIC_ANDPS:
    case ZYDIS_MNEMONIC_ANDPD:
    case ZYDIS_MNEMONIC_ANDNPS:
    case ZYDIS_MNEMONIC_ANDNPD:
    case ZYDIS_MNEMONIC_ORPS:
    case ZYDIS_MNEMONIC_ORPD:
      return 0;
    case ZYDIS_MNEMONIC_ADDPS:
    case ZYDIS_MNEMONIC_SUBPS:
    case ZYDIS_MNEMONIC_MULPS:
    case ZYDIS_MNEMONIC_DIVPS:
    case ZYDIS_MNEMONIC_MINPS:
    case ZYDIS_MNEMONIC_MAXPS:
    case ZYDIS_MNEMONIC_SQRTPS:
    case ZYDIS_MNEMONIC_RSQRTPS:
    case ZYDIS_MNEMONIC_RCPPS:
    case ZYDIS_MNEMONIC_SHUFPS:
    case ZYDIS_MNEMONIC_UNPCKLPS:
    case ZYDIS_MNEMONIC_UNPCKHPS:
    case ZYDIS_MNEMONIC_HADDPS:
    case ZYDIS_MNEMONIC_HSUBPS:
    case ZYDIS_MNEMONIC_DPPS:
    case ZYDIS_MNEMONIC_ADDPD:
    case ZYDIS_MNEMONIC_SUBPD:
    case ZYDIS_MNEMONIC_MULPD:
    case ZYDIS_MNEMONIC_DIVPD:
    case ZYDIS_MNEMONIC_SHUFPD:
    case ZYDIS_MNEMONIC_PSHUFD:
      return 128;
    case ZYDIS_MNEMONIC_MOVUPS:
    case ZYDIS_MNEMONIC_MOVUPD:
    case ZYDIS_MNEMONIC_MOVDQU:
      return 128;
    case ZYDIS_MNEMONIC_MOVAPS:
    case ZYDIS_MNEMONIC_MOVAPD:
    case ZYDIS_MNEMONIC_MOVDQA:
      if (insn.operand_count_visible >= 2 &&
          operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
          operands[0].mem.base != ZYDIS_REGISTER_RSP &&
          operands[0].mem.base != ZYDIS_REGISTER_RBP) {
        return 128;
      }
      if (insn.operand_count_visible >= 2 &&
          operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
          operands[1].mem.base != ZYDIS_REGISTER_RSP &&
          operands[1].mem.base != ZYDIS_REGISTER_RBP) {
        return 128;
      }
      return 0;
    default:
      return 0;
  }
}

[[nodiscard]] ZydisRegister UnwindRegToZydis64(uint8_t reg_id) noexcept {
  static constexpr ZydisRegister kRegs[16] = {
      ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX,
      ZYDIS_REGISTER_RBX, ZYDIS_REGISTER_RSP, ZYDIS_REGISTER_RBP,
      ZYDIS_REGISTER_RSI, ZYDIS_REGISTER_RDI, ZYDIS_REGISTER_R8,
      ZYDIS_REGISTER_R9,  ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11,
      ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13, ZYDIS_REGISTER_R14,
      ZYDIS_REGISTER_R15,
  };
  return reg_id < 16 ? kRegs[reg_id] : ZYDIS_REGISTER_NONE;
}

[[nodiscard]] std::string InferArgTypeName(uint32_t width_bits, bool is_float,
                                           bool is_pointer) {
  if (is_float) {
    if (width_bits == 32) return "float";
    if (width_bits == 64) return "double";
    return "__m128";
  }
  if (is_pointer && width_bits == 64) {
    return "void*";
  }
  switch (width_bits) {
    case 8:
      return "uint8_t / bool";
    case 16:
      return "uint16_t";
    case 32:
      return "uint32_t";
    case 64:
      return "uint64_t / ptr";
    default:
      return "uint64_t";
  }
}

[[nodiscard]] std::string CompactTypeForSignature(const FunctionArgInfo& arg) {
  if (arg.is_float) {
    if (arg.width_bits == 32) return "float";
    if (arg.width_bits == 64) return "double";
    return "__m128";
  }
  if (arg.is_pointer && arg.width_bits == 64) {
    return "void*";
  }
  switch (arg.width_bits) {
    case 8:
      return "uint8_t";
    case 16:
      return "uint16_t";
    case 32:
      return "uint32_t";
    case 64:
      return "uint64_t";
    default:
      return "uint64_t";
  }
}

struct DecodedStep {
  uint32_t rva = 0;
  ZydisDecodedInstruction insn{};
  ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
};

[[nodiscard]] std::vector<DecodedStep> DecodeRangeSteps(
    const pe::PeImage& image, uint32_t begin_rva, uint32_t end_rva,
    size_t max_insns) {
  std::vector<DecodedStep> steps;
  if (end_rva <= begin_rva) {
    return steps;
  }
  const auto code = image.SliceAtRva(begin_rva, end_rva - begin_rva);
  if (code.empty()) {
    return steps;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecoderContext dctx;

  size_t off = 0;
  while (off < code.size() && steps.size() < max_insns) {
    DecodedStep step;
    step.rva = begin_rva + static_cast<uint32_t>(off);
    const ZyanStatus st = ZydisDecoderDecodeInstruction(
        &decoder, &dctx, code.data() + off, code.size() - off, &step.insn);
    if (!ZYAN_SUCCESS(st)) {
      break;
    }
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(
            &decoder, &dctx, &step.insn, step.operands,
            step.insn.operand_count_visible))) {
      off += step.insn.length;
      continue;
    }
    off += step.insn.length;
    steps.push_back(step);
  }
  return steps;
}

[[nodiscard]] std::optional<uint32_t> CalcBranchTargetRva(
    const pe::PeImage& image, const DecodedStep& step) {
  for (ZyanU8 i = 0; i < step.insn.operand_count_visible; ++i) {
    const auto& op = step.operands[i];
    if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
      ZyanU64 target_va = 0;
      if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
              &step.insn, &op, image.image_base() + step.rva, &target_va))) {
        return image.VaToRva(target_va);
      }
    }
  }
  return std::nullopt;
}

[[nodiscard]] bool IsEpilogueRegPreserve(
    const ZydisDecodedInstruction& insn,
    const ZydisDecodedOperand* operands) noexcept {
  if (insn.mnemonic == ZYDIS_MNEMONIC_POP ||
      insn.mnemonic == ZYDIS_MNEMONIC_NOP ||
      insn.mnemonic == ZYDIS_MNEMONIC_LEAVE) {
    return true;
  }
  if ((insn.mnemonic == ZYDIS_MNEMONIC_ADD ||
       insn.mnemonic == ZYDIS_MNEMONIC_LEA) &&
      insn.operand_count_visible >= 1 &&
      operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
      operands[0].reg.value == ZYDIS_REGISTER_RSP) {
    return true;
  }
  if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible >= 2 &&
      operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
      operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
      (operands[1].mem.base == ZYDIS_REGISTER_RSP ||
       operands[1].mem.base == ZYDIS_REGISTER_RBP)) {
    const ZydisRegister dst = operands[0].reg.value;
    if (dst != ZYDIS_REGISTER_RAX && dst != ZYDIS_REGISTER_EAX &&
        dst != ZYDIS_REGISTER_AX && dst != ZYDIS_REGISTER_AL &&
        dst != ZYDIS_REGISTER_XMM0) {
      return true;
    }
  }
  return false;
}

}  // namespace

FunctionSignature AnalyzeFunctionSignature(const AnnotationContext& ctx,
                                           const std::vector<XrefRecord>& xrefs,
                                           uint32_t rva) {
  FunctionSignature out;
  out.ret.reg = "void";
  out.ret.inferred_type = "void";
  out.ret.evidence = "no return register write observed before ret";

  if (ctx.image == nullptr) {
    return out;
  }

  // 1. Resolve function bounds and chunks.
  std::vector<pe::FunctionEntry> chunks;
  std::optional<pe::UnwindSummary> unwind;
  bool found_bounds = false;
  if (ctx.pdata != nullptr) {
    if (const auto* root = ctx.pdata->FindRootContaining(rva);
        root != nullptr) {
      out.begin_rva = root->begin_rva;
      out.end_rva = root->end_rva;
      out.safetyhook.has_pdata = root->HasPdata();
      found_bounds = true;
      if (root->HasPdata()) {
        unwind = pe::ParseUnwindInfo(*ctx.image, root->unwind_rva);
      } else {
        out.safetyhook.warnings.push_back(
            "no .pdata entry (leaf or unregistered)");
      }
      chunks = ctx.pdata->FindChunksForRoot(root->begin_rva);
      if (chunks.empty()) {
        chunks.push_back(*root);
      }
    }
  }
  if (!found_bounds) {
    out.begin_rva = rva;
    out.end_rva = EstimateLeafFunctionEnd(*ctx.image, rva);
    if (out.end_rva < out.begin_rva) {
      out.end_rva = out.begin_rva;
    }
    chunks.push_back(pe::FunctionEntry{
        .begin_rva = out.begin_rva,
        .end_rva = out.end_rva,
    });
    out.safetyhook.warnings.push_back("no .pdata entry (leaf or unregistered)");
  }

  out.safetyhook.chunk_count = static_cast<uint32_t>(chunks.size());
  out.safetyhook.function_size =
      out.end_rva > out.begin_rva ? (out.end_rva - out.begin_rva) : 0U;

  auto is_in_function = [&](uint32_t addr) {
    for (const auto& ch : chunks) {
      if (addr >= ch.begin_rva && addr < ch.end_rva) {
        return true;
      }
    }
    return false;
  };

  // Decode all chunks once (up to 2048 insns in primary chunk, 512 in others).
  std::vector<std::vector<DecodedStep>> chunk_steps;
  chunk_steps.reserve(chunks.size());
  for (size_t ci = 0; ci < chunks.size(); ++ci) {
    const size_t budget = (ci == 0) ? 2048U : 512U;
    chunk_steps.push_back(DecodeRangeSteps(*ctx.image, chunks[ci].begin_rva,
                                           chunks[ci].end_rva, budget));
  }
  const auto& entry_steps = chunk_steps[0];

  // 2. SafetyHook 14-byte prologue safety analysis & thunk detection.
  {
    std::unordered_set<uint32_t> internal_targets;
    for (const auto& st : entry_steps) {
      if (st.insn.meta.category == ZYDIS_CATEGORY_COND_BR ||
          st.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
        if (const auto target = CalcBranchTargetRva(*ctx.image, st);
            target.has_value() && is_in_function(*target)) {
          internal_targets.insert(*target);
        }
      }
    }

    bool blocker = false;
    if (out.safetyhook.function_size < 14) {
      blocker = true;
      out.safetyhook.warnings.push_back(
          "function size (" + std::to_string(out.safetyhook.function_size) +
          "B) is smaller than 14 bytes");
    }

    uint32_t covered = 0;
    for (const auto& st : entry_steps) {
      const uint32_t rel_off = st.rva - out.begin_rva;
      if (rel_off >= 14) {
        break;
      }
      covered = rel_off + st.insn.length;

      if (rel_off > 0 && internal_targets.count(st.rva) > 0) {
        blocker = true;
        char msg[96];
        std::snprintf(msg, sizeof(msg),
                      "internal branch target lands inside prologue at +0x%X",
                      rel_off);
        out.safetyhook.warnings.emplace_back(msg);
      }

      if (st.insn.meta.category == ZYDIS_CATEGORY_RET ||
          st.insn.mnemonic == ZYDIS_MNEMONIC_INT3 ||
          st.insn.mnemonic == ZYDIS_MNEMONIC_UD2) {
        blocker = true;
        char msg[96];
        std::snprintf(msg, sizeof(msg), "early %s at +0x%X (inside first 14B)",
                      ZydisMnemonicGetString(st.insn.mnemonic), rel_off);
        out.safetyhook.warnings.emplace_back(msg);
      } else if (st.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
                 st.insn.meta.category == ZYDIS_CATEGORY_COND_BR) {
        blocker = true;
        out.safetyhook.has_rip_relative_in_14b = true;
        char msg[128];
        std::snprintf(msg, sizeof(msg),
                      "early branch (%s) at +0x%X (inside first 14B)",
                      ZydisMnemonicGetString(st.insn.mnemonic), rel_off);
        out.safetyhook.warnings.emplace_back(msg);
      } else if ((st.insn.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0) {
        out.safetyhook.has_rip_relative_in_14b = true;
      }
    }

    out.safetyhook.prologue_decoded_bytes = covered;
    if (covered < 14 && !blocker) {
      blocker = true;
      out.safetyhook.warnings.push_back("decoded prologue bytes (" +
                                        std::to_string(covered) +
                                        "B) < 14 bytes");
    }

    // Thunk wrapper detector (< 32B or <= 8 insns with an external tail jmp).
    if (out.safetyhook.function_size < 32 || entry_steps.size() <= 8) {
      for (const auto& st : entry_steps) {
        if (st.insn.mnemonic == ZYDIS_MNEMONIC_JMP) {
          if (const auto target = CalcBranchTargetRva(*ctx.image, st);
              target.has_value() && !is_in_function(*target)) {
            out.safetyhook.is_thunk = true;
            out.safetyhook.thunk_to = *target;
            out.safetyhook.warnings.push_back("thunk wrapper -> " +
                                              base::FormatRva(*target));
            break;
          }
        }
      }
    }

    out.safetyhook.safe_14b_inline = !blocker && !out.safetyhook.is_thunk;
  }

  // 3. Microsoft x64 input argument recovery (entry prefix + XMM alias trace).
  struct SlotState {
    bool read = false;
    bool written = false;
    bool is_float = false;
    bool is_pointer = false;
    bool saw_xmm_32 = false;
    bool saw_xmm_64 = false;
    bool saw_xmm_128 = false;
    uint32_t width_bits = 0;
    std::string reg_name;
  };
  SlotState int_slots[4];
  SlotState xmm_slots[4];

  struct StackArgState {
    uint32_t width_bits = 0;
    bool is_float = false;
    bool read_in_callee = false;
  };
  std::map<uint32_t, StackArgState> stack_args;

  auto record_stack_arg_offset = [&](const DecodedStep& st,
                                     const ZydisDecodedOperand& op,
                                     int64_t caller_off) {
    if (caller_off < 0x28 || caller_off >= 0x100) {
      return;
    }
    const uint32_t aligned_off = static_cast<uint32_t>(caller_off) & ~7U;
    const uint32_t sub_off = static_cast<uint32_t>(caller_off) - aligned_off;
    auto& sa = stack_args[aligned_off];
    sa.read_in_callee = true;

    uint32_t bits = op.size > 0 ? static_cast<uint32_t>(op.size) : 64U;
    if (sub_off > 0 && sub_off + (bits / 8U) <= 8U) {
      bits = 64U;
    }
    const uint32_t xbits =
        ClassifyXmmUsageBits(st.insn, st.operands, /*as_source_operand=*/true);
    if (xbits == 32 || xbits == 64) {
      bits = xbits;
      sa.is_float = true;
    } else if (st.insn.operand_count_visible >= 1 &&
               st.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
               ZydisRegisterGetClass(st.operands[0].reg.value) ==
                   ZYDIS_REGCLASS_XMM) {
      sa.is_float = true;
    }
    if (bits > sa.width_bits) {
      sa.width_bits = bits;
    }
  };

  auto record_stack_arg_read = [&](const DecodedStep& st,
                                   const ZydisDecodedOperand& op,
                                   int64_t frame_delta) {
    if (op.type != ZYDIS_OPERAND_TYPE_MEMORY ||
        op.mem.base != ZYDIS_REGISTER_RSP ||
        op.mem.index != ZYDIS_REGISTER_NONE || !op.mem.disp.has_displacement ||
        (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) == 0) {
      return;
    }
    record_stack_arg_offset(st, op, op.mem.disp.value - frame_delta);
  };

  int xmm_alias[16];
  for (int r = 0; r < 16; ++r) {
    xmm_alias[r] = (r < 4) ? r : -1;
  }

  int64_t rsp_delta = 0;
  uint32_t tracked_prolog_end_rva = out.begin_rva;
  bool rsp_valid = true;
  bool has_dynamic_rsp = false;
  bool volatile_clobbered = false;
  bool entry_block_ended = false;
  const size_t arg_scan_limit = std::min<size_t>(entry_steps.size(), 256);

  for (size_t idx = 0; idx < arg_scan_limit; ++idx) {
    const auto& st = entry_steps[idx];
    const bool self_zero = IsSelfZeroing(st.insn, st.operands);
    const bool neutral_xmm_copy = IsNeutralXmmRegCopy(st.insn, st.operands);

    // Track RSP adjustments in the straight-line prologue.
    if (rsp_valid) {
      if (st.insn.mnemonic == ZYDIS_MNEMONIC_PUSH) {
        rsp_delta += 8;
        tracked_prolog_end_rva = st.rva + st.insn.length;
      } else if (st.insn.mnemonic == ZYDIS_MNEMONIC_POP) {
        rsp_delta -= 8;
      } else if (st.insn.mnemonic == ZYDIS_MNEMONIC_SUB &&
                 st.insn.operand_count_visible >= 2 &&
                 st.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                 st.operands[0].reg.value == ZYDIS_REGISTER_RSP) {
        if (st.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
          rsp_delta += static_cast<int64_t>(st.operands[1].imm.value.s);
          tracked_prolog_end_rva = st.rva + st.insn.length;
        } else {
          has_dynamic_rsp = true;
          rsp_valid = false;
        }
      } else if (st.insn.mnemonic == ZYDIS_MNEMONIC_ADD &&
                 st.insn.operand_count_visible >= 2 &&
                 st.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                 st.operands[0].reg.value == ZYDIS_REGISTER_RSP &&
                 st.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        rsp_delta -= static_cast<int64_t>(st.operands[1].imm.value.s);
      } else if ((st.insn.mnemonic == ZYDIS_MNEMONIC_AND ||
                  st.insn.mnemonic == ZYDIS_MNEMONIC_MOV) &&
                 st.insn.operand_count_visible >= 1 &&
                 st.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                 st.operands[0].reg.value == ZYDIS_REGISTER_RSP) {
        has_dynamic_rsp = true;
        rsp_valid = false;
      } else if (st.insn.meta.category == ZYDIS_CATEGORY_COND_BR ||
                 st.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
                 st.insn.meta.category == ZYDIS_CATEGORY_RET) {
        rsp_valid = false;
      }
    }

    // Pass A: Inspect register/memory READS before WRITES (and XMM aliases).
    if (!self_zero) {
      for (ZyanU8 i = 0; i < st.insn.operand_count_visible; ++i) {
        const auto& op = st.operands[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
            (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0) {
          if (!entry_block_ended && !volatile_clobbered) {
            const auto ir = ClassifyIntArgReg(op.reg.value);
            if (ir.slot >= 0 && !int_slots[ir.slot].written) {
              auto& s = int_slots[ir.slot];
              if (!s.read || ir.bits > s.width_bits) {
                s.read = true;
                s.width_bits = ir.bits;
                s.reg_name = ir.name;
              }
            }
          }

          const int xreg = XmmRegisterIndex(op.reg.value);
          if (xreg >= 0) {
            if (!entry_block_ended && !volatile_clobbered && xreg < 4 &&
                !xmm_slots[xreg].written) {
              auto& s = xmm_slots[xreg];
              s.read = true;
              s.is_float = true;
              s.reg_name = CanonicalXmmRegName(xreg);
            }
            const int aliased_slot = xmm_alias[xreg];
            if (aliased_slot >= 0 && aliased_slot < 4 &&
                xmm_slots[aliased_slot].read) {
              const uint32_t ubits = ClassifyXmmUsageBits(
                  st.insn, st.operands, /*as_source_operand=*/i > 0);
              if (ubits == 32) {
                xmm_slots[aliased_slot].saw_xmm_32 = true;
              } else if (ubits == 64) {
                xmm_slots[aliased_slot].saw_xmm_64 = true;
              } else if (ubits == 128) {
                xmm_slots[aliased_slot].saw_xmm_128 = true;
              }
            }
          }
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
          if (!entry_block_ended && !volatile_clobbered) {
            const auto base_ir = ClassifyIntArgReg(op.mem.base);
            if (base_ir.slot >= 0 && !int_slots[base_ir.slot].written) {
              auto& s = int_slots[base_ir.slot];
              s.read = true;
              s.width_bits = 64;
              s.reg_name = CanonicalIntRegName(base_ir.slot);
              if (st.insn.mnemonic != ZYDIS_MNEMONIC_LEA) {
                s.is_pointer = true;
              }
            }
            const auto idx_ir = ClassifyIntArgReg(op.mem.index);
            if (idx_ir.slot >= 0 && !int_slots[idx_ir.slot].written) {
              auto& s = int_slots[idx_ir.slot];
              if (!s.read || idx_ir.bits > s.width_bits) {
                s.read = true;
                s.width_bits = idx_ir.bits;
                s.reg_name = idx_ir.name;
              }
            }
          }
          // Stack argument read: [rsp + disp] where disp - rsp_delta >= 0x28.
          if (rsp_valid) {
            record_stack_arg_read(st, op, rsp_delta);
          }
        }
      }
    }

    // Pass B: Track WRITES to volatile argument registers and XMM aliases.
    if (neutral_xmm_copy) {
      const int dst_x = XmmRegisterIndex(st.operands[0].reg.value);
      const int src_x = XmmRegisterIndex(st.operands[1].reg.value);
      if (dst_x >= 0 && src_x >= 0) {
        xmm_alias[dst_x] = xmm_alias[src_x];
        if (!entry_block_ended && !volatile_clobbered && dst_x < 4) {
          xmm_slots[dst_x].written = true;
        }
      }
    } else {
      for (ZyanU8 i = 0; i < st.insn.operand_count_visible; ++i) {
        const auto& op = st.operands[i];
        if (op.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) == 0) {
          continue;
        }
        if (!entry_block_ended && !volatile_clobbered) {
          const auto ir = ClassifyIntArgReg(op.reg.value);
          if (ir.slot >= 0) {
            int_slots[ir.slot].written = true;
          }
          const int xslot = ClassifyXmmArgReg(op.reg.value);
          if (xslot >= 0) {
            xmm_slots[xslot].written = true;
          }
        }
        const int xreg = XmmRegisterIndex(op.reg.value);
        if (xreg >= 0) {
          const bool also_read =
              !self_zero && (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0;
          if (!also_read) {
            xmm_alias[xreg] = -1;
          }
        }
      }
    }

    if (st.insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
      volatile_clobbered = true;
      for (int v = 0; v < 6; ++v) {
        xmm_alias[v] = -1;
      }
    }
    if (st.insn.meta.category == ZYDIS_CATEGORY_RET ||
        st.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
      entry_block_ended = true;
      for (int r = 0; r < 16; ++r) {
        xmm_alias[r] = -1;
      }
    }
  }

  // 3b. Body-wide stack argument scan across all chunks using either the Win64
  // fixed-RSP invariant or the UNWIND_INFO frame pointer (`rbp` / `frame_reg`).
  std::optional<int64_t> fixed_frame_delta;
  ZydisRegister frame_ptr_reg = ZYDIS_REGISTER_NONE;
  int64_t frame_ptr_to_caller_rsp = 0;
  uint32_t prolog_end_rva = tracked_prolog_end_rva;

  if (unwind.has_value()) {
    prolog_end_rva =
        std::max(out.begin_rva + unwind->prolog_size, tracked_prolog_end_rva);
    if (unwind->has_frame_reg && unwind->frame_reg != 0) {
      frame_ptr_reg = UnwindRegToZydis64(unwind->frame_reg);
      frame_ptr_to_caller_rsp = static_cast<int64_t>(unwind->stack_frame_size) -
                                static_cast<int64_t>(unwind->frame_reg_offset);
    } else if (!has_dynamic_rsp) {
      fixed_frame_delta = static_cast<int64_t>(unwind->stack_frame_size);
    }
  } else if (!has_dynamic_rsp) {
    fixed_frame_delta = rsp_delta;
  }

  if (fixed_frame_delta.has_value() || frame_ptr_reg != ZYDIS_REGISTER_NONE) {
    for (size_t ci = 0; ci < chunk_steps.size(); ++ci) {
      bool in_epilogue = false;
      bool rsp_broken_in_chunk = false;
      for (const auto& st : chunk_steps[ci]) {
        if (ci == 0 && st.rva < prolog_end_rva) {
          continue;
        }
        if (fixed_frame_delta.has_value()) {
          if ((st.insn.mnemonic == ZYDIS_MNEMONIC_AND ||
               st.insn.mnemonic == ZYDIS_MNEMONIC_MOV) &&
              st.insn.operand_count_visible >= 1 &&
              st.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
              st.operands[0].reg.value == ZYDIS_REGISTER_RSP) {
            rsp_broken_in_chunk = true;
          }
          if (st.insn.mnemonic == ZYDIS_MNEMONIC_SUB &&
              st.insn.operand_count_visible >= 2 &&
              st.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
              st.operands[0].reg.value == ZYDIS_REGISTER_RSP) {
            rsp_broken_in_chunk = true;
          }
        }
        if (st.insn.mnemonic == ZYDIS_MNEMONIC_POP ||
            st.insn.mnemonic == ZYDIS_MNEMONIC_LEAVE ||
            ((st.insn.mnemonic == ZYDIS_MNEMONIC_ADD ||
              st.insn.mnemonic == ZYDIS_MNEMONIC_LEA) &&
             st.insn.operand_count_visible >= 1 &&
             st.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
             st.operands[0].reg.value == ZYDIS_REGISTER_RSP)) {
          in_epilogue = true;
        }
        if (!in_epilogue && !IsSelfZeroing(st.insn, st.operands)) {
          for (ZyanU8 i = 0; i < st.insn.operand_count_visible; ++i) {
            const auto& op = st.operands[i];
            if (fixed_frame_delta.has_value() && !rsp_broken_in_chunk) {
              record_stack_arg_read(st, op, *fixed_frame_delta);
            }
            if (frame_ptr_reg != ZYDIS_REGISTER_NONE &&
                op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                op.mem.base == frame_ptr_reg &&
                op.mem.index == ZYDIS_REGISTER_NONE &&
                op.mem.disp.has_displacement &&
                (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0) {
              record_stack_arg_offset(
                  st, op, op.mem.disp.value - frame_ptr_to_caller_rsp);
            }
          }
        }
        if (st.insn.meta.category == ZYDIS_CATEGORY_RET ||
            st.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
            st.insn.mnemonic == ZYDIS_MNEMONIC_INT3) {
          in_epilogue = false;
        }
      }
    }
  }

  // 4. Caller-site corroboration via `ExtractCallArgs` (up to 16 call sites).
  uint32_t callsites_checked = 0;
  uint32_t direct_calls_checked = 0;
  uint32_t callsite_hits[4] = {};
  uint32_t callsite_xmm_32[4] = {};
  uint32_t callsite_xmm_64[4] = {};
  uint32_t callsite_xmm_128[4] = {};
  std::vector<std::string> callsite_samples[4];

  struct CallerStackCorroboration {
    uint32_t hits = 0;
    uint32_t max_bits = 0;
    uint32_t float_hits = 0;
    std::vector<std::string> samples;
  };
  std::map<uint32_t, CallerStackCorroboration> caller_stack;

  {
    const auto inc = FindXrefsTo(xrefs, out.begin_rva);
    for (const auto& ref : inc) {
      if (ref.type != XrefType::kCall && ref.type != XrefType::kJump) {
        continue;
      }
      if (callsites_checked >= 16) {
        break;
      }
      ++callsites_checked;
      const bool is_direct_call = (ref.type == XrefType::kCall);
      if (is_direct_call) {
        ++direct_calls_checked;
      }
      const auto cargs = ExtractCallArgs(ctx, ref.from_rva);
      const std::string* vals[4] = {&cargs.rcx, &cargs.rdx, &cargs.r8,
                                    &cargs.r9};
      for (int s = 0; s < 4; ++s) {
        if (!vals[s]->empty()) {
          ++callsite_hits[s];
          if (cargs.slot_is_float[s]) {
            if (cargs.slot_bits[s] == 32) ++callsite_xmm_32[s];
            if (cargs.slot_bits[s] == 64) ++callsite_xmm_64[s];
            if (cargs.slot_bits[s] == 128) ++callsite_xmm_128[s];
          }
          if (callsite_samples[s].size() < 2 &&
              std::find(callsite_samples[s].begin(), callsite_samples[s].end(),
                        *vals[s]) == callsite_samples[s].end()) {
            callsite_samples[s].push_back(*vals[s]);
          }
        }
      }

      if (is_direct_call) {
        for (const auto& csa : cargs.stack_args) {
          // Caller `[rsp+0x20]` before CALL becomes `[rsp+0x28]` at callee
          // entry after CALL pushes the 8-byte return address.
          const uint32_t callee_off = csa.caller_offset + 8U;
          if (callee_off < 0x28U || callee_off >= 0x100U) {
            continue;
          }
          auto& cs = caller_stack[callee_off];
          ++cs.hits;
          if (csa.width_bits > cs.max_bits) {
            cs.max_bits = csa.width_bits;
          }
          if (csa.is_float) {
            ++cs.float_hits;
          }
          if (cs.samples.size() < 2 && !csa.value.empty() &&
              std::find(cs.samples.begin(), cs.samples.end(), csa.value) ==
                  cs.samples.end()) {
            cs.samples.push_back(csa.value);
          }
        }
      }
    }
  }

  // Finalize XMM slot bit widths combining callee alias evidence and callers.
  for (int s = 0; s < 4; ++s) {
    if (!xmm_slots[s].read) {
      continue;
    }
    uint32_t resolved_bits = 0;
    if (xmm_slots[s].saw_xmm_32 && !xmm_slots[s].saw_xmm_64) {
      resolved_bits = 32;
    } else if (xmm_slots[s].saw_xmm_64 && !xmm_slots[s].saw_xmm_32) {
      resolved_bits = 64;
    } else if (xmm_slots[s].saw_xmm_32 && xmm_slots[s].saw_xmm_64) {
      resolved_bits = (callsite_xmm_64[s] > callsite_xmm_32[s]) ? 64 : 32;
    } else if (callsite_xmm_32[s] > 0 &&
               callsite_xmm_32[s] >= callsite_xmm_64[s]) {
      resolved_bits = 32;
    } else if (callsite_xmm_64[s] > 0) {
      resolved_bits = 64;
    } else if (xmm_slots[s].saw_xmm_128 || callsite_xmm_128[s] > 0) {
      resolved_bits = 128;
    } else {
      // Standard Microsoft x64 ABI passes __m128 by hidden GPR reference, so a
      // pure reg-to-reg XMM copy without packed vector ops defaults to float.
      resolved_bits = 32;
    }
    xmm_slots[s].width_bits = resolved_bits;
  }

  // Assemble register arguments (slots 0..3).
  bool slot3_present = false;
  for (int s = 0; s < 4; ++s) {
    if (xmm_slots[s].read) {
      if (s == 3) slot3_present = true;
      FunctionArgInfo arg;
      arg.slot_index = s;
      arg.location = xmm_slots[s].reg_name;
      arg.canonical_reg = CanonicalXmmRegName(s);
      arg.width_bits = xmm_slots[s].width_bits;
      arg.is_float = true;
      arg.read_in_callee = true;
      arg.callsites_checked = callsites_checked;
      arg.callsites_populated = callsite_hits[s];
      arg.callsite_samples = callsite_samples[s];
      arg.inferred_type = InferArgTypeName(arg.width_bits, true, false);
      out.args.push_back(std::move(arg));
    } else if (int_slots[s].read) {
      if (s == 3) slot3_present = true;
      FunctionArgInfo arg;
      arg.slot_index = s;
      arg.location = int_slots[s].reg_name;
      arg.canonical_reg = CanonicalIntRegName(s);
      arg.width_bits = int_slots[s].width_bits;
      arg.is_pointer = int_slots[s].is_pointer;
      arg.read_in_callee = true;
      arg.callsites_checked = callsites_checked;
      arg.callsites_populated = callsite_hits[s];
      arg.callsite_samples = callsite_samples[s];
      arg.inferred_type =
          InferArgTypeName(arg.width_bits, false, arg.is_pointer);
      out.args.push_back(std::move(arg));
    } else if (callsites_checked > 0 && callsite_hits[s] > 0 &&
               (out.safetyhook.is_thunk ||
                (s == 3 && !caller_stack.empty() &&
                 callsite_hits[s] * 2 >= callsites_checked))) {
      if (s == 3) slot3_present = true;
      const bool flt =
          (callsite_xmm_32[s] + callsite_xmm_64[s] + callsite_xmm_128[s]) > 0;
      uint32_t bits = 64;
      if (flt) {
        bits = (callsite_xmm_64[s] > callsite_xmm_32[s]) ? 64 : 32;
      }
      FunctionArgInfo arg;
      arg.slot_index = s;
      arg.location = flt ? CanonicalXmmRegName(s) : CanonicalIntRegName(s);
      arg.canonical_reg = arg.location;
      arg.width_bits = bits;
      arg.is_float = flt;
      arg.read_in_callee = false;
      arg.callsites_checked = callsites_checked;
      arg.callsites_populated = callsite_hits[s];
      arg.callsite_samples = callsite_samples[s];
      arg.inferred_type =
          out.safetyhook.is_thunk
              ? "uint64_t / ptr (forwarded)"
              : InferArgTypeName(arg.width_bits, arg.is_float, false);
      out.args.push_back(std::move(arg));
    }
  }

  // Merge caller-observed stack arguments `[rsp+0x20..]` (callee
  // `[rsp+0x28..]`) when contiguous from slot 4 and slot 3 is present.
  if (slot3_present && direct_calls_checked > 0) {
    for (uint32_t off = 0x28U; off < 0x100U; off += 8U) {
      if (stack_args.count(off) > 0) {
        continue;
      }
      const auto it = caller_stack.find(off);
      if (it == caller_stack.end()) {
        break;
      }
      const auto& cs = it->second;
      const bool strong =
          (cs.hits >= 2) || (direct_calls_checked == 1 && cs.hits == 1);
      if (!strong) {
        break;
      }
      StackArgState inferred;
      inferred.width_bits = cs.max_bits > 0 ? cs.max_bits : 64U;
      inferred.is_float = (cs.float_hits * 2 >= cs.hits && cs.float_hits > 0);
      inferred.read_in_callee = false;
      stack_args.emplace(off, inferred);
    }
  }

  // Append stack arguments (slot 4+, mapped by true Win64 ABI stack offset).
  for (const auto& [off, sa] : stack_args) {
    char loc[32];
    std::snprintf(loc, sizeof(loc), "[rsp+0x%X]", off);
    FunctionArgInfo arg;
    arg.slot_index = 4 + static_cast<int>((off - 0x28U) / 8U);
    arg.location = loc;
    arg.canonical_reg = "stack";
    arg.width_bits = sa.width_bits > 0 ? sa.width_bits : 64U;
    arg.is_float = sa.is_float;
    arg.read_in_callee = sa.read_in_callee;
    if (const auto cit = caller_stack.find(off); cit != caller_stack.end()) {
      arg.callsites_checked = direct_calls_checked;
      arg.callsites_populated = cit->second.hits;
      arg.callsite_samples = cit->second.samples;
      if (!sa.is_float && cit->second.float_hits > 0 &&
          (arg.width_bits == 32 || arg.width_bits == 64)) {
        arg.is_float = true;
      }
    }
    arg.inferred_type = InferArgTypeName(arg.width_bits, arg.is_float, false);
    out.args.push_back(std::move(arg));
  }

  // 5. Return value analysis across all chunks.
  uint32_t ret_al = 0;
  uint32_t ret_ax = 0;
  uint32_t ret_eax = 0;
  uint32_t ret_rax = 0;
  uint32_t ret_xmm0_32 = 0;
  uint32_t ret_xmm0_64 = 0;
  uint32_t ret_xmm0_128 = 0;
  uint32_t ret_forwarded_call = 0;

  for (size_t ci = 0; ci < chunk_steps.size(); ++ci) {
    const auto& steps = chunk_steps[ci];
    for (size_t i = 0; i < steps.size(); ++i) {
      if (steps[i].insn.meta.category != ZYDIS_CATEGORY_RET) {
        continue;
      }
      // Scan backward up to 12 instructions before this RET.
      bool found_write = false;
      const size_t min_j = (i > 12) ? (i - 12) : 0;
      for (size_t j = i; j-- > min_j;) {
        const auto& prev = steps[j];
        if (prev.insn.meta.category == ZYDIS_CATEGORY_RET ||
            prev.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
          break;
        }
        if (prev.insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
          ++ret_forwarded_call;
          break;
        }
        for (ZyanU8 k = 0; k < prev.insn.operand_count_visible; ++k) {
          const auto& op = prev.operands[k];
          if (op.type != ZYDIS_OPERAND_TYPE_REGISTER ||
              (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) == 0) {
            continue;
          }
          switch (op.reg.value) {
            case ZYDIS_REGISTER_AL:
              ++ret_al;
              found_write = true;
              break;
            case ZYDIS_REGISTER_AX:
              ++ret_ax;
              found_write = true;
              break;
            case ZYDIS_REGISTER_EAX:
              ++ret_eax;
              found_write = true;
              break;
            case ZYDIS_REGISTER_RAX:
              ++ret_rax;
              found_write = true;
              break;
            case ZYDIS_REGISTER_XMM0: {
              uint32_t xb = ClassifyXmmUsageBits(prev.insn, prev.operands,
                                                 /*as_source_operand=*/false);
              if (xb == 0 && IsNeutralXmmRegCopy(prev.insn, prev.operands)) {
                ZydisRegister traced = prev.operands[1].reg.value;
                const size_t trace_min = (j > 24) ? (j - 24) : 0;
                for (size_t t = j; t-- > trace_min;) {
                  const auto& ts = steps[t];
                  if (ts.insn.mnemonic == ZYDIS_MNEMONIC_CALL ||
                      ts.insn.meta.category == ZYDIS_CATEGORY_RET) {
                    break;
                  }
                  if (ts.insn.operand_count_visible >= 1 &&
                      ts.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                      ts.operands[0].reg.value == traced &&
                      (ts.operands[0].actions &
                       ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
                    if (IsNeutralXmmRegCopy(ts.insn, ts.operands)) {
                      traced = ts.operands[1].reg.value;
                      continue;
                    }
                    xb = ClassifyXmmUsageBits(ts.insn, ts.operands,
                                              /*as_source_operand=*/false);
                    if (xb != 0) {
                      break;
                    }
                  }
                }
              }
              if (xb == 64) {
                ++ret_xmm0_64;
              } else if (xb == 128) {
                ++ret_xmm0_128;
              } else {
                ++ret_xmm0_32;
              }
              found_write = true;
              break;
            }
            default:
              break;
          }
          if (found_write) {
            break;
          }
        }
        if (found_write) {
          break;
        }
        if (!IsEpilogueRegPreserve(prev.insn, prev.operands) &&
            prev.insn.meta.category == ZYDIS_CATEGORY_COND_BR) {
          break;
        }
      }
    }
  }

  if (ret_xmm0_32 + ret_xmm0_64 + ret_xmm0_128 > 0) {
    out.ret.reg = "xmm0";
    out.ret.is_float = true;
    if (ret_xmm0_64 >= ret_xmm0_32 && ret_xmm0_64 > 0) {
      out.ret.width_bits = 64;
      out.ret.inferred_type = "double";
    } else if (ret_xmm0_32 > 0) {
      out.ret.width_bits = 32;
      out.ret.inferred_type = "float";
    } else {
      out.ret.width_bits = 128;
      out.ret.inferred_type = "__m128";
    }
    out.ret.evidence = "writes xmm0 before ret";
  } else if (ret_rax > 0) {
    out.ret.reg = "rax";
    out.ret.width_bits = 64;
    out.ret.inferred_type = "uint64_t / ptr";
    out.ret.evidence = "writes rax before ret";
  } else if (ret_al > 0 && ret_eax == 0) {
    out.ret.reg = "al";
    out.ret.width_bits = 8;
    out.ret.inferred_type = "bool / uint8_t";
    out.ret.evidence = "writes al before ret";
  } else if (ret_eax > 0) {
    out.ret.reg = "eax";
    out.ret.width_bits = 32;
    out.ret.inferred_type = (ret_al > 0) ? "bool / uint32_t" : "uint32_t";
    out.ret.evidence = "writes eax before ret";
  } else if (ret_ax > 0) {
    out.ret.reg = "ax";
    out.ret.width_bits = 16;
    out.ret.inferred_type = "uint16_t";
    out.ret.evidence = "writes ax before ret";
  } else if (out.safetyhook.is_thunk && out.safetyhook.thunk_to != 0) {
    out.ret.reg = "forwarded";
    out.ret.inferred_type = "unknown (tail-call thunk)";
    out.ret.evidence =
        "tail-jumps to " + base::FormatRva(out.safetyhook.thunk_to);
  } else if (ret_forwarded_call > 0) {
    out.ret.reg = "void / forwarded";
    out.ret.inferred_type = "void (or callee return)";
    out.ret.evidence = "call immediately precedes ret";
  }

  // 6. Format compact C-like signature string.
  std::string sig_ret = "void";
  if (out.ret.reg == "al") {
    sig_ret = "bool";
  } else if (out.ret.reg == "ax") {
    sig_ret = "uint16_t";
  } else if (out.ret.reg == "eax") {
    sig_ret = "uint32_t";
  } else if (out.ret.reg == "rax") {
    sig_ret = "uint64_t";
  } else if (out.ret.reg == "xmm0") {
    sig_ret = out.ret.inferred_type;
  }

  std::string fn_name = "sub_" + base::FormatRva(out.begin_rva).substr(2);
  if (ctx.user_symbols != nullptr) {
    if (const auto it = ctx.user_symbols->find(out.begin_rva);
        it != ctx.user_symbols->end()) {
      fn_name = it->second;
    }
  }
  out.formatted_signature = sig_ret + " " + fn_name + "(";
  for (size_t i = 0; i < out.args.size(); ++i) {
    if (i > 0) {
      out.formatted_signature.append(", ");
    }
    out.formatted_signature.append(CompactTypeForSignature(out.args[i]));
    out.formatted_signature.push_back(' ');
    out.formatted_signature.append(out.args[i].location);
  }
  out.formatted_signature.push_back(')');

  return out;
}

}  // namespace reclidra::analysis

#include "reclidra/analysis/call_args.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <unordered_set>
#include <vector>

#include "reclidra/base/hex.h"

namespace reclidra::analysis {
namespace {

enum class ArgSlot : int {
  kNone = -1,
  kRcx = 0,
  kRdx = 1,
  kR8 = 2,
  kR9 = 3,
};

struct RegSlotClassification {
  ArgSlot slot = ArgSlot::kNone;
  uint32_t gpr_bits = 0;
  bool is_xmm = false;
};

[[nodiscard]] RegSlotClassification ClassifyArgRegister(
    ZydisRegister reg) noexcept {
  switch (reg) {
    case ZYDIS_REGISTER_RCX:
      return {ArgSlot::kRcx, 64, false};
    case ZYDIS_REGISTER_ECX:
      return {ArgSlot::kRcx, 32, false};
    case ZYDIS_REGISTER_CX:
      return {ArgSlot::kRcx, 16, false};
    case ZYDIS_REGISTER_CL:
    case ZYDIS_REGISTER_CH:
      return {ArgSlot::kRcx, 8, false};
    case ZYDIS_REGISTER_XMM0:
      return {ArgSlot::kRcx, 0, true};
    case ZYDIS_REGISTER_RDX:
      return {ArgSlot::kRdx, 64, false};
    case ZYDIS_REGISTER_EDX:
      return {ArgSlot::kRdx, 32, false};
    case ZYDIS_REGISTER_DX:
      return {ArgSlot::kRdx, 16, false};
    case ZYDIS_REGISTER_DL:
    case ZYDIS_REGISTER_DH:
      return {ArgSlot::kRdx, 8, false};
    case ZYDIS_REGISTER_XMM1:
      return {ArgSlot::kRdx, 0, true};
    case ZYDIS_REGISTER_R8:
      return {ArgSlot::kR8, 64, false};
    case ZYDIS_REGISTER_R8D:
      return {ArgSlot::kR8, 32, false};
    case ZYDIS_REGISTER_R8W:
      return {ArgSlot::kR8, 16, false};
    case ZYDIS_REGISTER_R8B:
      return {ArgSlot::kR8, 8, false};
    case ZYDIS_REGISTER_XMM2:
      return {ArgSlot::kR8, 0, true};
    case ZYDIS_REGISTER_R9:
      return {ArgSlot::kR9, 64, false};
    case ZYDIS_REGISTER_R9D:
      return {ArgSlot::kR9, 32, false};
    case ZYDIS_REGISTER_R9W:
      return {ArgSlot::kR9, 16, false};
    case ZYDIS_REGISTER_R9B:
      return {ArgSlot::kR9, 8, false};
    case ZYDIS_REGISTER_XMM3:
      return {ArgSlot::kR9, 0, true};
    default:
      return {};
  }
}

[[nodiscard]] bool IsXmmReg(ZydisRegister reg) noexcept {
  return reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM15;
}

[[nodiscard]] bool IsNeutralXmmRegMove(
    const ZydisDecodedInstruction& insn,
    const ZydisDecodedOperand* ops) noexcept {
  if (insn.operand_count_visible < 2 ||
      ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
      ops[1].type != ZYDIS_OPERAND_TYPE_REGISTER ||
      !IsXmmReg(ops[0].reg.value) || !IsXmmReg(ops[1].reg.value)) {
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

// Returns 32 for scalar float ops, 64 for scalar double ops, 128 for explicit
// packed vector ops, or 0 for width-neutral ops (reg-to-reg movaps, xorps
// zero).
[[nodiscard]] uint32_t ClassifyXmmWriteBits(
    const ZydisDecodedInstruction& insn,
    const ZydisDecodedOperand* ops) noexcept {
  if (IsNeutralXmmRegMove(insn, ops)) {
    return 0;
  }
  if (insn.operand_count_visible >= 2 &&
      (insn.mnemonic == ZYDIS_MNEMONIC_XORPS ||
       insn.mnemonic == ZYDIS_MNEMONIC_XORPD ||
       insn.mnemonic == ZYDIS_MNEMONIC_PXOR ||
       insn.mnemonic == ZYDIS_MNEMONIC_VXORPS ||
       insn.mnemonic == ZYDIS_MNEMONIC_VXORPD ||
       insn.mnemonic == ZYDIS_MNEMONIC_VPXOR) &&
      ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
      ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
      ops[0].reg.value == ops[1].reg.value) {
    return 0;
  }
  switch (insn.mnemonic) {
    case ZYDIS_MNEMONIC_MOVSS:
    case ZYDIS_MNEMONIC_ADDSS:
    case ZYDIS_MNEMONIC_SUBSS:
    case ZYDIS_MNEMONIC_MULSS:
    case ZYDIS_MNEMONIC_DIVSS:
    case ZYDIS_MNEMONIC_MINSS:
    case ZYDIS_MNEMONIC_MAXSS:
    case ZYDIS_MNEMONIC_SQRTSS:
    case ZYDIS_MNEMONIC_CVTSI2SS:
    case ZYDIS_MNEMONIC_CVTSD2SS:
    case ZYDIS_MNEMONIC_MOVD:
      return 32;
    case ZYDIS_MNEMONIC_MOVSD:
    case ZYDIS_MNEMONIC_ADDSD:
    case ZYDIS_MNEMONIC_SUBSD:
    case ZYDIS_MNEMONIC_MULSD:
    case ZYDIS_MNEMONIC_DIVSD:
    case ZYDIS_MNEMONIC_MINSD:
    case ZYDIS_MNEMONIC_MAXSD:
    case ZYDIS_MNEMONIC_SQRTSD:
    case ZYDIS_MNEMONIC_CVTSI2SD:
    case ZYDIS_MNEMONIC_CVTSS2SD:
    case ZYDIS_MNEMONIC_MOVQ:
      return 64;
    case ZYDIS_MNEMONIC_ADDPS:
    case ZYDIS_MNEMONIC_SUBPS:
    case ZYDIS_MNEMONIC_MULPS:
    case ZYDIS_MNEMONIC_DIVPS:
    case ZYDIS_MNEMONIC_MINPS:
    case ZYDIS_MNEMONIC_MAXPS:
    case ZYDIS_MNEMONIC_SHUFPS:
    case ZYDIS_MNEMONIC_UNPCKLPS:
    case ZYDIS_MNEMONIC_UNPCKHPS:
    case ZYDIS_MNEMONIC_ADDPD:
    case ZYDIS_MNEMONIC_SUBPD:
    case ZYDIS_MNEMONIC_MULPD:
    case ZYDIS_MNEMONIC_DIVPD:
    case ZYDIS_MNEMONIC_PSHUFD:
      return 128;
    case ZYDIS_MNEMONIC_MOVAPS:
    case ZYDIS_MNEMONIC_MOVUPS:
    case ZYDIS_MNEMONIC_MOVAPD:
    case ZYDIS_MNEMONIC_MOVUPD:
      if (insn.operand_count_visible >= 2 &&
          ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
        return 128;
      }
      return 0;
    default:
      return 0;
  }
}

[[nodiscard]] std::string FormatImmediate(uint64_t val) {
  char buf[32];
  if (val <= 9) {
    std::snprintf(buf, sizeof(buf), "%llu",
                  static_cast<unsigned long long>(val));
  } else {
    std::snprintf(buf, sizeof(buf), "0x%llX",
                  static_cast<unsigned long long>(val));
  }
  return buf;
}

[[nodiscard]] std::string FormatRegName(ZydisRegister reg) {
  const char* name = ZydisRegisterGetString(reg);
  return name != nullptr ? std::string(name) : "?";
}

[[nodiscard]] std::string FormatMemExpr(const ZydisDecodedOperand& op,
                                        bool is_lea) {
  std::string out = is_lea ? "&[" : "[";
  if (op.mem.base != ZYDIS_REGISTER_NONE) {
    out.append(FormatRegName(op.mem.base));
  }
  if (op.mem.index != ZYDIS_REGISTER_NONE) {
    if (op.mem.base != ZYDIS_REGISTER_NONE) {
      out.push_back('+');
    }
    out.append(FormatRegName(op.mem.index));
    if (op.mem.scale > 1) {
      out.push_back('*');
      out.append(std::to_string(op.mem.scale));
    }
  }
  if (op.mem.disp.has_displacement && op.mem.disp.value != 0) {
    char buf[32];
    if (op.mem.disp.value < 0) {
      std::snprintf(buf, sizeof(buf), "-0x%llX",
                    static_cast<unsigned long long>(-op.mem.disp.value));
    } else {
      std::snprintf(buf, sizeof(buf), "+0x%llX",
                    static_cast<unsigned long long>(op.mem.disp.value));
    }
    out.append(buf);
  }
  out.push_back(']');
  return out;
}

struct DecodedInsn {
  uint32_t rva = 0;
  ZydisDecodedInstruction insn{};
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
};

}  // namespace

std::string CallArgsInfo::FormatCompact() const {
  std::string out;
  auto append = [&](const char* name, const std::string& val) {
    if (val.empty()) {
      return;
    }
    if (!out.empty()) {
      out.append(", ");
    }
    out.append(name);
    out.push_back('=');
    out.append(val);
  };
  append("rcx", rcx);
  append("rdx", rdx);
  append("r8", r8);
  append("r9", r9);
  for (const auto& sa : stack_args) {
    char name[32];
    std::snprintf(name, sizeof(name), "[rsp+0x%X]", sa.caller_offset);
    append(name, sa.value);
  }
  return out;
}

CallArgsInfo ExtractCallArgs(const AnnotationContext& ctx, uint32_t call_rva) {
  CallArgsInfo info;
  if (ctx.image == nullptr || !ctx.image->IsExecutableRva(call_rva)) {
    return info;
  }

  // Determine synchronized decode start and caller prologue end.
  uint32_t decode_start = call_rva;
  uint32_t caller_prolog_end = 0;
  if (ctx.pdata != nullptr) {
    if (const auto* fn = ctx.pdata->FindContaining(call_rva); fn != nullptr) {
      decode_start = fn->begin_rva;
      if (const auto* root = ctx.pdata->FindRootContaining(call_rva);
          root != nullptr && root->HasPdata()) {
        if (const auto unw = pe::ParseUnwindInfo(*ctx.image, root->unwind_rva);
            unw.has_value()) {
          caller_prolog_end = root->begin_rva + unw->prolog_size;
        }
      }
    }
  }
  if (decode_start >= call_rva) {
    return info;
  }

  // Cap huge functions to avoid excessive decoding on a single callsite.
  constexpr uint32_t kMaxDecodeSpan = 65536;
  if (call_rva - decode_start > kMaxDecodeSpan) {
    return info;
  }

  const auto code =
      ctx.image->SliceAtRva(decode_start, call_rva - decode_start);
  if (code.empty()) {
    return info;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecoderContext dctx;
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];

  // Keep a sliding ring of the last 32 instructions before `call_rva`.
  constexpr size_t kWindow = 32;
  std::vector<DecodedInsn> window;
  window.reserve(kWindow + 1);

  size_t offset = 0;
  while (offset < code.size()) {
    const ZyanStatus st = ZydisDecoderDecodeInstruction(
        &decoder, &dctx, code.data() + offset, code.size() - offset, &insn);
    if (!ZYAN_SUCCESS(st)) {
      ++offset;
      continue;
    }
    const uint32_t cur_rva = decode_start + static_cast<uint32_t>(offset);
    offset += insn.length;

    // Only decode operands when within 224 bytes of the callsite.
    if (call_rva - cur_rva <= 224) {
      if (ZYAN_SUCCESS(ZydisDecoderDecodeOperands(
              &decoder, &dctx, &insn, ops, insn.operand_count_visible))) {
        if (window.size() >= kWindow) {
          window.erase(window.begin());
        }
        DecodedInsn di;
        di.rva = cur_rva;
        di.insn = insn;
        std::memcpy(di.ops, ops, sizeof(ops));
        window.push_back(di);
      }
    }
  }

  std::string* slots[4] = {&info.rcx, &info.rdx, &info.r8, &info.r9};
  // Track source XMM registers copied via width-neutral `movaps xmm2, xmm6` so
  // an earlier `movss xmm6, ...` in the window still reveals scalar 32-bit.
  ZydisRegister pending_xmm_src[4] = {ZYDIS_REGISTER_NONE, ZYDIS_REGISTER_NONE,
                                      ZYDIS_REGISTER_NONE, ZYDIS_REGISTER_NONE};
  std::unordered_set<uint32_t> stack_lea_taken;
  std::unordered_set<uint32_t> seen_stack_offs;
  bool rsp_shifted = false;

  auto format_src_value = [&](const DecodedInsn& di,
                              const ZydisDecodedOperand& src,
                              bool is_lea) -> std::string {
    if (src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
      return FormatImmediate(src.imm.value.u);
    }
    if (src.type == ZYDIS_OPERAND_TYPE_REGISTER) {
      return FormatRegName(src.reg.value);
    }
    if (src.type == ZYDIS_OPERAND_TYPE_MEMORY) {
      if (src.mem.base == ZYDIS_REGISTER_RIP) {
        ZyanU64 target_va = 0;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
                &di.insn, &src, ctx.image->image_base() + di.rva,
                &target_va))) {
          if (const auto target_rva = ctx.image->VaToRva(target_va);
              target_rva.has_value()) {
            return is_lea ? AnnotateTargetRva(ctx, *target_rva)
                          : ("[" + AnnotateTargetRva(ctx, *target_rva) + "]");
          }
        }
      }
      return FormatMemExpr(src, is_lea);
    }
    return {};
  };

  // Walk backwards through the basic block right before `call_rva`.
  for (size_t i = window.size(); i > 0; --i) {
    const auto& di = window[i - 1];
    if (di.rva < caller_prolog_end) {
      break;
    }
    const auto m = di.insn.mnemonic;

    // Stop at basic-block boundaries (prior call, jump, or return).
    if (m == ZYDIS_MNEMONIC_CALL || m == ZYDIS_MNEMONIC_RET ||
        di.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
        di.insn.meta.category == ZYDIS_CATEGORY_COND_BR) {
      break;
    }

    if (m == ZYDIS_MNEMONIC_PUSH || m == ZYDIS_MNEMONIC_POP ||
        (di.insn.operand_count_visible >= 1 &&
         di.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
         di.ops[0].reg.value == ZYDIS_REGISTER_RSP &&
         (di.ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0)) {
      rsp_shifted = true;
    }

    // Check if an unresolved XMM copy source register gets written here.
    if (di.insn.operand_count_visible >= 2 &&
        di.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        IsXmmReg(di.ops[0].reg.value) &&
        (di.ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
      for (int s = 0; s < 4; ++s) {
        if (pending_xmm_src[s] == di.ops[0].reg.value) {
          const uint32_t xb = ClassifyXmmWriteBits(di.insn, di.ops);
          if (xb != 0) {
            info.slot_bits[s] = xb;
            pending_xmm_src[s] = ZYDIS_REGISTER_NONE;
          } else if (IsNeutralXmmRegMove(di.insn, di.ops)) {
            pending_xmm_src[s] = di.ops[1].reg.value;
          } else {
            pending_xmm_src[s] = ZYDIS_REGISTER_NONE;
          }
        }
      }
    }

    // Record `lea reg, [rsp + disp]` so local buffers on the caller stack are
    // never mistaken for outgoing stack arguments.
    if (!rsp_shifted && m == ZYDIS_MNEMONIC_LEA &&
        di.insn.operand_count_visible >= 2 &&
        di.ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
        di.ops[1].mem.base == ZYDIS_REGISTER_RSP &&
        di.ops[1].mem.index == ZYDIS_REGISTER_NONE &&
        di.ops[1].mem.disp.has_displacement &&
        di.ops[1].mem.disp.value >= 0x20 && di.ops[1].mem.disp.value < 0x100) {
      stack_lea_taken.insert(static_cast<uint32_t>(di.ops[1].mem.disp.value));
    }

    // Outgoing stack argument store: `mov/movss/movsd [rsp+0x20..], src`.
    if (!rsp_shifted && di.insn.operand_count_visible >= 2 &&
        di.ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
        (di.ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0 &&
        di.ops[0].mem.base == ZYDIS_REGISTER_RSP &&
        di.ops[0].mem.index == ZYDIS_REGISTER_NONE &&
        di.ops[0].mem.disp.has_displacement) {
      const int64_t disp = di.ops[0].mem.disp.value;
      if (disp >= 0x20 && disp < 0x100 && (disp % 8) == 0) {
        const uint32_t uoff = static_cast<uint32_t>(disp);
        if (stack_lea_taken.count(uoff) == 0 &&
            seen_stack_offs.insert(uoff).second) {
          CallStackArg sa;
          sa.caller_offset = uoff;
          sa.is_float =
              (m == ZYDIS_MNEMONIC_MOVSS || m == ZYDIS_MNEMONIC_MOVSD ||
               m == ZYDIS_MNEMONIC_MOVAPS || m == ZYDIS_MNEMONIC_MOVUPS ||
               (di.ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                IsXmmReg(di.ops[1].reg.value)));
          if (m == ZYDIS_MNEMONIC_MOVSS) {
            sa.width_bits = 32;
          } else if (m == ZYDIS_MNEMONIC_MOVSD) {
            sa.width_bits = 64;
          } else {
            sa.width_bits =
                di.ops[0].size > 0 ? static_cast<uint32_t>(di.ops[0].size) : 64;
          }
          sa.value = format_src_value(di, di.ops[1], /*is_lea=*/false);
          if (sa.value.empty()) {
            sa.value = "?";
          }
          info.stack_args.push_back(std::move(sa));
        }
      }
      continue;
    }

    if (di.insn.operand_count_visible < 2 ||
        di.ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER) {
      continue;
    }

    const auto cls = ClassifyArgRegister(di.ops[0].reg.value);
    if (cls.slot == ArgSlot::kNone) {
      continue;
    }
    const int sidx = static_cast<int>(cls.slot);
    std::string& dst = *slots[sidx];
    if (!dst.empty()) {
      continue;
    }

    const auto& src = di.ops[1];
    if (cls.is_xmm) {
      info.slot_is_float[sidx] = true;
      info.slot_bits[sidx] = ClassifyXmmWriteBits(di.insn, di.ops);
      if (IsNeutralXmmRegMove(di.insn, di.ops)) {
        pending_xmm_src[sidx] = src.reg.value;
      }
    } else {
      info.slot_bits[sidx] = cls.gpr_bits;
    }

    if ((m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_XORPS ||
         m == ZYDIS_MNEMONIC_XORPD || m == ZYDIS_MNEMONIC_PXOR) &&
        src.type == ZYDIS_OPERAND_TYPE_REGISTER &&
        src.reg.value == di.ops[0].reg.value) {
      dst = cls.is_xmm ? "0.0" : "0";
      continue;
    }

    if (m == ZYDIS_MNEMONIC_OR && src.type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
        static_cast<int64_t>(src.imm.value.s) == -1) {
      dst = "-1";
      continue;
    }

    if (m == ZYDIS_MNEMONIC_LEA && src.type == ZYDIS_OPERAND_TYPE_MEMORY) {
      info.slot_bits[sidx] = 64;
      dst = format_src_value(di, src, /*is_lea=*/true);
      continue;
    }

    if (m == ZYDIS_MNEMONIC_MOV || m == ZYDIS_MNEMONIC_MOVZX ||
        m == ZYDIS_MNEMONIC_MOVSX || m == ZYDIS_MNEMONIC_MOVSXD ||
        m == ZYDIS_MNEMONIC_MOVSS || m == ZYDIS_MNEMONIC_MOVSD ||
        m == ZYDIS_MNEMONIC_MOVAPS || m == ZYDIS_MNEMONIC_MOVUPS ||
        m == ZYDIS_MNEMONIC_MOVAPD || m == ZYDIS_MNEMONIC_MOVUPD ||
        m == ZYDIS_MNEMONIC_MOVD || m == ZYDIS_MNEMONIC_MOVQ ||
        m == ZYDIS_MNEMONIC_CVTSI2SS || m == ZYDIS_MNEMONIC_CVTSI2SD ||
        m == ZYDIS_MNEMONIC_CVTSS2SD || m == ZYDIS_MNEMONIC_CVTSD2SS) {
      dst = format_src_value(di, src, /*is_lea=*/false);
    } else if (cls.is_xmm) {
      dst = FormatRegName(di.ops[0].reg.value);
    }
  }

  std::sort(info.stack_args.begin(), info.stack_args.end(),
            [](const CallStackArg& a, const CallStackArg& b) {
              return a.caller_offset < b.caller_offset;
            });

  return info;
}

}  // namespace reclidra::analysis

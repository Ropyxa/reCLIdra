#include "reclidra/analysis/class_layout.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <array>
#include <map>
#include <unordered_set>

namespace reclidra::analysis {
namespace {

[[nodiscard]] int Gpr64Index(ZydisRegister reg) noexcept {
  switch (reg) {
    case ZYDIS_REGISTER_RAX:
    case ZYDIS_REGISTER_EAX:
    case ZYDIS_REGISTER_AX:
    case ZYDIS_REGISTER_AL:
      return 0;
    case ZYDIS_REGISTER_RCX:
    case ZYDIS_REGISTER_ECX:
    case ZYDIS_REGISTER_CX:
    case ZYDIS_REGISTER_CL:
      return 1;
    case ZYDIS_REGISTER_RDX:
    case ZYDIS_REGISTER_EDX:
    case ZYDIS_REGISTER_DX:
    case ZYDIS_REGISTER_DL:
      return 2;
    case ZYDIS_REGISTER_RBX:
    case ZYDIS_REGISTER_EBX:
    case ZYDIS_REGISTER_BX:
    case ZYDIS_REGISTER_BL:
      return 3;
    case ZYDIS_REGISTER_RSP:
    case ZYDIS_REGISTER_ESP:
      return 4;
    case ZYDIS_REGISTER_RBP:
    case ZYDIS_REGISTER_EBP:
      return 5;
    case ZYDIS_REGISTER_RSI:
    case ZYDIS_REGISTER_ESI:
    case ZYDIS_REGISTER_SI:
    case ZYDIS_REGISTER_SIL:
      return 6;
    case ZYDIS_REGISTER_RDI:
    case ZYDIS_REGISTER_EDI:
    case ZYDIS_REGISTER_DI:
    case ZYDIS_REGISTER_DIL:
      return 7;
    case ZYDIS_REGISTER_R8:
    case ZYDIS_REGISTER_R8D:
    case ZYDIS_REGISTER_R8W:
    case ZYDIS_REGISTER_R8B:
      return 8;
    case ZYDIS_REGISTER_R9:
    case ZYDIS_REGISTER_R9D:
    case ZYDIS_REGISTER_R9W:
    case ZYDIS_REGISTER_R9B:
      return 9;
    case ZYDIS_REGISTER_R10:
    case ZYDIS_REGISTER_R10D:
      return 10;
    case ZYDIS_REGISTER_R11:
    case ZYDIS_REGISTER_R11D:
      return 11;
    case ZYDIS_REGISTER_R12:
    case ZYDIS_REGISTER_R12D:
      return 12;
    case ZYDIS_REGISTER_R13:
    case ZYDIS_REGISTER_R13D:
      return 13;
    case ZYDIS_REGISTER_R14:
    case ZYDIS_REGISTER_R14D:
      return 14;
    case ZYDIS_REGISTER_R15:
    case ZYDIS_REGISTER_R15D:
      return 15;
    default:
      return -1;
  }
}

[[nodiscard]] bool IsFloatInstruction(const ZydisDecodedInstruction& insn,
                                      const ZydisDecodedOperand* ops) noexcept {
  for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
    if (ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        ops[i].reg.value >= ZYDIS_REGISTER_XMM0 &&
        ops[i].reg.value <= ZYDIS_REGISTER_XMM15) {
      return true;
    }
  }
  return false;
}

struct ThisTrack {
  bool valid = false;
  int32_t delta = 0;
};

[[nodiscard]] bool IsVolatileGprIndex(int idx) noexcept {
  return idx == 0 || idx == 1 || idx == 2 || (idx >= 8 && idx <= 11);
}

// Extracts `sizeof(Class)` from a MSVC scalar deleting destructor
// (`test dl/bl, 1; ... mov edx, sizeof(T); call operator_delete`).
[[nodiscard]] uint32_t TryExtractDeletingDtorSize(const AnnotationContext& ctx,
                                                  uint32_t fn_rva) {
  if (ctx.image == nullptr || fn_rva == 0) {
    return 0;
  }
  uint32_t begin_rva = fn_rva;
  uint32_t end_rva = 0;
  if (ctx.pdata != nullptr) {
    if (const auto* root = ctx.pdata->FindRootContaining(fn_rva);
        root != nullptr) {
      begin_rva = root->begin_rva;
      end_rva = root->end_rva;
    }
  }
  if (end_rva <= begin_rva) {
    end_rva = EstimateLeafFunctionEnd(*ctx.image, begin_rva, 256, 64);
  }
  if (end_rva <= begin_rva || (end_rva - begin_rva) > 1024U) {
    return 0;
  }

  const auto code = ctx.image->SliceAtRva(begin_rva, end_rva - begin_rva);
  if (code.empty()) {
    return 0;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];

  bool saw_flag_test = false;
  uint32_t pending_edx_size = 0;
  size_t off = 0;
  while (off < code.size()) {
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, code.data() + off,
                                             code.size() - off, &insn, ops))) {
      ++off;
      continue;
    }
    off += insn.length;

    if ((insn.mnemonic == ZYDIS_MNEMONIC_TEST ||
         insn.mnemonic == ZYDIS_MNEMONIC_AND) &&
        insn.operand_count_visible >= 2 &&
        ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
        ops[1].imm.value.u == 1U) {
      saw_flag_test = true;
      continue;
    }

    if (saw_flag_test && insn.mnemonic == ZYDIS_MNEMONIC_MOV &&
        insn.operand_count_visible >= 2 &&
        ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        (ops[0].reg.value == ZYDIS_REGISTER_EDX ||
         ops[0].reg.value == ZYDIS_REGISTER_RDX) &&
        ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
      const uint64_t val = ops[1].imm.value.u;
      if (val >= 8 && val <= 0x1000000ULL) {
        pending_edx_size = static_cast<uint32_t>(val);
      }
      continue;
    }

    if (saw_flag_test && pending_edx_size > 0 &&
        (insn.mnemonic == ZYDIS_MNEMONIC_CALL ||
         insn.mnemonic == ZYDIS_MNEMONIC_JMP)) {
      return pending_edx_size;
    }
  }
  return 0;
}

void ScanMethodForFields(const AnnotationContext& ctx, uint32_t fn_rva,
                         int32_t initial_this_delta,
                         std::map<int32_t, ClassFieldAccess>* fields) {
  std::vector<pe::FunctionEntry> chunks;
  uint32_t method_root_rva = fn_rva;
  if (ctx.pdata != nullptr) {
    if (const auto* root = ctx.pdata->FindRootContaining(fn_rva);
        root != nullptr) {
      method_root_rva = root->begin_rva;
      chunks = CollectFunctionChunks(ctx, root->begin_rva,
                                     /*merge_continuations=*/true);
      if (chunks.empty()) {
        chunks.push_back(*root);
      }
    }
  }
  if (chunks.empty()) {
    const uint32_t est_end = EstimateLeafFunctionEnd(*ctx.image, fn_rva);
    if (est_end <= fn_rva) {
      return;
    }
    chunks.push_back(pe::FunctionEntry{
        .begin_rva = fn_rva,
        .end_rva = est_end,
    });
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];

  std::array<ThisTrack, 16> regs{};
  std::array<int32_t, 16> field_ptr_regs;
  field_ptr_regs.fill(-1);
  std::array<uint32_t, 16> scaled_idx_regs{};
  regs[1] = ThisTrack{.valid = true, .delta = initial_this_delta};  // rcx

  auto record = [&](int32_t offset, uint8_t size, bool is_float, bool is_read,
                    bool is_write, bool is_subobject) {
    if (offset < 0 || offset >= 0x10000) {
      return;
    }
    auto& acc = (*fields)[offset];
    acc.offset = offset;
    if (size > acc.size) {
      acc.size = size;
    }
    acc.is_float = acc.is_float || is_float;
    acc.is_read = acc.is_read || is_read;
    acc.is_write = acc.is_write || is_write;
    acc.is_subobject = acc.is_subobject || is_subobject;
    if (acc.methods.size() < 5 &&
        std::find(acc.methods.begin(), acc.methods.end(), method_root_rva) ==
            acc.methods.end()) {
      acc.methods.push_back(method_root_rva);
    }
  };

  auto record_stride = [&](int32_t field_off, uint32_t stride) {
    if (field_off < 0 || field_off >= 0x10000 || stride < 2 ||
        stride > 0x10000U) {
      return;
    }
    auto it = fields->find(field_off);
    if (it == fields->end()) {
      return;
    }
    auto& vec = it->second.pointer_strides;
    if (vec.size() < 4 &&
        std::find(vec.begin(), vec.end(), stride) == vec.end()) {
      vec.push_back(stride);
    }
  };

  uint32_t total_scanned_bytes = 0;
  for (size_t ci = 0; ci < chunks.size(); ++ci) {
    const auto& ch = chunks[ci];
    if (ch.end_rva <= ch.begin_rva) {
      continue;
    }
    const uint32_t ch_len = ch.end_rva - ch.begin_rva;
    if (total_scanned_bytes + ch_len > 32768U) {
      break;
    }
    total_scanned_bytes += ch_len;

    if (ci > 0) {
      for (int r = 0; r < 16; ++r) {
        if (IsVolatileGprIndex(r)) {
          regs[r] = {};
        }
        field_ptr_regs[r] = -1;
        scaled_idx_regs[r] = 0;
      }
    }

    const auto code = ctx.image->SliceAtRva(ch.begin_rva, ch_len);
    if (code.empty()) {
      continue;
    }

    size_t offset = 0;
    while (offset < code.size()) {
      if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, code.data() + offset,
                                               code.size() - offset, &insn,
                                               ops))) {
        ++offset;
        continue;
      }
      offset += insn.length;

      const auto m = insn.mnemonic;
      const bool is_flt = IsFloatInstruction(insn, ops);

      // Record memory accesses via `this` registers or loaded pointer fields.
      for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
        const auto& op = ops[i];
        if (op.type != ZYDIS_OPERAND_TYPE_MEMORY) {
          continue;
        }
        const int base_idx = Gpr64Index(op.mem.base);
        const int index_idx = Gpr64Index(op.mem.index);

        if (base_idx >= 0 && field_ptr_regs[base_idx] >= 0 && index_idx >= 0) {
          const uint32_t stride = (op.mem.scale > 1)
                                      ? static_cast<uint32_t>(op.mem.scale)
                                      : scaled_idx_regs[index_idx];
          if (stride >= 2) {
            record_stride(field_ptr_regs[base_idx], stride);
          }
        } else if (index_idx >= 0 && field_ptr_regs[index_idx] >= 0 &&
                   op.mem.scale <= 1 && base_idx >= 0) {
          if (scaled_idx_regs[base_idx] >= 2) {
            record_stride(field_ptr_regs[index_idx], scaled_idx_regs[base_idx]);
          }
        }

        if (op.mem.index != ZYDIS_REGISTER_NONE || base_idx < 0 ||
            !regs[base_idx].valid) {
          continue;
        }
        const int64_t disp =
            op.mem.disp.has_displacement ? op.mem.disp.value : 0;
        const int64_t field_off =
            static_cast<int64_t>(regs[base_idx].delta) + disp;
        if (field_off < 0 || field_off >= 0x10000) {
          continue;
        }

        if (m == ZYDIS_MNEMONIC_LEA) {
          record(static_cast<int32_t>(field_off), 0, false, false, false, true);
        } else {
          const uint8_t sz =
              static_cast<uint8_t>(std::min<uint16_t>(op.size / 8, 16));
          const bool rd = (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0;
          const bool wr = (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
          record(static_cast<int32_t>(field_off), sz, is_flt, rd, wr, false);
        }
      }

      // Detect `add ptr_reg, scaled_idx_reg` array indexing on a loaded field.
      if (m == ZYDIS_MNEMONIC_ADD && insn.operand_count_visible >= 2 &&
          ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
          ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        const int d = Gpr64Index(ops[0].reg.value);
        const int s = Gpr64Index(ops[1].reg.value);
        if (d >= 0 && s >= 0) {
          if (field_ptr_regs[d] >= 0 && scaled_idx_regs[s] >= 2) {
            record_stride(field_ptr_regs[d], scaled_idx_regs[s]);
          } else if (field_ptr_regs[s] >= 0 && scaled_idx_regs[d] >= 2) {
            record_stride(field_ptr_regs[s], scaled_idx_regs[d]);
          }
        }
      }

      // Update register tracking state.
      if (m == ZYDIS_MNEMONIC_CALL) {
        for (int r = 0; r < 16; ++r) {
          if (IsVolatileGprIndex(r)) {
            regs[r] = {};
            field_ptr_regs[r] = -1;
            scaled_idx_regs[r] = 0;
          }
        }
        continue;
      }

      if (insn.operand_count_visible >= 2 &&
          ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        const int dst = Gpr64Index(ops[0].reg.value);
        if (dst >= 0 &&
            (ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
          int32_t next_field_ptr = -1;
          uint32_t next_stride = 0;

          if (m == ZYDIS_MNEMONIC_MOV &&
              ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
              ops[1].mem.index == ZYDIS_REGISTER_NONE && ops[0].size == 64) {
            const int base = Gpr64Index(ops[1].mem.base);
            if (base >= 0 && regs[base].valid) {
              const int64_t disp =
                  ops[1].mem.disp.has_displacement ? ops[1].mem.disp.value : 0;
              const int64_t foff =
                  static_cast<int64_t>(regs[base].delta) + disp;
              if (foff >= 0 && foff < 0x10000) {
                next_field_ptr = static_cast<int32_t>(foff);
              }
            }
          } else if (m == ZYDIS_MNEMONIC_MOV &&
                     ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const int src = Gpr64Index(ops[1].reg.value);
            if (src >= 0) {
              next_field_ptr = field_ptr_regs[src];
              next_stride = scaled_idx_regs[src];
            }
          } else if (m == ZYDIS_MNEMONIC_SHL &&
                     ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const uint64_t sh = ops[1].imm.value.u;
            if (sh >= 1 && sh <= 16) {
              next_stride = static_cast<uint32_t>(1ULL << sh);
            }
          } else if (m == ZYDIS_MNEMONIC_IMUL) {
            const auto& last_op = ops[insn.operand_count_visible - 1];
            if (last_op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
              const int64_t imm = last_op.imm.value.s;
              if (imm >= 2 && imm <= 0x10000) {
                next_stride = static_cast<uint32_t>(imm);
              }
            }
          }

          if (m == ZYDIS_MNEMONIC_MOV &&
              ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const int src = Gpr64Index(ops[1].reg.value);
            if (src >= 0 && regs[src].valid) {
              regs[dst] = regs[src];
            } else {
              regs[dst] = {};
            }
          } else if (m == ZYDIS_MNEMONIC_LEA &&
                     ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                     ops[1].mem.index == ZYDIS_REGISTER_NONE) {
            const int base = Gpr64Index(ops[1].mem.base);
            if (base >= 0 && regs[base].valid) {
              const int64_t disp =
                  ops[1].mem.disp.has_displacement ? ops[1].mem.disp.value : 0;
              const int64_t next =
                  static_cast<int64_t>(regs[base].delta) + disp;
              if (next >= 0 && next < 0x10000) {
                regs[dst] = ThisTrack{.valid = true,
                                      .delta = static_cast<int32_t>(next)};
              } else {
                regs[dst] = {};
              }
            } else {
              regs[dst] = {};
            }
          } else {
            regs[dst] = {};
          }

          field_ptr_regs[dst] = next_field_ptr;
          scaled_idx_regs[dst] = next_stride;
        }
      }
    }
  }
}

}  // namespace

ClassLayoutResult AnalyzeClassLayout(const AnnotationContext& ctx,
                                     const std::vector<XrefRecord>& xrefs,
                                     const RttiVtableEntry& vtable,
                                     size_t max_methods) {
  ClassLayoutResult res;
  res.class_name = vtable.name;
  res.vtable_rva = vtable.vtable_rva;
  res.vtable_offset = vtable.vtable_offset;
  res.base_classes = vtable.base_classes;

  if (ctx.image == nullptr) {
    return res;
  }

  std::unordered_set<uint32_t> seen_methods;
  std::map<int32_t, ClassFieldAccess> fields;

  // 1. Discover constructors/destructors via incoming `lea` XREFs to vtable.
  const auto refs = FindXrefsTo(xrefs, vtable.vtable_rva);
  for (const auto& ref : refs) {
    if (ref.type != XrefType::kLea && ref.type != XrefType::kData) {
      continue;
    }
    if (ref.from_func_idx == kNoFunction || ctx.pdata == nullptr ||
        ref.from_func_idx >= ctx.pdata->functions().size()) {
      continue;
    }
    const uint32_t fn_rva = ctx.pdata->functions()[ref.from_func_idx].root_rva;
    if (std::find(res.constructors.begin(), res.constructors.end(), fn_rva) ==
        res.constructors.end()) {
      res.constructors.push_back(fn_rva);
    }
    if (res.analyzed_methods.size() < max_methods &&
        seen_methods.insert(fn_rva).second) {
      res.analyzed_methods.push_back(fn_rva);
      ScanMethodForFields(ctx, fn_rva, 0, &fields);
    }
  }

  // 2. Scan VTable slot methods (skipping adjustor thunks or using their
  // target) and check slot 0/1 for C++14 sized deleting destructor.
  const auto slots =
      AnalyzeVtableSlots(ctx, vtable.vtable_rva, vtable.slot_count);
  for (size_t si = 0; si < std::min<size_t>(slots.size(), 2); ++si) {
    if (res.deleting_dtor_size != 0) break;
    const auto& sl = slots[si];
    const uint32_t dtor_cand =
        (sl.kind == VtableSlotKind::kThunk && sl.thunk_target_rva != 0)
            ? sl.thunk_target_rva
            : sl.fn_rva;
    res.deleting_dtor_size = TryExtractDeletingDtorSize(ctx, dtor_cand);
  }

  for (const auto& sl : slots) {
    if (res.analyzed_methods.size() >= max_methods) {
      break;
    }
    if (sl.kind == VtableSlotKind::kInvalid || sl.fn_rva == 0) {
      continue;
    }
    const uint32_t target =
        (sl.kind == VtableSlotKind::kThunk && sl.thunk_target_rva != 0)
            ? sl.thunk_target_rva
            : sl.fn_rva;
    if (seen_methods.insert(target).second) {
      res.analyzed_methods.push_back(target);
      ScanMethodForFields(ctx, target,
                          static_cast<int32_t>(vtable.vtable_offset), &fields);
    }
  }

  uint32_t max_end = vtable.vtable_rva != 0 ? 8U : 0U;
  res.fields.reserve(fields.size());
  for (auto& [off, acc] : fields) {
    std::sort(acc.pointer_strides.begin(), acc.pointer_strides.end());
    const uint32_t span_end =
        static_cast<uint32_t>(off) + (acc.size > 0 ? acc.size : 8U);
    if (span_end > max_end) {
      max_end = span_end;
    }
    res.fields.push_back(std::move(acc));
  }
  res.min_layout_size = (max_end + 7U) & ~7U;
  return res;
}

}  // namespace reclidra::analysis

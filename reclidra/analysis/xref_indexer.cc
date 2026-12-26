#include "reclidra/analysis/xref_indexer.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cstring>
#include <unordered_set>

#include "reclidra/pe/relocs.h"

namespace reclidra::analysis {
namespace {

[[nodiscard]] ZydisRegister CanonicalGpr64(ZydisRegister reg) noexcept {
  if (reg == ZYDIS_REGISTER_NONE) {
    return ZYDIS_REGISTER_NONE;
  }
  const ZydisRegister enc =
      ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg);
  return enc != ZYDIS_REGISTER_NONE ? enc : reg;
}

// Performs a register-tracked backward slice from a `mov [rip+slot], reg` write
// site, following `mov` and `cmovcc` instructions to recover all executable
// function pointer targets (e.g. both DX11 and OpenGL branches of a `cmovnz`).
void CollectSlotWriteTargets(const AnnotationContext& ctx, uint32_t write_rva,
                             uint32_t fn_begin_rva,
                             std::unordered_set<uint32_t>* seen_targets,
                             std::vector<uint32_t>* out_targets) {
  if (ctx.image == nullptr || write_rva < fn_begin_rva) {
    return;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecoderContext dctx;

  struct Step {
    uint32_t rva = 0;
    ZydisDecodedInstruction insn{};
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
  };
  std::vector<Step> window;
  window.reserve(64);

  auto decode_window = [&](uint32_t start_rva) -> bool {
    window.clear();
    if (write_rva < start_rva) {
      return false;
    }
    const uint32_t span = write_rva - start_rva;
    if (span > 65536U) {
      return false;
    }
    const auto code = ctx.image->SliceAtRva(start_rva, span + 16U);
    if (code.empty()) {
      return false;
    }
    size_t off = 0;
    while (off < code.size()) {
      const uint32_t cur_rva = start_rva + static_cast<uint32_t>(off);
      if (cur_rva > write_rva) {
        return false;
      }
      Step st;
      st.rva = cur_rva;
      if (!ZYAN_SUCCESS(
              ZydisDecoderDecodeInstruction(&decoder, &dctx, code.data() + off,
                                            code.size() - off, &st.insn))) {
        ++off;
        continue;
      }
      if (!ZYAN_SUCCESS(
              ZydisDecoderDecodeOperands(&decoder, &dctx, &st.insn, st.ops,
                                         st.insn.operand_count_visible))) {
        off += st.insn.length;
        continue;
      }
      off += st.insn.length;
      if (window.size() >= 64) {
        window.erase(window.begin());
      }
      window.push_back(st);
      if (cur_rva == write_rva) {
        return true;
      }
    }
    return false;
  };

  bool found_write = false;
  if (fn_begin_rva < write_rva) {
    found_write = decode_window(fn_begin_rva);
  } else {
    // Leaf / no-.pdata writer: resync decoding from ~128B before `write_rva`.
    const uint32_t base = write_rva > 128U ? (write_rva - 128U) : 0U;
    for (uint32_t delta = 0; delta < 16U && base + delta < write_rva; ++delta) {
      if (decode_window(base + delta)) {
        found_write = true;
        break;
      }
    }
  }
  if (!found_write || window.empty()) {
    return;
  }

  const auto& wr = window.back();
  if (wr.insn.operand_count_visible < 2 ||
      wr.ops[1].type != ZYDIS_OPERAND_TYPE_REGISTER) {
    return;
  }

  std::unordered_set<ZydisRegister> live_regs;
  const ZydisRegister init_reg = CanonicalGpr64(wr.ops[1].reg.value);
  if (init_reg == ZYDIS_REGISTER_NONE) {
    return;
  }
  live_regs.insert(init_reg);

  for (size_t i = window.size() - 1; i-- > 0 && !live_regs.empty();) {
    const auto& st = window[i];
    if (st.insn.mnemonic == ZYDIS_MNEMONIC_CALL ||
        st.insn.meta.category == ZYDIS_CATEGORY_RET ||
        st.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
      break;
    }
    if (st.insn.operand_count_visible < 2 ||
        st.ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER) {
      continue;
    }
    const ZydisRegister dst = CanonicalGpr64(st.ops[0].reg.value);
    if (live_regs.count(dst) == 0) {
      continue;
    }

    if (st.insn.mnemonic == ZYDIS_MNEMONIC_LEA &&
        st.ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
        st.ops[1].mem.base == ZYDIS_REGISTER_RIP) {
      ZyanU64 target_va = 0;
      if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
              &st.insn, &st.ops[1], ctx.image->image_base() + st.rva,
              &target_va))) {
        if (const auto target_rva = ctx.image->VaToRva(target_va);
            target_rva.has_value()) {
          const auto* sec = ctx.image->FindSectionByRva(*target_rva);
          if (sec != nullptr && sec->IsExecutable() &&
              seen_targets->insert(*target_rva).second) {
            out_targets->push_back(*target_rva);
          }
        }
      }
      live_regs.erase(dst);
    } else if (st.insn.meta.category == ZYDIS_CATEGORY_CMOV) {
      // Keep `dst` live (false branch) and also track `src` (true branch).
      if (st.ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        const ZydisRegister src = CanonicalGpr64(st.ops[1].reg.value);
        if (src != ZYDIS_REGISTER_NONE) {
          live_regs.insert(src);
        }
      }
    } else if (st.insn.mnemonic == ZYDIS_MNEMONIC_MOV &&
               st.ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
      live_regs.erase(dst);
      const ZydisRegister src = CanonicalGpr64(st.ops[1].reg.value);
      if (src != ZYDIS_REGISTER_NONE) {
        live_regs.insert(src);
      }
    } else if ((st.ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
      live_regs.erase(dst);
    }
  }
}

[[nodiscard]] XrefType ClassifyInstructionXref(
    const ZydisDecodedInstruction& insn,
    const ZydisDecodedOperand& op) noexcept {
  if (insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
    return XrefType::kCall;
  }
  if (insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
      insn.meta.category == ZYDIS_CATEGORY_COND_BR) {
    return XrefType::kJump;
  }
  if (insn.mnemonic == ZYDIS_MNEMONIC_LEA) {
    return XrefType::kLea;
  }
  if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
    if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
      return XrefType::kWrite;
    }
    if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0) {
      return XrefType::kRead;
    }
  }
  return XrefType::kData;
}

void ScanCodeRange(const pe::PeImage& image, ZydisDecoder* decoder,
                   std::span<const uint8_t> code, uint32_t base_rva,
                   uint32_t from_func_idx, uint32_t fn_begin, uint32_t fn_end,
                   std::vector<XrefRecord>* xrefs) {
  ZydisDecoderContext ctx;
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

  size_t offset = 0;
  const size_t n = code.size();
  while (offset < n) {
    if (code[offset] == 0xCC) {
      ++offset;
      continue;
    }
    if (from_func_idx == kNoFunction && code[offset] == 0x00 &&
        offset + 1 < n && code[offset + 1] == 0x00) {
      ++offset;
      continue;
    }

    const ZyanStatus st = ZydisDecoderDecodeInstruction(
        decoder, &ctx, code.data() + offset, n - offset, &insn);
    if (!ZYAN_SUCCESS(st)) {
      ++offset;
      continue;
    }

    const uint32_t cur_rva = base_rva + static_cast<uint32_t>(offset);
    offset += insn.length;

    if ((insn.attributes & ZYDIS_ATTRIB_IS_RELATIVE) == 0) {
      continue;
    }
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(decoder, &ctx, &insn, operands,
                                                 insn.operand_count_visible))) {
      continue;
    }

    const uint64_t runtime_va = image.image_base() + cur_rva;
    for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
      const auto& op = operands[i];
      const bool is_rel_imm =
          (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative);
      const bool is_rip_mem = (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                               op.mem.base == ZYDIS_REGISTER_RIP);
      if (!is_rel_imm && !is_rip_mem) {
        continue;
      }

      ZyanU64 target_va = 0;
      if (!ZYAN_SUCCESS(
              ZydisCalcAbsoluteAddress(&insn, &op, runtime_va, &target_va))) {
        continue;
      }
      const auto target_rva = image.VaToRva(target_va);
      if (!target_rva.has_value() || !image.IsValidRva(*target_rva)) {
        continue;
      }

      const XrefType xtype = ClassifyInstructionXref(insn, op);
      // Skip internal intra-function branches (loops/if-else) to keep the
      // index clean and compact; keep recursive calls and tail-calls.
      if (xtype == XrefType::kJump && from_func_idx != kNoFunction &&
          *target_rva > fn_begin && *target_rva < fn_end) {
        continue;
      }

      xrefs->push_back(XrefRecord{
          .from_rva = cur_rva,
          .to_rva = *target_rva,
          .from_func_idx = from_func_idx,
          .type = xtype,
      });
    }
  }
}

}  // namespace

const char* XrefTypeName(XrefType type) noexcept {
  switch (type) {
    case XrefType::kCall:
      return "call";
    case XrefType::kJump:
      return "jmp";
    case XrefType::kData:
      return "data";
    case XrefType::kPointer:
      return "ptr";
    case XrefType::kRead:
      return "read";
    case XrefType::kWrite:
      return "write";
    case XrefType::kLea:
      return "lea";
  }
  return "unknown";
}

std::vector<XrefRecord> BuildXrefIndex(const pe::PeImage& image,
                                       const pe::PdataTable& pdata) {
  std::vector<XrefRecord> xrefs;
  xrefs.reserve(1024 * 1024);

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

  const auto& funcs = pdata.functions();

  // Pass 1: .pdata-guided scan over executable sections so embedded jump
  // tables and padding cannot desync function decoding, plus gap scans for
  // leaf functions without .pdata entries.
  for (const auto& sec : image.sections()) {
    if (!sec.IsExecutable()) {
      continue;
    }
    const auto code = image.SectionBytes(sec);
    if (code.empty()) {
      continue;
    }
    const uint32_t sec_begin = sec.virtual_address;
    const uint32_t sec_end = sec_begin + static_cast<uint32_t>(code.size());

    auto it = std::lower_bound(funcs.begin(), funcs.end(), sec_begin,
                               [](const pe::FunctionEntry& fn, uint32_t addr) {
                                 return fn.end_rva <= addr;
                               });

    uint32_t cursor = sec_begin;
    for (; it != funcs.end() && it->begin_rva < sec_end; ++it) {
      const uint32_t fn_start = std::max(it->begin_rva, sec_begin);
      const uint32_t fn_stop = std::min(it->end_rva, sec_end);
      if (fn_start > cursor) {
        // Scan inter-function gap for leaf functions.
        const size_t gap_off = cursor - sec_begin;
        const size_t gap_len = fn_start - cursor;
        ScanCodeRange(image, &decoder, code.subspan(gap_off, gap_len), cursor,
                      kNoFunction, 0, 0, &xrefs);
      }
      if (fn_stop > fn_start) {
        const uint32_t func_idx = static_cast<uint32_t>(it - funcs.begin());
        const size_t fn_off = fn_start - sec_begin;
        const size_t fn_len = fn_stop - fn_start;
        ScanCodeRange(image, &decoder, code.subspan(fn_off, fn_len), fn_start,
                      func_idx, it->begin_rva, it->end_rva, &xrefs);
        cursor = std::max(cursor, fn_stop);
      }
    }

    if (cursor < sec_end) {
      const size_t tail_off = cursor - sec_begin;
      const size_t tail_len = sec_end - cursor;
      ScanCodeRange(image, &decoder, code.subspan(tail_off, tail_len), cursor,
                    kNoFunction, 0, 0, &xrefs);
    }
  }

  // Pass 2: Prefer exact `.reloc` DIR64 pointers (covers both `.rdata` and
  // `.data` with zero false positives). Fall back to 8-byte aligned `.rdata`
  // scanning when `.reloc` is stripped.
  const auto relocs = pe::ParseDir64Relocs(image);
  if (!relocs.empty()) {
    for (const auto& rel : relocs) {
      const auto* sec = image.FindSectionByRva(rel.from_rva);
      if (sec == nullptr || sec->IsExecutable()) {
        continue;
      }
      xrefs.push_back(XrefRecord{
          .from_rva = rel.from_rva,
          .to_rva = rel.target_rva,
          .from_func_idx = kNoFunction,
          .type = XrefType::kPointer,
      });
    }
  } else {
    const uint64_t min_va = image.image_base() + 0x1000ULL;
    const uint64_t max_va = image.image_base() + image.size_of_image();

    for (const auto& sec : image.sections()) {
      if (sec.IsExecutable() || !sec.IsReadable() || sec.IsWritable()) {
        continue;
      }
      if (sec.name == ".pdata" || sec.name == ".reloc" || sec.name == ".rsrc") {
        continue;
      }
      const auto data = image.SectionBytes(sec);
      for (size_t off = 0; off + 8 <= data.size(); off += 8) {
        uint64_t qword = 0;
        std::memcpy(&qword, data.data() + off, 8);
        if (qword < min_va || qword >= max_va) {
          continue;
        }
        const uint32_t target_rva =
            static_cast<uint32_t>(qword - image.image_base());
        if (!image.IsValidRva(target_rva)) {
          continue;
        }
        xrefs.push_back(XrefRecord{
            .from_rva = sec.virtual_address + static_cast<uint32_t>(off),
            .to_rva = target_rva,
            .from_func_idx = kNoFunction,
            .type = XrefType::kPointer,
        });
      }
    }
  }

  std::sort(
      xrefs.begin(), xrefs.end(), [](const XrefRecord& a, const XrefRecord& b) {
        if (a.to_rva != b.to_rva) {
          return a.to_rva < b.to_rva;
        }
        if (a.from_rva != b.from_rva) {
          return a.from_rva < b.from_rva;
        }
        return static_cast<uint8_t>(a.type) < static_cast<uint8_t>(b.type);
      });

  return xrefs;
}

size_t DiscoverLeafFunctions(const pe::PeImage& image,
                             const std::vector<pe::ExportEntry>& exports,
                             pe::PdataTable* pdata,
                             std::vector<XrefRecord>* xrefs) {
  if (pdata == nullptr || xrefs == nullptr) {
    return 0;
  }

  std::vector<uint32_t> candidates;
  auto consider_candidate = [&](uint32_t rva) {
    if (!image.IsExecutableRva(rva)) {
      return;
    }
    if (pdata->FindContaining(rva) != nullptr) {
      return;
    }
    const auto first_byte = image.ReadU8(rva);
    if (!first_byte.has_value() || *first_byte == 0xCC || *first_byte == 0x00) {
      return;
    }
    candidates.push_back(rva);
  };

  for (const auto& ref : *xrefs) {
    if (ref.type == XrefType::kCall || ref.type == XrefType::kPointer ||
        (ref.type == XrefType::kJump && ref.from_func_idx != kNoFunction)) {
      consider_candidate(ref.to_rva);
    }
  }
  for (const auto& exp : exports) {
    consider_candidate(exp.rva);
  }

  if (candidates.empty()) {
    return 0;
  }

  std::sort(candidates.begin(), candidates.end());
  candidates.erase(std::unique(candidates.begin(), candidates.end()),
                   candidates.end());

  const auto& orig_funcs = pdata->functions();
  std::vector<pe::FunctionEntry> merged;
  merged.reserve(orig_funcs.size() + candidates.size());
  merged.insert(merged.end(), orig_funcs.begin(), orig_funcs.end());

  size_t discovered = 0;
  for (size_t i = 0; i < candidates.size(); ++i) {
    const uint32_t start_rva = candidates[i];
    const auto* sec = image.FindSectionByRva(start_rva);
    if (sec == nullptr || !sec->IsExecutable()) {
      continue;
    }
    const uint32_t sec_end = sec->virtual_address + sec->raw_size;
    uint32_t hard_end = sec_end;

    auto next_pdata =
        std::upper_bound(orig_funcs.begin(), orig_funcs.end(), start_rva,
                         [](uint32_t addr, const pe::FunctionEntry& fn) {
                           return addr < fn.begin_rva;
                         });
    if (next_pdata != orig_funcs.end() && next_pdata->begin_rva < hard_end) {
      hard_end = next_pdata->begin_rva;
    }
    if (i + 1 < candidates.size() && candidates[i + 1] < hard_end) {
      hard_end = candidates[i + 1];
    }
    if (hard_end <= start_rva) {
      continue;
    }

    const size_t max_bytes = std::min<size_t>(hard_end - start_rva, 4096U);
    const uint32_t est_end =
        EstimateLeafFunctionEnd(image, start_rva, max_bytes, 256);
    const uint32_t end_rva = std::min(est_end, hard_end);
    if (end_rva <= start_rva) {
      continue;
    }

    merged.push_back(pe::FunctionEntry{
        .begin_rva = start_rva,
        .end_rva = end_rva,
        .unwind_rva = 0,
        .root_rva = start_rva,
    });
    ++discovered;
  }

  if (discovered == 0) {
    return 0;
  }

  *pdata = pe::PdataTable::FromEntries(std::move(merged));
  const auto& enriched_funcs = pdata->functions();

  // Remap `from_func_idx` to the enriched table and prune newly-identified
  // intra-function jumps inside discovered leaf functions.
  size_t write_idx = 0;
  for (size_t i = 0; i < xrefs->size(); ++i) {
    auto rec = (*xrefs)[i];
    if (rec.type != XrefType::kPointer) {
      const auto idx = pdata->FindIndexContaining(rec.from_rva);
      rec.from_func_idx = idx.value_or(kNoFunction);
      if (rec.type == XrefType::kJump && rec.from_func_idx != kNoFunction) {
        const auto& fn = enriched_funcs[rec.from_func_idx];
        if (rec.to_rva > fn.begin_rva && rec.to_rva < fn.end_rva) {
          continue;
        }
      }
    }
    (*xrefs)[write_idx++] = rec;
  }
  xrefs->resize(write_idx);

  return discovered;
}

std::span<const XrefRecord> FindXrefsTo(const std::vector<XrefRecord>& xrefs,
                                        uint32_t to_rva) noexcept {
  auto lo = std::lower_bound(
      xrefs.begin(), xrefs.end(), to_rva,
      [](const XrefRecord& rec, uint32_t addr) { return rec.to_rva < addr; });
  auto hi = std::upper_bound(
      lo, xrefs.end(), to_rva,
      [](uint32_t addr, const XrefRecord& rec) { return addr < rec.to_rva; });
  if (lo == hi) {
    return {};
  }
  return {&(*lo), static_cast<size_t>(hi - lo)};
}

FunctionSummary AnalyzeFunction(const AnnotationContext& ctx,
                                const std::vector<XrefRecord>& xrefs,
                                uint32_t rva,
                                const FunctionAnalysisOptions& options) {
  FunctionSummary summary;
  if (ctx.image == nullptr) {
    return summary;
  }

  std::vector<pe::FunctionEntry> chunks;
  bool found_bounds = false;
  if (ctx.pdata != nullptr) {
    if (const auto* root = ctx.pdata->FindRootContaining(rva);
        root != nullptr) {
      summary.begin_rva = root->begin_rva;
      summary.end_rva = root->end_rva;
      if (const auto idx = ctx.pdata->FindIndexContaining(root->begin_rva);
          idx.has_value()) {
        summary.func_idx = *idx;
      }
      summary.from_pdata = root->HasPdata();
      found_bounds = true;
      if (root->HasPdata()) {
        summary.unwind = pe::ParseUnwindInfo(*ctx.image, root->unwind_rva);
      }
      chunks =
          CollectFunctionChunks(ctx, root->begin_rva, options.merge_chaininfo);
      if (chunks.empty()) {
        chunks.push_back(*root);
      }
      summary.chunk_count = static_cast<uint32_t>(chunks.size());
    }
  }
  if (!found_bounds) {
    summary.begin_rva = rva;
    summary.end_rva = EstimateLeafFunctionEnd(*ctx.image, rva);
    if (summary.end_rva <= summary.begin_rva) {
      summary.end_rva = rva;
    }
    chunks.push_back(pe::FunctionEntry{
        .begin_rva = summary.begin_rva,
        .end_rva = summary.end_rva,
    });
  }

  for (const auto& ch : chunks) {
    if (ch.end_rva > ch.begin_rva) {
      summary.total_size += (ch.end_rva - ch.begin_rva);
      summary.chunks.push_back(FunctionChunkSpan{
          .begin_rva = ch.begin_rva,
          .end_rva = ch.end_rva,
      });
    }
  }

  // Gather incoming XREFs to function entry.
  const auto inc = FindXrefsTo(xrefs, summary.begin_rva);
  summary.incoming.assign(inc.begin(), inc.end());

  auto is_in_this_function = [&](uint32_t addr) {
    for (const auto& ch : chunks) {
      if (addr >= ch.begin_rva && addr < ch.end_rva) {
        return true;
      }
    }
    return false;
  };

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecoderContext dctx;

  std::unordered_set<uint32_t> seen_callees;
  std::unordered_set<uint32_t> seen_indirect_calls;
  std::unordered_set<uint32_t> seen_imports;
  std::unordered_set<uint32_t> seen_strings;
  std::unordered_set<uint32_t> seen_vtables;
  std::unordered_set<uint32_t> seen_data;

  for (const auto& ch : chunks) {
    if (ch.end_rva <= ch.begin_rva) {
      continue;
    }
    const auto code =
        ctx.image->SliceAtRva(ch.begin_rva, ch.end_rva - ch.begin_rva);
    if (code.empty()) {
      continue;
    }

    struct DecInsn {
      uint32_t rva = 0;
      ZydisDecodedInstruction insn{};
      ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
      bool has_ops = false;
    };
    std::vector<DecInsn> dec_list;
    size_t offset = 0;
    while (offset < code.size()) {
      DecInsn di;
      const ZyanStatus st =
          ZydisDecoderDecodeInstruction(&decoder, &dctx, code.data() + offset,
                                        code.size() - offset, &di.insn);
      if (!ZYAN_SUCCESS(st)) {
        ++offset;
        continue;
      }
      di.rva = ch.begin_rva + static_cast<uint32_t>(offset);
      offset += di.insn.length;
      if ((di.insn.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0 ||
          di.insn.mnemonic == ZYDIS_MNEMONIC_INT) {
        di.has_ops = ZYAN_SUCCESS(ZydisDecoderDecodeOperands(
            &decoder, &dctx, &di.insn, di.ops, di.insn.operand_count_visible));
      }
      dec_list.push_back(di);
    }

    std::vector<bool> skip_mask(dec_list.size(), false);
    if (options.skip_asserts && !dec_list.empty()) {
      std::unordered_set<uint32_t> leaders;
      leaders.insert(dec_list[0].rva);
      for (const auto& di : dec_list) {
        const auto cat = di.insn.meta.category;
        if (di.has_ops && (cat == ZYDIS_CATEGORY_COND_BR ||
                           cat == ZYDIS_CATEGORY_UNCOND_BR)) {
          for (ZyanU8 oi = 0; oi < di.insn.operand_count_visible; ++oi) {
            if (di.ops[oi].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                di.ops[oi].imm.is_relative) {
              ZyanU64 tva = 0;
              if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
                      &di.insn, &di.ops[oi], ctx.image->image_base() + di.rva,
                      &tva))) {
                if (const auto trva = ctx.image->VaToRva(tva);
                    trva.has_value()) {
                  leaders.insert(*trva);
                }
              }
            }
          }
        }
      }

      auto is_trap = [](const DecInsn& di) {
        const uint64_t imm0 =
            (di.has_ops && di.insn.operand_count_visible >= 1 &&
             di.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                ? di.ops[0].imm.value.u
                : 0ULL;
        return IsAssertTerminatorMnemonic(
            static_cast<uint16_t>(di.insn.mnemonic), imm0);
      };

      std::vector<size_t> starts;
      for (size_t i = 0; i < dec_list.size(); ++i) {
        bool is_s = (i == 0) || (leaders.count(dec_list[i].rva) > 0);
        if (!is_s && i > 0) {
          const auto pcat = dec_list[i - 1].insn.meta.category;
          if (pcat == ZYDIS_CATEGORY_COND_BR ||
              pcat == ZYDIS_CATEGORY_UNCOND_BR || pcat == ZYDIS_CATEGORY_RET ||
              is_trap(dec_list[i - 1])) {
            is_s = true;
          }
        }
        if (is_s) {
          starts.push_back(i);
        }
      }

      const bool is_primary = (ch.begin_rva == summary.begin_rva);
      for (size_t bi = 0; bi < starts.size(); ++bi) {
        const size_t b0 = starts[bi];
        const size_t b1 =
            (bi + 1 < starts.size()) ? starts[bi + 1] : dec_list.size();
        if (b1 <= b0 || (b1 - b0) > 32) continue;
        if (is_primary && b0 == 0 && starts.size() == 1) continue;
        if (!is_trap(dec_list[b1 - 1])) continue;
        bool has_escape = false;
        for (size_t k = b0; k + 1 < b1; ++k) {
          const auto cat = dec_list[k].insn.meta.category;
          if (cat == ZYDIS_CATEGORY_COND_BR ||
              cat == ZYDIS_CATEGORY_UNCOND_BR || cat == ZYDIS_CATEGORY_RET) {
            has_escape = true;
            break;
          }
        }
        if (has_escape) continue;
        for (size_t k = b0; k < b1; ++k) {
          skip_mask[k] = true;
        }
        const bool pure_cc_pad =
            (b1 - b0 == 1 &&
             dec_list[b1 - 1].insn.mnemonic == ZYDIS_MNEMONIC_INT3 &&
             leaders.count(dec_list[b0].rva) == 0);
        if (!pure_cc_pad) {
          ++summary.skipped_assert_blocks;
        }
      }
    }

    for (size_t idx_i = 0; idx_i < dec_list.size(); ++idx_i) {
      if (skip_mask[idx_i]) {
        continue;
      }
      const auto& di = dec_list[idx_i];
      if ((di.insn.attributes & ZYDIS_ATTRIB_IS_RELATIVE) == 0 || !di.has_ops) {
        continue;
      }
      const uint32_t cur_rva = di.rva;
      const auto& insn = di.insn;
      const auto* operands = di.ops;

      const uint64_t runtime_va = ctx.image->image_base() + cur_rva;
      for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
        const auto& op = operands[i];
        const bool is_rel_imm =
            (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative);
        const bool is_rip_mem = (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                                 op.mem.base == ZYDIS_REGISTER_RIP);
        if (!is_rel_imm && !is_rip_mem) {
          continue;
        }

        ZyanU64 target_va = 0;
        if (!ZYAN_SUCCESS(
                ZydisCalcAbsoluteAddress(&insn, &op, runtime_va, &target_va))) {
          continue;
        }
        const auto target_rva = ctx.image->VaToRva(target_va);
        if (!target_rva.has_value() || !ctx.image->IsValidRva(*target_rva)) {
          continue;
        }
        const uint32_t t = *target_rva;

        if (ctx.imports != nullptr) {
          if (const auto* imp = ctx.imports->FindByIatRva(t); imp != nullptr) {
            if (seen_imports.insert(t).second) {
              summary.imports.push_back(imp->FullName());
            }
            continue;
          }
          if (const auto* thunk_imp = ResolveIatThunk(ctx, t);
              thunk_imp != nullptr) {
            if (seen_imports.insert(thunk_imp->iat_rva).second) {
              summary.imports.push_back(thunk_imp->FullName());
            }
            continue;
          }
        }

        const XrefType xtype = ClassifyInstructionXref(insn, op);
        if (is_rip_mem &&
            (xtype == XrefType::kCall ||
             (xtype == XrefType::kJump && !is_in_this_function(t)))) {
          if (seen_indirect_calls.insert(t).second) {
            IndirectCallRef icall;
            icall.slot_rva = t;
            if (const auto* sec = ctx.image->FindSectionByRva(t);
                sec != nullptr) {
              icall.section = sec->name;
            }
            // Check static initial pointer stored in the slot (if any).
            if (const auto slot_bytes = ctx.image->SliceAtRva(t, 8);
                slot_bytes.size() == 8) {
              uint64_t qword = 0;
              std::memcpy(&qword, slot_bytes.data(), sizeof(qword));
              if (const auto init_rva = ctx.image->VaToRva(qword);
                  init_rva.has_value()) {
                const auto* init_sec = ctx.image->FindSectionByRva(*init_rva);
                if (init_sec != nullptr && init_sec->IsExecutable()) {
                  icall.initial_target_rva = *init_rva;
                }
              }
            }
            // Collect unique writer functions and resolved target pointers.
            std::unordered_set<uint32_t> seen_writers;
            std::unordered_set<uint32_t> seen_targets;
            for (const auto& wref : FindXrefsTo(xrefs, t)) {
              if (wref.type != XrefType::kWrite) {
                continue;
              }
              uint32_t writer_rva = wref.from_rva;
              if (ctx.pdata != nullptr && wref.from_func_idx != kNoFunction &&
                  wref.from_func_idx < ctx.pdata->functions().size()) {
                writer_rva =
                    ctx.pdata->functions()[wref.from_func_idx].begin_rva;
              }
              if (seen_writers.insert(writer_rva).second) {
                icall.writer_funcs.push_back(writer_rva);
              }
              CollectSlotWriteTargets(ctx, wref.from_rva, writer_rva,
                                      &seen_targets, &icall.writer_targets);
            }
            summary.indirect_calls.push_back(std::move(icall));
          }
          continue;
        }
        if (xtype == XrefType::kCall ||
            (xtype == XrefType::kJump && !is_in_this_function(t))) {
          if (seen_callees.insert(t).second) {
            summary.callees.push_back(t);
          }
          continue;
        }
        if (xtype == XrefType::kJump) {
          continue;
        }

        if (ctx.vtables != nullptr) {
          if (const auto* vt = FindVtableByRva(*ctx.vtables, t);
              vt != nullptr) {
            if (seen_vtables.insert(t).second) {
              summary.vtables.emplace_back(t, vt->name);
            }
            continue;
          }
        }
        if (ctx.strings != nullptr) {
          if (const auto match = FindStringContainingRva(*ctx.strings, t);
              match.has_value()) {
            if (seen_strings.insert(t).second) {
              summary.strings.emplace_back(t, std::string(match->text));
            }
            continue;
          }
        }
        if (seen_data.insert(t).second) {
          summary.data_refs.push_back(t);
        }
      }
    }
  }

  return summary;
}

}  // namespace reclidra::analysis

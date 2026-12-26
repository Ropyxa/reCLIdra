#include "reclidra/analysis/index_diff.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <map>
#include <unordered_map>
#include <unordered_set>

namespace reclidra::analysis {
namespace {

struct VtableKey {
  std::string name;
  uint32_t offset = 0;

  bool operator==(const VtableKey& o) const noexcept {
    return offset == o.offset && name == o.name;
  }
};

struct VtableKeyHash {
  size_t operator()(const VtableKey& k) const noexcept {
    const size_t h1 = std::hash<std::string>{}(k.name);
    const size_t h2 = std::hash<uint32_t>{}(k.offset);
    return h1 ^ (h2 * 0x9E3779B97F4A7C15ULL + (h1 << 6) + (h1 >> 2));
  }
};

}  // namespace

IndexDiffResult DiffIndices(const std::vector<RttiVtableEntry>& old_vtables,
                            const std::vector<RttiVtableEntry>& new_vtables,
                            const std::vector<StringEntry>& old_strings,
                            const std::vector<StringEntry>& new_strings) {
  IndexDiffResult diff;
  diff.old_vtables_total = old_vtables.size();
  diff.new_vtables_total = new_vtables.size();
  diff.old_strings_total = old_strings.size();
  diff.new_strings_total = new_strings.size();

  // 1. Diff RTTI VTables keyed by (name, vtable_offset).
  std::unordered_map<VtableKey, const RttiVtableEntry*, VtableKeyHash> old_map;
  old_map.reserve(old_vtables.size());
  for (const auto& vt : old_vtables) {
    old_map.emplace(VtableKey{vt.name, vt.vtable_offset}, &vt);
  }

  std::unordered_set<VtableKey, VtableKeyHash> seen_in_new;
  seen_in_new.reserve(new_vtables.size());

  for (const auto& vt : new_vtables) {
    VtableKey key{vt.name, vt.vtable_offset};
    seen_in_new.insert(key);
    const auto it = old_map.find(key);
    if (it == old_map.end()) {
      diff.added_vtables.push_back(VtableDiffEntry{
          .name = vt.name,
          .vtable_offset = vt.vtable_offset,
          .old_vtable_rva = 0,
          .new_vtable_rva = vt.vtable_rva,
          .old_slot_count = 0,
          .new_slot_count = vt.slot_count,
      });
    } else if (it->second->slot_count != vt.slot_count) {
      diff.changed_slot_vtables.push_back(VtableDiffEntry{
          .name = vt.name,
          .vtable_offset = vt.vtable_offset,
          .old_vtable_rva = it->second->vtable_rva,
          .new_vtable_rva = vt.vtable_rva,
          .old_slot_count = it->second->slot_count,
          .new_slot_count = vt.slot_count,
      });
    }
  }

  for (const auto& vt : old_vtables) {
    VtableKey key{vt.name, vt.vtable_offset};
    if (seen_in_new.find(key) == seen_in_new.end()) {
      diff.removed_vtables.push_back(VtableDiffEntry{
          .name = vt.name,
          .vtable_offset = vt.vtable_offset,
          .old_vtable_rva = vt.vtable_rva,
          .new_vtable_rva = 0,
          .old_slot_count = vt.slot_count,
          .new_slot_count = 0,
      });
    }
  }

  auto sort_vt = [](std::vector<VtableDiffEntry>& v) {
    std::sort(v.begin(), v.end(),
              [](const VtableDiffEntry& a, const VtableDiffEntry& b) {
                if (a.name != b.name) {
                  return a.name < b.name;
                }
                return a.vtable_offset < b.vtable_offset;
              });
  };
  sort_vt(diff.added_vtables);
  sort_vt(diff.removed_vtables);
  sort_vt(diff.changed_slot_vtables);

  // 2. Diff unique strings.
  std::unordered_set<std::string_view> old_str_set;
  old_str_set.reserve(old_strings.size());
  for (const auto& s : old_strings) {
    old_str_set.insert(s.text);
  }

  std::unordered_set<std::string_view> new_str_set;
  new_str_set.reserve(new_strings.size());
  for (const auto& s : new_strings) {
    if (new_str_set.insert(s.text).second &&
        old_str_set.find(s.text) == old_str_set.end()) {
      diff.added_strings.push_back(s.text);
    }
  }
  for (const auto& s : old_strings) {
    if (new_str_set.find(s.text) == new_str_set.end()) {
      // Deduplicate in case old_strings has identical strings at 2 RVAs.
      if (old_str_set.erase(s.text) > 0) {
        diff.removed_strings.push_back(s.text);
      }
    }
  }

  std::sort(diff.added_strings.begin(), diff.added_strings.end());
  std::sort(diff.removed_strings.begin(), diff.removed_strings.end());
  return diff;
}

namespace {

constexpr uint64_t kFnvOffset = 14695981039346656037ULL;
constexpr uint64_t kFnvPrime = 1099511628211ULL;

void HashU64(uint64_t* h, uint64_t v) noexcept {
  for (int i = 0; i < 8; ++i) {
    *h ^= static_cast<uint8_t>((v >> (i * 8)) & 0xFFU);
    *h *= kFnvPrime;
  }
}

void HashString(uint64_t* h, std::string_view s) noexcept {
  for (unsigned char c : s) {
    *h ^= c;
    *h *= kFnvPrime;
  }
  *h ^= 0xFFU;
  *h *= kFnvPrime;
}

[[nodiscard]] int SimpleGprIndex(ZydisRegister reg) noexcept {
  const ZydisRegister enc =
      ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg);
  switch (enc) {
    case ZYDIS_REGISTER_RAX:
      return 0;
    case ZYDIS_REGISTER_RCX:
      return 1;
    case ZYDIS_REGISTER_RDX:
      return 2;
    case ZYDIS_REGISTER_RBX:
      return 3;
    case ZYDIS_REGISTER_RSP:
      return 4;
    case ZYDIS_REGISTER_RBP:
      return 5;
    case ZYDIS_REGISTER_RSI:
      return 6;
    case ZYDIS_REGISTER_RDI:
      return 7;
    case ZYDIS_REGISTER_R8:
      return 8;
    case ZYDIS_REGISTER_R9:
      return 9;
    case ZYDIS_REGISTER_R10:
      return 10;
    case ZYDIS_REGISTER_R11:
      return 11;
    case ZYDIS_REGISTER_R12:
      return 12;
    case ZYDIS_REGISTER_R13:
      return 13;
    case ZYDIS_REGISTER_R14:
      return 14;
    case ZYDIS_REGISTER_R15:
      return 15;
    default:
      return -1;
  }
}

[[nodiscard]] MethodFingerprint FingerprintSlotMethod(
    const AnnotationContext& ctx, const VtableSlotInfo& slot,
    int32_t vtable_offset) {
  MethodFingerprint fp;
  fp.fn_rva = slot.fn_rva;
  fp.byte_size = slot.fn_size;
  fp.kind = slot.kind;
  fp.summary = slot.summary;

  if (ctx.image == nullptr || slot.fn_rva == 0 ||
      slot.kind == VtableSlotKind::kInvalid) {
    return fp;
  }

  const uint32_t body_rva =
      (slot.kind == VtableSlotKind::kThunk && slot.thunk_target_rva != 0)
          ? slot.thunk_target_rva
          : slot.fn_rva;

  std::vector<pe::FunctionEntry> chunks;
  if (ctx.pdata != nullptr) {
    if (const auto* root = ctx.pdata->FindRootContaining(body_rva);
        root != nullptr) {
      chunks = CollectFunctionChunks(ctx, root->begin_rva,
                                     /*merge_continuations=*/true);
      if (chunks.empty()) {
        chunks.push_back(*root);
      }
    }
  }
  if (chunks.empty()) {
    const uint32_t est_end = EstimateLeafFunctionEnd(*ctx.image, body_rva);
    if (est_end > body_rva) {
      chunks.push_back(pe::FunctionEntry{
          .begin_rva = body_rva,
          .end_rva = est_end,
      });
    }
  }

  uint32_t total_bytes = 0;
  for (const auto& ch : chunks) {
    if (ch.end_rva > ch.begin_rva) {
      total_bytes += (ch.end_rva - ch.begin_rva);
    }
  }
  if (total_bytes > 0) {
    fp.byte_size = total_bytes;
  }

  ZydisDecoder decoder;
  ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  ZydisDecodedInstruction insn;
  ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];

  uint64_t hash = kFnvOffset;
  HashU64(&hash, static_cast<uint64_t>(slot.kind));

  bool this_alias[16] = {};
  int32_t this_delta[16] = {};
  this_alias[1] = true;  // rcx
  this_delta[1] = vtable_offset;

  std::unordered_set<int32_t> seen_offs;
  std::unordered_set<uint32_t> seen_consts;
  std::unordered_set<std::string> seen_strs;
  std::unordered_set<std::string> seen_rtti;

  for (size_t ci = 0; ci < chunks.size(); ++ci) {
    const auto& ch = chunks[ci];
    if (ch.end_rva <= ch.begin_rva) continue;
    const auto code =
        ctx.image->SliceAtRva(ch.begin_rva, ch.end_rva - ch.begin_rva);
    if (code.empty()) continue;

    if (ci > 0) {
      this_alias[0] = this_alias[1] = this_alias[2] = false;
      this_alias[8] = this_alias[9] = this_alias[10] = this_alias[11] = false;
    }

    size_t off = 0;
    while (off < code.size() && fp.insn_count < 4096) {
      if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(
              &decoder, code.data() + off, code.size() - off, &insn, ops))) {
        ++off;
        continue;
      }
      const uint32_t cur_rva = ch.begin_rva + static_cast<uint32_t>(off);
      off += insn.length;
      if (insn.mnemonic == ZYDIS_MNEMONIC_NOP ||
          insn.mnemonic == ZYDIS_MNEMONIC_INT3) {
        continue;
      }
      ++fp.insn_count;
      HashU64(&hash, static_cast<uint64_t>(insn.mnemonic));

      for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
        const auto& op = ops[i];
        HashU64(&hash, static_cast<uint64_t>(op.type));
        HashU64(&hash, static_cast<uint64_t>(op.size));

        if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
          if (!op.imm.is_relative) {
            HashU64(&hash, op.imm.value.u);
            if ((insn.mnemonic == ZYDIS_MNEMONIC_IMUL ||
                 insn.mnemonic == ZYDIS_MNEMONIC_CMP ||
                 insn.mnemonic == ZYDIS_MNEMONIC_ADD ||
                 insn.mnemonic == ZYDIS_MNEMONIC_MOV) &&
                op.imm.value.u >= 0x10 && op.imm.value.u <= 0x10000 &&
                seen_consts.insert(static_cast<uint32_t>(op.imm.value.u))
                    .second &&
                fp.key_constants.size() < 6) {
              fp.key_constants.push_back(static_cast<uint32_t>(op.imm.value.u));
            }
            if (insn.mnemonic == ZYDIS_MNEMONIC_SHL && op.imm.value.u >= 4 &&
                op.imm.value.u <= 16) {
              const uint32_t stride =
                  static_cast<uint32_t>(1ULL << op.imm.value.u);
              if (seen_consts.insert(stride).second &&
                  fp.key_constants.size() < 6) {
                fp.key_constants.push_back(stride);
              }
            }
          }
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
          HashU64(&hash, static_cast<uint64_t>(op.mem.scale));
          if (op.mem.base == ZYDIS_REGISTER_RIP) {
            ZyanU64 tva = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
                    &insn, &op, ctx.image->image_base() + cur_rva, &tva))) {
              if (const auto trva = ctx.image->VaToRva(tva); trva.has_value()) {
                if (ctx.imports != nullptr) {
                  if (const auto* imp = ctx.imports->FindByIatRva(*trva);
                      imp != nullptr) {
                    HashString(&hash, imp->FullName());
                  }
                }
                if (ctx.vtables != nullptr) {
                  if (const auto* vt = FindVtableByRva(*ctx.vtables, *trva);
                      vt != nullptr) {
                    HashString(&hash, vt->name);
                    if (seen_rtti.insert(vt->name).second &&
                        fp.rtti_refs.size() < 6) {
                      fp.rtti_refs.push_back(vt->name);
                    }
                  }
                }
                if (ctx.strings != nullptr) {
                  if (const auto sm =
                          FindStringContainingRva(*ctx.strings, *trva);
                      sm.has_value()) {
                    HashString(&hash, sm->text);
                    const std::string s(sm->text.substr(
                        0, std::min<size_t>(sm->text.size(), 48)));
                    if (seen_strs.insert(s).second && fp.strings.size() < 6) {
                      fp.strings.push_back(s);
                    }
                  }
                }
              }
            }
          } else {
            const int64_t disp =
                op.mem.disp.has_displacement ? op.mem.disp.value : 0;
            // Exclude stack-frame displacements from hash if register isn't
            // RSP, while hashing object field displacements accurately.
            if (op.mem.base != ZYDIS_REGISTER_RSP) {
              HashU64(&hash, static_cast<uint64_t>(disp));
            }
            const int bidx = SimpleGprIndex(op.mem.base);
            if (bidx >= 0 && this_alias[bidx] &&
                op.mem.index == ZYDIS_REGISTER_NONE) {
              const int64_t foff =
                  static_cast<int64_t>(this_delta[bidx]) + disp;
              if (foff >= 0 && foff < 0x10000) {
                const int32_t f32 = static_cast<int32_t>(foff);
                if (seen_offs.insert(f32).second &&
                    fp.this_offsets.size() < 12) {
                  fp.this_offsets.push_back(f32);
                }
              }
            }
          }
        }
      }

      if (insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
        this_alias[0] = this_alias[1] = this_alias[2] = false;
        this_alias[8] = this_alias[9] = this_alias[10] = this_alias[11] = false;
      } else if (insn.operand_count_visible >= 2 &&
                 ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                 (ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
        const int dst = SimpleGprIndex(ops[0].reg.value);
        if (dst >= 0) {
          if (insn.mnemonic == ZYDIS_MNEMONIC_MOV &&
              ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const int src = SimpleGprIndex(ops[1].reg.value);
            this_alias[dst] = (src >= 0) ? this_alias[src] : false;
            this_delta[dst] = (src >= 0) ? this_delta[src] : 0;
          } else {
            this_alias[dst] = false;
            this_delta[dst] = 0;
          }
        }
      }
    }
  }

  std::sort(fp.this_offsets.begin(), fp.this_offsets.end());
  fp.structural_hash = hash;
  return fp;
}

}  // namespace

const char* DiffChangeKindName(DiffChangeKind kind) noexcept {
  switch (kind) {
    case DiffChangeKind::kUnchanged:
      return "unchanged";
    case DiffChangeKind::kModified:
      return "modified";
    case DiffChangeKind::kAdded:
      return "added";
    case DiffChangeKind::kRemoved:
      return "removed";
  }
  return "unknown";
}

ClassDiffResult DiffClassStructure(std::string_view class_name,
                                   const AnnotationContext& old_ctx,
                                   const std::vector<XrefRecord>& old_xrefs,
                                   const RttiVtableEntry* old_vt,
                                   const AnnotationContext& new_ctx,
                                   const std::vector<XrefRecord>& new_xrefs,
                                   const RttiVtableEntry* new_vt) {
  ClassDiffResult res;
  res.class_name = std::string(class_name);
  if (new_vt != nullptr) {
    res.class_name = new_vt->name;
    res.vtable_offset = new_vt->vtable_offset;
  } else if (old_vt != nullptr) {
    res.class_name = old_vt->name;
    res.vtable_offset = old_vt->vtable_offset;
  }

  res.found_in_old = (old_vt != nullptr);
  res.found_in_new = (new_vt != nullptr);

  ClassLayoutResult old_layout;
  ClassLayoutResult new_layout;
  std::vector<VtableSlotInfo> old_slots;
  std::vector<VtableSlotInfo> new_slots;

  if (old_vt != nullptr) {
    res.old_vtable_rva = old_vt->vtable_rva;
    res.old_slot_count = old_vt->slot_count;
    old_layout = AnalyzeClassLayout(old_ctx, old_xrefs, *old_vt, 96);
    res.old_sizeof = old_layout.deleting_dtor_size;
    res.old_min_layout_size = old_layout.min_layout_size;
    old_slots =
        AnalyzeVtableSlots(old_ctx, old_vt->vtable_rva, old_vt->slot_count);
  }
  if (new_vt != nullptr) {
    res.new_vtable_rva = new_vt->vtable_rva;
    res.new_slot_count = new_vt->slot_count;
    new_layout = AnalyzeClassLayout(new_ctx, new_xrefs, *new_vt, 96);
    res.new_sizeof = new_layout.deleting_dtor_size;
    res.new_min_layout_size = new_layout.min_layout_size;
    new_slots =
        AnalyzeVtableSlots(new_ctx, new_vt->vtable_rva, new_vt->slot_count);
  }

  // 1. Diff base classes.
  std::unordered_map<std::string, int32_t> old_bases;
  for (const auto& b : old_layout.base_classes) {
    old_bases.emplace(b.name, b.mdisp);
  }
  std::unordered_set<std::string> seen_bases;
  for (const auto& b : new_layout.base_classes) {
    seen_bases.insert(b.name);
    const auto it = old_bases.find(b.name);
    if (it == old_bases.end()) {
      res.base_diffs.push_back(BaseClassDiff{
          .change = DiffChangeKind::kAdded,
          .name = b.name,
          .old_mdisp = 0,
          .new_mdisp = b.mdisp,
      });
    } else if (it->second != b.mdisp) {
      res.base_diffs.push_back(BaseClassDiff{
          .change = DiffChangeKind::kModified,
          .name = b.name,
          .old_mdisp = it->second,
          .new_mdisp = b.mdisp,
      });
    }
  }
  for (const auto& b : old_layout.base_classes) {
    if (seen_bases.count(b.name) == 0) {
      res.base_diffs.push_back(BaseClassDiff{
          .change = DiffChangeKind::kRemoved,
          .name = b.name,
          .old_mdisp = b.mdisp,
          .new_mdisp = 0,
      });
    }
  }

  // 2. Diff reconstructed fields by offset.
  std::map<int32_t, const ClassFieldAccess*> old_fields;
  std::map<int32_t, const ClassFieldAccess*> new_fields;
  std::map<int32_t, bool> all_offsets;
  for (const auto& f : old_layout.fields) {
    old_fields[f.offset] = &f;
    all_offsets[f.offset] = true;
  }
  for (const auto& f : new_layout.fields) {
    new_fields[f.offset] = &f;
    all_offsets[f.offset] = true;
  }
  for (const auto& [off, _] : all_offsets) {
    const auto oit = old_fields.find(off);
    const auto nit = new_fields.find(off);
    if (oit == old_fields.end()) {
      const auto* nf = nit->second;
      res.field_diffs.push_back(FieldLayoutDiff{
          .change = DiffChangeKind::kAdded,
          .offset = off,
          .new_size = nf->size,
          .new_float = nf->is_float,
          .new_subobject = nf->is_subobject,
          .new_strides = nf->pointer_strides,
      });
    } else if (nit == new_fields.end()) {
      const auto* of = oit->second;
      res.field_diffs.push_back(FieldLayoutDiff{
          .change = DiffChangeKind::kRemoved,
          .offset = off,
          .old_size = of->size,
          .old_float = of->is_float,
          .old_subobject = of->is_subobject,
          .old_strides = of->pointer_strides,
      });
    } else {
      const auto* of = oit->second;
      const auto* nf = nit->second;
      const bool same = (of->size == nf->size && of->is_float == nf->is_float &&
                         of->is_subobject == nf->is_subobject &&
                         of->pointer_strides == nf->pointer_strides);
      if (same) {
        ++res.unchanged_fields;
      } else {
        res.field_diffs.push_back(FieldLayoutDiff{
            .change = DiffChangeKind::kModified,
            .offset = off,
            .old_size = of->size,
            .new_size = nf->size,
            .old_float = of->is_float,
            .new_float = nf->is_float,
            .old_subobject = of->is_subobject,
            .new_subobject = nf->is_subobject,
            .old_strides = of->pointer_strides,
            .new_strides = nf->pointer_strides,
        });
      }
    }
  }

  // 3. Diff VTable slots one by one.
  const size_t max_slots = std::max(old_slots.size(), new_slots.size());
  const int32_t old_vtoff =
      old_vt != nullptr ? static_cast<int32_t>(old_vt->vtable_offset) : 0;
  const int32_t new_vtoff =
      new_vt != nullptr ? static_cast<int32_t>(new_vt->vtable_offset) : 0;

  for (size_t i = 0; i < max_slots; ++i) {
    if (i >= old_slots.size()) {
      res.slot_diffs.push_back(VtableSlotDiff{
          .slot_index = static_cast<uint32_t>(i),
          .change = DiffChangeKind::kAdded,
          .new_fn = FingerprintSlotMethod(new_ctx, new_slots[i], new_vtoff),
      });
    } else if (i >= new_slots.size()) {
      res.slot_diffs.push_back(VtableSlotDiff{
          .slot_index = static_cast<uint32_t>(i),
          .change = DiffChangeKind::kRemoved,
          .old_fn = FingerprintSlotMethod(old_ctx, old_slots[i], old_vtoff),
      });
    } else {
      MethodFingerprint ofp =
          FingerprintSlotMethod(old_ctx, old_slots[i], old_vtoff);
      MethodFingerprint nfp =
          FingerprintSlotMethod(new_ctx, new_slots[i], new_vtoff);
      const bool same =
          (ofp.kind == nfp.kind && ofp.insn_count == nfp.insn_count &&
           ofp.structural_hash == nfp.structural_hash);
      if (same) {
        ++res.unchanged_slots;
      } else {
        res.slot_diffs.push_back(VtableSlotDiff{
            .slot_index = static_cast<uint32_t>(i),
            .change = DiffChangeKind::kModified,
            .old_fn = std::move(ofp),
            .new_fn = std::move(nfp),
        });
      }
    }
  }

  return res;
}

}  // namespace reclidra::analysis

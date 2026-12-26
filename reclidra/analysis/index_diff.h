#ifndef RECLIDRA_ANALYSIS_INDEX_DIFF_H_
#define RECLIDRA_ANALYSIS_INDEX_DIFF_H_

#include <cstdint>
#include <string>
#include <vector>

#include "reclidra/analysis/class_layout.h"
#include "reclidra/analysis/disassembler.h"
#include "reclidra/analysis/rtti_analyzer.h"
#include "reclidra/analysis/string_scanner.h"
#include "reclidra/analysis/xref_indexer.h"

namespace reclidra::analysis {

struct VtableDiffEntry {
  std::string name;
  uint32_t vtable_offset = 0;
  uint32_t old_vtable_rva = 0;
  uint32_t new_vtable_rva = 0;
  uint32_t old_slot_count = 0;
  uint32_t new_slot_count = 0;
};

struct IndexDiffResult {
  size_t old_vtables_total = 0;
  size_t new_vtables_total = 0;
  size_t old_strings_total = 0;
  size_t new_strings_total = 0;

  std::vector<VtableDiffEntry> added_vtables;
  std::vector<VtableDiffEntry> removed_vtables;
  std::vector<VtableDiffEntry> changed_slot_vtables;

  std::vector<std::string> added_strings;
  std::vector<std::string> removed_strings;
};

// Compares RTTI VTables (by class name + vtable_offset) and unique strings
// between two binaries' indices.
[[nodiscard]] IndexDiffResult DiffIndices(
    const std::vector<RttiVtableEntry>& old_vtables,
    const std::vector<RttiVtableEntry>& new_vtables,
    const std::vector<StringEntry>& old_strings,
    const std::vector<StringEntry>& new_strings);

enum class DiffChangeKind : uint8_t {
  kUnchanged = 0,
  kModified = 1,
  kAdded = 2,
  kRemoved = 3,
};

[[nodiscard]] const char* DiffChangeKindName(DiffChangeKind kind) noexcept;

struct BaseClassDiff {
  DiffChangeKind change = DiffChangeKind::kUnchanged;
  std::string name;
  int32_t old_mdisp = 0;
  int32_t new_mdisp = 0;
};

struct FieldLayoutDiff {
  DiffChangeKind change = DiffChangeKind::kUnchanged;
  int32_t offset = 0;
  uint8_t old_size = 0;
  uint8_t new_size = 0;
  bool old_float = false;
  bool new_float = false;
  bool old_subobject = false;
  bool new_subobject = false;
  std::vector<uint32_t> old_strides;
  std::vector<uint32_t> new_strides;
};

struct MethodFingerprint {
  uint32_t fn_rva = 0;
  uint32_t byte_size = 0;
  uint32_t insn_count = 0;
  uint64_t structural_hash = 0;
  VtableSlotKind kind = VtableSlotKind::kFunction;
  std::string summary;
  std::vector<int32_t> this_offsets;
  std::vector<uint32_t> key_constants;
  std::vector<std::string> strings;
  std::vector<std::string> rtti_refs;
};

struct VtableSlotDiff {
  uint32_t slot_index = 0;
  DiffChangeKind change = DiffChangeKind::kUnchanged;
  MethodFingerprint old_fn;
  MethodFingerprint new_fn;
};

struct ClassDiffResult {
  std::string class_name;
  uint32_t vtable_offset = 0;
  bool found_in_old = false;
  bool found_in_new = false;
  uint32_t old_vtable_rva = 0;
  uint32_t new_vtable_rva = 0;
  uint32_t old_slot_count = 0;
  uint32_t new_slot_count = 0;
  uint32_t old_sizeof = 0;
  uint32_t new_sizeof = 0;
  uint32_t old_min_layout_size = 0;
  uint32_t new_min_layout_size = 0;
  uint32_t unchanged_slots = 0;
  uint32_t unchanged_fields = 0;
  std::vector<BaseClassDiff> base_diffs;
  std::vector<FieldLayoutDiff> field_diffs;
  std::vector<VtableSlotDiff> slot_diffs;
};

// Performs a deep structural comparison of a single C++ class (base hierarchy
// offsets, `sizeof` from deleting destructor, reconstructed field
// offsets/types/ pointer strides, and relocation-invariant VTable slot code
// fingerprints).
[[nodiscard]] ClassDiffResult DiffClassStructure(
    std::string_view class_name, const AnnotationContext& old_ctx,
    const std::vector<XrefRecord>& old_xrefs, const RttiVtableEntry* old_vt,
    const AnnotationContext& new_ctx, const std::vector<XrefRecord>& new_xrefs,
    const RttiVtableEntry* new_vt);

}  // namespace reclidra::analysis

#endif  // RECLIDRA_ANALYSIS_INDEX_DIFF_H_

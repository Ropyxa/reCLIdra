#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "reclidra/analysis/crash_analyzer.h"
#include "reclidra/analysis/disassembler.h"
#include "reclidra/analysis/function_signature.h"
#include "reclidra/analysis/index_diff.h"
#include "reclidra/analysis/pattern_scanner.h"
#include "reclidra/analysis/rtti_analyzer.h"
#include "reclidra/analysis/string_scanner.h"
#include "reclidra/analysis/xref_indexer.h"
#include "reclidra/pe/minidump.h"
#include "reclidra/pe/pdata.h"
#include "reclidra/pe/pe_image.h"

namespace reclidra::analysis {
namespace {

TEST(RttiTest, DemanglesMsvcNames) {
  EXPECT_EQ(DemangleMsvcRttiName(".?AVCButtonStandard@@"), "CButtonStandard");
  EXPECT_EQ(DemangleMsvcRttiName(".?AVWidget@Gui@Clausewitz@@"),
            "Clausewitz::Gui::Widget");
  EXPECT_EQ(DemangleMsvcRttiName(".?AUSimpleStruct@@"), "SimpleStruct");
#ifdef _WIN32
  EXPECT_EQ(DemangleMsvcRttiName(".?AV?$CArray@H@@"), "CArray<int>");
#endif
}

TEST(StringScannerTest, FindsPooledSuffixStrings) {
  const std::vector<StringEntry> strings = {
      StringEntry{.rva = 0x4000, .is_utf16 = false, .text = "gui/button.dds"},
      StringEntry{.rva = 0x4100, .is_utf16 = true, .text = "wide/path.dds"},
  };

  const auto exact = FindStringContainingRva(strings, 0x4000);
  ASSERT_TRUE(exact.has_value());
  EXPECT_EQ(exact->byte_offset, 0U);
  EXPECT_EQ(exact->text, "gui/button.dds");

  const auto suffix = FindStringContainingRva(strings, 0x4004);
  ASSERT_TRUE(suffix.has_value());
  EXPECT_EQ(suffix->byte_offset, 4U);
  EXPECT_EQ(suffix->text, "button.dds");

  const auto utf16_suffix = FindStringContainingRva(strings, 0x410A);
  ASSERT_TRUE(utf16_suffix.has_value());
  EXPECT_EQ(utf16_suffix->byte_offset, 10U);
  EXPECT_EQ(utf16_suffix->text, "path.dds");

  EXPECT_FALSE(FindStringContainingRva(strings, 0x4020).has_value());
}

TEST(PdataTest, ResolvesChainedRootAndChunks) {
  auto table = pe::PdataTable::FromEntries({
      pe::FunctionEntry{.begin_rva = 0x1000,
                        .end_rva = 0x1080,
                        .unwind_rva = 0,
                        .root_rva = 0x1000},
      pe::FunctionEntry{.begin_rva = 0x5000,
                        .end_rva = 0x5030,
                        .unwind_rva = 0,
                        .root_rva = 0x1000},
  });
  const auto* root = table.FindRootContaining(0x5010);
  ASSERT_NE(root, nullptr);
  EXPECT_EQ(root->begin_rva, 0x1000U);
  const auto chunks = table.FindChunksForRoot(0x1000);
  ASSERT_EQ(chunks.size(), 2U);
  EXPECT_EQ(chunks[0].begin_rva, 0x1000U);
  EXPECT_EQ(chunks[1].begin_rva, 0x5000U);
}

TEST(IndexDiffTest, DetectsVtableAndStringChanges) {
  const std::vector<RttiVtableEntry> old_vt = {
      RttiVtableEntry{.name = "CFoo", .vtable_rva = 0x1000, .slot_count = 5},
      RttiVtableEntry{.name = "COld", .vtable_rva = 0x2000, .slot_count = 3},
  };
  const std::vector<RttiVtableEntry> new_vt = {
      RttiVtableEntry{.name = "CFoo", .vtable_rva = 0x1100, .slot_count = 7},
      RttiVtableEntry{.name = "CNew", .vtable_rva = 0x3000, .slot_count = 4},
  };
  const std::vector<StringEntry> old_str = {
      StringEntry{.rva = 0x100, .text = "shared"},
      StringEntry{.rva = 0x200, .text = "removed_str"},
  };
  const std::vector<StringEntry> new_str = {
      StringEntry{.rva = 0x100, .text = "shared"},
      StringEntry{.rva = 0x300, .text = "added_str"},
  };

  const auto diff = DiffIndices(old_vt, new_vt, old_str, new_str);
  ASSERT_EQ(diff.changed_slot_vtables.size(), 1U);
  EXPECT_EQ(diff.changed_slot_vtables[0].name, "CFoo");
  EXPECT_EQ(diff.changed_slot_vtables[0].old_slot_count, 5U);
  EXPECT_EQ(diff.changed_slot_vtables[0].new_slot_count, 7U);
  ASSERT_EQ(diff.added_vtables.size(), 1U);
  EXPECT_EQ(diff.added_vtables[0].name, "CNew");
  ASSERT_EQ(diff.removed_vtables.size(), 1U);
  EXPECT_EQ(diff.removed_vtables[0].name, "COld");
  ASSERT_EQ(diff.added_strings.size(), 1U);
  EXPECT_EQ(diff.added_strings[0], "added_str");
  ASSERT_EQ(diff.removed_strings.size(), 1U);
  EXPECT_EQ(diff.removed_strings[0], "removed_str");
}

TEST(PatternScannerTest, ParsesAndMatchesWildcardPatterns) {
  std::string err;
  const auto pat = ParseBytePattern("48 89 ?? 24 08", &err);
  ASSERT_TRUE(pat.has_value()) << err;
  ASSERT_EQ(pat->bytes.size(), 5U);
  EXPECT_EQ(pat->bytes[0], 0x48);
  EXPECT_EQ(pat->mask[2], 0x00);
  EXPECT_EQ(pat->bytes[4], 0x08);

  EXPECT_FALSE(ParseBytePattern("48 ZZ", &err).has_value());
}

TEST(PdataTest, BinarySearchContainingAndExact) {
  auto table = pe::PdataTable::FromEntries({
      pe::FunctionEntry{
          .begin_rva = 0x2000, .end_rva = 0x2050, .unwind_rva = 0},
      pe::FunctionEntry{
          .begin_rva = 0x1000, .end_rva = 0x1100, .unwind_rva = 0},
  });
  ASSERT_EQ(table.functions().size(), 2U);
  EXPECT_EQ(table.FindIndexContaining(0x1050), 0U);
  EXPECT_EQ(table.FindIndexContaining(0x2000), 1U);
  EXPECT_FALSE(table.FindIndexContaining(0x1500).has_value());
  ASSERT_NE(table.FindExact(0x2000), nullptr);
  EXPECT_EQ(table.FindExact(0x2000)->Size(), 0x50U);
}

std::vector<uint8_t> BuildMinimalPe64(std::span<const uint8_t> text_bytes,
                                      std::span<const uint8_t> rdata_bytes) {
  std::vector<uint8_t> img(0x600, 0x00);
  auto write_u16 = [&](size_t off, uint16_t v) {
    std::memcpy(img.data() + off, &v, sizeof(v));
  };
  auto write_u32 = [&](size_t off, uint32_t v) {
    std::memcpy(img.data() + off, &v, sizeof(v));
  };
  auto write_u64 = [&](size_t off, uint64_t v) {
    std::memcpy(img.data() + off, &v, sizeof(v));
  };

  // DOS header.
  img[0] = 'M';
  img[1] = 'Z';
  write_u32(0x3C, 0x40);

  // PE signature + COFF header at 0x40.
  img[0x40] = 'P';
  img[0x41] = 'E';
  write_u16(0x44, 0x8664);  // IMAGE_FILE_MACHINE_AMD64
  write_u16(0x46, 2);       // NumberOfSections
  write_u16(0x54, 0xF0);    // SizeOfOptionalHeader
  write_u16(0x56, 0x0022);  // Characteristics

  // Optional header (PE32+) at 0x58.
  write_u16(0x58, 0x020B);               // Magic PE32+
  write_u32(0x58 + 16, 0x1000);          // AddressOfEntryPoint
  write_u64(0x58 + 24, 0x140000000ULL);  // ImageBase
  write_u32(0x58 + 32, 0x1000);          // SectionAlignment
  write_u32(0x58 + 36, 0x200);           // FileAlignment
  write_u32(0x58 + 56, 0x3000);          // SizeOfImage
  write_u32(0x58 + 60, 0x200);           // SizeOfHeaders
  write_u16(0x58 + 68, 3);               // Subsystem
  write_u32(0x58 + 108, 16);             // NumberOfRvaAndSizes

  // Section 0: .text at RVA 0x1000, raw 0x200.
  std::memcpy(img.data() + 0x148, ".text", 5);
  write_u32(0x148 + 8, 0x200);
  write_u32(0x148 + 12, 0x1000);
  write_u32(0x148 + 16, 0x200);
  write_u32(0x148 + 20, 0x200);
  write_u32(0x148 + 36,
            pe::kSectionCntCode | pe::kSectionMemExecute | pe::kSectionMemRead);

  // Section 1: .rdata at RVA 0x2000, raw 0x400.
  std::memcpy(img.data() + 0x170, ".rdata", 6);
  write_u32(0x170 + 8, 0x200);
  write_u32(0x170 + 12, 0x2000);
  write_u32(0x170 + 16, 0x200);
  write_u32(0x170 + 20, 0x400);
  write_u32(0x170 + 36, pe::kSectionMemRead);

  // Fill .text with int3 padding then copy code.
  std::memset(img.data() + 0x200, 0xCC, 0x200);
  if (!text_bytes.empty()) {
    std::memcpy(img.data() + 0x200, text_bytes.data(),
                std::min<size_t>(text_bytes.size(), 0x200));
  }
  if (!rdata_bytes.empty()) {
    std::memcpy(img.data() + 0x400, rdata_bytes.data(),
                std::min<size_t>(rdata_bytes.size(), 0x200));
  }
  return img;
}

TEST(FunctionSignatureTest, RecoversStackArgsAcrossConditionalBranch) {
  // Prologue: push r14; sub rsp, 0x30 (frame=0x38, prolog=6B).
  // Reads 6th arg [rsp+0x68] (-> [rsp+0x30]) before jz, then reads 5th arg
  // [rsp+0x60] (-> [rsp+0x28]) after jz.
  const std::vector<uint8_t> code = {
      0x41, 0x56,                    // push r14
      0x48, 0x83, 0xEC, 0x30,        // sub rsp, 0x30
      0x48, 0x8B, 0x44, 0x24, 0x68,  // mov rax, [rsp+0x68]
      0x48, 0x85, 0xC0,              // test rax, rax
      0x74, 0x0B,                    // jz +0x0B
      0x8B, 0x44, 0x24, 0x60,        // mov eax, [rsp+0x60]
      0x48, 0x83, 0xC4, 0x30,        // add rsp, 0x30
      0x41, 0x5E,                    // pop r14
      0xC3,                          // ret
      0x31, 0xC0,                    // xor eax, eax
      0x48, 0x83, 0xC4, 0x30,        // add rsp, 0x30
      0x41, 0x5E,                    // pop r14
      0xC3,                          // ret
  };
  // UNWIND_INFO at .rdata RVA 0x2000: version=1, prolog=6, count=2:
  //   UWOP_ALLOC_SMALL (op=2, info=5 -> (5+1)*8 = 0x30)
  //   UWOP_PUSH_NONVOL (op=0, info=14 (r14) -> 8)
  const std::vector<uint8_t> rdata = {
      0x01, 0x06, 0x02, 0x00, 0x06, 0x52, 0x02, 0xE0,
  };
  const auto raw = BuildMinimalPe64(code, rdata);
  const auto img = pe::PeImage::Parse(raw);
  ASSERT_TRUE(img.has_value());

  const auto pdata = pe::PdataTable::FromEntries({
      pe::FunctionEntry{
          .begin_rva = 0x1000,
          .end_rva = 0x1000 + static_cast<uint32_t>(code.size()),
          .unwind_rva = 0x2000,
          .root_rva = 0x1000,
      },
  });

  AnnotationContext ctx;
  ctx.image = &(*img);
  ctx.pdata = &pdata;

  const auto sig = AnalyzeFunctionSignature(ctx, {}, 0x1000);
  EXPECT_TRUE(sig.safetyhook.has_pdata);

  const FunctionArgInfo* arg5 = nullptr;
  const FunctionArgInfo* arg6 = nullptr;
  for (const auto& a : sig.args) {
    if (a.location == "[rsp+0x28]") {
      arg5 = &a;
    } else if (a.location == "[rsp+0x30]") {
      arg6 = &a;
    }
  }
  ASSERT_NE(arg5, nullptr);
  EXPECT_EQ(arg5->slot_index, 4);
  EXPECT_EQ(arg5->width_bits, 32U);

  ASSERT_NE(arg6, nullptr);
  EXPECT_EQ(arg6->slot_index, 5);
  EXPECT_EQ(arg6->width_bits, 64U);
}

TEST(XrefIndexerTest, DiscoversUnpdataLeafFunctionFromCallAndRemapsXrefs) {
  std::vector<uint8_t> code(0x40, 0xCC);
  // Caller at 0x1000 (.pdata): call 0x1020; ret.
  code[0x00] = 0xE8;
  code[0x01] = 0x1B;
  code[0x02] = 0x00;
  code[0x03] = 0x00;
  code[0x04] = 0x00;
  code[0x05] = 0xC3;

  // Leaf callee at 0x1020 (no .pdata):
  //   0x1020: xor edx, edx          (33 D2)
  //   0x1022: lea rax, [rip+0x1017] (48 8D 05 17 10 00 00) ->
  //   0x1029+0x1017=0x2040 0x1029: ret                   (C3)
  code[0x20] = 0x33;
  code[0x21] = 0xD2;
  code[0x22] = 0x48;
  code[0x23] = 0x8D;
  code[0x24] = 0x05;
  code[0x25] = 0x17;
  code[0x26] = 0x10;
  code[0x27] = 0x00;
  code[0x28] = 0x00;
  code[0x29] = 0xC3;

  const auto raw = BuildMinimalPe64(code, {});
  const auto img = pe::PeImage::Parse(raw);
  ASSERT_TRUE(img.has_value());

  auto pdata = pe::PdataTable::FromEntries({
      pe::FunctionEntry{
          .begin_rva = 0x1000,
          .end_rva = 0x1006,
          .unwind_rva = 0x2000,
          .root_rva = 0x1000,
      },
  });

  auto xrefs = BuildXrefIndex(*img, pdata);
  const auto lea_before = FindXrefsTo(xrefs, 0x2040);
  ASSERT_EQ(lea_before.size(), 1U);
  EXPECT_EQ(lea_before[0].from_func_idx, kNoFunction);

  const size_t discovered = DiscoverLeafFunctions(*img, {}, &pdata, &xrefs);
  EXPECT_EQ(discovered, 1U);

  const auto* leaf = pdata.FindExact(0x1020);
  ASSERT_NE(leaf, nullptr);
  EXPECT_EQ(leaf->end_rva, 0x102AU);
  EXPECT_FALSE(leaf->HasPdata());

  const auto lea_after = FindXrefsTo(xrefs, 0x2040);
  ASSERT_EQ(lea_after.size(), 1U);
  ASSERT_NE(lea_after[0].from_func_idx, kNoFunction);
  EXPECT_EQ(pdata.functions()[lea_after[0].from_func_idx].begin_rva, 0x1020U);

  AnnotationContext ctx;
  ctx.image = &(*img);
  ctx.pdata = &pdata;
  const auto fn = AnalyzeFunction(ctx, xrefs, 0x1020);
  EXPECT_EQ(fn.begin_rva, 0x1020U);
  EXPECT_EQ(fn.end_rva, 0x102AU);
  EXPECT_FALSE(fn.from_pdata);
}

TEST(FunctionSignatureTest, InfersScalarFloatThroughMovapsAliasAndCallerStack) {
  std::vector<uint8_t> code(0x100, 0xCC);
  // Callee at 0x1000:
  //   push rbx                 (53)
  //   sub rsp, 0x20            (48 83 EC 20)
  //   mov rbx, rcx             (48 89 CB)
  //   mov eax, edx             (89 D0)
  //   movaps xmm6, xmm2        (0F 28 F2)  -- neutral copy of scalar float
  //   add eax, r9d             (44 01 C8)  -- reads slot 3 (r9d)
  //   mulss xmm6, xmm6         (F3 0F 59 F6) -- proves xmm6/xmm2 is 32b float!
  //   movaps xmm0, xmm6        (0F 28 C6)  -- returns scalar float via movaps
  //   add rsp, 0x20            (48 83 C4 20)
  //   pop rbx                  (5B)
  //   ret                      (C3)
  const std::vector<uint8_t> callee = {
      0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x89, 0xCB, 0x89, 0xD0,
      0x0F, 0x28, 0xF2, 0x44, 0x01, 0xC8, 0xF3, 0x0F, 0x59, 0xF6,
      0x0F, 0x28, 0xC6, 0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3,
  };
  std::memcpy(code.data() + 0x00, callee.data(), callee.size());

  // Caller at 0x1040:
  //   sub rsp, 0x38                  (48 83 EC 38)
  //   mov dword ptr [rsp+0x20], 0x2A (C7 44 24 20 2A 00 00 00) -- 5th stack arg
  //   mov r9d, 7                     (41 B9 07 00 00 00)
  //   movaps xmm2, xmm7              (0F 28 D7)
  //   mov edx, 1                     (BA 01 00 00 00)
  //   xor ecx, ecx                   (31 C9)
  //   call 0x1000                    (E8 9F FF FF FF)
  //   add rsp, 0x38                  (48 83 C4 38)
  //   ret                            (C3)
  const std::vector<uint8_t> caller = {
      0x48, 0x83, 0xEC, 0x38, 0xC7, 0x44, 0x24, 0x20, 0x2A, 0x00,
      0x00, 0x00, 0x41, 0xB9, 0x07, 0x00, 0x00, 0x00, 0x0F, 0x28,
      0xD7, 0xBA, 0x01, 0x00, 0x00, 0x00, 0x31, 0xC9, 0xE8, 0x9F,
      0xFF, 0xFF, 0xFF, 0x48, 0x83, 0xC4, 0x38, 0xC3,
  };
  std::memcpy(code.data() + 0x40, caller.data(), caller.size());

  // UNWIND_INFO at 0x2000 for callee (prolog=5, alloc_small 0x20, push rbx)
  // and at 0x2010 for caller (prolog=4, alloc_small 0x38).
  const std::vector<uint8_t> rdata = {
      0x01, 0x05, 0x02, 0x00, 0x05, 0x32, 0x01, 0x30, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x00, 0x04, 0x62, 0x00, 0x00,
  };
  const auto raw = BuildMinimalPe64(code, rdata);
  const auto img = pe::PeImage::Parse(raw);
  ASSERT_TRUE(img.has_value());

  const auto pdata = pe::PdataTable::FromEntries({
      pe::FunctionEntry{
          .begin_rva = 0x1000,
          .end_rva = 0x1000 + static_cast<uint32_t>(callee.size()),
          .unwind_rva = 0x2000},
      pe::FunctionEntry{
          .begin_rva = 0x1040,
          .end_rva = 0x1040 + static_cast<uint32_t>(caller.size()),
          .unwind_rva = 0x2010},
  });
  const auto xrefs = BuildXrefIndex(*img, pdata);

  AnnotationContext ctx;
  ctx.image = &(*img);
  ctx.pdata = &pdata;

  const auto sig = AnalyzeFunctionSignature(ctx, xrefs, 0x1000);
  EXPECT_EQ(sig.ret.inferred_type, "float");
  EXPECT_EQ(sig.ret.width_bits, 32U);

  const FunctionArgInfo* xmm2_arg = nullptr;
  const FunctionArgInfo* stack5_arg = nullptr;
  for (const auto& a : sig.args) {
    if (a.slot_index == 2) xmm2_arg = &a;
    if (a.slot_index == 4) stack5_arg = &a;
  }
  ASSERT_NE(xmm2_arg, nullptr);
  EXPECT_TRUE(xmm2_arg->is_float);
  EXPECT_EQ(xmm2_arg->width_bits, 32U);
  EXPECT_EQ(xmm2_arg->inferred_type, "float");

  ASSERT_NE(stack5_arg, nullptr);
  EXPECT_EQ(stack5_arg->location, "[rsp+0x28]");
  EXPECT_EQ(stack5_arg->width_bits, 32U);
  EXPECT_EQ(stack5_arg->callsites_populated, 1U);
}

TEST(DisasmTest, MergesZeroPrologContinuationAndSkipsAssertBlocks) {
  std::vector<uint8_t> code(0x80, 0xCC);
  // Chunk 0 [0x1000 .. 0x100A):
  //   0x1000: test rcx, rcx    (48 85 C9)
  //   0x1003: jnz  0x1030      (75 2B)      -- jumps to continuation chunk!
  //   0x1005: mov  ecx, 1      (B9 01 00 00 00) -- cold assert block
  //   0x100A: int3             (CC)
  const std::vector<uint8_t> c0 = {
      0x48, 0x85, 0xC9, 0x75, 0x2B, 0xB9, 0x01, 0x00, 0x00, 0x00, 0xCC,
  };
  std::memcpy(code.data(), c0.data(), c0.size());

  // Continuation chunk [0x1030 .. 0x1035) with zero-prolog UNWIND_INFO:
  //   0x1030: mov eax, [rcx+8] (8B 41 08)
  //   0x1033: ret              (C3)
  const std::vector<uint8_t> c1 = {0x8B, 0x41, 0x08, 0xC3};
  std::memcpy(code.data() + 0x30, c1.data(), c1.size());

  // 0x2000: prolog=0 UNWIND_INFO.
  const std::vector<uint8_t> rdata = {0x01, 0x00, 0x00, 0x00};
  const auto raw = BuildMinimalPe64(code, rdata);
  const auto img = pe::PeImage::Parse(raw);
  ASSERT_TRUE(img.has_value());

  const auto pdata = pe::PdataTable::FromEntries({
      pe::FunctionEntry{
          .begin_rva = 0x1000, .end_rva = 0x100B, .unwind_rva = 0x2000},
      pe::FunctionEntry{
          .begin_rva = 0x1030, .end_rva = 0x1034, .unwind_rva = 0x2000},
  });

  AnnotationContext ctx;
  ctx.image = &(*img);
  ctx.pdata = &pdata;

  const auto dis = DisassembleFunction(
      ctx, 0x1000, 400,
      DisasmOptions{.merge_chaininfo = true, .skip_asserts = true});
  EXPECT_EQ(dis.chunk_count, 2U);
  EXPECT_EQ(dis.skipped_assert_blocks, 1U);
  EXPECT_EQ(dis.skipped_assert_insns, 2U);
  ASSERT_EQ(dis.instructions.size(), 4U);
  EXPECT_EQ(dis.instructions.back().rva, 0x1033U);
}

TEST(ClassDiffTest, DetectsSizeofAndPointerStrideChanges) {
  auto make_class_pe = [](uint8_t dtor_sizeof, bool flat_stride_0x100) {
    std::vector<uint8_t> code(0x100, 0xCC);
    // Slot 0 at 0x1000: scalar deleting destructor:
    //   test dl, 1       (F6 C2 01)
    //   jz +9            (74 09)
    //   mov edx, sizeof  (BA xx 00 00 00)
    //   jmp 0x1080       (EB 72)
    //   ret              (C3)
    const std::vector<uint8_t> slot0 = {
        0xF6, 0xC2, 0x01, 0x74, 0x07, 0xBA, dtor_sizeof,
        0x00, 0x00, 0x00, 0xEB, 0x6E, 0xC3,
    };
    std::memcpy(code.data() + 0x00, slot0.data(), slot0.size());

    // Slot 1 at 0x1020: accesses `[rcx + 0x10]` pointer array:
    std::vector<uint8_t> slot1;
    if (!flat_stride_0x100) {
      // mov rax, [rcx+0x10] (48 8B 41 10)
      // mov rax, [rax+rdx*8] (48 8B 04 D0)
      // ret (C3)
      slot1 = {0x48, 0x8B, 0x41, 0x10, 0x48, 0x8B, 0x04, 0xD0, 0xC3};
    } else {
      // mov rax, [rcx+0x10] (48 8B 41 10)
      // shl rdx, 8          (48 C1 E2 08)
      // mov eax, [rax+rdx]  (8B 04 10)
      // ret                 (C3)
      slot1 = {0x48, 0x8B, 0x41, 0x10, 0x48, 0xC1,
               0xE2, 0x08, 0x8B, 0x04, 0x10, 0xC3};
    }
    std::memcpy(code.data() + 0x20, slot1.data(), slot1.size());

    // VTable at .rdata 0x2020 with 2 slots pointing to 0x140001000 &
    // 0x140001020.
    std::vector<uint8_t> rdata(0x80, 0x00);
    rdata[0] = 0x01;
    const uint64_t fn0 = 0x140001000ULL;
    const uint64_t fn1 = 0x140001020ULL;
    std::memcpy(rdata.data() + 0x20, &fn0, 8);
    std::memcpy(rdata.data() + 0x28, &fn1, 8);
    return BuildMinimalPe64(code, rdata);
  };

  const auto raw_old = make_class_pe(0x30, false);
  const auto raw_new = make_class_pe(0x18, true);
  const auto img_old = pe::PeImage::Parse(raw_old);
  const auto img_new = pe::PeImage::Parse(raw_new);
  ASSERT_TRUE(img_old.has_value());
  ASSERT_TRUE(img_new.has_value());

  const auto pdata = pe::PdataTable::FromEntries({
      pe::FunctionEntry{
          .begin_rva = 0x1000, .end_rva = 0x100D, .unwind_rva = 0x2000},
      pe::FunctionEntry{
          .begin_rva = 0x1020, .end_rva = 0x102C, .unwind_rva = 0x2000},
  });

  const std::vector<RttiVtableEntry> vts = {
      RttiVtableEntry{
          .name = "CDiploTest",
          .vtable_rva = 0x2020,
          .vtable_offset = 0,
          .slot_count = 2,
      },
  };

  AnnotationContext ctx_old{
      .image = &(*img_old), .pdata = &pdata, .vtables = &vts};
  AnnotationContext ctx_new{
      .image = &(*img_new), .pdata = &pdata, .vtables = &vts};

  const auto cdiff = DiffClassStructure("CDiploTest", ctx_old, {}, &vts[0],
                                        ctx_new, {}, &vts[0]);
  EXPECT_EQ(cdiff.old_sizeof, 0x30U);
  EXPECT_EQ(cdiff.new_sizeof, 0x18U);
  ASSERT_EQ(cdiff.field_diffs.size(), 1U);
  EXPECT_EQ(cdiff.field_diffs[0].offset, 0x10);
  ASSERT_EQ(cdiff.field_diffs[0].old_strides.size(), 1U);
  EXPECT_EQ(cdiff.field_diffs[0].old_strides[0], 0x8U);
  ASSERT_EQ(cdiff.field_diffs[0].new_strides.size(), 1U);
  EXPECT_EQ(cdiff.field_diffs[0].new_strides[0], 0x100U);
}

TEST(MinidumpCrashTest, ParsesMinidumpDereferencesRttiAndUnwindsStack) {
  // Build target PE:
  //   Callee at 0x1000 (frame=0x28: push rbx; sub rsp, 0x20):
  //     0x1000: push rbx          (53)
  //     0x1001: sub rsp, 0x20     (48 83 EC 20)
  //     0x1005: mov eax, [rdx+0x28] (8B 42 28)  <-- fault RIP (rdx == 0)!
  //     0x1008: add rsp, 0x20     (48 83 C4 20)
  //     0x100C: pop rbx           (5B)
  //     0x100D: ret               (C3)
  //   Caller at 0x1020:
  //     0x1020: sub rsp, 0x28     (48 83 EC 28)
  //     0x1024: call 0x1000       (E8 D7 FF FF FF) -> return RVA = 0x1029!
  //     0x1029: add rsp, 0x28     (48 83 C4 28)
  //     0x102D: ret               (C3)
  std::vector<uint8_t> code(0x60, 0xCC);
  const std::vector<uint8_t> callee = {0x53, 0x48, 0x83, 0xEC, 0x20,
                                       0x8B, 0x42, 0x28, 0x48, 0x83,
                                       0xC4, 0x20, 0x5B, 0xC3};
  const std::vector<uint8_t> caller = {0x48, 0x83, 0xEC, 0x28, 0xE8,
                                       0xD7, 0xFF, 0xFF, 0xFF, 0x48,
                                       0x83, 0xC4, 0x28, 0xC3};
  std::memcpy(code.data() + 0x00, callee.data(), callee.size());
  std::memcpy(code.data() + 0x20, caller.data(), caller.size());

  const std::vector<uint8_t> rdata = {
      0x01, 0x05, 0x02, 0x00, 0x05, 0x32, 0x01, 0x30,
      0x01, 0x04, 0x01, 0x00, 0x04, 0x42, 0x00, 0x00,
  };
  const auto pe_raw = BuildMinimalPe64(code, rdata);
  const auto img = pe::PeImage::Parse(pe_raw);
  ASSERT_TRUE(img.has_value());

  const auto pdata = pe::PdataTable::FromEntries({
      pe::FunctionEntry{
          .begin_rva = 0x1000, .end_rva = 0x100E, .unwind_rva = 0x2000},
      pe::FunctionEntry{
          .begin_rva = 0x1020, .end_rva = 0x102E, .unwind_rva = 0x2008},
  });
  const std::vector<RttiVtableEntry> vts = {
      RttiVtableEntry{
          .name = "CDiplomacyStatus", .vtable_rva = 0x2040, .slot_count = 4},
  };
  AnnotationContext ctx{.image = &(*img), .pdata = &pdata, .vtables = &vts};

  // Construct synthetic MDMP with ASLR base 0x7FF700000000.
  constexpr uint64_t kAslrBase = 0x7FF700000000ULL;
  constexpr uint64_t kStackBase = 0x000000900010F000ULL;
  constexpr uint64_t kHeapObj = 0x0000020044001000ULL;

  std::vector<uint8_t> dmp_buf(0x1000, 0x00);
  auto wu16 = [&](size_t off, uint16_t v) {
    std::memcpy(dmp_buf.data() + off, &v, 2);
  };
  auto wu32 = [&](size_t off, uint32_t v) {
    std::memcpy(dmp_buf.data() + off, &v, 4);
  };
  auto wu64 = [&](size_t off, uint64_t v) {
    std::memcpy(dmp_buf.data() + off, &v, 8);
  };

  // Header (4 streams at directory RVA 0x20).
  wu32(0, 0x504D444DU);
  wu32(4, 0x0000A793U);
  wu32(8, 4);
  wu32(12, 0x20);

  // Stream 0: ModuleListStream (type 4) at 0x60, size 112.
  wu32(0x20, 4);
  wu32(0x24, 112);
  wu32(0x28, 0x60);

  // Stream 1: ThreadListStream (type 3) at 0x100, size 52.
  wu32(0x2C, 3);
  wu32(0x30, 52);
  wu32(0x34, 0x100);

  // Stream 2: ExceptionStream (type 6) at 0x140, size 168.
  wu32(0x38, 6);
  wu32(0x3C, 168);
  wu32(0x40, 0x140);

  // Stream 3: MemoryListStream (type 5) at 0x200, size 20 (1 heap block).
  wu32(0x44, 5);
  wu32(0x48, 20);
  wu32(0x4C, 0x200);

  // Module 0 ("hoi4.exe" UTF-16 MINIDUMP_STRING at 0x240).
  wu32(0x60, 1);
  wu64(0x64 + 0, kAslrBase);
  wu32(0x64 + 8, img->size_of_image());
  wu32(0x64 + 16, img->time_date_stamp());
  wu32(0x64 + 20, 0x240);
  const char mod_ascii[] = "hoi4.exe";
  wu32(0x240, 16);
  for (size_t i = 0; i < 8; ++i) {
    wu16(0x244 + i * 2, static_cast<uint16_t>(mod_ascii[i]));
  }

  // Context x64 at 0x300 (size 0x4D0):
  //   RIP = kAslrBase + 0x1005
  //   RSP = kStackBase
  //   RCX = kHeapObj (points to CDiplomacyStatus vptr kAslrBase + 0x2040)
  //   RDX = 0
  wu64(0x300 + 0x80, kHeapObj);            // RCX
  wu64(0x300 + 0x88, 0);                   // RDX
  wu64(0x300 + 0x98, kStackBase);          // RSP
  wu64(0x300 + 0xF8, kAslrBase + 0x1005);  // RIP

  // Stack memory at file offset 0x800 (size 0x80):
  //   [RSP + 0x20] = saved RBX (0x1234)
  //   [RSP + 0x28] = return address into Caller (kAslrBase + 0x1029)!
  wu64(0x800 + 0x20, 0x1234ULL);
  wu64(0x800 + 0x28, kAslrBase + 0x1029ULL);

  // Heap memory at file offset 0x900 (size 0x20): vptr -> kAslrBase + 0x2040.
  wu64(0x900, kAslrBase + 0x2040ULL);

  // Thread 0 (TID 4242).
  wu32(0x100, 1);
  wu32(0x104 + 0, 4242);
  wu64(0x104 + 24, kStackBase);
  wu32(0x104 + 32, 0x80);
  wu32(0x104 + 36, 0x800);
  wu32(0x104 + 40, 0x4D0);
  wu32(0x104 + 44, 0x300);

  // Exception (ACCESS_VIOLATION READ at 0x28 on TID 4242).
  wu32(0x140 + 0, 4242);
  wu32(0x140 + 8, 0xC0000005U);
  wu64(0x140 + 24, kAslrBase + 0x1005ULL);
  wu32(0x140 + 32, 2);
  wu64(0x140 + 40, 0);     // READ
  wu64(0x140 + 48, 0x28);  // target VA
  wu32(0x140 + 160, 0x4D0);
  wu32(0x140 + 164, 0x300);

  // MemoryList entry for kHeapObj.
  wu32(0x200, 1);
  wu64(0x204 + 0, kHeapObj);
  wu32(0x204 + 8, 0x20);
  wu32(0x204 + 12, 0x900);

  std::string err;
  const auto dmp = pe::Minidump::Parse(dmp_buf, &err);
  ASSERT_TRUE(dmp.has_value()) << err;

  const auto report = AnalyzeCrashMinidump(*dmp, &ctx, "C:\\Steam\\hoi4.exe");
  EXPECT_TRUE(report.has_exception);
  EXPECT_EQ(report.thread_id, 4242U);
  EXPECT_EQ(report.exception_code, 0xC0000005U);
  EXPECT_EQ(report.access_operation, "READ");
  ASSERT_TRUE(report.access_target_va.has_value());
  EXPECT_EQ(*report.access_target_va, 0x28ULL);

  // Verify RCX was dereferenced as an instance of CDiplomacyStatus!
  bool found_rcx_rtti = false;
  for (const auto& reg : report.registers) {
    if (reg.name == "rcx" &&
        reg.annotation.find("CDiplomacyStatus") != std::string::npos) {
      found_rcx_rtti = true;
    }
  }
  EXPECT_TRUE(found_rcx_rtti);

  // Verify exact `.pdata` stack unwinding from Callee (0x1005) -> Caller
  // (0x1029).
  ASSERT_GE(report.frames.size(), 2U);
  EXPECT_EQ(report.frames[0].module_rva, 0x1005U);
  EXPECT_EQ(report.frames[0].func_begin_rva, 0x1000U);
  EXPECT_TRUE(report.frames[1].exact_unwind);
  EXPECT_EQ(report.frames[1].module_rva, 0x1029U);
  EXPECT_EQ(report.frames[1].func_begin_rva, 0x1020U);
}

}  // namespace
}  // namespace reclidra::analysis

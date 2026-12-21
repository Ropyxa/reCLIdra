#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "reclidra/analysis/function_signature.h"
#include "reclidra/analysis/index_diff.h"
#include "reclidra/analysis/pattern_scanner.h"
#include "reclidra/analysis/rtti_analyzer.h"
#include "reclidra/analysis/string_scanner.h"
#include "reclidra/analysis/xref_indexer.h"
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
      pe::FunctionEntry{.begin_rva = 0x2000, .end_rva = 0x2050, .unwind_rva = 0},
      pe::FunctionEntry{.begin_rva = 0x1000, .end_rva = 0x1100, .unwind_rva = 0},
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
  write_u32(0x148 + 36, pe::kSectionCntCode | pe::kSectionMemExecute |
                            pe::kSectionMemRead);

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
      0x01, 0x06, 0x02, 0x00,
      0x06, 0x52,
      0x02, 0xE0,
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
  //   0x1022: lea rax, [rip+0x1017] (48 8D 05 17 10 00 00) -> 0x1029+0x1017=0x2040
  //   0x1029: ret                   (C3)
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

}  // namespace
}  // namespace reclidra::analysis

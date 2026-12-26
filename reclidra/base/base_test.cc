#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "reclidra/base/glob.h"
#include "reclidra/base/hex.h"
#include "reclidra/base/json_reader.h"
#include "reclidra/base/json_writer.h"
#include "reclidra/base/mapped_file.h"
#include "reclidra/cli/args.h"
#include "reclidra/cli/commands.h"

namespace reclidra::base {
namespace {

TEST(HexTest, ParsesHexAndRva) {
  EXPECT_EQ(ParseHexU64("0x12AB"), 0x12ABULL);
  EXPECT_EQ(ParseHexU64("0X00ff_10"), 0xFF10ULL);
  EXPECT_EQ(ParseHexU64("deadbeef"), 0xDEADBEEFULL);
  EXPECT_FALSE(ParseHexU64("not_hex").has_value());

  constexpr uint64_t kBase = 0x140000000ULL;
  EXPECT_EQ(ParseRva("0x1234", kBase), 0x1234U);
  EXPECT_EQ(ParseRva("0x140001234", kBase), 0x1234U);
  EXPECT_EQ(FormatRva(0x12ABU), "0x000012AB");
  EXPECT_EQ(FormatVa(0x1400012ABULL), "0x1400012AB");
}

TEST(GlobTest, WildcardsAndCaseInsensitivity) {
  EXPECT_TRUE(GlobMatch("*Button*", "CButtonStandard", false));
  EXPECT_FALSE(GlobMatch("*button*", "CButtonStandard", false));
  EXPECT_TRUE(GlobMatch("*button*", "CButtonStandard", true));
  EXPECT_TRUE(GlobMatch("C?utton*", "CButtonStandard", false));
  EXPECT_FALSE(GlobMatch("CButton", "CButtonStandard", false));
  EXPECT_TRUE(ContainsSubstring("CButtonStandard", "button", true));
}

TEST(JsonWriterTest, ProducesValidEscapedJson) {
  JsonWriter jw(/*pretty=*/false);
  jw.BeginObject();
  jw.Field("name", "a\"b\\c\n");
  jw.FieldHex32("rva", 0x10U);
  jw.Key("items");
  jw.BeginArray();
  jw.Uint(1);
  jw.Bool(true);
  jw.Null();
  jw.EndArray();
  jw.EndObject();
  const std::string expected =
      "{\"name\":\"a\\\"b\\\\c\\n\",\"rva\":\"0x00000010\","
      "\"items\":[1,true,null]}";
  const std::string actual = jw.TakeString();
  EXPECT_EQ(actual, expected);

  std::string err;
  const auto parsed = ParseJson(actual, &err);
  ASSERT_TRUE(parsed.has_value()) << err;
  EXPECT_EQ(parsed->GetString("name"), "a\"b\\c\n");
  EXPECT_EQ(parsed->GetString("rva"), "0x00000010");
  const auto* items = parsed->Find("items");
  ASSERT_NE(items, nullptr);
  ASSERT_TRUE(items->IsArray());
  ASSERT_EQ(items->array_val.size(), 3U);
  EXPECT_EQ(items->array_val[0].int_val, 1);
  EXPECT_TRUE(items->array_val[1].bool_val);
  EXPECT_TRUE(items->array_val[2].IsNull());
}

TEST(ArgsTest, TokenizesQuotesAndParsesFlags) {
  const auto tokens = cli::TokenizeCommandLine(
      R"(str "gui/country politics" --icase --limit 25 -x)");
  ASSERT_EQ(tokens.size(), 6U);
  EXPECT_EQ(tokens[0], "str");
  EXPECT_EQ(tokens[1], "gui/country politics");

  std::string err;
  const auto parsed = cli::ParseShellTokens(tokens, "C:\\hoi4.exe", &err);
  ASSERT_TRUE(parsed.has_value()) << err;
  EXPECT_EQ(parsed->command, "str");
  EXPECT_EQ(parsed->target_exe, "C:\\hoi4.exe");
  ASSERT_EQ(parsed->positional.size(), 1U);
  EXPECT_EQ(parsed->positional[0], "gui/country politics");
  EXPECT_TRUE(parsed->icase);
  EXPECT_TRUE(parsed->show_xrefs);
  EXPECT_EQ(parsed->limit, 25U);
}

TEST(ArgsTest, ParsesRttiAndCallgraphFlags) {
  std::string err;
  const auto rtti_tokens = cli::TokenizeCommandLine(
      R"(rtti "*" --base CMapIcon --exclude "NDefines::*, std::*")");
  const auto rtti_args =
      cli::ParseShellTokens(rtti_tokens, "C:\\hoi4.exe", &err);
  ASSERT_TRUE(rtti_args.has_value()) << err;
  EXPECT_EQ(rtti_args->base_filter, "CMapIcon");
  ASSERT_EQ(rtti_args->exclude_globs.size(), 2U);
  EXPECT_EQ(rtti_args->exclude_globs[0], "NDefines::*");
  EXPECT_EQ(rtti_args->exclude_globs[1], "std::*");

  const auto cg_tokens =
      cli::TokenizeCommandLine("callgraph 0x1000 --depth 3 --min-size 64");
  const auto cg_args = cli::ParseShellTokens(cg_tokens, "C:\\hoi4.exe", &err);
  ASSERT_TRUE(cg_args.has_value()) << err;
  EXPECT_EQ(cg_args->command, "callgraph");
  EXPECT_EQ(cg_args->depth, 3U);
  EXPECT_EQ(cg_args->min_size, 64U);
}

TEST(MappedFileTest, SanitizesFileStem) {
  EXPECT_EQ(GetSanitizedFileStem(R"(D:\Steam\Hearts of Iron IV\hoi4.exe)"),
            "hoi4");
  EXPECT_EQ(GetSanitizedFileStem(R"(C:\dir\my game (v2).exe)"), "my_game__v2_");
}

TEST(ArgsTest, ParsesNewQolDiffAndCrashFlags) {
  uint32_t first = 0;
  uint32_t last = 0;
  ASSERT_TRUE(cli::ParseSlotRange("20..24", &first, &last));
  EXPECT_EQ(first, 20U);
  EXPECT_EQ(last, 24U);
  ASSERT_TRUE(cli::ParseSlotRange("12", &first, &last));
  EXPECT_EQ(first, 12U);
  EXPECT_EQ(last, 12U);
  EXPECT_FALSE(cli::ParseSlotRange("25..20", &first, &last));

  std::string err;
  const auto slot_tokens =
      cli::TokenizeCommandLine("slots COnActionDataBase -r 20..24 --exact");
  const auto slot_args =
      cli::ParseShellTokens(slot_tokens, "C:\\hoi4.exe", &err);
  ASSERT_TRUE(slot_args.has_value()) << err;
  EXPECT_EQ(slot_args->slot_range, "20..24");
  EXPECT_TRUE(slot_args->exact);

  const auto dis_tokens = cli::TokenizeCommandLine(
      "disasm 0x1000 --merge-chaininfo --skip-asserts");
  const auto dis_args = cli::ParseShellTokens(dis_tokens, "C:\\hoi4.exe", &err);
  ASSERT_TRUE(dis_args.has_value()) << err;
  EXPECT_TRUE(dis_args->merge_chaininfo);
  EXPECT_TRUE(dis_args->skip_asserts);

  const auto diff_tokens =
      cli::TokenizeCommandLine("diff C:\\new.exe --class CDiplomacyStatus");
  const auto diff_args =
      cli::ParseShellTokens(diff_tokens, "C:\\old.exe", &err);
  ASSERT_TRUE(diff_args.has_value()) << err;
  EXPECT_EQ(diff_args->class_filter, "CDiplomacyStatus");
}

TEST(SessionTest, AutoInvalidatesOnDiskTimestampChange) {
  std::vector<uint8_t> pe(0x400, 0x00);
  auto write_u16 = [&](size_t off, uint16_t v) {
    std::memcpy(pe.data() + off, &v, sizeof(v));
  };
  auto write_u32 = [&](size_t off, uint32_t v) {
    std::memcpy(pe.data() + off, &v, sizeof(v));
  };
  auto write_u64 = [&](size_t off, uint64_t v) {
    std::memcpy(pe.data() + off, &v, sizeof(v));
  };
  pe[0] = 'M';
  pe[1] = 'Z';
  write_u32(0x3C, 0x40);
  pe[0x40] = 'P';
  pe[0x41] = 'E';
  write_u16(0x44, 0x8664);
  write_u16(0x46, 1);
  write_u32(0x48, 0x11111111U);  // TimeDateStamp v1
  write_u16(0x54, 0xF0);
  write_u16(0x56, 0x0022);
  write_u16(0x58, 0x020B);
  write_u32(0x58 + 16, 0x1000);
  write_u64(0x58 + 24, 0x140000000ULL);
  write_u32(0x58 + 32, 0x1000);
  write_u32(0x58 + 36, 0x200);
  write_u32(0x58 + 56, 0x2000);
  write_u32(0x58 + 60, 0x200);
  write_u32(0x58 + 108, 16);
  std::memcpy(pe.data() + 0x148, ".text", 5);
  write_u32(0x148 + 8, 0x200);
  write_u32(0x148 + 12, 0x1000);
  write_u32(0x148 + 16, 0x200);
  write_u32(0x148 + 20, 0x200);
  write_u32(0x148 + 36, 0x60000020U);
  pe[0x200] = 0xC3;

  std::error_code ec;
  const auto dir =
      std::filesystem::temp_directory_path(ec) / "reclidra_refresh_test";
  std::filesystem::create_directories(dir, ec);
  const auto exe_path = dir / "dummy_target.exe";
  const auto swapped_path = dir / "dummy_target_v2.exe";

  {
    std::ofstream out(exe_path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(pe.data()),
              static_cast<std::streamsize>(pe.size()));
  }

  std::string err;
  auto session = cli::Session::Open(exe_path.string(), &err);
  ASSERT_TRUE(session.has_value()) << err;
  cache::IndexOptions opts{.use_cache = false};
  session->EnsureIndex(opts);
  EXPECT_EQ(session->image().time_date_stamp(), 0x11111111U);
  EXPECT_FALSE(session->RefreshIfStale(opts));

  // Simulate Steam atomic rename-and-replace update (`FILE_SHARE_DELETE`).
  write_u32(0x48, 0x22222222U);  // TimeDateStamp v2
  pe.push_back(0x90);
  {
    std::ofstream out(swapped_path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(pe.data()),
              static_cast<std::streamsize>(pe.size()));
  }
  const auto old_renamed = dir / "dummy_target_old.exe";
  std::filesystem::remove(old_renamed, ec);
  std::filesystem::rename(exe_path, old_renamed, ec);
  ASSERT_FALSE(ec) << ec.message();
  std::filesystem::rename(swapped_path, exe_path, ec);
  ASSERT_FALSE(ec) << ec.message();

  std::string notice;
  EXPECT_TRUE(session->RefreshIfStale(opts, &notice));
  EXPECT_EQ(session->image().time_date_stamp(), 0x22222222U);
  EXPECT_EQ(session->index().time_date_stamp, 0x22222222U);

  session.reset();
  std::filesystem::remove_all(dir, ec);
}

}  // namespace
}  // namespace reclidra::base

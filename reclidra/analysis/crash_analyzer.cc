#include "reclidra/analysis/crash_analyzer.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <unordered_map>

#include "reclidra/base/hex.h"
#include "reclidra/base/mapped_file.h"
#include "reclidra/pe/exports.h"
#include "reclidra/pe/pdata.h"
#include "reclidra/pe/pe_image.h"

namespace reclidra::analysis {
namespace {

constexpr uint8_t kUnwFlagChaininfo = 0x4;

constexpr uint8_t kUwopPushNonvol = 0;
constexpr uint8_t kUwopAllocLarge = 1;
constexpr uint8_t kUwopAllocSmall = 2;
constexpr uint8_t kUwopSetFpreg = 3;
constexpr uint8_t kUwopSaveNonvol = 4;
constexpr uint8_t kUwopSaveNonvolFar = 5;
constexpr uint8_t kUwopSaveXmm128 = 8;
constexpr uint8_t kUwopSaveXmm128Far = 9;
constexpr uint8_t kUwopPushMachframe = 10;

[[nodiscard]] std::string AsciiLower(std::string_view sv) {
  std::string out(sv);
  for (char& c : out) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return out;
}

[[nodiscard]] std::string ExtractFileName(std::string_view path) {
  const size_t s1 = path.find_last_of('\\');
  const size_t s2 = path.find_last_of('/');
  size_t pos = 0;
  if (s1 != std::string_view::npos && s2 != std::string_view::npos) {
    pos = std::max(s1, s2) + 1;
  } else if (s1 != std::string_view::npos) {
    pos = s1 + 1;
  } else if (s2 != std::string_view::npos) {
    pos = s2 + 1;
  }
  return std::string(path.substr(pos));
}

[[nodiscard]] std::string ExtractParentDir(std::string_view path) {
  const size_t s1 = path.find_last_of('\\');
  const size_t s2 = path.find_last_of('/');
  size_t pos = std::string_view::npos;
  if (s1 != std::string_view::npos && s2 != std::string_view::npos) {
    pos = std::max(s1, s2);
  } else if (s1 != std::string_view::npos) {
    pos = s1;
  } else if (s2 != std::string_view::npos) {
    pos = s2;
  }
  return pos == std::string_view::npos ? std::string{}
                                       : std::string(path.substr(0, pos));
}

[[nodiscard]] const char* ExceptionCodeName(uint32_t code) noexcept {
  switch (code) {
    case 0xC0000005U:
      return "EXCEPTION_ACCESS_VIOLATION";
    case 0x80000003U:
      return "EXCEPTION_BREAKPOINT (int3 / assert)";
    case 0x80000004U:
      return "EXCEPTION_SINGLE_STEP";
    case 0xC000001DU:
      return "EXCEPTION_ILLEGAL_INSTRUCTION";
    case 0xC000008CU:
      return "EXCEPTION_ARRAY_BOUNDS_EXCEEDED";
    case 0xC0000094U:
      return "EXCEPTION_INT_DIVIDE_BY_ZERO";
    case 0xC0000096U:
      return "EXCEPTION_PRIV_INSTRUCTION";
    case 0xC00000FDU:
      return "EXCEPTION_STACK_OVERFLOW";
    case 0xC0000409U:
      return "STATUS_STACK_BUFFER_OVERRUN (__fastfail)";
    case 0xC0000374U:
      return "STATUS_HEAP_CORRUPTION";
    case 0xE06D7363U:
      return "MSVC_CPP_EXCEPTION (throw)";
    default:
      return "UNKNOWN_EXCEPTION";
  }
}

[[nodiscard]] std::string FormatHexOffset(uint32_t off) {
  char buf[24];
  std::snprintf(buf, sizeof(buf), "0x%X", off);
  return buf;
}

[[nodiscard]] std::string TryExtractPrintableAscii(
    std::span<const uint8_t> bytes, size_t max_chars = 48) {
  size_t len = 0;
  while (len < bytes.size() && len < max_chars) {
    const uint8_t b = bytes[len];
    if (b == 0) {
      break;
    }
    if (b < 0x20 && b != '\t') {
      return {};
    }
    if (b >= 0x7F) {
      return {};
    }
    ++len;
  }
  if (len < 4) {
    return {};
  }
  std::string out(reinterpret_cast<const char*>(bytes.data()), len);
  if (len == max_chars) {
    out.append("...");
  }
  return out;
}

struct LoadedAuxModule {
  bool attempted = false;
  bool available = false;
  base::MappedFile file;
  pe::PeImage image;
  pe::PdataTable pdata;
  std::vector<pe::ExportEntry> exports;
};

class ModuleSymbolizer {
 public:
  ModuleSymbolizer(const pe::Minidump& dmp,
                   const AnnotationContext* primary_ctx,
                   std::string_view primary_exe_path,
                   std::string_view fallback_dir)
      : dmp_(dmp),
        primary_ctx_(primary_ctx),
        primary_dir_(ExtractParentDir(primary_exe_path)) {
    if (primary_dir_.empty()) {
      primary_dir_ = std::string(fallback_dir);
    }
    const std::string want_name = AsciiLower(ExtractFileName(primary_exe_path));

    if (primary_ctx_ != nullptr && primary_ctx_->image != nullptr) {
      // Match primary module in dump by exact filename, or by PE timestamp +
      // image size, or fall back to module 0 if filename matches stem.
      for (const auto& mod : dmp_.modules()) {
        if (!want_name.empty() && AsciiLower(mod.short_name) == want_name) {
          primary_mod_ = &mod;
          break;
        }
      }
      if (primary_mod_ == nullptr) {
        for (const auto& mod : dmp_.modules()) {
          if (mod.time_date_stamp == primary_ctx_->image->time_date_stamp() &&
              mod.size_of_image == primary_ctx_->image->size_of_image()) {
            primary_mod_ = &mod;
            break;
          }
        }
      }
      if (primary_mod_ == nullptr && !dmp_.modules().empty() &&
          want_name.empty()) {
        primary_mod_ = &dmp_.modules()[0];
      }
    }
  }

  [[nodiscard]] const pe::MinidumpModule* primary_module() const noexcept {
    return primary_mod_;
  }

  [[nodiscard]] bool IsPrimaryModule(
      const pe::MinidumpModule* mod) const noexcept {
    return mod != nullptr && mod == primary_mod_ && primary_ctx_ != nullptr &&
           primary_ctx_->image != nullptr;
  }

  struct ModulePeView {
    const pe::PeImage* image = nullptr;
    const pe::PdataTable* pdata = nullptr;
    const std::vector<pe::ExportEntry>* exports = nullptr;
    bool is_primary = false;
  };

  [[nodiscard]] ModulePeView GetModulePe(const pe::MinidumpModule* mod) {
    if (mod == nullptr) {
      return {};
    }
    if (IsPrimaryModule(mod)) {
      return ModulePeView{
          .image = primary_ctx_->image,
          .pdata = primary_ctx_->pdata,
          .exports = primary_ctx_->exports,
          .is_primary = true,
      };
    }

    auto& aux = aux_modules_[mod->base_va];
    if (!aux.attempted) {
      aux.attempted = true;
      std::vector<std::string> candidate_paths;
      if (!mod->full_path.empty()) {
        candidate_paths.push_back(mod->full_path);
      }
      if (!primary_dir_.empty() && !mod->short_name.empty()) {
        candidate_paths.push_back(primary_dir_ + "\\" + mod->short_name);
      }
      for (const auto& path : candidate_paths) {
        auto mf = base::MappedFile::Open(path);
        if (!mf.has_value()) {
          continue;
        }
        auto img = pe::PeImage::Parse(mf->bytes());
        if (!img.has_value()) {
          continue;
        }
        // Reject obvious version mismatches if size_of_image differs wildly,
        // unless size matches closely enough for export/pdata symbolization.
        if (mod->size_of_image != 0 &&
            img->size_of_image() != mod->size_of_image) {
          continue;
        }
        aux.file = std::move(*mf);
        aux.image = std::move(*img);
        aux.pdata = pe::PdataTable::Parse(aux.image);
        aux.exports = pe::ParseExports(aux.image);
        aux.available = true;
        break;
      }
    }

    if (!aux.available) {
      return {};
    }
    return ModulePeView{
        .image = &aux.image,
        .pdata = &aux.pdata,
        .exports = &aux.exports,
        .is_primary = false,
    };
  }

  // Populates `module_name`, `module_rva`, `func_begin_rva`, `func_offset`,
  // `symbol`, and `export_offset` for `va`.
  void SymbolizeCodeVa(uint64_t va, CrashStackFrame* frame) {
    frame->instruction_va = va;
    const auto* mod = dmp_.FindModuleByVa(va);
    if (mod == nullptr) {
      frame->module_name = "<unloaded>";
      frame->symbol = base::FormatVa(va);
      return;
    }

    const uint32_t rva = static_cast<uint32_t>(va - mod->base_va);
    frame->module_name =
        mod->short_name.empty() ? mod->full_path : mod->short_name;
    frame->module_rva = rva;

    const auto view = GetModulePe(mod);
    if (view.exports != nullptr && !view.exports->empty()) {
      if (const auto* exp = pe::FindNearestExport(*view.exports, rva);
          exp != nullptr && !exp->name.empty()) {
        const uint32_t delta = rva - exp->rva;
        if (delta < 0x100000U) {
          frame->export_offset =
              delta == 0 ? exp->name
                         : (exp->name + "+" + FormatHexOffset(delta));
        }
      }
    }

    if (view.pdata != nullptr) {
      if (const auto* root = view.pdata->FindRootContaining(rva);
          root != nullptr) {
        frame->func_begin_rva = root->begin_rva;
        frame->func_offset =
            rva >= root->begin_rva ? (rva - root->begin_rva) : 0U;
      }
    }

    if (view.is_primary && primary_ctx_ != nullptr) {
      std::string fn_label;
      const uint32_t fn_rva =
          frame->func_begin_rva != 0 ? frame->func_begin_rva : rva;
      if (primary_ctx_->user_symbols != nullptr) {
        if (const auto it = primary_ctx_->user_symbols->find(fn_rva);
            it != primary_ctx_->user_symbols->end()) {
          fn_label = it->second;
        }
      }
      if (fn_label.empty() && primary_ctx_->vtables != nullptr &&
          frame->func_begin_rva != 0) {
        // Check if this function is a direct VTable slot in primary_ctx.
        for (const auto& vt : *primary_ctx_->vtables) {
          if (vt.slot_count == 0 || vt.slot_count > 512) continue;
          for (uint32_t si = 0; si < vt.slot_count; ++si) {
            const auto slot_va =
                primary_ctx_->image->ReadU64(vt.vtable_rva + si * 8);
            if (!slot_va.has_value()) break;
            if (const auto slot_rva = primary_ctx_->image->VaToRva(*slot_va);
                slot_rva.has_value() && *slot_rva == frame->func_begin_rva) {
              fn_label = vt.name + "::vtable[" + std::to_string(si) + "]";
              break;
            }
          }
          if (!fn_label.empty()) break;
        }
      }
      if (fn_label.empty() && frame->func_begin_rva != 0) {
        fn_label = "sub_" + base::FormatRva(frame->func_begin_rva).substr(2);
      }
      if (!fn_label.empty()) {
        frame->symbol = (rva > fn_rva)
                            ? (fn_label + "+" + FormatHexOffset(rva - fn_rva))
                            : fn_label;
        return;
      }
    }

    if (!frame->export_offset.empty()) {
      frame->symbol = frame->export_offset;
    } else if (frame->func_begin_rva != 0) {
      frame->symbol = "sub_" + base::FormatRva(frame->func_begin_rva).substr(2);
      if (rva > frame->func_begin_rva) {
        frame->symbol += "+" + FormatHexOffset(rva - frame->func_begin_rva);
      }
    } else {
      frame->symbol = frame->module_name + "+" + base::FormatRva(rva);
    }
  }

  [[nodiscard]] std::string AnnotateDataOrCodePointer(uint64_t val) {
    if (val == 0) {
      return "NULL";
    }
    if (const auto* mod = dmp_.FindModuleByVa(val); mod != nullptr) {
      const uint32_t rva = static_cast<uint32_t>(val - mod->base_va);
      const std::string mname =
          mod->short_name.empty() ? mod->full_path : mod->short_name;
      if (IsPrimaryModule(mod)) {
        const std::string ann = AnnotateTargetRva(*primary_ctx_, rva);
        return mname + "+" + base::FormatRva(rva) + " (" + ann + ")";
      }
      CrashStackFrame tmp;
      SymbolizeCodeVa(val, &tmp);
      return mname + "+" + base::FormatRva(rva) + " (" + tmp.symbol + ")";
    }

    // Dereference pointer in minidump memory (detect C++ object vptr -> RTTI
    // class instance, ASCII string, or pointer chain).
    const auto mem = dmp_.ReadMemory(val, 64);
    if (!mem.empty()) {
      if (mem.size() >= 8) {
        uint64_t deref_qword = 0;
        std::memcpy(&deref_qword, mem.data(), 8);
        if (const auto* vmod = dmp_.FindModuleByVa(deref_qword);
            vmod != nullptr && IsPrimaryModule(vmod) &&
            primary_ctx_->vtables != nullptr) {
          const uint32_t vrva =
              static_cast<uint32_t>(deref_qword - vmod->base_va);
          if (const auto* vt = FindVtableByRva(*primary_ctx_->vtables, vrva);
              vt != nullptr) {
            std::string desc = "instance of " + vt->name;
            if (vt->vtable_offset != 0) {
              desc +=
                  " (+0x" + FormatHexOffset(vt->vtable_offset).substr(2) + ")";
            }
            desc += " [vptr=" + base::FormatRva(vrva) + "]";
            return desc;
          }
        }
      }
      if (const std::string ascii = TryExtractPrintableAscii(mem);
          !ascii.empty()) {
        return "\"" + ascii + "\"";
      }
      if (mem.size() >= 8) {
        uint64_t deref_qword = 0;
        std::memcpy(&deref_qword, mem.data(), 8);
        return "*ptr = " + base::FormatVa(deref_qword);
      }
    }
    return {};
  }

 private:
  const pe::Minidump& dmp_;
  const AnnotationContext* primary_ctx_ = nullptr;
  const pe::MinidumpModule* primary_mod_ = nullptr;
  std::string primary_dir_;
  std::unordered_map<uint64_t, LoadedAuxModule> aux_modules_;
};

struct UnwindRegs {
  std::array<uint64_t, 16> gpr{};
  std::array<bool, 16> valid{};
};

[[nodiscard]] UnwindRegs InitUnwindRegs(const pe::MinidumpContextX64& ctx) {
  UnwindRegs r;
  r.gpr = {ctx.rax, ctx.rcx, ctx.rdx, ctx.rbx, ctx.rsp, ctx.rbp,
           ctx.rsi, ctx.rdi, ctx.r8,  ctx.r9,  ctx.r10, ctx.r11,
           ctx.r12, ctx.r13, ctx.r14, ctx.r15};
  r.valid.fill(true);
  return r;
}

// Executes Win64 `.xdata` unwind opcodes for a single frame. Returns true if
// `regs->gpr[4]` (RSP) and `next_rip_out` were successfully unwound.
[[nodiscard]] bool StepX64PdataUnwind(const pe::Minidump& dmp,
                                      const pe::PeImage& img,
                                      const pe::PdataTable& pdata,
                                      uint32_t code_rva, bool is_top_frame,
                                      UnwindRegs* regs,
                                      uint64_t* next_rip_out) {
  const auto* entry = pdata.FindContaining(code_rva);
  if (entry == nullptr || !entry->HasPdata()) {
    if (!is_top_frame || !regs->valid[4]) {
      return false;
    }
    const auto ret = dmp.ReadU64(regs->gpr[4]);
    if (!ret.has_value() || *ret == 0) {
      return false;
    }
    *next_rip_out = *ret;
    regs->gpr[4] += 8;
    return true;
  }

  uint32_t cur_begin = entry->begin_rva;
  uint32_t cur_unwind = entry->unwind_rva;
  bool handled_machframe = false;

  for (int chain_depth = 0; chain_depth < 8; ++chain_depth) {
    if (cur_unwind == 0) {
      return false;
    }
    if ((cur_unwind & 1U) != 0) {
      const uint32_t rf = cur_unwind & ~1U;
      const auto nb = img.ReadU32(rf);
      const auto nu = img.ReadU32(rf + 8U);
      if (!nb.has_value() || !nu.has_value()) {
        return false;
      }
      cur_begin = *nb;
      cur_unwind = *nu;
      continue;
    }

    const auto hdr = img.SliceAtRva(cur_unwind, 4);
    if (hdr.size() < 4) {
      return false;
    }
    const uint8_t flags = static_cast<uint8_t>((hdr[0] >> 3) & 0x1F);
    const uint8_t prolog_size = hdr[1];
    const uint8_t code_count = hdr[2];
    const uint8_t frame_reg = static_cast<uint8_t>(hdr[3] & 0x0F);
    const uint32_t frame_off =
        static_cast<uint32_t>((hdr[3] >> 4) & 0x0F) * 16U;

    const uint32_t off_in_prolog = (chain_depth == 0 && code_rva >= cur_begin &&
                                    (code_rva - cur_begin) < prolog_size)
                                       ? (code_rva - cur_begin)
                                       : prolog_size;

    const auto codes = img.SliceAtRva(cur_unwind + 4U, code_count * 2U);
    if (codes.size() < static_cast<size_t>(code_count) * 2U) {
      return false;
    }

    for (size_t i = 0; i < code_count;) {
      const uint8_t code_off = codes[i * 2];
      const uint8_t op_info = codes[i * 2 + 1];
      const uint8_t op = static_cast<uint8_t>(op_info & 0x0F);
      const uint8_t info = static_cast<uint8_t>((op_info >> 4) & 0x0F);

      size_t slots = 1;
      if (op == kUwopAllocLarge) {
        slots = (info == 0) ? 2 : 3;
      } else if (op == kUwopSaveNonvol || op == kUwopSaveXmm128) {
        slots = 2;
      } else if (op == kUwopSaveNonvolFar || op == kUwopSaveXmm128Far) {
        slots = 3;
      }

      if (code_off <= off_in_prolog) {
        switch (op) {
          case kUwopPushNonvol: {
            const auto saved = dmp.ReadU64(regs->gpr[4]);
            if (info < 16) {
              if (saved.has_value()) {
                regs->gpr[info] = *saved;
                regs->valid[info] = true;
              } else {
                regs->valid[info] = false;
              }
            }
            regs->gpr[4] += 8;
            break;
          }
          case kUwopAllocSmall:
            regs->gpr[4] += (static_cast<uint64_t>(info) + 1ULL) * 8ULL;
            break;
          case kUwopAllocLarge:
            if (info == 0 && (i + 1) * 2 + 1 < codes.size()) {
              uint16_t scaled = 0;
              std::memcpy(&scaled, codes.data() + (i + 1) * 2, 2);
              regs->gpr[4] += static_cast<uint64_t>(scaled) * 8ULL;
            } else if (info == 1 && (i + 2) * 2 + 1 < codes.size()) {
              uint32_t full = 0;
              std::memcpy(&full, codes.data() + (i + 1) * 2, 4);
              regs->gpr[4] += full;
            }
            break;
          case kUwopSetFpreg:
            if (frame_reg > 0 && frame_reg < 16 && regs->valid[frame_reg] &&
                regs->gpr[frame_reg] >= frame_off) {
              regs->gpr[4] = regs->gpr[frame_reg] - frame_off;
            }
            break;
          case kUwopSaveNonvol:
            if (info < 16 && (i + 1) * 2 + 1 < codes.size()) {
              uint16_t scaled = 0;
              std::memcpy(&scaled, codes.data() + (i + 1) * 2, 2);
              const auto saved =
                  dmp.ReadU64(regs->gpr[4] + static_cast<uint64_t>(scaled) * 8);
              if (saved.has_value()) {
                regs->gpr[info] = *saved;
                regs->valid[info] = true;
              }
            }
            break;
          case kUwopSaveNonvolFar:
            if (info < 16 && (i + 2) * 2 + 1 < codes.size()) {
              uint32_t full = 0;
              std::memcpy(&full, codes.data() + (i + 1) * 2, 4);
              const auto saved = dmp.ReadU64(regs->gpr[4] + full);
              if (saved.has_value()) {
                regs->gpr[info] = *saved;
                regs->valid[info] = true;
              }
            }
            break;
          case kUwopPushMachframe: {
            const uint64_t base_sp = regs->gpr[4] + (info == 1 ? 8ULL : 0ULL);
            const auto mach_rip = dmp.ReadU64(base_sp);
            const auto mach_rsp = dmp.ReadU64(base_sp + 24ULL);
            if (!mach_rip.has_value() || !mach_rsp.has_value()) {
              return false;
            }
            *next_rip_out = *mach_rip;
            regs->gpr[4] = *mach_rsp;
            handled_machframe = true;
            break;
          }
          default:
            break;
        }
      }
      i += slots;
    }

    if ((flags & kUnwFlagChaininfo) == 0) {
      break;
    }
    const uint32_t aligned_codes =
        (static_cast<uint32_t>(code_count) + 1U) & ~1U;
    const uint32_t chained_rf = cur_unwind + 4U + aligned_codes * 2U;
    const auto nb = img.ReadU32(chained_rf);
    const auto nu = img.ReadU32(chained_rf + 8U);
    if (!nb.has_value() || !nu.has_value() || *nb == 0) {
      break;
    }
    cur_begin = *nb;
    cur_unwind = *nu;
  }

  if (handled_machframe) {
    return *next_rip_out != 0;
  }

  const auto ret_addr = dmp.ReadU64(regs->gpr[4]);
  if (!ret_addr.has_value() || *ret_addr == 0) {
    return false;
  }
  *next_rip_out = *ret_addr;
  regs->gpr[4] += 8;
  return true;
}

// Verifies whether `return_rva` inside `image` is immediately preceded by a
// plausible x64 `CALL` instruction (direct `E8` or indirect `FF /2`).
[[nodiscard]] bool IsPlausibleReturnSite(const pe::PeImage& image,
                                         uint32_t return_rva) noexcept {
  if (!image.IsExecutableRva(return_rva) || return_rva < 2) {
    return false;
  }
  // 5-byte relative `call rel32`: `E8 xx xx xx xx`.
  if (return_rva >= 5) {
    if (const auto b = image.ReadU8(return_rva - 5);
        b.has_value() && *b == 0xE8U) {
      return true;
    }
  }
  // 6-byte RIP-relative `call qword ptr [rip + disp32]`: `FF 15 xx xx xx xx`.
  if (return_rva >= 6) {
    const auto s = image.SliceAtRva(return_rva - 6, 2);
    if (s.size() == 2 && s[0] == 0xFFU && s[1] == 0x15U) {
      return true;
    }
  }
  // 2..7 byte indirect `call reg / [reg+disp]` (with optional REX prefix).
  for (uint32_t len = 2; len <= 7 && return_rva >= len; ++len) {
    const auto s = image.SliceAtRva(return_rva - len, len);
    if (s.size() < len) continue;
    size_t p = 0;
    if ((s[0] & 0xF0U) == 0x40U) {
      ++p;
    }
    if (p + 1 < s.size() && s[p] == 0xFFU) {
      const uint8_t modrm = s[p + 1];
      const uint8_t reg_field = static_cast<uint8_t>((modrm >> 3) & 0x7U);
      if (reg_field == 2U) {
        return true;
      }
    }
  }
  return false;
}

}  // namespace

CrashReport AnalyzeCrashMinidump(const pe::Minidump& dmp,
                                 const AnnotationContext* primary_ctx,
                                 std::string_view primary_exe_path,
                                 const CrashAnalysisOptions& options) {
  CrashReport report;
  report.total_threads = static_cast<uint32_t>(dmp.threads().size());
  report.total_modules = static_cast<uint32_t>(dmp.modules().size());

  ModuleSymbolizer sym(dmp, primary_ctx, primary_exe_path, options.target_dir);
  if (const auto* pmod = sym.primary_module(); pmod != nullptr) {
    report.primary_module_name =
        pmod->short_name.empty() ? pmod->full_path : pmod->short_name;
    report.primary_module_base = pmod->base_va;
    if (primary_ctx != nullptr && primary_ctx->image != nullptr &&
        pmod->time_date_stamp != 0 &&
        pmod->time_date_stamp != primary_ctx->image->time_date_stamp()) {
      report.primary_timestamp_mismatch = true;
    }
  }

  // 1. Select thread and active CPU CONTEXT.
  pe::MinidumpContextX64 active_ctx;
  const pe::MinidumpThread* selected_thread = nullptr;

  if (options.thread_id.has_value()) {
    selected_thread = dmp.FindThreadById(*options.thread_id);
    if (selected_thread != nullptr) {
      report.thread_id = selected_thread->thread_id;
      active_ctx = selected_thread->context;
    }
  }

  if (dmp.exception().has_value()) {
    const auto& ex = *dmp.exception();
    report.has_exception = true;
    report.exception_code = ex.exception_code;
    report.exception_name = ExceptionCodeName(ex.exception_code);
    report.exception_address = ex.exception_address;
    if (ex.exception_code == 0xC0000005U && ex.num_params >= 2) {
      if (ex.params[0] == 0) {
        report.access_operation = "READ";
      } else if (ex.params[0] == 1) {
        report.access_operation = "WRITE";
      } else if (ex.params[0] == 8) {
        report.access_operation = "EXEC";
      } else {
        report.access_operation = "ACCESS";
      }
      report.access_target_va = ex.params[1];
    }

    if (!options.thread_id.has_value() || *options.thread_id == ex.thread_id) {
      report.thread_id = ex.thread_id;
      selected_thread = dmp.FindThreadById(ex.thread_id);
      if (ex.context.valid) {
        active_ctx = ex.context;
      } else if (selected_thread != nullptr) {
        active_ctx = selected_thread->context;
      }
    }
  }

  if (!active_ctx.valid && selected_thread == nullptr &&
      !dmp.threads().empty()) {
    selected_thread = &dmp.threads()[0];
    report.thread_id = selected_thread->thread_id;
    active_ctx = selected_thread->context;
  }

  if (!active_ctx.valid) {
    return report;
  }

  // 2. Symbolize faulting RIP.
  {
    CrashStackFrame top;
    sym.SymbolizeCodeVa(active_ctx.rip, &top);
    report.fault_location =
        top.module_name + "+" + base::FormatRva(top.module_rva);
    if (!top.symbol.empty() && top.symbol != report.fault_location) {
      report.fault_location += " (" + top.symbol + ")";
    }
  }

  // 3. Populate GPRs with smart pointer/RTTI/string annotations, plus XMM0..5.
  report.eflags = active_ctx.eflags;
  const std::pair<const char*, uint64_t> gprs[] = {
      {"rip", active_ctx.rip}, {"rsp", active_ctx.rsp}, {"rbp", active_ctx.rbp},
      {"rax", active_ctx.rax}, {"rbx", active_ctx.rbx}, {"rcx", active_ctx.rcx},
      {"rdx", active_ctx.rdx}, {"rsi", active_ctx.rsi}, {"rdi", active_ctx.rdi},
      {"r8", active_ctx.r8},   {"r9", active_ctx.r9},   {"r10", active_ctx.r10},
      {"r11", active_ctx.r11}, {"r12", active_ctx.r12}, {"r13", active_ctx.r13},
      {"r14", active_ctx.r14}, {"r15", active_ctx.r15},
  };
  report.registers.reserve(17);
  for (const auto& [rname, rval] : gprs) {
    report.registers.push_back(CrashRegisterInfo{
        .name = rname,
        .value = rval,
        .annotation = sym.AnnotateDataOrCodePointer(rval),
    });
  }

  if (active_ctx.has_xmm) {
    report.xmm_registers.reserve(6);
    for (int xi = 0; xi < 6; ++xi) {
      CrashXmmInfo xinfo;
      xinfo.name = "xmm" + std::to_string(xi);
      xinfo.low = active_ctx.xmm[xi].low;
      xinfo.high = active_ctx.xmm[xi].high;
      const uint32_t low32 = static_cast<uint32_t>(xinfo.low & 0xFFFFFFFFULL);
      std::memcpy(&xinfo.f32_0, &low32, sizeof(float));
      std::memcpy(&xinfo.f64_0, &xinfo.low, sizeof(double));
      report.xmm_registers.push_back(std::move(xinfo));
    }
  }

  // 4. Disassemble around faulting RIP (preferring live minidump code bytes so
  // inline hooks are visible, falling back to on-disk PE section bytes).
  {
    const auto* rip_mod = dmp.FindModuleByVa(active_ctx.rip);
    const auto view = sym.GetModulePe(rip_mod);
    uint64_t decode_va = active_ctx.rip;
    uint32_t decode_rva =
        rip_mod != nullptr
            ? static_cast<uint32_t>(active_ctx.rip - rip_mod->base_va)
            : 0U;

    // If inside a known `.pdata` function and within 64 bytes of function or
    // chunk start, start decoding from chunk start for exact instruction sync!
    if (rip_mod != nullptr && view.pdata != nullptr) {
      if (const auto* chunk = view.pdata->FindContaining(decode_rva);
          chunk != nullptr && decode_rva >= chunk->begin_rva &&
          (decode_rva - chunk->begin_rva) <= 96U) {
        decode_va = rip_mod->base_va + chunk->begin_rva;
        decode_rva = chunk->begin_rva;
      }
    }

    std::span<const uint8_t> code_bytes = dmp.ReadMemory(decode_va, 192);
    if (code_bytes.empty() && view.image != nullptr) {
      code_bytes = view.image->SliceAtRva(decode_rva, 192);
    }

    if (!code_bytes.empty()) {
      ZydisDecoder decoder;
      ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64,
                       ZYDIS_STACK_WIDTH_64);
      ZydisFormatter formatter;
      ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL);
      ZydisFormatterSetProperty(&formatter, ZYDIS_FORMATTER_PROP_HEX_UPPERCASE,
                                ZYAN_TRUE);

      ZydisDecodedInstruction insn;
      ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
      char text_buf[256];

      struct RawLine {
        CrashDisasmLine line;
      };
      std::vector<CrashDisasmLine> decoded;
      size_t off = 0;
      size_t fault_idx = 0;
      bool saw_fault = false;

      while (off < code_bytes.size() && decoded.size() < 64) {
        const uint64_t cur_va = decode_va + off;
        const uint32_t cur_rva =
            rip_mod != nullptr
                ? static_cast<uint32_t>(cur_va - rip_mod->base_va)
                : 0U;
        if (!ZYAN_SUCCESS(
                ZydisDecoderDecodeFull(&decoder, code_bytes.data() + off,
                                       code_bytes.size() - off, &insn, ops))) {
          break;
        }
        if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(
                &formatter, &insn, ops, insn.operand_count_visible, text_buf,
                sizeof(text_buf), cur_va, ZYAN_NULL))) {
          text_buf[0] = '\0';
        }

        CrashDisasmLine dl;
        dl.va = cur_va;
        dl.rva = cur_rva;
        dl.is_fault_ip = (cur_va == active_ctx.rip);
        dl.bytes_hex =
            base::FormatHexBytes(code_bytes.subspan(off, insn.length));
        dl.text = text_buf;

        if (view.is_primary && primary_ctx != nullptr &&
            (insn.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0) {
          for (ZyanU8 oi = 0; oi < insn.operand_count_visible; ++oi) {
            const auto& op = ops[oi];
            if ((op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                 op.imm.is_relative) ||
                (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                 op.mem.base == ZYDIS_REGISTER_RIP)) {
              ZyanU64 target_va = 0;
              if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op, cur_va,
                                                        &target_va)) &&
                  target_va >= rip_mod->base_va &&
                  (target_va - rip_mod->base_va) < rip_mod->size_of_image) {
                const uint32_t trva =
                    static_cast<uint32_t>(target_va - rip_mod->base_va);
                dl.comment = AnnotateTargetRva(*primary_ctx, trva);
                break;
              }
            }
          }
        }

        if (dl.is_fault_ip) {
          saw_fault = true;
          fault_idx = decoded.size();
        }
        decoded.push_back(std::move(dl));
        off += insn.length;
        if (saw_fault && decoded.size() >= fault_idx + options.disasm_insns) {
          break;
        }
      }

      const size_t start_idx =
          (saw_fault && fault_idx > 3) ? (fault_idx - 3) : 0;
      const size_t end_idx =
          std::min(decoded.size(), start_idx + options.disasm_insns);
      for (size_t i = start_idx; i < end_idx; ++i) {
        report.disasm.push_back(std::move(decoded[i]));
      }
    }
  }

  // 5. Raw stack top preview (first 8 qwords at RSP).
  report.stack_preview_base_va = active_ctx.rsp;
  for (size_t qi = 0; qi < 8; ++qi) {
    const auto q = dmp.ReadU64(active_ctx.rsp + qi * 8ULL);
    if (!q.has_value()) {
      break;
    }
    report.stack_preview_qwords.push_back(*q);
  }

  // 6. Hybrid `.pdata` stack unwinding + verified return-address stack scan.
  UnwindRegs uregs = InitUnwindRegs(active_ctx);
  uint64_t cur_rip = active_ctx.rip;
  bool next_is_exact = true;

  while (report.frames.size() < options.max_frames) {
    CrashStackFrame frame;
    frame.index = static_cast<uint32_t>(report.frames.size());
    frame.exact_unwind = next_is_exact;
    frame.stack_ptr_va = uregs.gpr[4];
    sym.SymbolizeCodeVa(cur_rip, &frame);
    report.frames.push_back(std::move(frame));

    if (report.frames.size() >= options.max_frames) {
      break;
    }

    const auto* mod = dmp.FindModuleByVa(cur_rip);
    const uint64_t prev_rsp = uregs.gpr[4];
    const UnwindRegs saved_uregs = uregs;
    uint64_t next_rip = 0;

    // For frames > 0, `cur_rip` is a return address pointing right AFTER the
    // `call` instruction; subtract 1 byte so `.pdata` lookup stays inside the
    // calling function even when `call` was the very last instruction of a
    // noreturn block.
    const uint64_t lookup_va =
        (report.frames.size() > 1 && cur_rip > 0) ? (cur_rip - 1ULL) : cur_rip;
    const auto* lookup_mod = dmp.FindModuleByVa(lookup_va);
    const auto lookup_view = sym.GetModulePe(lookup_mod);

    bool unwound = false;
    if (lookup_mod != nullptr && lookup_view.image != nullptr &&
        lookup_view.pdata != nullptr) {
      const uint32_t lookup_rva =
          static_cast<uint32_t>(lookup_va - lookup_mod->base_va);
      unwound = StepX64PdataUnwind(
          dmp, *lookup_view.image, *lookup_view.pdata, lookup_rva,
          /*is_top_frame=*/report.frames.size() == 1, &uregs, &next_rip);
    } else if (report.frames.size() == 1 && mod == nullptr) {
      // Frame 0 jumped to NULL or a heap trampoline: `[rsp]` holds the caller's
      // return address directly!
      if (const auto ret = dmp.ReadU64(uregs.gpr[4]);
          ret.has_value() && dmp.FindModuleByVa(*ret) != nullptr) {
        next_rip = *ret;
        uregs.gpr[4] += 8;
        unwound = true;
      }
    }

    if (unwound && next_rip != 0 && uregs.gpr[4] >= prev_rsp) {
      cur_rip = next_rip;
      next_is_exact = true;
      continue;
    }
    uregs = saved_uregs;

    // Fallback: scan upward on the thread stack for the next plausible return
    // address, then resume exact `.pdata` unwinding from that slot!
    uint64_t scan_sp = (prev_rsp + 7ULL) & ~7ULL;
    bool found_scan_frame = false;
    for (size_t step = 0; step < 384; ++step, scan_sp += 8ULL) {
      const auto cand_opt = dmp.ReadU64(scan_sp);
      if (!cand_opt.has_value()) {
        break;
      }
      const uint64_t cand = *cand_opt;
      const auto* cmod = dmp.FindModuleByVa(cand);
      if (cmod == nullptr) {
        continue;
      }
      const uint32_t crva = static_cast<uint32_t>(cand - cmod->base_va);
      const auto cview = sym.GetModulePe(cmod);
      if (cview.image != nullptr) {
        if (!IsPlausibleReturnSite(*cview.image, crva)) {
          continue;
        }
      } else if (crva < 0x1000U) {
        continue;
      }

      cur_rip = cand;
      uregs.gpr[4] = scan_sp + 8ULL;
      // Invalidate non-RSP GPRs across an un-unwound gap so stale RBP is not
      // trusted by subsequent `UWOP_SET_FPREG` frames.
      for (size_t r = 0; r < 16; ++r) {
        if (r != 4) {
          uregs.valid[r] = false;
        }
      }
      next_is_exact = false;
      found_scan_frame = true;
      break;
    }

    if (!found_scan_frame) {
      break;
    }
  }

  return report;
}

}  // namespace reclidra::analysis

#include "reclidra/pe/minidump.h"

#include <algorithm>
#include <cstring>

namespace reclidra::pe {
namespace {

constexpr uint32_t kMdmpMagic = 0x504D444DU;  // "MDMP"
constexpr uint32_t kRsdsMagic = 0x53445352U;  // "RSDS"

constexpr uint32_t kStreamThreadList = 3;
constexpr uint32_t kStreamModuleList = 4;
constexpr uint32_t kStreamMemoryList = 5;
constexpr uint32_t kStreamException = 6;
constexpr uint32_t kStreamSystemInfo = 7;
constexpr uint32_t kStreamMemory64List = 9;

constexpr uint16_t kProcessorArchAmd64 = 9;

template <typename T>
[[nodiscard]] std::optional<T> ReadLe(std::span<const uint8_t> data,
                                      size_t offset) noexcept {
  if (offset > data.size() || sizeof(T) > data.size() - offset) {
    return std::nullopt;
  }
  T val{};
  std::memcpy(&val, data.data() + offset, sizeof(T));
  return val;
}

void AppendUtf8Codepoint(std::string* out, uint32_t cp) {
  if (cp <= 0x7FU) {
    out->push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FFU) {
    out->push_back(static_cast<char>(0xC0U | ((cp >> 6) & 0x1FU)));
    out->push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp <= 0xFFFFU) {
    out->push_back(static_cast<char>(0xE0U | ((cp >> 12) & 0x0FU)));
    out->push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
    out->push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else {
    out->push_back(static_cast<char>(0xF0U | ((cp >> 18) & 0x07U)));
    out->push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
    out->push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
    out->push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  }
}

[[nodiscard]] std::string ReadMinidumpString(std::span<const uint8_t> raw,
                                             uint32_t rva) {
  const auto byte_len = ReadLe<uint32_t>(raw, rva);
  if (!byte_len.has_value() || *byte_len == 0) {
    return {};
  }
  const size_t start = static_cast<size_t>(rva) + 4U;
  if (start >= raw.size()) {
    return {};
  }
  const size_t avail = std::min<size_t>(*byte_len, raw.size() - start);
  const size_t u16_count = std::min<size_t>(avail / 2U, 4096U);

  std::string out;
  out.reserve(u16_count);
  for (size_t i = 0; i < u16_count; ++i) {
    const uint16_t w0 = ReadLe<uint16_t>(raw, start + i * 2U).value_or(0);
    if (w0 == 0) {
      break;
    }
    if (w0 >= 0xD800U && w0 <= 0xDBFFU && i + 1 < u16_count) {
      const uint16_t w1 =
          ReadLe<uint16_t>(raw, start + (i + 1) * 2U).value_or(0);
      if (w1 >= 0xDC00U && w1 <= 0xDFFFU) {
        const uint32_t cp =
            0x10000U + (((static_cast<uint32_t>(w0) - 0xD800U) << 10) |
                        (static_cast<uint32_t>(w1) - 0xDC00U));
        AppendUtf8Codepoint(&out, cp);
        ++i;
        continue;
      }
    }
    AppendUtf8Codepoint(&out, w0);
  }
  return out;
}

[[nodiscard]] std::string ExtractShortModuleName(std::string_view full_path) {
  const size_t slash1 = full_path.find_last_of('\\');
  const size_t slash2 = full_path.find_last_of('/');
  size_t pos = 0;
  if (slash1 != std::string_view::npos && slash2 != std::string_view::npos) {
    pos = std::max(slash1, slash2) + 1;
  } else if (slash1 != std::string_view::npos) {
    pos = slash1 + 1;
  } else if (slash2 != std::string_view::npos) {
    pos = slash2 + 1;
  }
  return std::string(full_path.substr(pos));
}

[[nodiscard]] MinidumpContextX64 ParseContextX64(std::span<const uint8_t> raw,
                                                 uint32_t rva,
                                                 uint32_t data_size) noexcept {
  MinidumpContextX64 ctx;
  if (rva == 0 || data_size < 0x100U || rva > raw.size() ||
      data_size > raw.size() - rva) {
    return ctx;
  }
  const auto buf = raw.subspan(rva, data_size);
  ctx.valid = true;
  ctx.context_flags = ReadLe<uint32_t>(buf, 0x30).value_or(0);
  ctx.mx_csr = ReadLe<uint32_t>(buf, 0x34).value_or(0);
  ctx.eflags = ReadLe<uint32_t>(buf, 0x44).value_or(0);
  ctx.rax = ReadLe<uint64_t>(buf, 0x78).value_or(0);
  ctx.rcx = ReadLe<uint64_t>(buf, 0x80).value_or(0);
  ctx.rdx = ReadLe<uint64_t>(buf, 0x88).value_or(0);
  ctx.rbx = ReadLe<uint64_t>(buf, 0x90).value_or(0);
  ctx.rsp = ReadLe<uint64_t>(buf, 0x98).value_or(0);
  ctx.rbp = ReadLe<uint64_t>(buf, 0xA0).value_or(0);
  ctx.rsi = ReadLe<uint64_t>(buf, 0xA8).value_or(0);
  ctx.rdi = ReadLe<uint64_t>(buf, 0xB0).value_or(0);
  ctx.r8 = ReadLe<uint64_t>(buf, 0xB8).value_or(0);
  ctx.r9 = ReadLe<uint64_t>(buf, 0xC0).value_or(0);
  ctx.r10 = ReadLe<uint64_t>(buf, 0xC8).value_or(0);
  ctx.r11 = ReadLe<uint64_t>(buf, 0xD0).value_or(0);
  ctx.r12 = ReadLe<uint64_t>(buf, 0xD8).value_or(0);
  ctx.r13 = ReadLe<uint64_t>(buf, 0xE0).value_or(0);
  ctx.r14 = ReadLe<uint64_t>(buf, 0xE8).value_or(0);
  ctx.r15 = ReadLe<uint64_t>(buf, 0xF0).value_or(0);
  ctx.rip = ReadLe<uint64_t>(buf, 0xF8).value_or(0);

  if (buf.size() >= 0x2A0U) {
    ctx.has_xmm = true;
    for (size_t i = 0; i < 16; ++i) {
      ctx.xmm[i].low = ReadLe<uint64_t>(buf, 0x1A0U + i * 16U).value_or(0);
      ctx.xmm[i].high = ReadLe<uint64_t>(buf, 0x1A8U + i * 16U).value_or(0);
    }
  }
  return ctx;
}

}  // namespace

bool IsMinidumpBytes(std::span<const uint8_t> prefix) noexcept {
  const auto sig = ReadLe<uint32_t>(prefix, 0);
  return sig.has_value() && *sig == kMdmpMagic;
}

std::optional<Minidump> Minidump::Parse(std::span<const uint8_t> raw_bytes,
                                        std::string* error_out) {
  auto fail = [&](std::string msg) -> std::optional<Minidump> {
    if (error_out != nullptr) {
      *error_out = std::move(msg);
    }
    return std::nullopt;
  };

  if (raw_bytes.size() < 32) {
    return fail("File is too small to be a Windows minidump (.dmp).");
  }
  const auto magic = ReadLe<uint32_t>(raw_bytes, 0);
  if (!magic.has_value() || *magic != kMdmpMagic) {
    return fail("Missing MDMP minidump header signature.");
  }

  const uint32_t num_streams = ReadLe<uint32_t>(raw_bytes, 8).value_or(0);
  const uint32_t dir_rva = ReadLe<uint32_t>(raw_bytes, 12).value_or(0);
  if (num_streams > 65536U || dir_rva >= raw_bytes.size()) {
    return fail("Corrupt minidump stream directory.");
  }

  Minidump dmp;
  dmp.raw_ = raw_bytes;
  dmp.time_date_stamp_ = ReadLe<uint32_t>(raw_bytes, 20).value_or(0);
  dmp.flags_ = ReadLe<uint64_t>(raw_bytes, 24).value_or(0);
  dmp.processor_arch_ = kProcessorArchAmd64;

  for (uint32_t si = 0; si < num_streams; ++si) {
    const size_t doff = static_cast<size_t>(dir_rva) + si * 12U;
    const auto stype = ReadLe<uint32_t>(raw_bytes, doff + 0);
    const auto ssize = ReadLe<uint32_t>(raw_bytes, doff + 4);
    const auto srva = ReadLe<uint32_t>(raw_bytes, doff + 8);
    if (!stype.has_value() || !ssize.has_value() || !srva.has_value()) {
      break;
    }
    if (*ssize == 0 || *srva > raw_bytes.size() ||
        *ssize > raw_bytes.size() - *srva) {
      continue;
    }

    if (*stype == kStreamSystemInfo && *ssize >= 24U) {
      dmp.processor_arch_ = ReadLe<uint16_t>(raw_bytes, *srva).value_or(9);
      if (dmp.processor_arch_ != kProcessorArchAmd64) {
        return fail("Only x64 (AMD64) minidumps are supported.");
      }
    } else if (*stype == kStreamException && *ssize >= 168U) {
      MinidumpException ex;
      ex.thread_id = ReadLe<uint32_t>(raw_bytes, *srva + 0).value_or(0);
      ex.exception_code = ReadLe<uint32_t>(raw_bytes, *srva + 8).value_or(0);
      ex.exception_flags = ReadLe<uint32_t>(raw_bytes, *srva + 12).value_or(0);
      ex.exception_address =
          ReadLe<uint64_t>(raw_bytes, *srva + 24).value_or(0);
      ex.num_params = std::min<uint32_t>(
          ReadLe<uint32_t>(raw_bytes, *srva + 32).value_or(0), 15U);
      for (uint32_t pi = 0; pi < 15U; ++pi) {
        ex.params[pi] =
            ReadLe<uint64_t>(raw_bytes, *srva + 40U + pi * 8U).value_or(0);
      }
      const uint32_t ctx_size =
          ReadLe<uint32_t>(raw_bytes, *srva + 160).value_or(0);
      const uint32_t ctx_rva =
          ReadLe<uint32_t>(raw_bytes, *srva + 164).value_or(0);
      ex.context = ParseContextX64(raw_bytes, ctx_rva, ctx_size);
      dmp.exception_ = ex;
    } else if (*stype == kStreamThreadList && *ssize >= 4U) {
      const uint32_t count = std::min<uint32_t>(
          ReadLe<uint32_t>(raw_bytes, *srva).value_or(0), 4096U);
      dmp.threads_.reserve(count);
      for (uint32_t ti = 0; ti < count; ++ti) {
        const size_t toff = static_cast<size_t>(*srva) + 4U + ti * 48U;
        if (toff + 48U > static_cast<size_t>(*srva) + *ssize) {
          break;
        }
        MinidumpThread th;
        th.thread_id = ReadLe<uint32_t>(raw_bytes, toff + 0).value_or(0);
        th.teb_va = ReadLe<uint64_t>(raw_bytes, toff + 16).value_or(0);
        th.stack_start_va = ReadLe<uint64_t>(raw_bytes, toff + 24).value_or(0);
        const uint32_t st_size =
            ReadLe<uint32_t>(raw_bytes, toff + 32).value_or(0);
        const uint32_t st_rva =
            ReadLe<uint32_t>(raw_bytes, toff + 36).value_or(0);
        th.stack_size = st_size;
        if (st_size > 0 && st_rva <= raw_bytes.size() &&
            st_size <= raw_bytes.size() - st_rva) {
          dmp.memory_ranges_.push_back(MinidumpMemoryRange{
              .start_va = th.stack_start_va,
              .size = st_size,
              .file_offset = st_rva,
          });
        }
        const uint32_t ctx_size =
            ReadLe<uint32_t>(raw_bytes, toff + 40).value_or(0);
        const uint32_t ctx_rva =
            ReadLe<uint32_t>(raw_bytes, toff + 44).value_or(0);
        th.context = ParseContextX64(raw_bytes, ctx_rva, ctx_size);
        dmp.threads_.push_back(std::move(th));
      }
    } else if (*stype == kStreamModuleList && *ssize >= 4U) {
      const uint32_t count = std::min<uint32_t>(
          ReadLe<uint32_t>(raw_bytes, *srva).value_or(0), 4096U);
      dmp.modules_.reserve(count);
      for (uint32_t mi = 0; mi < count; ++mi) {
        const size_t moff = static_cast<size_t>(*srva) + 4U + mi * 108U;
        if (moff + 108U > static_cast<size_t>(*srva) + *ssize) {
          break;
        }
        MinidumpModule mod;
        mod.base_va = ReadLe<uint64_t>(raw_bytes, moff + 0).value_or(0);
        mod.size_of_image = ReadLe<uint32_t>(raw_bytes, moff + 8).value_or(0);
        mod.checksum = ReadLe<uint32_t>(raw_bytes, moff + 12).value_or(0);
        mod.time_date_stamp =
            ReadLe<uint32_t>(raw_bytes, moff + 16).value_or(0);
        const uint32_t name_rva =
            ReadLe<uint32_t>(raw_bytes, moff + 20).value_or(0);
        mod.full_path = ReadMinidumpString(raw_bytes, name_rva);
        mod.short_name = ExtractShortModuleName(mod.full_path);

        const uint32_t cv_size =
            ReadLe<uint32_t>(raw_bytes, moff + 76).value_or(0);
        const uint32_t cv_rva =
            ReadLe<uint32_t>(raw_bytes, moff + 80).value_or(0);
        if (cv_size >= 25U && cv_rva <= raw_bytes.size() &&
            cv_size <= raw_bytes.size() - cv_rva &&
            ReadLe<uint32_t>(raw_bytes, cv_rva).value_or(0) == kRsdsMagic) {
          size_t plen = 0;
          while (24U + plen < cv_size && raw_bytes[cv_rva + 24U + plen] != 0) {
            ++plen;
          }
          mod.pdb_path.assign(
              reinterpret_cast<const char*>(raw_bytes.data() + cv_rva + 24U),
              plen);
        }
        dmp.modules_.push_back(std::move(mod));
      }
    } else if (*stype == kStreamMemoryList && *ssize >= 4U) {
      const uint32_t count = std::min<uint32_t>(
          ReadLe<uint32_t>(raw_bytes, *srva).value_or(0), 1000000U);
      for (uint32_t ri = 0; ri < count; ++ri) {
        const size_t roff = static_cast<size_t>(*srva) + 4U + ri * 16U;
        if (roff + 16U > static_cast<size_t>(*srva) + *ssize) {
          break;
        }
        const uint64_t va = ReadLe<uint64_t>(raw_bytes, roff + 0).value_or(0);
        const uint32_t msize =
            ReadLe<uint32_t>(raw_bytes, roff + 8).value_or(0);
        const uint32_t mrva =
            ReadLe<uint32_t>(raw_bytes, roff + 12).value_or(0);
        if (msize > 0 && mrva <= raw_bytes.size() &&
            msize <= raw_bytes.size() - mrva) {
          dmp.memory_ranges_.push_back(MinidumpMemoryRange{
              .start_va = va,
              .size = msize,
              .file_offset = mrva,
          });
        }
      }
    } else if (*stype == kStreamMemory64List && *ssize >= 16U) {
      const uint64_t count = std::min<uint64_t>(
          ReadLe<uint64_t>(raw_bytes, *srva + 0).value_or(0), 2000000ULL);
      uint64_t cur_file_off =
          ReadLe<uint64_t>(raw_bytes, *srva + 8).value_or(0);
      for (uint64_t ri = 0; ri < count; ++ri) {
        const size_t roff =
            static_cast<size_t>(*srva) + 16U + static_cast<size_t>(ri) * 16U;
        if (roff + 16U > static_cast<size_t>(*srva) + *ssize) {
          break;
        }
        const uint64_t va = ReadLe<uint64_t>(raw_bytes, roff + 0).value_or(0);
        const uint64_t msize =
            ReadLe<uint64_t>(raw_bytes, roff + 8).value_or(0);
        if (msize > 0 && cur_file_off <= raw_bytes.size() &&
            msize <= raw_bytes.size() - cur_file_off) {
          dmp.memory_ranges_.push_back(MinidumpMemoryRange{
              .start_va = va,
              .size = msize,
              .file_offset = static_cast<size_t>(cur_file_off),
          });
        }
        cur_file_off += msize;
      }
    }
  }

  std::sort(dmp.memory_ranges_.begin(), dmp.memory_ranges_.end(),
            [](const MinidumpMemoryRange& a, const MinidumpMemoryRange& b) {
              if (a.start_va != b.start_va) {
                return a.start_va < b.start_va;
              }
              return a.size > b.size;
            });

  return dmp;
}

const MinidumpModule* Minidump::FindModuleByVa(uint64_t va) const noexcept {
  for (const auto& mod : modules_) {
    if (va >= mod.base_va && (va - mod.base_va) < mod.size_of_image) {
      return &mod;
    }
  }
  return nullptr;
}

const MinidumpThread* Minidump::FindThreadById(
    uint32_t thread_id) const noexcept {
  for (const auto& th : threads_) {
    if (th.thread_id == thread_id) {
      return &th;
    }
  }
  return nullptr;
}

std::span<const uint8_t> Minidump::ReadMemory(uint64_t va,
                                              size_t max_len) const noexcept {
  if (max_len == 0 || memory_ranges_.empty()) {
    return {};
  }
  // Binary search up to the last range with `start_va <= va`, then scan back
  // briefly in case an enclosing larger range starts earlier.
  auto it = std::upper_bound(memory_ranges_.begin(), memory_ranges_.end(), va,
                             [](uint64_t addr, const MinidumpMemoryRange& r) {
                               return addr < r.start_va;
                             });
  for (int steps = 0; it != memory_ranges_.begin() && steps < 8; ++steps) {
    --it;
    if (va >= it->start_va && (va - it->start_va) < it->size) {
      const size_t delta = static_cast<size_t>(va - it->start_va);
      const size_t avail = static_cast<size_t>(it->size) - delta;
      const size_t len = std::min(max_len, avail);
      if (it->file_offset + delta + len <= raw_.size()) {
        return raw_.subspan(it->file_offset + delta, len);
      }
    }
  }
  return {};
}

std::optional<uint64_t> Minidump::ReadU64(uint64_t va) const noexcept {
  const auto s = ReadMemory(va, 8);
  if (s.size() < 8) {
    return std::nullopt;
  }
  return ReadLe<uint64_t>(s, 0);
}

std::optional<uint32_t> Minidump::ReadU32(uint64_t va) const noexcept {
  const auto s = ReadMemory(va, 4);
  if (s.size() < 4) {
    return std::nullopt;
  }
  return ReadLe<uint32_t>(s, 0);
}

}  // namespace reclidra::pe

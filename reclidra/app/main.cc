#include <iostream>
#include <optional>
#include <string>

#include "reclidra/base/mapped_file.h"
#include "reclidra/cli/args.h"
#include "reclidra/cli/commands.h"
#include "reclidra/cli/mcp_server.h"
#include "reclidra/cli/shell.h"
#include "reclidra/pe/minidump.h"

int main(int argc, char** argv) {
  std::string parse_err;
  auto parsed = reclidra::cli::ParseCliArgs(argc, argv, &parse_err);
  if (!parsed.has_value()) {
    std::cerr << "error: " << parse_err << "\n\n" << reclidra::cli::UsageText();
    return 1;
  }

  if (parsed->help || parsed->command == "help") {
    std::cout << reclidra::cli::UsageText();
    return 0;
  }

  // Allow `reclidra crash <minidump.dmp> [target_exe]` in addition to the
  // standard `reclidra crash <target_exe> <minidump.dmp>` form.
  if (parsed->command == "crash") {
    if (const auto pfx = reclidra::base::ReadFilePrefix(parsed->target_exe, 4);
        pfx.has_value() && reclidra::pe::IsMinidumpBytes(*pfx)) {
      const std::string dmp_path = parsed->target_exe;
      if (!parsed->positional.empty()) {
        parsed->target_exe = parsed->positional[0];
        parsed->positional[0] = dmp_path;
      } else {
        parsed->target_exe.clear();
        parsed->positional.push_back(dmp_path);
        if (const auto mf = reclidra::base::MappedFile::Open(dmp_path);
            mf.has_value()) {
          if (const auto dmp = reclidra::pe::Minidump::Parse(mf->bytes());
              dmp.has_value() && !dmp->modules().empty()) {
            const std::string& main_mod = dmp->modules()[0].full_path;
            if (!main_mod.empty() &&
                reclidra::base::QueryFileFingerprint(main_mod).has_value()) {
              parsed->target_exe = main_mod;
            }
          }
        }
      }

      if (parsed->target_exe.empty()) {
        auto targetless = reclidra::cli::Session::CreateTargetless();
        return reclidra::cli::ExecuteCommand(targetless, *parsed, std::cout,
                                             std::cerr);
      }
    }
  }

  std::string open_err;
  auto session = reclidra::cli::Session::Open(parsed->target_exe, &open_err);
  if (!session.has_value()) {
    std::cerr << "error: " << open_err << "\n";
    return 1;
  }

  if (parsed->command == "shell") {
    return reclidra::cli::RunShell(*session, *parsed, std::cin, std::cout,
                                   std::cerr);
  }
  if (parsed->command == "mcp") {
    return reclidra::cli::RunMcpServer(*session, *parsed, std::cin, std::cout,
                                       std::cerr);
  }

  return reclidra::cli::ExecuteCommand(*session, *parsed, std::cout, std::cerr);
}

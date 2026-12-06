#pragma once

#include <array>
#include <cstdint>
#include <functional>

#include "bionic_syscall_resolver.hpp"

// A failed rollback must never be reported as an ordinary bootstrap rejection.
bool init_agent_rollback_failed();

// Verify resident branches and the remaining unmodified libc wrapper bytes.
bool verify_existing_init_agent_hooks(int pid, const ElfParser::ElfImage& libc,
                                      const BionicSyscall::Targets& targets,
                                      const std::array<uintptr_t, 2>& replacements,
                                      uintptr_t execveat_replacement);

// The main thread must already be ptrace-stopped. All symbol resolution and
// library initialization must finish before this function freezes its peers.
bool install_init_agent_hooks(int pid, const BionicSyscall::Targets& targets,
                              const std::array<uintptr_t, 2>& replacements,
                              uintptr_t execveat_replacement, uintptr_t interrupted_pc,
                              const std::function<bool()>& revalidate);

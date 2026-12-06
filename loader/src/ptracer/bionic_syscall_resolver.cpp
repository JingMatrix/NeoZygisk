#include "bionic_syscall_resolver.hpp"

#include <elf.h>

#include <algorithm>
#include <array>
#include <cstring>

#include "arm32_bionic_syscall.hpp"
#include "arm64_bionic_syscall.hpp"
#include "x86_64_bionic_syscall.hpp"
#include "x86_bionic_syscall.hpp"

namespace BionicSyscall {
namespace {
uint32_t word(const unsigned char* code) {
    uint32_t result;
    memcpy(&result, code, sizeof(result));
    return result;
}

}  // namespace

const char* sourceName(Source source) {
    switch (source) {
    case Source::PublicSymbol:
        return "public symbol";
    case Source::HiddenSymbol:
        return "hidden symbol";
    case Source::ExecutableSegment:
        return "executable PT_LOAD";
    }
    return "unknown";
}

bool Resolver::isSyscall(uintptr_t address, size_t size, int number) const {
    if (!address || !size) return false;
    std::array<unsigned char, 128> code{};
    const size_t count = std::min(size, code.size());
    if (!image_.readExecutable(address, code.data(), count)) return false;
    switch (image_.machine()) {
    case EM_AARCH64: {
        // errno_target() already validates the complete old/new syscall body.
        const auto handler = arm64_bionic_syscall::errno_target(code.data(), count, address,
                                                                static_cast<unsigned>(number));
        return count == size && handler && image_.containsExecutable(*handler, 4);
    }
    case EM_ARM: {
        const bool valid =
            number == 387 ? arm32_bionic_syscall::matches_execveat(code.data(), count, number)
                          : arm32_bionic_syscall::matches_a32_complete(code.data(), count, number);
        if (count != size || !valid) return false;
        // A32 B imm24 is relative to its instruction address plus eight.
        const uint32_t branch = word(code.data() + size - 4);
        const int32_t delta = static_cast<int32_t>(branch << 8) >> 6;
        const auto handler = static_cast<uintptr_t>(
            static_cast<uint32_t>(address + size + 4 + static_cast<uint32_t>(delta)));
        return image_.containsExecutable(handler, 1);
    }
    case EM_386:
        return x86_bionic_syscall::matches(code.data(), count, number);
    case EM_X86_64: {
        const auto length = x86_64_bionic_syscall::length(code.data(), count, number);
        if (!length || *length != size) return false;
        // Old: CALL rel32; RET. New: JMP rel32 or rel8. The instruction
        // matcher above fixes their actual boundaries before decoding the
        // displacement, so an E9 byte inside a CALL offset is not an opcode.
        const bool errno_call = code[*length - 6] == 0xe8 && code[*length - 1] == 0xc3;
        const bool near_jump = !errno_call && code[*length - 5] == 0xe9;
        const bool short_jump = !errno_call && !near_jump && code[*length - 2] == 0xeb;
        if (!errno_call && !near_jump && !short_jump) return false;
        int32_t displacement = 0;
        if (short_jump)
            displacement = static_cast<int8_t>(code[*length - 1]);
        else
            memcpy(&displacement, code.data() + *length - (errno_call ? 5 : 4),
                   sizeof(displacement));
        const auto handler = static_cast<uintptr_t>(static_cast<int64_t>(address) + *length -
                                                    (errno_call ? 1 : 0) + displacement);
        return image_.containsExecutable(handler, 1);
    }
    default:
        return false;
    }
}

std::optional<size_t> Resolver::recoverSyscallSize(uintptr_t address, int number) const {
    // Bionic's generated stubs have identifiable syscall/return instructions;
    // read until the architecture matcher finds RET or the final errno branch.
    // Do not infer a function boundary from a set of observed compiler sizes.
    std::array<unsigned char, 128> code{};
    const auto machine = image_.machine();
    const size_t instruction = machine == EM_X86_64 || machine == EM_386 ? 1U : 4U;
    for (size_t available = 0; available + instruction <= code.size();) {
        if (!image_.readExecutable(address + available, code.data() + available, instruction))
            return std::nullopt;
        available += instruction;
        std::optional<size_t> matched;
        switch (machine) {
        case EM_AARCH64:
            matched = arm64_bionic_syscall::length(code.data(), available, number);
            break;
        case EM_ARM:
            matched = arm32_bionic_syscall::length(code.data(), available, number, number == 387);
            break;
        case EM_386:
            matched = x86_bionic_syscall::known_size(code.data(), available, number);
            break;
        case EM_X86_64:
            matched = x86_64_bionic_syscall::length(code.data(), available, number);
            break;
        default:
            return std::nullopt;
        }
        if (matched && isSyscall(address, *matched, number)) return matched;
    }
    return std::nullopt;
}

std::optional<uintptr_t> Resolver::tailTarget(const ElfParser::ElfImage::Symbol& exported) const {
    // x86/x86_64 near-short JMP wrappers can be only two bytes.
    if (exported.size < 2) return std::nullopt;
    // Compiler-generated C wrappers have no fixed prologue size. Read their
    // ELF function boundaries and decode direct branches at instruction
    // boundaries, as Dobby does for its ARM/Thumb relocation.
    const bool arm = image_.machine() == EM_ARM || image_.machine() == EM_AARCH64;
    if (arm && exported.size > 4096) return std::nullopt;
    const size_t size = std::min(exported.size, arm ? size_t{4096} : size_t{128});
    std::vector<unsigned char> code(size);
    const uintptr_t entry =
        image_.machine() == EM_ARM ? exported.address & ~uintptr_t{1} : exported.address;
    if (!image_.readExecutable(entry, code.data(), size)) return std::nullopt;
    switch (image_.machine()) {
    case EM_ARM: {
        const auto branches =
            arm32_bionic_syscall::outgoing_branches(code.data(), size, exported.address);
        for (auto it = branches.rbegin(); it != branches.rend(); ++it) {
            if (it->call) continue;
            const uintptr_t dest = it->address;
            if (dest & 1U) {
                std::array<unsigned char, 12> veneer{};
                if (!image_.readExecutable(dest & ~uintptr_t{1}, veneer.data(), veneer.size()))
                    continue;
                const auto decoded =
                    arm32_bionic_syscall::thumb_long_thunk(veneer.data(), veneer.size(), dest);
                if (decoded && image_.containsExecutable(*decoded, 4)) return decoded;
            } else if (!(dest & 3U) && image_.containsExecutable(dest, 4)) {
                return dest;
            }
        }
        return std::nullopt;
    }
    case EM_AARCH64: {
        const auto branches =
            arm64_bionic_syscall::outgoing_branches(code.data(), size, exported.address);
        for (auto it = branches.rbegin(); it != branches.rend(); ++it)
            if (!it->call && image_.containsExecutable(it->address, 4)) return it->address;
        return std::nullopt;
    }
    case EM_386:
        // E9 rel32 = jmp near; EB rel8 = jmp short (from next instruction).
        if (code[0] == 0xe9 && size >= 5) {
            int32_t displacement;
            memcpy(&displacement, code.data() + 1, sizeof(displacement));
            return static_cast<uint32_t>(exported.address + 5 + displacement);
        }
        if (code[0] == 0xeb && size >= 2)
            return static_cast<uint32_t>(exported.address + 2 + static_cast<int8_t>(code[1]));
        return std::nullopt;
    case EM_X86_64: {
        // F3 0F 1E FA = endbr64; E9 rel32 / EB rel8 = direct tail jump.
        const size_t offset = size >= 4 && memcmp(code.data(), "\xf3\x0f\x1e\xfa", 4) == 0 ? 4 : 0;
        if (size >= offset + 5 && code[offset] == 0xe9) {
            int32_t relative;
            memcpy(&relative, code.data() + offset + 1, sizeof(relative));
            return exported.address + offset + 5 + relative;
        }
        if (size >= offset + 2 && code[offset] == 0xeb)
            return exported.address + offset + 2 + static_cast<int8_t>(code[offset + 1]);
        return std::nullopt;
    }
    default:
        return std::nullopt;
    }
}

std::vector<Candidate> Resolver::discover(std::string_view name, std::string_view alias, int number,
                                          bool scan_segments) const {
    std::vector<Candidate> candidates;
    if (!image_.isValid()) return candidates;
    const auto exported =
        image_.findFunctionSymbol(name, ElfParser::ElfImage::SymbolTable::Dynamic);
    const auto branch = exported ? tailTarget(*exported) : std::nullopt;
    // ARM ELF function symbols use bit 0 to encode Thumb state; validation
    // and /proc/pid/maps checks must use the actual mapped instruction address.
    const uintptr_t public_address =
        exported
            ? (image_.machine() == EM_ARM ? exported->address & ~uintptr_t{1} : exported->address)
            : 0;
    const size_t public_size = exported ? exported->size : 0;
    // Keep the verified interworking veneer in the runtime integrity checks.
    // Checking the public wrapper and A32 syscall alone would miss changes
    // to the intermediate Thumb MOVW/MOVT/ADD PC/BX instructions.
    uintptr_t thunk_address = 0;
    if (image_.machine() == EM_ARM && exported && branch && exported->size <= 4096) {
        std::vector<unsigned char> code(exported->size);
        if (image_.readExecutable(public_address, code.data(), code.size())) {
            const auto tails = arm32_bionic_syscall::outgoing_branches(code.data(), code.size(),
                                                                       exported->address);
            for (auto it = tails.rbegin(); it != tails.rend(); ++it) {
                if (it->call || !(it->address & 1U)) continue;
                std::array<unsigned char, 12> thunk{};
                const uintptr_t dest = it->address;
                if (!image_.readExecutable(dest & ~uintptr_t{1}, thunk.data(), thunk.size()))
                    continue;
                const auto next =
                    arm32_bionic_syscall::thumb_long_thunk(thunk.data(), thunk.size(), dest);
                if (next && *next == *branch) {
                    thunk_address = dest & ~uintptr_t{1};
                    break;
                }
            }
        }
    }
    auto reached = [&](uintptr_t entry) {
        return branch &&
               (*branch == entry || (image_.machine() == EM_AARCH64 && *branch + 4 == entry && [&] {
                   uint32_t pad;
                   return image_.readExecutable(*branch, &pad, 4) &&
                          arm64_bionic_syscall::call_pad(pad);
               }()));
    };

    if (exported) {
        candidates.push_back({exported->address, exported->size, number, Source::PublicSymbol,
                              isSyscall(exported->address, exported->size, number), public_address,
                              public_size});
    }
    if (!alias.empty()) {
        if (const auto hidden =
                image_.findFunctionSymbol(alias, ElfParser::ElfImage::SymbolTable::Static)) {
            candidates.push_back(
                {hidden->address, hidden->size, number, Source::HiddenSymbol,
                 isSyscall(hidden->address, hidden->size, number) && reached(hidden->address),
                 public_address, public_size, thunk_address, thunk_address ? 12U : 0U});
        }
    }

    // Actual hook selection tries ELF symbols first. Only scan PT_LOAD if
    // neither a public symbol nor a reachable internal symbol was usable.
    // Diagnostic callers can still request all three source categories.
    if (!scan_segments) return candidates;

    std::vector<uintptr_t> matches;
    if (image_.machine() == EM_AARCH64 && number >= 0 && number <= 0xffff) {
        const auto pattern = arm64_bionic_syscall::scan_prefix(number);
        matches = image_.scanExecutable(pattern.data(), pattern.size());
    } else if (image_.machine() == EM_ARM && number >= 0 && number <= 255) {
        const auto pattern = arm32_bionic_syscall::scan_prefix(number);
        matches = image_.scanExecutable(pattern.data(), pattern.size());
    } else if (image_.machine() == EM_386) {
        // Prologue search is diagnostic until a verified public entry leads
        // to it. The full direct/indirect wrapper must still match below.
        const unsigned char prefix[] = {0x53, 0x51, 0x52};
        matches = image_.scanExecutable(prefix, sizeof(prefix));
    } else if (image_.machine() == EM_X86_64) {
        const auto pattern = x86_64_bionic_syscall::scan_prefix(number);
        matches = image_.scanExecutable(pattern.data(), pattern.size());
    }
    for (const auto match : matches) {
        if (image_.machine() != EM_X86_64 && image_.machine() != EM_386 && (match & 3U)) continue;
        uintptr_t entry = match;
        size_t size = 0;
        if (image_.machine() == EM_AARCH64) {
            // AOSP 8-16: six instructions (24 bytes), A17: five (20 bytes).
            // BTI-enabled libc adds four bytes to either layout. A bare
            // mov x8 / svc opcode pair is never enough to infer the boundary.
            // https://android.googlesource.com/platform/bionic/+/refs/tags/android-8.0.0_r1/libc/tools/gensyscalls.py#102
            // https://android.googlesource.com/platform/bionic/+/refs/tags/android-17.0.0_r2/libc/private/bionic_asm_arm64.h#81
            const auto recovered = [&](uintptr_t address) {
                return recoverSyscallSize(address, number);
            };
            uint32_t pad = 0;
            if (match >= 4 && image_.readExecutable(match - 4, &pad, sizeof(pad)) &&
                arm64_bionic_syscall::call_pad(pad)) {
                if (const auto matched = recovered(match - 4)) {
                    entry = match - 4;
                    size = *matched;
                }
            }
            if (!size) {
                if (const auto matched = recovered(match)) size = *matched;
            }
        }
        if (image_.machine() == EM_ARM && reached(entry)) {
            // Without .symtab, the proven Thumb -> A32 path still supplies
            // an exact entry. Recover a boundary only for the complete older
            // Bionic ARM EABI syscall/error-return sequence.
            // https://android.googlesource.com/platform/bionic/+/refs/tags/android-14.0.0_r1/libc/tools/gensyscalls.py#30
            if (const auto recovered = recoverSyscallSize(entry, number)) size = *recovered;
        }
        if (image_.machine() == EM_386) {
            // A prologue hit can be a Bionic syscall wrapper, but an
            // anonymous entry becomes patchable only if the exported public
            // function tail-branches to it and its full body matches.
            size = image_.findFunctionSize(entry);
            if (!size && reached(entry))
                if (const auto recovered = recoverSyscallSize(entry, number)) size = *recovered;
            if (!size || !isSyscall(entry, size, number)) continue;
        }
        if (image_.machine() == EM_X86_64) {
            // The scan matches mov eax,NR, which may follow a three-byte
            // mov rcx->r10 and/or a four-byte CET landing pad. Only a verified
            // public tail branch can authorize an anonymous syscall entry.
            // AOSP 8-16: generated execve/wait4; AOSP 17: DO_SYSCALL_RETURN.
            // https://android.googlesource.com/platform/bionic/+/refs/tags/android-8.0.0_r1/libc/arch-x86_64/syscalls/wait4.S#5
            // https://android.googlesource.com/platform/bionic/+/refs/tags/android-17.0.0_r2/libc/private/bionic_asm_x86_64.h#44
            for (const size_t lead : {size_t{0}, size_t{3}, size_t{4}, size_t{7}}) {
                if (match < lead || !reached(match - lead)) continue;
                if (const auto recovered = recoverSyscallSize(match - lead, number)) {
                    entry = match - lead;
                    size = *recovered;
                }
                if (size) break;
            }
        }
        // An unknown size means the hit is a useful diagnostic, never an
        // authorization to overwrite nearby instructions.
        const bool proven = size && reached(entry) && isSyscall(entry, size, number);
        candidates.push_back({entry, size, number, Source::ExecutableSegment, proven,
                              public_address, public_size, thunk_address,
                              thunk_address ? 12U : 0U});
    }
    return candidates;
}

std::optional<Candidate> Resolver::select(std::string_view name, std::string_view alias,
                                          int number) const {
    const auto symbols = discover(name, alias, number, false);
    for (const auto source : {Source::PublicSymbol, Source::HiddenSymbol}) {
        for (const auto& candidate : symbols)
            if (candidate.source == source && candidate.reachable) return candidate;
    }
    const auto found = discover(name, alias, number);
    std::optional<Candidate> chosen;
    for (const auto& candidate : found) {
        if (candidate.source != Source::ExecutableSegment || !candidate.reachable) continue;
        if (chosen && chosen->address != candidate.address) return std::nullopt;
        chosen = candidate;
    }
    return chosen;
}

std::optional<Targets> Resolver::resolve() const {
    if (!image_.isValid()) return std::nullopt;
    int execve = 0, wait4 = 0;
    switch (image_.machine()) {
    case EM_AARCH64:
        execve = 221;
        wait4 = 260;
        break;
    case EM_ARM:
        execve = 11;
        wait4 = 114;
        break;
    case EM_386:
        execve = 11;
        wait4 = 114;
        break;
    case EM_X86_64:
        execve = 59;
        wait4 = 61;
        break;
    default:
        return std::nullopt;
    }
    auto execute = select("execve", "__execve", execve);
    const auto wait =
        select("wait4",
               image_.machine() == EM_386 || image_.machine() == EM_X86_64 ? "__wait4" : "", wait4);

    if (!execute) execute = resolveExecveat();
    if (!execute || !wait) return std::nullopt;
    return Targets{{*execute, *wait}};
}

// Android 17 Bionic routes execve through the five-argument __execveat
// syscall stub. Clang may inline execveat, tail-call it, or emit a call
// followed by an epilogue. Follow the actual call path instead of matching
// a particular C wrapper's prologue or byte count.
// https://android.googlesource.com/platform/bionic/+/refs/tags/android-17.0.0_r2/libc/bionic/exec.cpp#47
std::optional<Candidate> Resolver::resolveExecveat() const {
    const auto machine = image_.machine();
    int syscall;
    switch (machine) {
    case EM_AARCH64:
        syscall = 281;
        break;
    case EM_ARM:
        syscall = 387;
        break;
    case EM_386:
        syscall = 358;
        break;
    case EM_X86_64:
        syscall = 322;
        break;
    default:
        return std::nullopt;
    }

    using SymbolTable = ElfParser::ElfImage::SymbolTable;
    const auto exported = image_.findFunctionSymbol("execve", SymbolTable::Dynamic);
    if (!exported) return std::nullopt;
    const auto bridge = image_.findFunctionSymbol("execveat", SymbolTable::Dynamic);
    const auto public_stub = image_.findFunctionSymbol("__execveat", SymbolTable::Dynamic);
    const auto stub =
        public_stub ? public_stub : image_.findFunctionSymbol("__execveat", SymbolTable::Static);
    const auto source = !stub         ? Source::ExecutableSegment
                        : public_stub ? Source::PublicSymbol
                                      : Source::HiddenSymbol;

    const auto mapped = [machine](uintptr_t address) {
        return machine == EM_ARM ? address & ~uintptr_t{1} : address;
    };
    const auto outgoing = [&](const ElfParser::ElfImage::Symbol& function) {
        std::vector<uintptr_t> result;
        if (!function.size || function.size > (machine == EM_X86_64 ? 512U : 4096U)) return result;
        std::vector<unsigned char> code(function.size);
        if (!image_.readExecutable(mapped(function.address), code.data(), code.size()))
            return result;
        switch (machine) {
        case EM_ARM:
            for (const auto& branch : arm32_bionic_syscall::outgoing_branches(
                     code.data(), code.size(), function.address))
                result.push_back(branch.address);
            break;
        case EM_AARCH64:
            for (const auto& branch : arm64_bionic_syscall::outgoing_branches(
                     code.data(), code.size(), function.address))
                result.push_back(branch.address);
            break;
        case EM_386:
            if (const auto branch =
                    x86_bionic_syscall::final_call(code.data(), code.size(), function.address))
                result.push_back(*branch);
            break;
        case EM_X86_64:
            if (const auto branch =
                    x86_64_bionic_syscall::final_branch(code.data(), code.size(), function.address))
                result.push_back(*branch);
            break;
        }
        return result;
    };
    const auto candidate = [&](uintptr_t target, uintptr_t via,
                               size_t via_size) -> std::optional<Candidate> {
        uintptr_t veneer = 0;
        if (machine == EM_ARM && (target & 1U)) {
            std::array<unsigned char, 12> code{};
            if (!image_.readExecutable(mapped(target), code.data(), code.size()))
                return std::nullopt;
            const auto dest =
                arm32_bionic_syscall::thumb_long_thunk(code.data(), code.size(), target);
            if (!dest) return std::nullopt;
            veneer = mapped(target);
            target = *dest;
            if (target & 1U) return std::nullopt;  // A32 syscall stub
        }
        if (stub && target != stub->address) return std::nullopt;
        const auto size =
            stub ? std::optional<size_t>{stub->size} : recoverSyscallSize(target, syscall);
        if (!size || !isSyscall(target, *size, syscall)) return std::nullopt;
        return Candidate{target,         *size,
                         syscall,        source,
                         true,           mapped(exported->address),
                         exported->size, via,
                         via_size,       EntryKind::Execveat,
                         veneer,         veneer ? 12U : 0U};
    };

    const auto transfers = outgoing(*exported);
    for (auto it = transfers.rbegin(); it != transfers.rend(); ++it) {
        if (auto found = candidate(*it, 0, 0)) return found;
        if (!bridge || *it != bridge->address) continue;
        const auto nested = outgoing(*bridge);
        for (auto next = nested.rbegin(); next != nested.rend(); ++next)
            if (auto found = candidate(*next, mapped(bridge->address), bridge->size)) return found;
    }
    return std::nullopt;
}

bool Resolver::verifyRuntime(const Candidate& target, const Reader& read) const {
    if (!target.reachable || !target.size || !read) return false;
    const auto compare = [&](uintptr_t address, size_t size) {
        // PID1 and peer threads are stopped while installing hooks. Bound
        // the amount of remote text read even if ELF symbol sizes are bogus;
        // valid Bionic syscall stubs and verified wrappers are far smaller.
        constexpr size_t kMaxRuntimeTextBytes = 4096;
        if (!size || size > kMaxRuntimeTextBytes || !image_.containsExecutable(address, size))
            return false;
        std::array<unsigned char, 128> expected{}, actual{};
        for (size_t offset = 0; offset < size; offset += expected.size()) {
            const size_t length = std::min(expected.size(), size - offset);
            if (!image_.readExecutable(address + offset, expected.data(), length) ||
                !read(address + offset, actual.data(), length) ||
                memcmp(expected.data(), actual.data(), length))
                return false;
        }
        return true;
    };
    return compare(target.address, target.size) &&
           (!target.public_address || target.public_address == target.address ||
            compare(target.public_address, target.public_size)) &&
           (!target.bridge_address || compare(target.bridge_address, target.bridge_size)) &&
           (!target.veneer_address || compare(target.veneer_address, target.veneer_size));
}

}  // namespace BionicSyscall

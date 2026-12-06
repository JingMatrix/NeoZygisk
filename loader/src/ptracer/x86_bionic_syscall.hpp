#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>

// Match the complete Bionic syscall wrapper before replacing its entry.
// Select the variant by its instructions, not by the Android SDK version.
namespace x86_bionic_syscall {

// Bionic x86 syscall wrappers using __kernel_syscall (A8-A17 templates):
// https://android.googlesource.com/platform/bionic/+/refs/tags/android-8.0.0_r1/libc/arch-x86/syscalls/execve.S#5
// https://android.googlesource.com/platform/bionic/+/refs/tags/android-8.0.0_r1/libc/arch-x86/syscalls/wait4.S#5
// https://android.googlesource.com/platform/bionic/+/refs/tags/android-17.0.0_r2/libc/tools/gensyscalls.py#91
// https://android.googlesource.com/platform/bionic/+/refs/tags/android-17.0.0_r2/libc/tools/gensyscalls.py#208
//
//   push ebx; push ecx; push edx   [plus esi/edi for 4/5 arguments]
//   call __kernel_syscall          resolves the selected kernel entry
//   push eax                       save syscall entry pointer on stack
//   mov ebx, [esp + offset]        load syscall arguments into EBX/ECX/...
//   ...
//   mov eax, __NR_<syscall>
//   call dword ptr [esp]           FF 14 24, indirect syscall entry
//   add esp, 4                     discard saved entry pointer
// Old errno handling:
//   cmp eax, -4095; jb 1f; neg eax; push eax
//   call __set_errno_internal; add esp, 4
// New errno handling:
//   cmp eax, -4095; jb 1f; push eax
//   call __set_errno_internal; add esp, 4
// 1: pop ...; ret                  restore saved registers
// The CALL rel32 bytes depend on linking; only displacement bytes vary.
// Recover the generated wrapper's end from its instructions, not from
// observed sizes for execve/wait4/execveat. The terminal POP/RET provides
// the function boundary when .symtab is stripped.
inline std::optional<size_t> known_size(const unsigned char* code, size_t size, unsigned number) {
    if (!code) return std::nullopt;
    static constexpr unsigned char execve_prefix[] = {
        0x53, 0x51, 0x52,           // push ebx; ecx; edx
        0xe8, 0,    0,    0,    0,  // call __kernel_syscall
        0x50,                       // push eax
        0x8b, 0x5c, 0x24, 0x14,     // mov ebx, [esp+20]
        0x8b, 0x4c, 0x24, 0x18,     // mov ecx, [esp+24]
        0x8b, 0x54, 0x24, 0x1c,     // mov edx, [esp+28]
    };
    static constexpr unsigned char wait4_prefix[] = {
        0x53, 0x51, 0x52, 0x56,     // push ebx; ecx; edx; esi
        0xe8, 0,    0,    0,    0,  // call __kernel_syscall
        0x50,                       // push eax
        0x8b, 0x5c, 0x24, 0x18,     // mov ebx, [esp+24]
        0x8b, 0x4c, 0x24, 0x1c,     // mov ecx, [esp+28]
        0x8b, 0x54, 0x24, 0x20,     // mov edx, [esp+32]
        0x8b, 0x74, 0x24, 0x24,     // mov esi, [esp+36]
    };
    static constexpr unsigned char execveat_prefix[] = {
        0x53, 0x51, 0x52, 0x56, 0x57,  // push ebx; ecx; edx; esi; edi
        0xe8, 0,    0,    0,    0,     // call __kernel_syscall
        0x50,                          // push eax
        0x8b, 0x5c, 0x24, 0x1c,        // mov ebx, [esp+28]
        0x8b, 0x4c, 0x24, 0x20,        // mov ecx, [esp+32]
        0x8b, 0x54, 0x24, 0x24,        // mov edx, [esp+36]
        0x8b, 0x74, 0x24, 0x28,        // mov esi, [esp+40]
        0x8b, 0x7c, 0x24, 0x2c,        // mov edi, [esp+44]
    };
    const unsigned char* prefix = nullptr;
    size_t prefix_size = 0, saved = 0;
    switch (number) {
    case 11:
        prefix = execve_prefix;
        prefix_size = sizeof(execve_prefix);
        saved = 3;
        break;
    case 114:
        prefix = wait4_prefix;
        prefix_size = sizeof(wait4_prefix);
        saved = 4;
        break;
    // __NR_execveat on x86:
    // https://android.googlesource.com/platform/bionic/+/refs/tags/android-17.0.0_r2/libc/kernel/uapi/asm-x86/asm/unistd_32.h#363
    case 358:
        prefix = execveat_prefix;
        prefix_size = sizeof(execveat_prefix);
        saved = 5;
        break;
    default:
        return std::nullopt;
    }
    if (size < prefix_size + 11 + 9 + 4 + 3 + saved + 1) return std::nullopt;
    if (memcmp(code, prefix, saved) || code[saved] != 0xe8 ||
        memcmp(code + saved + 5, prefix + saved + 5, prefix_size - saved - 5))
        return std::nullopt;

    const size_t syscall = prefix_size;
    // B8 imm32 = mov eax, NR; FF 14 24 = call dword ptr [esp];
    // 83 C4 04 = add esp, 4 (discard the syscall entry pointer).
    if (code[syscall] != 0xb8 || code[syscall + 1] != (number & 0xff) ||
        code[syscall + 2] != (number >> 8) || code[syscall + 3] || code[syscall + 4] ||
        memcmp(code + syscall + 5, "\xff\x14\x24\x83\xc4\x04", 6))
        return std::nullopt;
    const size_t error = syscall + 11;
    // 3D 01 F0 FF FF = cmp eax,-4095; 72 xx = jb success;
    // F7 D8 = neg eax; 50 = push eax; E8 = call rel32.
    const unsigned char old_errno[] = {0x3d, 0x01, 0xf0, 0xff, 0xff, 0x72,
                                       0x0b, 0xf7, 0xd8, 0x50, 0xe8};
    const unsigned char new_errno[] = {0x3d, 0x01, 0xf0, 0xff, 0xff, 0x72, 0x09, 0x50, 0xe8};
    // New Bionic omits NEG: errno is passed unchanged to its handler.
    // https://android.googlesource.com/platform/bionic/+/refs/tags/android-16.0.0_r1/libc/tools/gensyscalls.py#117
    // https://android.googlesource.com/platform/bionic/+/refs/tags/android-17.0.0_r2/libc/tools/gensyscalls.py#91
    const bool old_style = memcmp(code + error, old_errno, sizeof(old_errno)) == 0;
    const size_t errno_size = old_style ? sizeof(old_errno) : sizeof(new_errno);
    if (!old_style && memcmp(code + error, new_errno, sizeof(new_errno))) return std::nullopt;
    const size_t suffix = error + errno_size + 4;  // Skip call displacement.
    if (size < suffix + 3 + saved + 1 || memcmp(code + suffix, "\x83\xc4\x04", 3))
        return std::nullopt;
    // 5B/59/5A/5E/5F = pop ebx/ecx/edx/esi/edi (reverse push order).
    const unsigned char pops[] = {0x5b, 0x59, 0x5a, 0x5e, 0x5f};
    for (size_t i = 0; i < saved; ++i)
        if (code[suffix + 3 + i] != pops[saved - i - 1]) return std::nullopt;
    if (code[suffix + 3 + saved] != 0xc3) return std::nullopt;
    return suffix + 3 + saved + 1;  // Complete POP/RET epilogue.
}

inline bool matches(const unsigned char* code, size_t size, unsigned number) {
    return known_size(code, size, number).has_value();
}

// Decode the small set of instructions observed in A17 x86 C wrappers:
//   push/pop reg; mov/lea reg,[base+disp]; add esp,imm; leave
//   call rel32; add esp,imm; pop reg...; ret
// Follow the final direct CALL + return or terminal JMP at instruction
// boundaries. The destination is a candidate only: the Resolver requires
// an actual execveat wrapper or a complete Bionic __execveat syscall stub.
// Displacement bytes must never be searched as independent E8/E9 opcodes.
inline std::optional<uintptr_t> final_call(const unsigned char* code, size_t size,
                                           uintptr_t address) {
    if (!code || size < 2 || size > 4096) return std::nullopt;
    std::optional<uintptr_t> last_call;
    bool epilogue = false;
    for (size_t pos = 0; pos < size;) {
        const size_t start = pos;
        const unsigned char op = code[pos++];
        const auto trailing_padding = [&] {
            for (size_t i = pos; i < size; ++i)
                if (code[i] != 0x90 && code[i] != 0xcc) return false;
            return true;
        };
        if (op == 0xc3) return epilogue && trailing_padding() ? last_call : std::nullopt;
        if (op == 0xe9 || op == 0xeb) {  // final direct tail jump
            const size_t width = op == 0xe9 ? 4 : 1;
            if (pos + width > size) return std::nullopt;
            int32_t displacement = 0;
            if (width == 1)
                displacement = static_cast<int8_t>(code[pos]);
            else
                memcpy(&displacement, code + pos, width);
            pos += width;
            if (!trailing_padding()) return std::nullopt;
            return static_cast<uint32_t>(address + pos + displacement);
        }
        if (op == 0xc2 || (op >= 0x70 && op <= 0x7f) || (op >= 0xe0 && op <= 0xe3))
            return std::nullopt;
        if (op == 0xe8) {  // call rel32 (E8 + four signed displacement bytes)
            if (pos + 4 > size) return std::nullopt;
            int32_t displacement;
            memcpy(&displacement, code + pos, sizeof(displacement));
            pos += 4;
            last_call = static_cast<uint32_t>(address + pos + displacement);
            epilogue = true;
            continue;
        }
        bool restores = op == 0xc9 || (op >= 0x58 && op <= 0x5f);
        if (op == 0xc9 || (op >= 0x50 && op <= 0x5f) || (op >= 0x40 && op <= 0x4f) || op == 0x90) {
            // push, pop, leave, inc/dec, nop
        } else if (op == 0x6a || op == 0x68 || op == 0x05 || (op >= 0xb8 && op <= 0xbf)) {
            const size_t immediate = op == 0x6a ? 1 : 4;
            if (pos + immediate > size) return std::nullopt;
            pos += immediate;
        } else {
            bool has_modrm = op == 0x89 || op == 0x8b || op == 0x8d || op == 0x31 || op == 0x85 ||
                             op == 0x39 || op == 0x83 || op == 0x81 || op == 0xc7 || op == 0xff;
            if (op == 0x0f) {
                if (pos == size) return std::nullopt;
                const unsigned char ext = code[pos++];
                if (ext != 0x28 && ext != 0x11 && ext != 0x29 && ext != 0x1f) return std::nullopt;
                has_modrm = true;
            }
            if (!has_modrm || pos == size) return std::nullopt;
            const unsigned char modrm = code[pos++];
            const unsigned mod = modrm >> 6, rm = modrm & 7;
            // FF /3, /4 and /5 encode indirect far CALL/JMP or near JMP;
            // their control-flow destination is not proven by a rel32 target.
            if (op == 0xff && ((modrm >> 3 & 7U) >= 2 && (modrm >> 3 & 7U) <= 5))
                return std::nullopt;  // No indirect or far jumps/calls.
            if (mod != 3 && rm == 4) {
                if (pos == size) return std::nullopt;
                const unsigned char sib = code[pos++];
                if (mod == 0 && (sib & 7) == 5) pos += 4;
            }
            if (mod == 0 && rm == 5) pos += 4;
            if (mod == 1) ++pos;
            if (mod == 2) pos += 4;
            if (op == 0x83) ++pos;
            if (op == 0x81 || op == 0xc7) pos += 4;
            if (pos > size) return std::nullopt;
            restores = (op == 0x83 && modrm == 0xc4) || (op == 0x81 && modrm == 0xc4) ||
                       (op == 0x8b && modrm == 0x5d && pos == start + 3 && code[start + 2] == 0xfc);
        }
        if (epilogue && !restores) {
            last_call.reset();
            epilogue = false;
        }
    }
    return std::nullopt;
}

inline std::array<unsigned char, 5> make_jump(uintptr_t source, uintptr_t target) {
    std::array<unsigned char, 5> jump{};
    jump[0] = 0xe9;
    // Near rel32 branches wrap modulo 2^32 in 32-bit protected mode.
    const uint32_t relative =
        static_cast<uint32_t>(target) - (static_cast<uint32_t>(source) + jump.size());
    memcpy(jump.data() + 1, &relative, sizeof(relative));
    return jump;
}

}  // namespace x86_bionic_syscall

#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include <optional>

#if defined(_WIN32) || defined(_WIN64)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace hook_scanner {

    enum class hook_type {
        none,
        eat_hook,
        jmp_rel32,
        jmp_indirect_x64,
        mov_jmp_x64,
        push_ret,
        software_breakpoint,
        inline_patch
    };

    inline const char* hook_type_to_string(hook_type t) {
        switch (t) {
            case hook_type::eat_hook: return "EAT Hook";
            case hook_type::jmp_rel32: return "JMP rel32";
            case hook_type::jmp_indirect_x64: return "JMP [rip+disp]";
            case hook_type::mov_jmp_x64: return "MOV reg, imm64; JMP";
            case hook_type::push_ret: return "PUSH; RET";
            case hook_type::software_breakpoint: return "INT 3 (Breakpoint)";
            case hook_type::inline_patch: return "Inline Patch";
            default: return "Clean";
        }
    }

    struct hook_record {
        std::string module_name;
        std::string function_name;
        uint16_t ordinal = 0;
        uintptr_t func_address = 0;
        uint32_t disk_rva = 0;
        uint32_t mem_rva = 0;
        hook_type type = hook_type::none;
        uintptr_t target_address = 0;
        std::string target_module;
        std::vector<uint8_t> disk_bytes;
        std::vector<uint8_t> mem_bytes;
        bool is_internal_redirect = false;
        bool restored = false;
    };

    struct scan_options {
        std::vector<std::string> modules;
        DWORD target_pid = 0;
        bool scan_eat = true;
        bool scan_inline = true;
        bool restore_hooks = false;
        bool verbose = false;
        size_t prologue_bytes = 16;
    };

    struct scan_result {
        DWORD pid = 0;
        size_t total_modules = 0;
        size_t total_functions = 0;
        std::vector<hook_record> hooks;
        std::vector<std::string> errors;
    };

    class scanner {
    public:
        static scan_result scan(const scan_options& options = {});
        static bool restore(HANDLE hProcess, const hook_record& hook);
    };

} // namespace hook_scanner

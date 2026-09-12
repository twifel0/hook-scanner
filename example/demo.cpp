#include "hook_scanner/scanner.hpp"
#include <iostream>
#include <iomanip>

__declspec(noinline) void original_target() {
    std::cout << "[*] original_target executed normally\n";
}

__declspec(noinline) void hook_callback() {
    std::cout << "[!] hook_callback executed! (intercepted)\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "  hook-scanner: C++ API Demo\n";
    std::cout << "========================================\n\n";

    // 1. Scan default system modules
    hook_scanner::scan_options opts;
    opts.modules = { "ntdll.dll" };
    auto res = hook_scanner::scanner::scan(opts);

    std::cout << "[+] Scanned " << res.total_functions << " functions in ntdll.dll\n";
    std::cout << "[+] Active hooks found: " << res.hooks.size() << "\n\n";

    // 2. Synthetic inline hook simulation
    std::cout << "[*] Installing synthetic x64 JMP detour on original_target()...\n";

    uint8_t orig_prologue[14]{};
    memcpy(orig_prologue, (void*)original_target, 14);

    DWORD old;
    VirtualProtect((void*)original_target, 14, PAGE_EXECUTE_READWRITE, &old);
    uint8_t jmp_code[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uintptr_t target = reinterpret_cast<uintptr_t>(hook_callback);
    memcpy(jmp_code + 6, &target, sizeof(target));
    memcpy((void*)original_target, jmp_code, 14);
    VirtualProtect((void*)original_target, 14, old, &old);
    FlushInstructionCache(GetCurrentProcess(), (void*)original_target, 14);

    // Call through hook
    original_target();

    // 3. Restore using hook_scanner::scanner::restore()
    std::cout << "\n[*] Restoring original prologue bytes from clean memory state...\n";
    hook_scanner::hook_record hr;
    hr.func_address = reinterpret_cast<uintptr_t>(original_target);
    hr.disk_bytes.assign(orig_prologue, orig_prologue + 14);

    bool ok = hook_scanner::scanner::restore(GetCurrentProcess(), hr);
    std::cout << "[+] Restoration status: " << (ok ? "SUCCESS" : "FAILED") << "\n";

    // Call after restore
    original_target();

    std::cout << "\n[+] Done! Library API verified.\n";
    return 0;
}

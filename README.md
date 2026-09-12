# hook-scanner

fast user-mode api hook scanner & memory restorer in c++17.

detects inline hooks, export address table (eat) modifications, software breakpoints, and memory patches in loaded windows pe modules. supports live target process memory inspection and clean restoration from disk images.

### features

- **inline hook detection**: identifies `jmp rel32`, `jmp [rip+disp]`, `mov reg, imm64; jmp`, `push; ret`, and `int 3` breakpoints.
- **eat hook detection**: verifies export directory integrity against raw pe headers on disk.
- **target resolution**: traces jump destinations and resolves owning modules (or identifies unbacked / shellcode pages).
- **unhooker / restorer**: restores patched memory pages back to their clean original disk states using `VirtualProtectEx` and cache flushing.
- **multi-process support**: inspects current process or remote target processes by pid.
- **cli & library**: standalone command-line tool with colored tables, diff view, and json export, plus clean c++17 library interface.

### cli options

```text
usage: hook-scanner [options]

options:
  -p, --pid <id>       target process id (default: current process)
  -m, --module <name>  scan specific module or 'all' (default: ntdll, kernel32, kernelbase, user32)
  -r, --restore        automatically restore/unhook detected hooks
  -d, --diff           display side-by-side hex dump diff
  -j, --json           output report in json format
  -v, --verbose        show internal redirects & verbose log
  -h, --help           display this help message
```

### example output

```text
  _                 _                                             
 | |__   ___   ___ | | __     ___  ___ __ _ _ __  _ __   ___ _ __ 
 | '_ \ / _ \ / _ \| |/ /____/ __|/ __/ _` | '_ \| '_ \ / _ \ '__|
 | | | | (_) | (_) |   <_____|__ \ (__ (_| | | | | | | |  __/ |   
 |_| |_|\___/ \___/|_|\_\    |___/\___\__,_|_| |_|_| |_|\___|_|   
 [0xf-0] windows api hook scanner & memory restorer

[*] Target PID: Self
[*] Scanning modules...

=== Scan Summary ===
Modules scanned:     4
Functions analyzed:  5482
Hooks identified:    2

MODULE          FUNCTION                    HOOK TYPE             TARGET MODULE       STATUS    
------------------------------------------------------------------------------------------------
ntdll.dll       NtProtectVirtualMemory      JMP [rip+disp]        edr_agent.dll       HOOKED    
kernel32.dll    CreateProcessW              JMP rel32             hook_payload.dll    HOOKED    

  [ADDR] 0x00007ffa67e51230
  [DISK] 4c 8b d1 b8 50 00 00 00 0f 05 c3 cc cc cc cc cc 
  [MEM ] ff 25 00 00 00 00 78 56 34 12 fa 7f 00 00 cc cc 
```

### library usage

```cpp
#include <hook_scanner/scanner.hpp>
#include <iostream>

int main() {
    hook_scanner::scan_options opts;
    opts.modules = { "ntdll.dll", "kernel32.dll" };
    opts.restore_hooks = true; // automatically unhook

    auto result = hook_scanner::scanner::scan(opts);
    for (const auto& hook : result.hooks) {
        std::cout << "found: " << hook.function_name 
                  << " in " << hook.module_name 
                  << " -> " << hook_scanner::hook_type_to_string(hook.type)
                  << (hook.restored ? " (restored)" : "") << '\n';
    }
    return 0;
}
```

### build

```bash
cmake -B build
cmake --build build --config Release
```

### license

mit

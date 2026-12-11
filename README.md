# hook-scanner

user-mode windows api hook detector and clean-section restorer in c++17. compares loaded module code and export directories against their on-disk pe images to flag inline trampolines, eat patches, and `int3` breakpoints.

detects `jmp rel32`, `jmp [rip+disp32]`, `mov reg, imm64; jmp`, `push; ret`, `int3`, and export table redirections, resolves jump targets back to owning modules (or unbacked pages), and can optionally restore original bytes from disk.

### cli usage

```text
usage: hook-scanner [options]

  -p, --pid <id>       target process id (default: current process)
  -m, --module <name>  module name or 'all' (default: ntdll, kernel32, kernelbase, user32)
  -r, --restore        restore detected patches from disk image
  -d, --diff           print disk vs memory hex diff
  -j, --json           json report
  -v, --verbose        include internal redirects
  -h, --help           show help
```

### example output

```text
MODULE          FUNCTION                 TYPE            TARGET             STATUS
ntdll.dll       NtProtectVirtualMemory   JMP [rip+disp]  [unbacked]         HOOKED
kernel32.dll    CreateProcessW           JMP rel32       test_hook.dll      HOOKED

  addr  0x00007ffa67e51230
  disk  4c 8b d1 b8 50 00 00 00 0f 05 c3 cc cc cc cc cc
  mem   ff 25 00 00 00 00 78 56 34 12 fa 7f 00 00 cc cc
```

### library usage

```cpp
#include <hook_scanner/scanner.hpp>
#include <iostream>

int main() {
    hook_scanner::scan_options opts{};
    opts.modules = { "ntdll.dll", "kernel32.dll" };
    opts.restore_hooks = false;

    auto result = hook_scanner::scanner::scan(opts);
    for (const auto& hook : result.hooks) {
        std::cout << hook.module_name << '!' << hook.function_name
                  << " (" << hook_scanner::hook_type_to_string(hook.type) << ")\n";
    }
    return 0;
}
```

### build

```bash
cmake -B build
cmake --build build --config Release
```

### notes

- restoration uses `VirtualProtectEx` + `FlushInstructionCache` and only touches modified bytes; take care on processes with active threads inside hooked prologues.
- `example/demo.cpp` installs a local test patch on a self-hosted export so you can verify detection and diffing without external targets.

### license

mit

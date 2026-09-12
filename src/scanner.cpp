#include "hook_scanner/scanner.hpp"
#include <psapi.h>
#include <tlhelp32.h>
#include <fstream>
#include <algorithm>
#include <cstring>

#pragma comment(lib, "psapi.lib")

namespace hook_scanner {

    namespace {

        bool safe_read_proc(HANDLE hProcess, LPCVOID addr, LPVOID buf, SIZE_T size) {
            SIZE_T bytes_read = 0;
            return ReadProcessMemory(hProcess, addr, buf, size, &bytes_read) && bytes_read == size;
        }

        std::string get_module_name_from_addr(HANDLE hProcess, uintptr_t addr) {
            if (!addr) return "none";
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi))) {
                char path[MAX_PATH]{};
                if (GetMappedFileNameA(hProcess, mbi.AllocationBase, path, MAX_PATH)) {
                    std::string s(path);
                    size_t idx = s.find_last_of("\\/");
                    return (idx != std::string::npos) ? s.substr(idx + 1) : s;
                }
                if (mbi.State == MEM_COMMIT && (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED)) {
                    return "[unbacked memory]";
                }
            }
            return "unknown";
        }

        uint32_t rva_to_file_offset(PIMAGE_NT_HEADERS nt, uint32_t rva) {
            auto* sec = IMAGE_FIRST_SECTION(nt);
            for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + sec[i].Misc.VirtualSize) {
                    return sec[i].PointerToRawData + (rva - sec[i].VirtualAddress);
                }
            }
            return 0;
        }

        bool is_executable_rva(PIMAGE_NT_HEADERS nt, uint32_t rva) {
            auto* sec = IMAGE_FIRST_SECTION(nt);
            for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + sec[i].Misc.VirtualSize) {
                    return (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
                }
            }
            return false;
        }

        hook_type classify_hook(HANDLE hProcess, const uint8_t* mem, uintptr_t addr, uintptr_t& out_target) {
            out_target = 0;
            if (mem[0] == 0xE9) {
                int32_t rel = *reinterpret_cast<const int32_t*>(mem + 1);
                out_target = addr + 5 + rel;
                return hook_type::jmp_rel32;
            }
            if (mem[0] == 0xFF && mem[1] == 0x25) {
                int32_t disp = *reinterpret_cast<const int32_t*>(mem + 2);
                uintptr_t target_ptr = addr + 6 + disp;
                uintptr_t deref = 0;
                if (safe_read_proc(hProcess, reinterpret_cast<LPCVOID>(target_ptr), &deref, sizeof(deref))) {
                    out_target = deref;
                } else {
                    out_target = target_ptr;
                }
                return hook_type::jmp_indirect_x64;
            }
            if (mem[0] == 0x48 && mem[1] == 0xB8) {
                out_target = *reinterpret_cast<const uintptr_t*>(mem + 2);
                return hook_type::mov_jmp_x64;
            }
            if (mem[0] == 0x49 && mem[1] == 0xBA) {
                out_target = *reinterpret_cast<const uintptr_t*>(mem + 2);
                return hook_type::mov_jmp_x64;
            }
            if (mem[0] == 0x68 && mem[5] == 0xC3) {
                out_target = *reinterpret_cast<const uint32_t*>(mem + 1);
                return hook_type::push_ret;
            }
            if (mem[0] == 0xCC) {
                return hook_type::software_breakpoint;
            }
            return hook_type::inline_patch;
        }

        struct LoadedModule {
            std::string name;
            std::string full_path;
            uintptr_t base_addr = 0;
            size_t size = 0;
        };

        std::vector<LoadedModule> get_process_modules(HANDLE hProcess) {
            std::vector<LoadedModule> mods;
            HMODULE hMods[1024];
            DWORD cbNeeded = 0;
            if (EnumProcessModules(hProcess, hMods, sizeof(hMods), &cbNeeded)) {
                size_t count = cbNeeded / sizeof(HMODULE);
                for (size_t i = 0; i < count; ++i) {
                    char path[MAX_PATH];
                    if (GetModuleFileNameExA(hProcess, hMods[i], path, MAX_PATH)) {
                        std::string p(path);
                        size_t idx = p.find_last_of("\\/");
                        std::string fname = (idx != std::string::npos) ? p.substr(idx + 1) : p;

                        MODULEINFO mi{};
                        GetModuleInformation(hProcess, hMods[i], &mi, sizeof(mi));

                        mods.push_back({ fname, p, reinterpret_cast<uintptr_t>(hMods[i]), mi.SizeOfImage });
                    }
                }
            }
            return mods;
        }

    } // anonymous namespace

    bool scanner::restore(HANDLE hProcess, const hook_record& hook) {
        if (!hProcess || !hook.func_address || hook.disk_bytes.empty()) return false;
        DWORD old_protect = 0;
        if (!VirtualProtectEx(hProcess, reinterpret_cast<LPVOID>(hook.func_address), hook.disk_bytes.size(),
                              PAGE_EXECUTE_READWRITE, &old_protect)) {
            return false;
        }
        SIZE_T written = 0;
        BOOL ok = WriteProcessMemory(hProcess, reinterpret_cast<LPVOID>(hook.func_address),
                                    hook.disk_bytes.data(), hook.disk_bytes.size(), &written);
        VirtualProtectEx(hProcess, reinterpret_cast<LPVOID>(hook.func_address), hook.disk_bytes.size(),
                         old_protect, &old_protect);
        FlushInstructionCache(hProcess, reinterpret_cast<LPCVOID>(hook.func_address), hook.disk_bytes.size());
        return ok && (written == hook.disk_bytes.size());
    }

    scan_result scanner::scan(const scan_options& options) {
        scan_result res;
        res.pid = options.target_pid ? options.target_pid : GetCurrentProcessId();

        HANDLE hProcess = nullptr;
        bool is_self = (options.target_pid == 0 || options.target_pid == GetCurrentProcessId());
        if (is_self) {
            hProcess = GetCurrentProcess();
        } else {
            DWORD access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
            if (options.restore_hooks) access |= PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
            hProcess = OpenProcess(access, FALSE, options.target_pid);
            if (!hProcess) {
                res.errors.push_back("Failed to open process PID " + std::to_string(options.target_pid));
                return res;
            }
        }

        auto loaded_mods = get_process_modules(hProcess);
        std::vector<std::string> target_names = options.modules;
        if (target_names.empty()) {
            target_names = { "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll" };
        }

        for (const auto& mod : loaded_mods) {
            std::string lower_name = mod.name;
            std::transform(lower_name.begin(), lower_name.end(), lower_name.begin(), ::tolower);

            bool should_scan = false;
            if (target_names.size() == 1 && (target_names[0] == "all" || target_names[0] == "*")) {
                should_scan = true;
            } else {
                for (const auto& t : target_names) {
                    std::string lt = t;
                    std::transform(lt.begin(), lt.end(), lt.begin(), ::tolower);
                    if (lower_name == lt) {
                        should_scan = true;
                        break;
                    }
                }
            }

            if (!should_scan) continue;
            res.total_modules++;

            std::ifstream file(mod.full_path, std::ios::binary | std::ios::ate);
            if (!file) {
                res.errors.push_back("Could not read disk file for " + mod.name);
                continue;
            }
            std::streamsize fsize = file.tellg();
            file.seekg(0, std::ios::beg);
            std::vector<uint8_t> disk_data(fsize);
            if (!file.read(reinterpret_cast<char*>(disk_data.data()), fsize)) {
                res.errors.push_back("Failed to read disk contents for " + mod.name);
                continue;
            }

            auto* disk_dos = reinterpret_cast<PIMAGE_DOS_HEADER>(disk_data.data());
            if (disk_dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
            auto* disk_nt = reinterpret_cast<PIMAGE_NT_HEADERS>(disk_data.data() + disk_dos->e_lfanew);
            if (disk_nt->Signature != IMAGE_NT_SIGNATURE) continue;

            IMAGE_DOS_HEADER mem_dos{};
            if (!safe_read_proc(hProcess, reinterpret_cast<LPCVOID>(mod.base_addr), &mem_dos, sizeof(mem_dos))) continue;
            IMAGE_NT_HEADERS mem_nt{};
            if (!safe_read_proc(hProcess, reinterpret_cast<LPCVOID>(mod.base_addr + mem_dos.e_lfanew), &mem_nt, sizeof(mem_nt))) continue;

            auto& exp_dir = mem_nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (exp_dir.Size == 0) continue;

            IMAGE_EXPORT_DIRECTORY exp{};
            if (!safe_read_proc(hProcess, reinterpret_cast<LPCVOID>(mod.base_addr + exp_dir.VirtualAddress), &exp, sizeof(exp))) continue;

            std::vector<uint32_t> funcs(exp.NumberOfFunctions);
            std::vector<uint32_t> names(exp.NumberOfNames);
            std::vector<uint16_t> ords(exp.NumberOfNames);

            safe_read_proc(hProcess, reinterpret_cast<LPCVOID>(mod.base_addr + exp.AddressOfFunctions),
                           funcs.data(), funcs.size() * sizeof(uint32_t));
            safe_read_proc(hProcess, reinterpret_cast<LPCVOID>(mod.base_addr + exp.AddressOfNames),
                           names.data(), names.size() * sizeof(uint32_t));
            safe_read_proc(hProcess, reinterpret_cast<LPCVOID>(mod.base_addr + exp.AddressOfNameOrdinals),
                           ords.data(), ords.size() * sizeof(uint16_t));

            auto& disk_exp_dir = disk_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            uint32_t disk_exp_offset = rva_to_file_offset(disk_nt, disk_exp_dir.VirtualAddress);
            auto* disk_exp = (disk_exp_offset && disk_exp_offset + sizeof(IMAGE_EXPORT_DIRECTORY) <= disk_data.size())
                             ? reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(disk_data.data() + disk_exp_offset) : nullptr;

            uint32_t disk_funcs_offset = disk_exp ? rva_to_file_offset(disk_nt, disk_exp->AddressOfFunctions) : 0;
            const uint32_t* disk_funcs = (disk_funcs_offset && disk_funcs_offset + exp.NumberOfFunctions * sizeof(uint32_t) <= disk_data.size())
                                         ? reinterpret_cast<const uint32_t*>(disk_data.data() + disk_funcs_offset) : nullptr;

            for (DWORD i = 0; i < exp.NumberOfNames; ++i) {
                char func_name_buf[256]{};
                safe_read_proc(hProcess, reinterpret_cast<LPCVOID>(mod.base_addr + names[i]), func_name_buf, sizeof(func_name_buf) - 1);
                std::string fname(func_name_buf);

                uint16_t ord = ords[i];
                if (ord >= funcs.size()) continue;

                uint32_t mem_rva = funcs[ord];
                uint32_t disk_rva = disk_funcs ? disk_funcs[ord] : mem_rva;

                res.total_functions++;

                if (mem_rva >= exp_dir.VirtualAddress && mem_rva < exp_dir.VirtualAddress + exp_dir.Size) {
                    continue;
                }

                if (options.scan_eat && disk_funcs && mem_rva != disk_rva) {
                    hook_record hr;
                    hr.module_name = mod.name;
                    hr.function_name = fname;
                    hr.ordinal = ord;
                    hr.func_address = mod.base_addr + mem_rva;
                    hr.disk_rva = disk_rva;
                    hr.mem_rva = mem_rva;
                    hr.type = hook_type::eat_hook;
                    hr.target_address = hr.func_address;
                    hr.target_module = get_module_name_from_addr(hProcess, hr.target_address);
                    res.hooks.push_back(hr);
                    continue;
                }

                if (!options.scan_inline) continue;
                if (!is_executable_rva(disk_nt, disk_rva)) continue;

                uint32_t disk_offset = rva_to_file_offset(disk_nt, disk_rva);
                if (!disk_offset || disk_offset + options.prologue_bytes > disk_data.size()) continue;

                uintptr_t func_addr = mod.base_addr + mem_rva;
                std::vector<uint8_t> mem_bytes(options.prologue_bytes, 0);
                if (!safe_read_proc(hProcess, reinterpret_cast<LPCVOID>(func_addr), mem_bytes.data(), mem_bytes.size())) {
                    continue;
                }

                const uint8_t* disk_bytes_ptr = disk_data.data() + disk_offset;
                if (std::memcmp(mem_bytes.data(), disk_bytes_ptr, options.prologue_bytes) != 0) {
                    hook_record hr;
                    hr.module_name = mod.name;
                    hr.function_name = fname;
                    hr.ordinal = ord;
                    hr.func_address = func_addr;
                    hr.disk_rva = disk_rva;
                    hr.mem_rva = mem_rva;
                    hr.disk_bytes.assign(disk_bytes_ptr, disk_bytes_ptr + options.prologue_bytes);
                    hr.mem_bytes = mem_bytes;

                    hr.type = classify_hook(hProcess, mem_bytes.data(), func_addr, hr.target_address);
                    hr.target_module = get_module_name_from_addr(hProcess, hr.target_address);

                    // Check if target is internal redirect within same module image bounds
                    if (hr.target_address >= mod.base_addr && hr.target_address < mod.base_addr + mod.size) {
                        hr.is_internal_redirect = true;
                    }

                    if (options.restore_hooks && !hr.is_internal_redirect) {
                        hr.restored = scanner::restore(hProcess, hr);
                    }

                    res.hooks.push_back(hr);
                }
            }
        }

        if (!is_self && hProcess) {
            CloseHandle(hProcess);
        }
        return res;
    }

} // namespace hook_scanner

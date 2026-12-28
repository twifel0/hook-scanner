#include "hook_scanner/scanner.hpp"
#include <iostream>
#include <iomanip>
#include <sstream>

void print_banner() {
    std::cout << "  _                 _                                             \n"
                 " | |__   ___   ___ | | __     ___  ___ __ _ _ __  _ __   ___ _ __ \n"
                 " | '_ \\ / _ \\ / _ \\| |/ /____/ __|/ __/ _` | '_ \\| '_ \\ / _ \\ '__|\n"
                 " | | | | (_) | (_) |   <_____|__ \\ (__ (_| | | | | | | |  __/ |   \n"
                 " |_| |_|\\___/ \\___/|_|\\_\    |___/\\___\\__,_|_| |_|_| |_|\\___|_|   \n"
                 " [twifel0] windows api hook scanner & memory restorer\n\n";
}

void print_help() {
    std::cout << "usage: hook-scanner [options]\n\n"
                 "options:\n"
                 "  -p, --pid <id>       target process id (default: current process)\n"
                 "  -m, --module <name>  scan specific module or 'all' (default: ntdll, kernel32, kernelbase, user32)\n"
                 "  -r, --restore        automatically restore/unhook detected hooks\n"
                 "  -d, --diff           display side-by-side hex dump diff\n"
                 "  -j, --json           output report in json format\n"
                 "  -v, --verbose        show internal redirects & verbose log\n"
                 "  -h, --help           display this help message\n";
}

std::string bytes_to_hex(const std::vector<uint8_t>& b, size_t max_len = 16) {
    std::ostringstream ss;
    size_t count = (std::min)(b.size(), max_len);
    for (size_t i = 0; i < count; ++i) {
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b[i]) << " ";
    }
    return ss.str();
}

int main(int argc, char* argv[]) {
    hook_scanner::scan_options opts;
    bool show_diff = false;
    bool json_output = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_banner();
            print_help();
            return 0;
        } else if ((arg == "-p" || arg == "--pid") && i + 1 < argc) {
            opts.target_pid = static_cast<DWORD>(std::stoul(argv[++i]));
        } else if ((arg == "-m" || arg == "--module") && i + 1 < argc) {
            opts.modules.push_back(argv[++i]);
        } else if (arg == "-r" || arg == "--restore") {
            opts.restore_hooks = true;
        } else if (arg == "-d" || arg == "--diff") {
            show_diff = true;
        } else if (arg == "-j" || arg == "--json") {
            json_output = true;
        } else if (arg == "-v" || arg == "--verbose") {
            opts.verbose = true;
        }
    }

    if (!json_output) {
        print_banner();
        std::cout << "[*] Target PID: " << (opts.target_pid ? std::to_string(opts.target_pid) : "Self") << "\n";
        std::cout << "[*] Scanning modules...\n\n";
    }

    auto result = hook_scanner::scanner::scan(opts);

    if (json_output) {
        std::cout << "{\n"
                  << "  \"pid\": " << result.pid << ",\n"
                  << "  \"total_modules\": " << result.total_modules << ",\n"
                  << "  \"total_functions\": " << result.total_functions << ",\n"
                  << "  \"hooks\": [\n";

        for (size_t i = 0; i < result.hooks.size(); ++i) {
            const auto& h = result.hooks[i];
            std::cout << "    {\n"
                      << "      \"module\": \"" << h.module_name << "\",\n"
                      << "      \"function\": \"" << h.function_name << "\",\n"
                      << "      \"address\": \"0x" << std::hex << h.func_address << std::dec << "\",\n"
                      << "      \"type\": \"" << hook_scanner::hook_type_to_string(h.type) << "\",\n"
                      << "      \"target_address\": \"0x" << std::hex << h.target_address << std::dec << "\",\n"
                      << "      \"target_module\": \"" << h.target_module << "\",\n"
                      << "      \"internal\": " << (h.is_internal_redirect ? "true" : "false") << ",\n"
                      << "      \"restored\": " << (h.restored ? "true" : "false") << "\n"
                      << "    }" << (i + 1 < result.hooks.size() ? "," : "") << "\n";
        }
        std::cout << "  ]\n}\n";
        return 0;
    }

    std::vector<const hook_scanner::hook_record*> external_hooks;
    for (const auto& h : result.hooks) {
        if (!h.is_internal_redirect || opts.verbose) {
            external_hooks.push_back(&h);
        }
    }

    std::cout << "=== Scan Summary ===\n"
              << "Modules scanned:     " << result.total_modules << "\n"
              << "Functions analyzed:  " << result.total_functions << "\n"
              << "Hooks identified:    " << external_hooks.size() << "\n\n";

    if (external_hooks.empty()) {
        std::cout << "[+] All analyzed modules are clean. No unauthorized hooks detected.\n";
        return 0;
    }

    std::cout << std::left << std::setw(16) << "MODULE"
              << std::left << std::setw(28) << "FUNCTION"
              << std::left << std::setw(22) << "HOOK TYPE"
              << std::left << std::setw(20) << "TARGET MODULE"
              << std::left << std::setw(10) << "STATUS" << "\n";
    std::cout << std::string(96, '-') << "\n";

    for (const auto* hp : external_hooks) {
        const auto& h = *hp;
        std::string status = h.restored ? "RESTORED" : (h.is_internal_redirect ? "INTERNAL" : "HOOKED");
        std::cout << std::left << std::setw(16) << h.module_name
                  << std::left << std::setw(28) << h.function_name
                  << std::left << std::setw(22) << hook_scanner::hook_type_to_string(h.type)
                  << std::left << std::setw(20) << h.target_module
                  << std::left << std::setw(10) << status << "\n";

        if (show_diff) {
            std::cout << "  [ADDR] 0x" << std::hex << h.func_address << std::dec << "\n"
                      << "  [DISK] " << bytes_to_hex(h.disk_bytes) << "\n"
                      << "  [MEM ] " << bytes_to_hex(h.mem_bytes) << "\n\n";
        }
    }

    return 0;
}

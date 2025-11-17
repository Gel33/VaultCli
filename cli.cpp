#include "cli.h"
#include "vault.h"
#include "logging.h"
#include "crypto.h"
#include "secure_string.h"
#include <iostream>
#include <cstring>
#include <sstream>
#include <vector>
#include <utility>
#include <fstream>
#include <cstdlib>
#ifndef _WIN32
#include <termios.h>
#include <unistd.h>
#endif

static bool bad_path(const std::string& p) {
    if (p.find('\0') != std::string::npos) return true;
    if (p.size() > 4096) return true;
    return false;
}

static uint32_t env_iters() {
    const char* e = std::getenv("VAULT_PBKDF2_ITERS");
    if (!e) return 200000;
    try {
        int v = std::stoi(e);
        if (v < 50000) v = 50000;
        if (v > 2000000) v = 2000000;
        return (uint32_t)v;
    } catch (...) {
        return 200000;
    }
}

static std::string prompt_hidden(const char* label) {
#ifdef _WIN32
    std::string s;
    std::cerr << label;
    std::getline(std::cin, s);
    return s;
#else
    std::string s;
    std::cerr << label;
    std::cerr.flush();

    struct TermiosGuard {
        termios old{};
        bool active = false;

        bool disable() {
            if (!::isatty(STDIN_FILENO)) return false;
            if (tcgetattr(STDIN_FILENO, &old) != 0) return false;
            termios tmp = old;
            tmp.c_lflag &= ~ECHO;
            if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &tmp) != 0) return false;
            active = true;
            return true;
        }

        ~TermiosGuard() {
            if (active) {
                tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
            }
        }
    } guard;

    guard.disable();
    std::getline(std::cin, s);
    std::cerr << "\n";
    return s;
#endif
}

static int execute_cli(const std::vector<std::string>& args);
static int run_interactive();
static std::string prompt_line(const char* label);
static bool prompt_unlock_and_log(Vault& v, const std::string& vault_path);
static bool file_exists(const std::string& path);

int run_cli(int argc, char** argv) {
    bool allow_direct = false;
    if (argc > 1) {
        const char* env = std::getenv("VAULTCLI_ALLOW_DIRECT");
        if (!env || env[0] == '\0') {
            std::cerr << "Direct command invocation is disabled. Run ./vaultcli with no arguments.\n";
            return 2;
        }
        allow_direct = true;
    }

    if (argc < 2) {
        return run_interactive();
    }

    if (!allow_direct) {
        return run_interactive();
    }

    std::vector<std::string> args;
    args.reserve((size_t)argc);
    for (int i = 0; i < argc; ++i) {
        args.emplace_back(argv[i]);
    }
    return execute_cli(args);
}

static bool file_exists(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return f.good();
}

static int execute_cli(const std::vector<std::string>& args) {
    if (args.size() < 2) {
        std::cerr << "usage: vaultcli <command> [options]\n";
        return 2;
    }

    std::string cmd = args[1];
    std::string vault_path = "vault.dat";
    std::string log_path = "vault.log";
    std::string site, user, note;

    for (size_t i = 2; i < args.size(); ++i) {
        const std::string& token = args[i];
        auto next = [&](std::string& target)->bool{
            if (i + 1 >= args.size()) return false;
            target = args[++i];
            return true;
        };
        if (token == "--vault") {
            if (!next(vault_path)) { std::cerr << "missing value for --vault\n"; return 2; }
        } else if (token == "--log") {
            if (!next(log_path)) { std::cerr << "missing value for --log\n"; return 2; }
        } else if (token == "--site") {
            if (!next(site)) { std::cerr << "missing value for --site\n"; return 2; }
        } else if (token == "--user") {
            if (!next(user)) { std::cerr << "missing value for --user\n"; return 2; }
        } else if (token == "--note") {
            if (!next(note)) { std::cerr << "missing value for --note\n"; return 2; }
        }
    }

    if (bad_path(vault_path) || bad_path(log_path)) {
        std::cerr << "invalid path\n";
        return 2;
    }

    Vault v;
    init_logger(log_path);

    if (cmd == "init") {
        SecureString pw;
        pw.s = prompt_hidden("set master password: ");
        SecureString pw2;
        pw2.s = prompt_hidden("confirm: ");
        if (pw.s != pw2.s) { std::cerr << "mismatch\n"; return 1; }
        if (pw.s.size() < 10) { std::cerr << "password too short\n"; return 1; }
        if (!v.init_new(vault_path, log_path, pw.s, env_iters())) {
            std::cerr << "failed to init\n"; return 1;
        }
        if (!v.save(vault_path)) { std::cerr << "failed to save\n"; return 1; }
        pw.wipe(); pw2.wipe();
        std::cout << "vault created: " << vault_path << "\n";
        return 0;
    }

    if (cmd == "unlock") {
        SecureString pw;
        pw.s = prompt_hidden("master password: ");
        if (!v.unlock(vault_path, pw.s)) { std::cerr << "unlock failed\n"; return 1; }
        pw.wipe();
        std::cout << "unlocked\n";
        return 0;
    }

    if (cmd == "exit" || cmd == "quit") {
        return 0;
    }

    if (cmd == "add" || cmd == "update" || cmd == "get" || cmd == "delete" || cmd == "list" || cmd == "change-master" || cmd == "lock") {
        SecureString pw;
        pw.s = prompt_hidden("master password: ");
        if (!v.unlock(vault_path, pw.s)) { std::cerr << "unlock failed\n"; return 1; }
        pw.wipe();

        if (cmd == "add") {
            if (site.empty() || user.empty()) { std::cerr << "--site and --user required\n"; return 2; }
            SecureString sec;
            sec.s = prompt_hidden("secret: ");
            bool ok = v.add(site, user, note, sec.s) && v.save(vault_path);
            sec.wipe();
            std::cout << (ok ? "added\n" : "failed\n");
            return ok ? 0 : 1;
        } else if (cmd == "update") {
            if (site.empty() || user.empty()) { std::cerr << "--site and --user required\n"; return 2; }
            SecureString sec;
            sec.s = prompt_hidden("new secret: ");
            bool ok = v.update(site, user, sec.s) && v.save(vault_path);
            sec.wipe();
            std::cout << (ok ? "updated\n" : "failed\n");
            return ok ? 0 : 1;
        } else if (cmd == "get") {
            if (site.empty() || user.empty()) { std::cerr << "--site and --user required\n"; return 2; }
            std::string out;
            bool ok = v.get(site, user, out);
            if (ok) {
                std::cout << "secret: " << out << "\n";
                secure_zero(out.data(), out.size());
            } else {
                std::cout << "not found\n";
            }
            return ok ? 0 : 1;
        } else if (cmd == "delete") {
            if (site.empty() || user.empty()) { std::cerr << "--site and --user required\n"; return 2; }
            bool ok = v.remove(site, user) && v.save(vault_path);
            std::cout << (ok ? "deleted\n" : "failed\n");
            return ok ? 0 : 1;
        } else if (cmd == "list") {
            auto es = v.list();
            for (const auto& e : es) {
                std::cout << e.site << "\t" << e.username << "\t" << e.note << "\t" << e.updated << "\n";
            }
            return 0;
        } else if (cmd == "change-master") {
            SecureString npw;
            npw.s = prompt_hidden("new master: ");
            SecureString npw2;
            npw2.s = prompt_hidden("confirm: ");
            if (npw.s != npw2.s) { std::cerr << "mismatch\n"; return 1; }
            bool ok = v.change_master(npw.s, env_iters()) && v.save(vault_path);
            npw.wipe(); npw2.wipe();
            std::cout << (ok ? "master changed\n" : "failed\n");
            return ok ? 0 : 1;
        } else if (cmd == "lock") {
            std::cout << "locked\n";
            return 0;
        }
    }

    std::cerr << "unknown command\n";
    return 2;
}

static int run_interactive() {
    std::cout << "vaultcli interactive mode\n";
    std::cout << "Paths are relative to the current directory unless absolute paths are given.\n";

    std::string vault_path = prompt_line("Vault path [default vault.dat]: ");
    if (vault_path.empty()) vault_path = "vault.dat";
    std::string log_path = prompt_line("Log path   [default vault.log]: ");
    if (log_path.empty()) log_path = "vault.log";

    auto build_args = [&](const std::string& cmd)->std::vector<std::string>{
        std::vector<std::string> args = {"vaultcli", cmd, "--vault", vault_path, "--log", log_path};
        return args;
    };

    if (!file_exists(vault_path)) {
        std::cout << "\nNo vault found at '" << vault_path << "'. Initializing a new one...\n";
        while (true) {
            auto init_args = build_args("init");
            int init_rc = execute_cli(init_args);
            if (init_rc == 0) {
                break;
            }
            std::string retry = prompt_line("Initialization failed. Try again? [y/N]: ");
            if (retry.empty() || (retry[0] != 'y' && retry[0] != 'Y')) {
                return init_rc;
            }
        }
        std::cout << "\nVault initialized. Please unlock it to continue.\n";
    } else {
        std::cout << "\nUsing existing vault: " << vault_path << "\n";
        std::cout << "Please unlock it to continue.\n";
    }

    Vault v;
    init_logger(log_path);
    while (!prompt_unlock_and_log(v, vault_path)) {
        std::string retry = prompt_line("Unlock failed. Try again? [y/N]: ");
        if (retry.empty() || (retry[0] != 'y' && retry[0] != 'Y')) {
            return 1;
        }
    }
    bool opened = true;
    std::cout << "\nVault unlocked. Choose next actions from the menu below.\n";

    while (true) {
        std::cout << "\n";
        std::cout << "Select an action:\n";
        std::cout << "  1) add entry      (site/user/note/secret)\n";
        std::cout << "  2) update secret  (existing site/user)\n";
        std::cout << "  3) get secret     (existing site/user)\n";
        std::cout << "  4) delete entry   (existing site/user)\n";
        std::cout << "  5) list entries   (tab-delimited)\n";
        std::cout << "  6) change master  (derive new key)\n";
        std::cout << "  7) lock           (require re-unlock)\n";
        std::cout << "  8) exit\n";
        std::cout << "vaultcli> ";
        std::cout.flush();
        std::string choice_line;
        if (!std::getline(std::cin, choice_line)) {
            std::cout << "\n";
            return 0;
        }
        if (choice_line.empty()) continue;
        int choice = -1;
        try {
            choice = std::stoi(choice_line);
        } catch (...) {
            std::cout << "Enter a number from the menu.\n";
            continue;
        }

        auto ensure_unlocked = [&]()->bool{
            if (!opened) {
                if (!prompt_unlock_and_log(v, vault_path)) {
                    return false;
                }
                opened = true;
            }
            return true;
        };

        auto get_site_user = [&]()->std::pair<std::string,std::string>{
            std::string site = prompt_line("Site: ");
            std::string user = prompt_line("User: ");
            return {site, user};
        };
        auto get_note = [&]()->std::string{
            return prompt_line("Note (optional): ");
        };

        switch (choice) {
            case 1: {
                if (!ensure_unlocked()) continue;
                auto [site, user] = get_site_user();
                if (site.empty() || user.empty()) { std::cout << "site and user required\n"; continue; }
                std::string note = get_note();
                SecureString sec;
                sec.s = prompt_hidden("secret: ");
                bool ok = v.add(site, user, note, sec.s) && v.save(vault_path);
                sec.wipe();
                std::cout << (ok ? "added\n" : "failed\n");
                break;
            }
            case 2: {
                if (!ensure_unlocked()) continue;
                auto [site, user] = get_site_user();
                if (site.empty() || user.empty()) { std::cout << "site and user required\n"; continue; }
                SecureString sec;
                sec.s = prompt_hidden("new secret: ");
                bool ok = v.update(site, user, sec.s) && v.save(vault_path);
                sec.wipe();
                std::cout << (ok ? "updated\n" : "failed\n");
                break;
            }
            case 3: {
                if (!ensure_unlocked()) continue;
                auto [site, user] = get_site_user();
                if (site.empty() || user.empty()) { std::cout << "site and user required\n"; continue; }
                std::string out;
                bool ok = v.get(site, user, out);
                if (ok) {
                    std::cout << "secret: " << out << "\n";
                    secure_zero(out.data(), out.size());
                } else {
                    std::cout << "not found\n";
                }
                break;
            }
            case 4: {
                if (!ensure_unlocked()) continue;
                auto [site, user] = get_site_user();
                if (site.empty() || user.empty()) { std::cout << "site and user required\n"; continue; }
                bool ok = v.remove(site, user) && v.save(vault_path);
                std::cout << (ok ? "deleted\n" : "failed\n");
                break;
            }
            case 5: {
                if (!ensure_unlocked()) continue;
                auto entries = v.list();
                for (const auto& e : entries) {
                    std::cout << e.site << "\t" << e.username << "\t" << e.note << "\t" << e.updated << "\n";
                }
                break;
            }
            case 6: {
                if (!ensure_unlocked()) continue;
                SecureString npw;
                npw.s = prompt_hidden("new master: ");
                SecureString npw2;
                npw2.s = prompt_hidden("confirm: ");
                if (npw.s != npw2.s) { std::cout << "mismatch\n"; npw.wipe(); npw2.wipe(); continue; }
                bool ok = v.change_master(npw.s, env_iters()) && v.save(vault_path);
                npw.wipe(); npw2.wipe();
                std::cout << (ok ? "master changed\n" : "failed\n");
                break;
            }
            case 7: {
                opened = false;
                std::cout << "locked\n";
                break;
            }
            case 8:
                return 0;
            default:
                std::cout << "Enter a number from the menu.\n";
                continue;
        }
    }
}

static std::string prompt_line(const char* label) {
    std::cout << label;
    std::cout.flush();
    std::string out;
    std::getline(std::cin, out);
    return out;
}

static bool prompt_unlock_and_log(Vault& v, const std::string& vault_path) {
    SecureString pw;
    pw.s = prompt_hidden("master password: ");
    bool ok = v.unlock(vault_path, pw.s);
    pw.wipe();
    if (!ok) {
        std::cout << "unlock failed\n";
    }
    return ok;
}

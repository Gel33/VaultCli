#include "logging.h"
#include <fstream>
#include <chrono>
#include <ctime>
#include <mutex>
#include <iomanip>

static std::string g_log_path;
static std::mutex g_mx;

bool init_logger(const std::string& path) {
    g_log_path = path;
    std::ofstream f(g_log_path, std::ios::app);
    return f.good();
}

void log_event(std::string_view event, std::string_view outcome) {
    std::lock_guard<std::mutex> lk(g_mx);
    std::ofstream f(g_log_path, std::ios::app);
    if (!f.good()) return;
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    f << "{"
      << "\"ts\":\"" << std::put_time(std::localtime(&t), "%FT%T") << "\","
      << "\"event\":\"" << std::string(event) << "\","
      << "\"outcome\":\"" << std::string(outcome) << "\""
      << "}\n";
}

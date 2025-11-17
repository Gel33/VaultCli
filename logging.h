#pragma once
#include <string>
#include <string_view>

bool init_logger(const std::string& path);
void log_event(std::string_view event, std::string_view outcome);

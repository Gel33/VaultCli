#pragma once
#include <string>
#include <vector>

struct SecureString {
    std::string s;
    ~SecureString();
    void wipe();
};

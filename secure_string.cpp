#include "secure_string.h"
#include <openssl/crypto.h>

SecureString::~SecureString() {
    wipe();
}
void SecureString::wipe() {
    if (!s.empty()) {
        OPENSSL_cleanse(s.data(), s.size());
        s.clear();
    }
}

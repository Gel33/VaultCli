#pragma once
#include <vector>
#include <string>
#include <cstdint>

struct KeyMaterial {
    std::vector<unsigned char> key;
    std::vector<unsigned char> salt;
    ~KeyMaterial();
};

bool kdf_pbkdf2(const std::string& password, KeyMaterial& km, uint32_t iters);
bool aes_gcm_encrypt(const std::vector<unsigned char>& key,
                     const std::vector<unsigned char>& plaintext,
                     std::vector<unsigned char>& iv_out,
                     std::vector<unsigned char>& tag_out,
                     std::vector<unsigned char>& ciphertext_out);
bool aes_gcm_decrypt(const std::vector<unsigned char>& key,
                     const std::vector<unsigned char>& iv,
                     const std::vector<unsigned char>& tag,
                     const std::vector<unsigned char>& ciphertext,
                     std::vector<unsigned char>& plaintext_out);

void secure_zero(void* p, size_t n);

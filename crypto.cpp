#include "crypto.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <cstring>

KeyMaterial::~KeyMaterial() {
    if (!key.empty()) OPENSSL_cleanse(key.data(), key.size());
    if (!salt.empty()) OPENSSL_cleanse(salt.data(), salt.size());
}

void secure_zero(void* p, size_t n) {
    if (p && n) OPENSSL_cleanse(p, n);
}

bool kdf_pbkdf2(const std::string& password, KeyMaterial& km, uint32_t iters) {
    km.key.assign(32, 0);
    km.salt.assign(16, 0);
    if (RAND_bytes(km.salt.data(), (int)km.salt.size()) != 1) return false;
    if (PKCS5_PBKDF2_HMAC(password.c_str(), (int)password.size(),
                          km.salt.data(), (int)km.salt.size(),
                          (int)iters, EVP_sha256(),
                          (int)km.key.size(), km.key.data()) != 1) {
        return false;
    }
    return true;
}

bool aes_gcm_encrypt(const std::vector<unsigned char>& key,
                     const std::vector<unsigned char>& plaintext,
                     std::vector<unsigned char>& iv_out,
                     std::vector<unsigned char>& tag_out,
                     std::vector<unsigned char>& ciphertext_out) {
    iv_out.assign(12, 0);
    if (RAND_bytes(iv_out.data(), (int)iv_out.size()) != 1) return false;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;

    do {
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_out.size(), nullptr) != 1) break;
        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv_out.data()) != 1) break;

        int outlen = 0;
        ciphertext_out.assign(plaintext.size(), 0);
        if (EVP_EncryptUpdate(ctx, ciphertext_out.data(), &outlen, plaintext.data(), (int)plaintext.size()) != 1) break;
        int ct_len = outlen;

        if (EVP_EncryptFinal_ex(ctx, ciphertext_out.data() + outlen, &outlen) != 1) break;
        ct_len += outlen;
        ciphertext_out.resize(ct_len);

        tag_out.assign(16, 0);
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int)tag_out.size(), tag_out.data()) != 1) break;

        ok = true;
    } while(false);

    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool aes_gcm_decrypt(const std::vector<unsigned char>& key,
                     const std::vector<unsigned char>& iv,
                     const std::vector<unsigned char>& tag,
                     const std::vector<unsigned char>& ciphertext,
                     std::vector<unsigned char>& plaintext_out) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;

    do {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv.size(), nullptr) != 1) break;
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1) break;

        int outlen = 0;
        plaintext_out.assign(ciphertext.size(), 0);
        if (EVP_DecryptUpdate(ctx, plaintext_out.data(), &outlen, ciphertext.data(), (int)ciphertext.size()) != 1) break;
        int pt_len = outlen;

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)tag.size(), (void*)tag.data()) != 1) break;
        if (EVP_DecryptFinal_ex(ctx, plaintext_out.data() + outlen, &outlen) != 1) break;
        pt_len += outlen;
        plaintext_out.resize(pt_len);

        ok = true;
    } while(false);

    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

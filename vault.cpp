#include "vault.h"
#include "crypto.h"
#include "logging.h"
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif
#include <vector>
#include <fstream>
#include <cstring>
#include <ctime>
#include <sstream>

namespace {
constexpr unsigned char kVaultVersion1 = 0x01;
constexpr unsigned char kVaultVersion2 = 0x02;
constexpr size_t kVaultHeaderLegacySize = sizeof(VaultHeader) - sizeof(uint32_t);
constexpr size_t kVaultHeaderSize = sizeof(VaultHeader);
static_assert(kVaultHeaderLegacySize < kVaultHeaderSize, "unexpected header sizing");
}

static uint64_t now_epoch() {
    return (uint64_t)std::time(nullptr);
}

static bool write_all(const std::string& path, const std::vector<unsigned char>& data) {
    std::ofstream f(path, std::ios::binary);
    if (!f.good()) return false;
    f.write((const char*)data.data(), (std::streamsize)data.size());
    return f.good();
}

static bool read_all(const std::string& path, std::vector<unsigned char>& data) {
    std::ifstream f(path, std::ios::binary);
    if (!f.good()) return false;
    f.seekg(0, std::ios::end);
    auto n = f.tellg();
    f.seekg(0, std::ios::beg);
    data.resize((size_t)n);
    f.read((char*)data.data(), n);
    return f.good();
}

static void wipe_vector(std::vector<unsigned char>& buf) {
    if (!buf.empty()) {
        secure_zero(buf.data(), buf.size());
        buf.clear();
    }
}

static std::string json_escape(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        if (c == '\\' || c == '\"') { o << '\\' << c; }
        else if (c == '\n') { o << "\\n"; }
        else o << c;
    }
    return o.str();
}

static std::string b64(const std::string& s) {
    BIO* bmem = BIO_new(BIO_s_mem());
    BIO* b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    b64 = BIO_push(b64, bmem);
    BIO_write(b64, s.data(), (int)s.size());
    BIO_flush(b64);
    BUF_MEM* bptr;
    BIO_get_mem_ptr(b64, &bptr);
    std::string out(bptr->data, bptr->length);
    BIO_free_all(b64);
    return out;
}

static std::string b64d(const std::string& s) {
    BIO* bmem = BIO_new_mem_buf(s.data(), (int)s.size());
    BIO* b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    b64 = BIO_push(b64, bmem);
    std::string out(s.size(), '\0');
    int n = BIO_read(b64, out.data(), (int)out.size());
    if (n < 0) n = 0;
    out.resize((size_t)n);
    BIO_free_all(b64);
    return out;
}

bool Vault::to_bytes(std::vector<unsigned char>& out) const {
    std::ostringstream os;
    os << "[";
    for (size_t i = 0; i < entries.size(); ++i) {
        const auto& e = entries[i];
        os << "{"
           << "\"site\":\"" << json_escape(e.site) << "\","
           << "\"username\":\"" << json_escape(e.username) << "\","
           << "\"note\":\"" << json_escape(e.note) << "\","
           << "\"secret\":\"" << json_escape(e.secret_b64) << "\","
           << "\"created\":" << e.created << ","
           << "\"updated\":" << e.updated
           << "}";
        if (i + 1 < entries.size()) os << ",";
    }
    os << "]";
    auto s = os.str();
    out.assign(s.begin(), s.end());
    return true;
}

bool Vault::load_from_bytes(const std::vector<unsigned char>& buf) {
    entries.clear();
    std::string s(buf.begin(), buf.end());
    size_t pos = 0;
    auto skipws = [&](void){
        while (pos < s.size() && (s[pos]==' '||s[pos]=='\n'||s[pos]=='\t'||s[pos]=='\r')) ++pos;
    };
    auto expect = [&](char c)->bool{
        skipws();
        if (pos >= s.size() || s[pos] != c) return false;
        ++pos; return true;
    };
    auto parse_string = [&]()->std::optional<std::string>{
        skipws(); if (!expect('\"')) return std::nullopt;
        std::string out;
        while (pos < s.size()) {
            char c = s[pos++];
            if (c == '\\') {
                if (pos >= s.size()) return std::nullopt;
                char d = s[pos++];
                if (d == 'n') out.push_back('\n');
                else out.push_back(d);
            } else if (c == '\"') break;
            else out.push_back(c);
        }
        return out;
    };
    auto parse_key = [&](const char* key)->bool{
        auto k = parse_string(); if (!k || *k != key) return false;
        skipws(); if (!expect(':')) return false;
        return true;
    };
    auto parse_uint64 = [&]()->std::optional<uint64_t>{
        skipws();
        uint64_t v = 0; bool ok=false;
        while (pos < s.size() && isdigit((unsigned char)s[pos])) { ok=true; v = v*10 + (s[pos++]-'0'); }
        if (!ok) return std::nullopt;
        return v;
    };

    skipws(); if (!expect('[')) return false;
    skipws();
    if (pos >= s.size()) return false;
    if (s[pos] == ']') { ++pos; return true; }

    while (true) {
        if (!expect('{')) return false;
        Entry e;
        if (!parse_key("site")) return false;
        auto v1 = parse_string(); if (!v1) return false; e.site = *v1;

        skipws(); if (!expect(',')) return false;
        if (!parse_key("username")) return false;
        auto v2 = parse_string(); if (!v2) return false; e.username = *v2;

        skipws(); if (!expect(',')) return false;
        if (!parse_key("note")) return false;
        auto v3 = parse_string(); if (!v3) return false; e.note = *v3;

        skipws(); if (!expect(',')) return false;
        if (!parse_key("secret")) return false;
        auto v4 = parse_string(); if (!v4) return false; e.secret_b64 = *v4;

        skipws(); if (!expect(',')) return false;
        if (!parse_key("created")) return false;
        auto v5 = parse_uint64(); if (!v5) return false; e.created = *v5;

        skipws(); if (!expect(',')) return false;
        if (!parse_key("updated")) return false;
        auto v6 = parse_uint64(); if (!v6) return false; e.updated = *v6;

        if (!expect('}')) return false;
        entries.push_back(std::move(e));

        skipws();
        if (pos >= s.size()) return false;
        if (s[pos] == ']') { ++pos; break; }
        if (!expect(',')) return false;
    }
    return true;
}

bool Vault::init_new(const std::string& path, const std::string& log_path,
                     const std::string& master_password, uint32_t iters) {
    kdf_iters = iters ? iters : 200000;
    entries.clear();
    key.assign(32, 0);
    salt.assign(16, 0);

    KeyMaterial km;
    if (!kdf_pbkdf2(master_password, km, kdf_iters)) return false;
    key = km.key;
    salt = km.salt;

    std::vector<unsigned char> pt;
    if (!to_bytes(pt)) {
        wipe_vector(pt);
        return false;
    }

    std::vector<unsigned char> iv, tag, ct;
    if (!aes_gcm_encrypt(key, pt, iv, tag, ct)) {
        wipe_vector(pt);
        return false;
    }

    VaultHeader hdr{};
    std::memcpy(hdr.magic, "VPWLT\x02", 7);
    std::memcpy(hdr.salt, salt.data(), 16);
    std::memcpy(hdr.iv, iv.data(), 12);
    std::memcpy(hdr.tag, tag.data(), 16);
    uint32_t clen = (uint32_t)ct.size();
    hdr.clen_be = htonl(clen);
    hdr.kdf_iters_be = htonl(kdf_iters);

    std::vector<unsigned char> out(kVaultHeaderSize + ct.size(), 0);
    std::memcpy(out.data(), &hdr, kVaultHeaderSize);
    std::memcpy(out.data() + kVaultHeaderSize, ct.data(), ct.size());

    bool written = write_all(path, out);
    wipe_vector(pt);
    if (!written) return false;
    opened = true;
    init_logger(log_path);
    log_event("init", "success");
    return true;
}

bool Vault::unlock(const std::string& path, const std::string& master_password) {
    std::vector<unsigned char> buf;
    if (!read_all(path, buf)) return false;
    if (buf.size() < kVaultHeaderLegacySize) return false;
    VaultHeader hdr{};
    size_t header_size = buf.size() >= kVaultHeaderSize ? kVaultHeaderSize : kVaultHeaderLegacySize;
    std::memcpy(&hdr, buf.data(), header_size);
    if (std::memcmp(hdr.magic, "VPWLT", 5) != 0) return false;
    unsigned char version = hdr.magic[5];
    if (version != kVaultVersion1 && version != kVaultVersion2) return false;

    salt.assign(hdr.salt, hdr.salt + 16);
    key.assign(32, 0);

    if (version >= kVaultVersion2 && header_size >= kVaultHeaderSize) {
        uint32_t stored_iters = ntohl(hdr.kdf_iters_be);
        if (stored_iters != 0) {
            kdf_iters = stored_iters;
        }
    }

    KeyMaterial km;
    km.salt = salt;
    km.key.assign(32, 0);
    uint32_t iters = kdf_iters ? kdf_iters : 200000;
    if (PKCS5_PBKDF2_HMAC(master_password.c_str(), (int)master_password.size(),
                          km.salt.data(), (int)km.salt.size(),
                          (int)iters, EVP_sha256(),
                          (int)km.key.size(), km.key.data()) != 1) {
        return false;
    }
    key = km.key;

    uint32_t clen = ntohl(hdr.clen_be);
    std::vector<unsigned char> ct(buf.begin() + header_size, buf.end());
    if (ct.size() != clen) return false;

    std::vector<unsigned char> pt;
    std::vector<unsigned char> iv(hdr.iv, hdr.iv + 12);
    std::vector<unsigned char> tag(hdr.tag, hdr.tag + 16);
    if (!aes_gcm_decrypt(key, iv, tag, ct, pt)) {
        wipe_vector(pt);
        return false;
    }

    bool parsed = load_from_bytes(pt);
    wipe_vector(pt);
    if (!parsed) return false;
    opened = true;
    log_event("unlock", "success");
    return true;
}

bool Vault::save(const std::string& path) {
    if (!opened) return false;
    std::vector<unsigned char> pt;
    if (!to_bytes(pt)) {
        wipe_vector(pt);
        return false;
    }

    std::vector<unsigned char> iv, tag, ct;
    if (!aes_gcm_encrypt(key, pt, iv, tag, ct)) {
        wipe_vector(pt);
        return false;
    }

    VaultHeader hdr{};
    std::memcpy(hdr.magic, "VPWLT\x02", 7);
    std::memcpy(hdr.salt, salt.data(), 16);
    std::memcpy(hdr.iv, iv.data(), 12);
    std::memcpy(hdr.tag, tag.data(), 16);
    uint32_t clen = (uint32_t)ct.size();
    hdr.clen_be = htonl(clen);
    hdr.kdf_iters_be = htonl(kdf_iters);

    std::vector<unsigned char> out(kVaultHeaderSize + ct.size(), 0);
    std::memcpy(out.data(), &hdr, kVaultHeaderSize);
    std::memcpy(out.data() + kVaultHeaderSize, ct.data(), ct.size());

    bool ok = write_all(path, out);
    wipe_vector(pt);
    log_event("save", ok ? "success" : "fail");
    return ok;
}

bool Vault::add(const std::string& site, const std::string& user,
                const std::string& note, const std::string& secret) {
    if (!opened) return false;
    for (const auto& e : entries) {
        if (e.site == site && e.username == user) return false;
    }
    Entry e;
    e.site = site;
    e.username = user;
    e.note = note;
    e.secret_b64 = b64(secret);
    e.created = e.updated = now_epoch();
    entries.push_back(std::move(e));
    log_event("add", "success");
    return true;
}

bool Vault::get(const std::string& site, const std::string& user,
                std::string& secret_out) const {
    if (!opened) return false;
    for (const auto& e : entries) {
        if (e.site == site && e.username == user) {
            secret_out = b64d(e.secret_b64);
            return true;
        }
    }
    return false;
}

bool Vault::update(const std::string& site, const std::string& user,
                   const std::string& new_secret) {
    if (!opened) return false;
    for (auto& e : entries) {
        if (e.site == site && e.username == user) {
            e.secret_b64 = b64(new_secret);
            e.updated = now_epoch();
            log_event("update", "success");
            return true;
        }
    }
    return false;
}

bool Vault::remove(const std::string& site, const std::string& user) {
    if (!opened) return false;
    for (size_t i = 0; i < entries.size(); ++i) {
        if (entries[i].site == site && entries[i].username == user) {
            entries.erase(entries.begin() + i);
            log_event("delete", "success");
            return true;
        }
    }
    return false;
}

std::vector<Entry> Vault::list() const {
    return entries;
}

bool Vault::change_master(const std::string& new_master, uint32_t iters) {
    if (!opened) return false;
    kdf_iters = iters ? iters : kdf_iters;
    KeyMaterial km;
    if (!kdf_pbkdf2(new_master, km, kdf_iters)) return false;
    key = km.key;
    salt = km.salt;
    log_event("change-master", "success");
    return true;
}

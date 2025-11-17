#pragma once
#include <string>
#include <vector>
#include <optional>
#include <cstdint>

struct Entry {
    std::string site;
    std::string username;
    std::string note;
    std::string secret_b64;
    uint64_t created;
    uint64_t updated;
};

struct VaultHeader {
    unsigned char magic[8];
    unsigned char salt[16];
    unsigned char iv[12];
    unsigned char tag[16];
    uint32_t clen_be;
    uint32_t kdf_iters_be;
};

class Vault {
public:
    bool is_open() const { return opened; }

    bool init_new(const std::string& path, const std::string& log_path,
                  const std::string& master_password, uint32_t kdf_iters);

    bool unlock(const std::string& path, const std::string& master_password);
    bool save(const std::string& path);

    bool add(const std::string& site, const std::string& user,
             const std::string& note, const std::string& secret);
    bool get(const std::string& site, const std::string& user,
             std::string& secret_out) const;
    bool update(const std::string& site, const std::string& user,
                const std::string& new_secret);
    bool remove(const std::string& site, const std::string& user);

    std::vector<Entry> list() const;

    bool change_master(const std::string& new_master, uint32_t kdf_iters);

private:
    bool opened = false;
    std::vector<Entry> entries;
    std::vector<unsigned char> key;
    std::vector<unsigned char> salt;

    uint32_t kdf_iters = 200000;

    bool load_from_bytes(const std::vector<unsigned char>& buf);
    bool to_bytes(std::vector<unsigned char>& out) const;
};

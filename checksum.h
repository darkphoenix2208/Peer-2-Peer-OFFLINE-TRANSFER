#pragma once

#include <fstream>
#include <memory>
#include <string>
#include <openssl/evp.h>

// MD5 is part of the transfer assignment's output format.
inline std::string getMD5_hash(const std::string &path)
{
    std::ifstream input(path, std::ios::binary);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(
        EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!input || !ctx || EVP_DigestInit_ex(ctx.get(), EVP_md5(), nullptr) != 1)
        return {};

    char buffer[16384];
    while (input.read(buffer, sizeof buffer) || input.gcount() > 0)
        if (EVP_DigestUpdate(ctx.get(), buffer, input.gcount()) != 1)
            return {};

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    if (input.bad() || !input.eof() || EVP_DigestFinal_ex(ctx.get(), digest, &length) != 1)
        return {};

    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    for (unsigned int i = 0; i < length; ++i) {
        result += hex[digest[i] >> 4];
        result += hex[digest[i] & 15];
    }
    return result;
}

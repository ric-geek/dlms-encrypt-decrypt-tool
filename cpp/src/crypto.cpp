#include "dlms_crypto_tool/crypto.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace dlms_crypto_tool {
namespace {

using Bytes = std::vector<unsigned char>;
using Context = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

int hex_digit(char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

Bytes decode_hex(std::string_view value, std::string_view name, std::size_t expected_bytes = 0) {
    if (value.size() % 2 != 0) {
        throw std::invalid_argument(std::string(name) + " must contain an even number of hexadecimal digits");
    }

    Bytes result;
    result.reserve(value.size() / 2);

    for (std::size_t i = 0; i < value.size(); i += 2) {
        const int high = hex_digit(value[i]);
        const int low = hex_digit(value[i + 1]);

        if (high < 0 || low < 0) {
            throw std::invalid_argument(std::string(name) + " contains a non-hexadecimal character");
        }

        result.push_back(static_cast<unsigned char>((high << 4) | low));
    }

    if (expected_bytes != 0 && result.size() != expected_bytes) {
        throw std::invalid_argument(
            std::string(name) + " must contain exactly " + std::to_string(expected_bytes) + " bytes"
        );
    }

    return result;
}

std::string to_hex(const Bytes& bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);

    for (unsigned char byte : bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0x0f]);
    }

    return result;
}

int checked_size(std::size_t size) {
    if (size > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::length_error("input is too large for OpenSSL");
    }
    return static_cast<int>(size);
}

struct Parameters {
    Bytes iv;
    Bytes key;
    Bytes auth_key;
};

Parameters parameters(
    std::string_view system_title,
    std::string_view frame_counter,
    std::string_view encryption_key,
    std::string_view authentication_key
) {
    Bytes iv = decode_hex(system_title, "system_title", 8);
    Bytes counter = decode_hex(frame_counter, "frame_counter", 4);
    iv.insert(iv.end(), counter.begin(), counter.end());

    return {
        std::move(iv),
        decode_hex(encryption_key, "encryption_key", 16),
        decode_hex(authentication_key, "authentication_key", 16)
    };
}

Bytes make_aad(unsigned char security_header, const Bytes& auth_key, const Bytes& extra) {
    Bytes aad;
    aad.reserve(1 + auth_key.size() + extra.size());
    aad.push_back(security_header);
    aad.insert(aad.end(), auth_key.begin(), auth_key.end());
    aad.insert(aad.end(), extra.begin(), extra.end());
    return aad;
}

Context make_context() {
    Context context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context) {
        throw std::runtime_error("failed to create OpenSSL context");
    }
    return context;
}

} // namespace

std::string generate_key() {
    Bytes key(16);

    if (RAND_bytes(key.data(), checked_size(key.size())) != 1) {
        throw std::runtime_error("failed to generate random key");
    }

    return to_hex(key);
}

std::string encrypt_apdu(
    std::string_view system_title,
    std::string_view frame_counter,
    std::string_view encryption_key,
    std::string_view authentication_key,
    std::string_view plaintext
) {
    const Parameters p = parameters(system_title, frame_counter, encryption_key, authentication_key);
    const Bytes input = decode_hex(plaintext, "plaintext");
    const Bytes aad = make_aad(0x30, p.auth_key, {});
    const int input_size = checked_size(input.size());
    Context context = make_context();

    if (EVP_EncryptInit_ex(context.get(), EVP_aes_128_gcm(), nullptr, p.key.data(), p.iv.data()) != 1) {
        throw std::runtime_error("failed to initialize encryption");
    }

    int length = 0;
    if (EVP_EncryptUpdate(context.get(), nullptr, &length, aad.data(), checked_size(aad.size())) != 1) {
        throw std::runtime_error("failed to set authentication data");
    }

    Bytes output(input.size() + 16);
    int total = 0;

    if (input_size > 0) {
        if (EVP_EncryptUpdate(context.get(), output.data(), &length, input.data(), input_size) != 1) {
            throw std::runtime_error("encryption failed");
        }
        total = length;
    }

    if (EVP_EncryptFinal_ex(context.get(), output.data() + total, &length) != 1) {
        throw std::runtime_error("failed to finalize encryption");
    }
    total += length;
    output.resize(static_cast<std::size_t>(total));

    std::array<unsigned char, tag_length> tag{};
    if (EVP_CIPHER_CTX_ctrl(
            context.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag.size()), tag.data()
        ) != 1) {
        throw std::runtime_error("failed to get authentication tag");
    }

    output.insert(output.end(), tag.begin(), tag.end());
    return to_hex(output);
}

std::string decrypt_apdu(
    std::string_view system_title,
    std::string_view frame_counter,
    std::string_view encryption_key,
    std::string_view authentication_key,
    std::string_view ciphertext_with_tag
) {
    const Parameters p = parameters(system_title, frame_counter, encryption_key, authentication_key);
    Bytes encrypted = decode_hex(ciphertext_with_tag, "ciphertext_with_tag");

    if (encrypted.size() < tag_length) {
        throw std::invalid_argument("ciphertext_with_tag must include a 12-byte tag");
    }

    const Bytes aad = make_aad(0x30, p.auth_key, {});
    const int ciphertext_size = checked_size(encrypted.size() - tag_length);
    Context context = make_context();

    if (EVP_DecryptInit_ex(context.get(), EVP_aes_128_gcm(), nullptr, p.key.data(), p.iv.data()) != 1) {
        throw std::runtime_error("failed to initialize decryption");
    }

    int length = 0;
    if (EVP_DecryptUpdate(context.get(), nullptr, &length, aad.data(), checked_size(aad.size())) != 1) {
        throw std::runtime_error("failed to set authentication data");
    }

    Bytes plaintext(static_cast<std::size_t>(ciphertext_size) + 16);
    int total = 0;

    if (ciphertext_size > 0) {
        if (EVP_DecryptUpdate(
                context.get(), plaintext.data(), &length, encrypted.data(), ciphertext_size
            ) != 1) {
            throw std::runtime_error("decryption failed");
        }
        total = length;
    }

    unsigned char* tag = encrypted.data() + ciphertext_size;
    if (EVP_CIPHER_CTX_ctrl(
            context.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag_length), tag
        ) != 1) {
        throw std::runtime_error("failed to set authentication tag");
    }

    if (EVP_DecryptFinal_ex(context.get(), plaintext.data() + total, &length) != 1) {
        throw std::runtime_error("invalid authentication tag");
    }
    total += length;
    plaintext.resize(static_cast<std::size_t>(total));

    return to_hex(plaintext);
}

std::string auth_apdu(
    std::string_view system_title,
    std::string_view frame_counter,
    std::string_view encryption_key,
    std::string_view authentication_key,
    std::string_view challenge
) {
    const Parameters p = parameters(system_title, frame_counter, encryption_key, authentication_key);
    const Bytes challenge_bytes = decode_hex(challenge, "challenge");

    if (challenge_bytes.size() < 8 || challenge_bytes.size() > 64) {
        throw std::invalid_argument("challenge must contain between 8 and 64 bytes");
    }

    const Bytes aad = make_aad(0x10, p.auth_key, challenge_bytes);
    Context context = make_context();

    if (EVP_EncryptInit_ex(context.get(), EVP_aes_128_gcm(), nullptr, p.key.data(), p.iv.data()) != 1) {
        throw std::runtime_error("failed to initialize authentication");
    }

    int length = 0;
    if (EVP_EncryptUpdate(context.get(), nullptr, &length, aad.data(), checked_size(aad.size())) != 1) {
        throw std::runtime_error("failed to set authentication data");
    }

    std::array<unsigned char, 16> final_block{};
    if (EVP_EncryptFinal_ex(context.get(), final_block.data(), &length) != 1) {
        throw std::runtime_error("failed to finalize authentication");
    }

    std::array<unsigned char, tag_length> tag{};
    if (EVP_CIPHER_CTX_ctrl(
            context.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag.size()), tag.data()
        ) != 1) {
        throw std::runtime_error("failed to get authentication tag");
    }

    return to_hex(Bytes(tag.begin(), tag.end()));
}

} // namespace dlms_crypto_tool
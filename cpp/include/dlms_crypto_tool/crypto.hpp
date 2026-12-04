#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace dlms_crypto_tool {

    inline constexpr std::size_t tag_length = 12;

    // Return a random 16-byte key as lowercase hexadecimal.
    std::string generate_key();

    // Return ciphertext followed by a 12-byte authentication tag.
    std::string encrypt_apdu(
        std::string_view system_title,
        std::string_view frame_counter,
        std::string_view encryption_key,
        std::string_view authentication_key,
        std::string_view plaintext
    );

    // Verify the tag, then return the plaintext as lowercase hexadecimal.
    std::string decrypt_apdu(
        std::string_view system_title,
        std::string_view frame_counter,
        std::string_view encryption_key,
        std::string_view authentication_key,
        std::string_view ciphertext_with_tag
    );

    // Return a 12-byte HLS-GMAC tag as lowercase hexadecimal.
    std::string auth_apdu(
        std::string_view system_title,
        std::string_view frame_counter,
        std::string_view encryption_key,
        std::string_view authentication_key,
        std::string_view challenge
    );

} // namespace dlms_crypto_tool
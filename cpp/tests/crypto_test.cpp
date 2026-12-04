#include "dlms_crypto_tool/crypto.hpp"

#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

void check(std::string_view name, const std::string& actual,
           std::string_view expected) {
    if (actual != std::string(expected)) {
        throw std::runtime_error(std::string(name) + ": unexpected result: " + actual);
    }
}

int main() {
    try {
        constexpr std::string_view ek = "000102030405060708090A0B0C0D0E0F";
        constexpr std::string_view ak = "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF";
        constexpr std::string_view title = "4D4D4D0000BC614E";
        constexpr std::string_view counter = "01234567";
        constexpr std::string_view apdu = "C0010000080000010000FF0200";

        const std::string encrypted =
            dlms_crypto_tool::encrypt_apdu(title, counter, ek, ak, apdu);

        check("Table 40 encryption", encrypted,
              "411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b");
        check("Table 40 decryption",
              dlms_crypto_tool::decrypt_apdu(title, counter, ek, ak, encrypted),
              "c0010000080000010000ff0200");
        check("Table 43 client HLS-GMAC",
              dlms_crypto_tool::auth_apdu(
                  "4D4D4D0000000001", "00000001", ek, ak, "503677524A323146"),
              "1a52fe7dd3e72748973c1e28");
        check("Table 43 server HLS-GMAC",
              dlms_crypto_tool::auth_apdu(
                  title, counter, ek, ak, "4B35366956616759"),
              "fe1466afb3dbcd4f9389e2b7");

        std::string tampered = encrypted;
        tampered.back() = tampered.back() == '0' ? '1' : '0';

        bool rejected = false;
        try {
            dlms_crypto_tool::decrypt_apdu(title, counter, ek, ak, tampered);
        } catch (const std::exception&) {
            rejected = true;
        }
        if (!rejected) {
            throw std::runtime_error("Modified authentication tag was accepted");
        }

        std::cout << "Green Book vectors and tag verification passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Test failed: " << error.what() << '\n';
        return 1;
    }
}
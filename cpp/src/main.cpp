#include "dlms_crypto_tool/crypto.hpp"

#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void print_usage() {
    std::cout
        << "Usage:\n"
        << "  dlmscli key\n"
        << "  dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path>] [--outfile <path>]\n"
        << "  dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag] [--infile <path>] [--outfile <path>]\n"
        << "  dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> [--outfile <path>]\n";
}

std::string read_input(const std::optional<std::string>& value,
                       const std::optional<std::string>& infile) {
    if (infile && value) {
        throw std::invalid_argument("provide either an APDU or --infile, not both");
    }
    if (!infile && !value) {
        throw std::invalid_argument("provide an APDU or --infile");
    }
    if (value) {
        return *value;
    }

    std::ifstream file(*infile, std::ios::binary);
    if (!file) {
        throw std::runtime_error("cannot open input file");
    }

    std::string text(
        (std::istreambuf_iterator<char>(file)),
        std::istreambuf_iterator<char>()
    );
    if (file.bad()) {
        throw std::runtime_error("cannot read input file");
    }

    const auto first = text.find_first_not_of(" \t\r\n\v\f");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = text.find_last_not_of(" \t\r\n\v\f");
    return text.substr(first, last - first + 1);
}

void write_output(const std::string& result,
                  const std::optional<std::string>& outfile) {
    if (!outfile) {
        std::cout << result << '\n';
        return;
    }

    std::ofstream file(*outfile, std::ios::binary);
    if (!file) {
        throw std::runtime_error("cannot open output file");
    }
    file << result << '\n';
    if (!file) {
        throw std::runtime_error("cannot write output file");
    }
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    const std::string command = argv[1];
    if (command == "--help" || command == "-h") {
        print_usage();
        return 0;
    }

    try {
        std::vector<std::string> arguments;
        std::optional<std::string> infile;
        std::optional<std::string> outfile;

        for (int i = 2; i < argc; ++i) {
            const std::string item = argv[i];

            if (item == "--infile" || item == "--outfile") {
                if (i + 1 >= argc) {
                    throw std::invalid_argument(item + " requires a path");
                }
                auto& destination = item == "--infile" ? infile : outfile;
                if (destination) {
                    throw std::invalid_argument(item + " specified more than once");
                }
                destination = argv[++i];
            } else if (!item.empty() && item[0] == '-') {
                throw std::invalid_argument("unknown option: " + item);
            } else {
                arguments.push_back(item);
            }
        }

        std::string result;

        if (command == "key") {
            if (!arguments.empty() || infile || outfile) {
                throw std::invalid_argument("key does not accept arguments or file options");
            }
            result = dlms_crypto_tool::generate_key();

        } else if (command == "encrypt" || command == "decrypt") {
            if (arguments.size() < 4 || arguments.size() > 5) {
                throw std::invalid_argument(command + " requires four parameters and an APDU or --infile");
            }

            const std::optional<std::string> value =
                arguments.size() == 5 ? std::optional<std::string>(arguments[4]) : std::nullopt;
            const std::string input = read_input(value, infile);

            if (command == "encrypt") {
                result = dlms_crypto_tool::encrypt_apdu(
                    arguments[0], arguments[1], arguments[2], arguments[3], input
                );
            } else {
                result = dlms_crypto_tool::decrypt_apdu(
                    arguments[0], arguments[1], arguments[2], arguments[3], input
                );
            }

        } else if (command == "auth") {
            if (arguments.size() != 5 || infile) {
                throw std::invalid_argument("auth requires four parameters and a challenge");
            }
            result = dlms_crypto_tool::auth_apdu(
                arguments[0], arguments[1], arguments[2], arguments[3], arguments[4]
            );

        } else {
            throw std::invalid_argument("unknown command: " + command);
        }

        write_output(result, outfile);
        return 0;

    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
}